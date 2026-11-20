"""Parsers de telemetria Windows Security XML e Linux auditd + bookmarks atômicos (§10.4, §11).

Python 3.12+ standard library only (zero third-party runtime dependencies).
"""

from __future__ import annotations

import codecs
import json
import os
import posixpath
import re
import tempfile
import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from melliwire.agent.path_norm import match_inventory_path, normalize_path

WINDOWS_SUPPORTED_EVENT_IDS = frozenset({4663, 4660, 4656, 4625, 4719, 4907, 1102})

ACCESS_MASK_READ = 0x1
ACCESS_MASK_WRITE = 0x2
ACCESS_MASK_APPEND = 0x4
ACCESS_MASK_DELETE = 0x10000

STATUS_ACCESS_DENIED = 0xC0000022
KEYWORD_AUDIT_FAILURE = 0x0010000000000000  # presente em 0x8010000000000000
KEYWORD_AUDIT_SUCCESS = 0x0020000000000000  # presente em 0x8020000000000000

_XML_DECL_RE = re.compile(r"<\?xml[^?]*\?>", re.IGNORECASE)
_XML_DANGEROUS_RE = re.compile(r"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)

_AUDITD_LINE_RE = re.compile(
    r"^(?:node=\S+\s+)?type=(\S+)\s+msg=audit\((\d+(?:\.\d+)?):(\d+)\):(.*)$"
)
_AUDITD_KV_RE = re.compile(r'(\w+)=("(?:[^"\\]|\\.)*"|\S+)')
_HEX_RE = re.compile(r"^[0-9A-Fa-f]+$")

# Syscall numbers (x86_64 e arm64) + nomes simbólicos (ausearch)
_DELETE_SYSCALLS = frozenset({
    "unlink", "unlinkat", "rmdir", "rename", "renameat", "renameat2",
    "87", "263", "84", "82", "264", "316",  # x86_64
    "35", "38", "276",  # arm64
})
_WRITE_SYSCALLS = frozenset({
    "write", "pwrite64", "writev", "pwritev", "pwritev2",
    "truncate", "ftruncate", "creat",
    "chmod", "fchmod", "fchmodat", "chown", "fchown", "lchown", "fchownat",
    "setxattr", "lsetxattr", "fsetxattr", "removexattr", "utimensat",
    "1", "18", "20", "76", "77", "85", "90", "91", "268", "92", "93", "94", "260",
})
_OPEN_SYSCALLS_A1 = frozenset({"open", "2"})
_OPEN_SYSCALLS_A2 = frozenset({"openat", "openat2", "257", "437", "56"})

# Linux open(2) flags indicando escrita/modificação
_O_WRONLY = 0x1
_O_RDWR = 0x2
_O_CREAT = 0x40
_O_TRUNC = 0x200
_O_APPEND = 0x400


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _epoch_to_iso(epoch: float) -> str:
    dt = datetime.fromtimestamp(epoch, timezone.utc)
    if dt.microsecond:
        return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _normalize_iso_timestamp(raw: str | None) -> str:
    if not raw or not raw.strip():
        return _now_iso()
    s = raw.strip()
    # Windows TimeCreated SystemTime pode ter 7 dígitos de subsegundos (100ns ticks):
    # ex.: 2026-11-20T18:01:02.1234567Z -> trunca para microssegundos (6 dígitos)
    m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})\.(\d+)(Z|[+-]\d{2}:\d{2})?$", s)
    if m:
        base, frac, tz = m.groups()
        frac_us = (frac[:6]).ljust(6, "0").rstrip("0")
        tz_part = tz or "Z"
        return f"{base}.{frac_us}{tz_part}" if frac_us else f"{base}{tz_part}"
    return s


def _local_tag(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def _clean_field(val: str | None) -> str:
    if val is None:
        return ""
    s = val.strip()
    if s == "-":
        return ""
    return s


def _parse_int(val: str | int | None, *, default_base: int = 10) -> int | None:
    if val is None:
        return None
    if isinstance(val, int) and not isinstance(val, bool):
        return val
    s = str(val).strip()
    if not s or s == "-":
        return None
    try:
        if s.lower().startswith("0x"):
            return int(s, 16)
        if s.lower().startswith("-0x"):
            return int(s, 16)
        return int(s, default_base)
    except ValueError:
        try:
            return int(s, 16)
        except ValueError:
            return None


def _canonical_handle_id(handle_id: str | None) -> str | None:
    clean = _clean_field(handle_id)
    if not clean:
        return None
    parsed = _parse_int(clean, default_base=16)
    if parsed is None:
        return clean.lower()
    if parsed == 0:
        return None
    return hex(parsed)


def _lookup_handle(handle_map: dict[str, str], handle_id: str | None) -> str | None:
    if not handle_map or not handle_id:
        return None
    clean = _clean_field(handle_id)
    if not clean:
        return None
    candidates = [clean, clean.lower()]
    canon = _canonical_handle_id(clean)
    if canon and canon not in candidates:
        candidates.append(canon)
    for key in candidates:
        if key in handle_map and handle_map[key]:
            return handle_map[key]
    # Busca normalizada para handle_map pré-populado com zeros à esquerda (ex.: 0x000003a4)
    if canon:
        for k, v in handle_map.items():
            if _canonical_handle_id(k) == canon and v:
                return v
    return None


def _store_handle(handle_map: dict[str, str], handle_id: str | None, object_name: str | None) -> None:
    if not object_name:
        return
    canon = _canonical_handle_id(handle_id)
    if not canon:
        return
    handle_map[canon] = object_name


@dataclass
class NormalizedEvent:
    """Evento normalizado comum aos agentes Windows e Linux (§10.4, §11, §12.1)."""

    event_id: int | None = None
    event_record: int | None = None
    occurred_at: str = ""
    source: str = ""
    origin: str = "file"
    kind: str = "read"
    severity: str = "medium"
    token_id: str | None = None
    user_sid: str | None = None
    user_name: str = ""
    process_name: str | None = None
    process_id: int | None = None
    access_mask: str | None = None
    object_name: str | None = None
    raw_object_name: str | None = None
    handle_id: str | None = None
    remote_addr: str | None = None
    status: str | None = None
    sub_status: str | None = None
    audit_key: str | None = None
    success: bool | None = None
    exit_code: int | None = None
    is_recon_failure: bool = False
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Converte o evento para dicionário JSON-serializável compatível com o Collector."""
        return asdict(self)


def decode_xml_bytes(xml_data: str | bytes | bytearray) -> str:
    """Decodifica payload XML em UTF-8 ou UTF-16 (LE/BE, com ou sem BOM)."""
    if isinstance(xml_data, str):
        return xml_data.lstrip("\ufeff")

    raw = bytes(xml_data)
    if not raw:
        return ""

    if raw.startswith(codecs.BOM_UTF16_LE) or raw.startswith(codecs.BOM_UTF16_BE):
        return raw.decode("utf-16")
    if raw.startswith(codecs.BOM_UTF8):
        return raw.decode("utf-8-sig")

    # Detecção heurística de UTF-16 sem BOM (muito comum em saídas Win32 / wevtutil)
    sample = raw[:64]
    if b"\x00" in sample:
        even_nulls = sum(1 for i in range(0, len(sample), 2) if sample[i] == 0)
        odd_nulls = sum(1 for i in range(1, len(sample), 2) if sample[i] == 0)
        if even_nulls > odd_nulls:
            return raw.decode("utf-16-be")
        return raw.decode("utf-16-le")

    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("utf-16", errors="replace")


def _extract_event_data(event_el: ET.Element) -> dict[str, str]:
    """Extrai campos de `<EventData>` e `<UserData>` (como no EventID 1102)."""
    data: dict[str, str] = {}
    for child in event_el:
        tag = _local_tag(child.tag)
        if tag == "EventData":
            for idx, item in enumerate(child):
                item_tag = _local_tag(item.tag)
                if item_tag == "Data":
                    name = item.attrib.get("Name") or f"Data_{idx}"
                    data[name] = (item.text or "").strip()
        elif tag == "UserData":
            # Flattening de elementos folha dentro de UserData (ex.: LogFileCleared do 1102)
            for node in child.iter():
                if len(node) == 0 and node is not child:
                    leaf_name = _local_tag(node.tag)
                    val = (node.text or "").strip()
                    if leaf_name and leaf_name not in data:
                        data[leaf_name] = val
    return data


def _extract_system_fields(event_el: ET.Element) -> dict[str, Any]:
    sys_info: dict[str, Any] = {
        "event_id": None,
        "event_record": None,
        "occurred_at": "",
        "keywords": None,
        "computer": "",
    }
    for child in event_el:
        if _local_tag(child.tag) != "System":
            continue
        for node in child:
            tag = _local_tag(node.tag)
            if tag == "EventID":
                sys_info["event_id"] = _parse_int(node.text)
            elif tag == "EventRecordID":
                sys_info["event_record"] = _parse_int(node.text)
            elif tag == "TimeCreated":
                sys_info["occurred_at"] = _normalize_iso_timestamp(node.attrib.get("SystemTime"))
            elif tag == "Keywords":
                sys_info["keywords"] = _parse_int(node.text, default_base=16)
            elif tag == "Computer":
                sys_info["computer"] = (node.text or "").strip()
        break
    return sys_info


def _combine_domain_user(domain: str, user: str) -> str:
    d = _clean_field(domain)
    u = _clean_field(user)
    if d and u:
        return f"{d}\\{u}"
    return u


def _classify_4663_kind(
    access_mask_raw: str,
    access_list: str,
    status_raw: str,
    is_failure_audit: bool,
) -> tuple[str, str, str, bool]:
    """Classifica evento 4663 -> (kind, origin, severity, is_recon_failure)."""
    status_int = _parse_int(status_raw, default_base=16)
    mask_int = _parse_int(access_mask_raw, default_base=16)

    if (
        is_failure_audit
        or status_int == STATUS_ACCESS_DENIED
        or mask_int == STATUS_ACCESS_DENIED
        or "0xc0000022" in (status_raw or "").lower()
        or "0xc0000022" in (access_mask_raw or "").lower()
    ):
        return "access_denied", "recon", "low", True

    if mask_int is not None:
        if mask_int & ACCESS_MASK_DELETE:
            return "delete", "file", "high", False
        if mask_int & (ACCESS_MASK_WRITE | ACCESS_MASK_APPEND):
            return "write", "file", "high", False
        if mask_int & ACCESS_MASK_READ:
            return "read", "file", "medium", False

    # Fallback via AccessList se AccessMask não trouxer bits explícitos
    al = access_list or ""
    if "%%1537" in al or "DELETE" in al.upper():
        return "delete", "file", "high", False
    if "%%4417" in al or "%%4418" in al or "WRITEDATA" in al.upper() or "APPENDDATA" in al.upper():
        return "write", "file", "high", False
    return "read", "file", "medium", False


def parse_windows_events_xml(
    xml_data: str | bytes | bytearray,
    *,
    device_map: dict[str, str] | None = None,
    long_path_resolver: Callable[[str], str] | None = None,
    resolve_symlinks: bool = True,
    symlink_resolver: Callable[[str], str] | None = None,
    handle_map: dict[str, str] | None = None,
    inventory: dict[str, str] | None = None,
    as_objects: bool = False,
) -> list[dict[str, Any]] | list[NormalizedEvent]:
    """Faz parsing de XML do Windows Security Event Log (`wevtutil /f:xml` ou `EvtNext`).

    Suporta:
    - UTF-8 e UTF-16 (LE/BE, com ou sem BOM);
    - `<Events>` wrapper, `<Event>` único ou múltiplos `<Event>` concatenados;
    - com ou sem namespace `xmlns="http://schemas.microsoft.com/win/2004/08/events/event"`;
    - EventIDs 4663, 4660 (com correlação por `handle_map`), 4656, 4625, 4719, 4907 e 1102.
    """
    text = decode_xml_bytes(xml_data)
    if not text or not text.strip():
        return []

    if _XML_DANGEROUS_RE.search(text):
        raise ValueError("Declarações XML DOCTYPE/ENTITY não são permitidas")

    cleaned = _XML_DECL_RE.sub("", text).strip()
    if not cleaned:
        return []

    wrapped = f"<_MelliwireEventsRoot>{cleaned}</_MelliwireEventsRoot>"
    root = ET.fromstring(wrapped)

    active_handle_map: dict[str, str] = handle_map if handle_map is not None else {}
    norm_kwargs: dict[str, Any] = {
        "platform_mode": "windows",
        "device_map": device_map,
        "long_path_resolver": long_path_resolver,
        "resolve_symlinks": resolve_symlinks,
        "symlink_resolver": symlink_resolver,
    }

    parsed_events: list[NormalizedEvent] = []

    for el in root.iter():
        if _local_tag(el.tag) != "Event":
            continue

        sys_info = _extract_system_fields(el)
        event_id = sys_info["event_id"]
        if event_id not in WINDOWS_SUPPORTED_EVENT_IDS:
            continue

        data = _extract_event_data(el)
        keywords = sys_info["keywords"]
        is_failure_audit = bool(keywords is not None and (keywords & KEYWORD_AUDIT_FAILURE))
        occurred_at = sys_info["occurred_at"] or _now_iso()
        event_record = sys_info["event_record"]
        computer = sys_info["computer"]

        subj_sid = _clean_field(data.get("SubjectUserSid")) or None
        subj_user = _combine_domain_user(
            data.get("SubjectDomainName", ""),
            data.get("SubjectUserName", ""),
        )
        process_name = _clean_field(data.get("ProcessName") or data.get("CallerProcessName"))
        process_id = _parse_int(data.get("ProcessId") or data.get("CallerProcessId"))
        handle_id = _clean_field(data.get("HandleId")) or None

        base_details: dict[str, Any] = {}
        if computer:
            base_details["computer"] = computer

        if event_id == 4663:
            raw_obj = _clean_field(data.get("ObjectName"))
            norm_obj = normalize_path(raw_obj, **norm_kwargs) if raw_obj else None
            access_mask = _clean_field(data.get("AccessMask")) or None
            status_val = _clean_field(data.get("Status")) or None
            access_list = data.get("AccessList", "")

            kind, origin, severity, is_recon = _classify_4663_kind(
                access_mask or "",
                access_list,
                status_val or "",
                is_failure_audit,
            )

            if handle_id and norm_obj:
                _store_handle(active_handle_map, handle_id, norm_obj)

            token_id = None
            if inventory and norm_obj and not is_recon:
                token_id, norm_obj = match_inventory_path(norm_obj, inventory, **norm_kwargs)

            details = dict(base_details)
            if data.get("ObjectType"):
                details["object_type"] = data["ObjectType"]
            if access_list:
                details["access_list"] = access_list

            ev = NormalizedEvent(
                event_id=4663,
                event_record=event_record,
                occurred_at=occurred_at,
                source="windows_security",
                origin=origin,
                kind=kind,
                severity=severity,
                token_id=token_id,
                user_sid=subj_sid,
                user_name=subj_user,
                process_name=process_name,
                process_id=process_id,
                access_mask=access_mask,
                object_name=norm_obj,
                raw_object_name=raw_obj or None,
                handle_id=handle_id,
                status=status_val,
                success=not is_recon,
                is_recon_failure=is_recon,
                details=details,
            )
            parsed_events.append(ev)

        elif event_id == 4660:
            raw_obj = _clean_field(data.get("ObjectName"))
            correlated = False
            if raw_obj:
                norm_obj = normalize_path(raw_obj, **norm_kwargs)
            else:
                recovered = _lookup_handle(active_handle_map, handle_id)
                if recovered:
                    norm_obj = normalize_path(recovered, **norm_kwargs)
                    raw_obj = recovered
                    correlated = True
                else:
                    norm_obj = None

            token_id = None
            if inventory and norm_obj:
                token_id, norm_obj = match_inventory_path(norm_obj, inventory, **norm_kwargs)

            details = dict(base_details)
            details["correlated_from_handle"] = correlated
            if data.get("TransactionId"):
                details["transaction_id"] = data["TransactionId"]

            ev = NormalizedEvent(
                event_id=4660,
                event_record=event_record,
                occurred_at=occurred_at,
                source="windows_security",
                origin="file",
                kind="delete",
                severity="high",
                token_id=token_id,
                user_sid=subj_sid,
                user_name=subj_user,
                process_name=process_name,
                process_id=process_id,
                access_mask="0x10000",
                object_name=norm_obj,
                raw_object_name=raw_obj or None,
                handle_id=handle_id,
                success=True,
                is_recon_failure=False,
                details=details,
            )
            parsed_events.append(ev)

        elif event_id == 4656:
            raw_obj = _clean_field(data.get("ObjectName"))
            norm_obj = normalize_path(raw_obj, **norm_kwargs) if raw_obj else None
            status_val = _clean_field(data.get("Status")) or None
            status_int = _parse_int(status_val, default_base=16)
            access_mask = _clean_field(data.get("AccessMask")) or None

            is_denied = (
                is_failure_audit
                or status_int == STATUS_ACCESS_DENIED
                or (status_int is not None and status_int != 0)
            )

            if not is_denied:
                # Handle open bem-sucedido: guarda mapeamento para correlação de 4660, sem ruído
                if handle_id and norm_obj:
                    _store_handle(active_handle_map, handle_id, norm_obj)
                continue

            details = dict(base_details)
            if data.get("ObjectType"):
                details["object_type"] = data["ObjectType"]
            if data.get("AccessList"):
                details["access_list"] = data["AccessList"]

            ev = NormalizedEvent(
                event_id=4656,
                event_record=event_record,
                occurred_at=occurred_at,
                source="windows_security",
                origin="recon",
                kind="access_denied",
                severity="low",
                user_sid=subj_sid,
                user_name=subj_user,
                process_name=process_name,
                process_id=process_id,
                access_mask=access_mask,
                object_name=norm_obj,
                raw_object_name=raw_obj or None,
                handle_id=handle_id,
                status=status_val or "0xC0000022",
                success=False,
                is_recon_failure=True,
                details=details,
            )
            parsed_events.append(ev)

        elif event_id == 4625:
            target_sid = _clean_field(data.get("TargetUserSid")) or subj_sid
            target_user = _clean_field(data.get("TargetUserName")) or _clean_field(
                data.get("SubjectUserName")
            )
            target_domain = _clean_field(data.get("TargetDomainName"))
            remote_addr = _clean_field(data.get("IpAddress")) or None
            status_val = _clean_field(data.get("Status")) or None
            sub_status_val = _clean_field(data.get("SubStatus")) or None

            details = dict(base_details)
            if target_domain:
                details["target_domain"] = target_domain
            if data.get("LogonType"):
                details["logon_type"] = data["LogonType"]
            if data.get("FailureReason"):
                details["failure_reason"] = data["FailureReason"]
            if _clean_field(data.get("WorkstationName")):
                details["workstation_name"] = _clean_field(data.get("WorkstationName"))
            if _clean_field(data.get("IpPort")):
                details["ip_port"] = _clean_field(data.get("IpPort"))
            if subj_sid:
                details["subject_user_sid"] = subj_sid
            if subj_user:
                details["subject_user_name"] = subj_user

            ev = NormalizedEvent(
                event_id=4625,
                event_record=event_record,
                occurred_at=occurred_at,
                source="windows_security",
                origin="recon",
                kind="failed_logon",
                severity="low",
                user_sid=target_sid,
                user_name=target_user,
                process_name=process_name,
                process_id=process_id,
                remote_addr=remote_addr,
                status=status_val,
                sub_status=sub_status_val,
                success=False,
                is_recon_failure=True,
                details=details,
            )
            parsed_events.append(ev)

        elif event_id == 4719:
            subcat_guid = _clean_field(data.get("SubcategoryGuid"))
            details = dict(base_details)
            details["reason"] = "audit_policy_changed"
            for xml_key, dst_key in (
                ("CategoryId", "category_id"),
                ("SubcategoryId", "subcategory_id"),
                ("SubcategoryGuid", "subcategory_guid"),
                ("AuditPolicyChanges", "audit_policy_changes"),
            ):
                val = _clean_field(data.get(xml_key))
                if val:
                    details[dst_key] = val

            ev = NormalizedEvent(
                event_id=4719,
                event_record=event_record,
                occurred_at=occurred_at,
                source="windows_security",
                origin="blind",
                kind="blind",
                severity="high",
                user_sid=subj_sid,
                user_name=subj_user,
                process_name=process_name,
                process_id=process_id,
                object_name=subcat_guid or "audit_policy",
                success=True,
                details=details,
            )
            parsed_events.append(ev)

        elif event_id == 4907:
            raw_obj = _clean_field(data.get("ObjectName"))
            norm_obj = normalize_path(raw_obj, **norm_kwargs) if raw_obj else None
            token_id = None
            if inventory and norm_obj:
                token_id, norm_obj = match_inventory_path(norm_obj, inventory, **norm_kwargs)

            details = dict(base_details)
            details["reason"] = "object_sacl_changed"
            for xml_key, dst_key in (
                ("ObjectType", "object_type"),
                ("ObjectServer", "object_server"),
                ("OldSd", "old_sd"),
                ("NewSd", "new_sd"),
                ("HandleId", "handle_id"),
            ):
                val = _clean_field(data.get(xml_key))
                if val:
                    details[dst_key] = val

            ev = NormalizedEvent(
                event_id=4907,
                event_record=event_record,
                occurred_at=occurred_at,
                source="windows_security",
                origin="blind",
                kind="blind",
                severity="high",
                token_id=token_id,
                user_sid=subj_sid,
                user_name=subj_user,
                process_name=process_name,
                process_id=process_id,
                object_name=norm_obj or "object_sacl",
                raw_object_name=raw_obj or None,
                handle_id=handle_id,
                success=True,
                details=details,
            )
            parsed_events.append(ev)

        elif event_id == 1102:
            details = dict(base_details)
            details["reason"] = "audit_log_cleared"
            if _clean_field(data.get("SubjectLogonId")):
                details["subject_logon_id"] = _clean_field(data.get("SubjectLogonId"))

            ev = NormalizedEvent(
                event_id=1102,
                event_record=event_record,
                occurred_at=occurred_at,
                source="windows_security",
                origin="blind",
                kind="blind",
                severity="high",
                user_sid=subj_sid,
                user_name=subj_user,
                process_name=process_name,
                process_id=process_id,
                object_name="Security",
                success=True,
                details=details,
            )
            parsed_events.append(ev)

    if as_objects:
        return parsed_events
    return [ev.to_dict() for ev in parsed_events]


# ---------------------------------------------------------------------------
# Linux auditd parser (§11)
# ---------------------------------------------------------------------------

def _decode_auditd_value(key: str, raw_val: str) -> str | None:
    if raw_val == "(null)":
        return None
    if len(raw_val) >= 2 and raw_val[0] == '"' and raw_val[-1] == '"':
        return raw_val[1:-1]

    # Valores hex-encoded produzidos pelo auditd (proctitle, name/cwd/comm com espaços)
    if key == "proctitle" and len(raw_val) >= 2 and len(raw_val) % 2 == 0 and _HEX_RE.match(raw_val):
        try:
            decoded = bytes.fromhex(raw_val).decode("utf-8", errors="replace")
            return decoded.replace("\x00", " ").strip()
        except ValueError:
            return raw_val

    if (
        key in ("name", "cwd", "comm", "exe")
        and len(raw_val) >= 2
        and len(raw_val) % 2 == 0
        and _HEX_RE.match(raw_val)
    ):
        try:
            decoded = bytes.fromhex(raw_val).decode("utf-8")
            if all(ch.isprintable() for ch in decoded):
                return decoded
        except (ValueError, UnicodeDecodeError):
            pass

    return raw_val


def _parse_auditd_kv(body: str) -> dict[str, str | None]:
    fields: dict[str, str | None] = {}
    for m in _AUDITD_KV_RE.finditer(body):
        k, v = m.group(1), m.group(2)
        fields[k] = _decode_auditd_value(k, v)
    return fields


def _extract_token_id_from_key(audit_key: str | None) -> str | None:
    if not audit_key:
        return None
    if audit_key.startswith("melliwire_"):
        tok = audit_key[len("melliwire_"):]
        if tok and not tok.startswith("recon_"):
            return tok
    if audit_key.startswith("mw_") and not audit_key.startswith("mw_recon_"):
        tok = audit_key[len("mw_"):]
        if tok:
            return tok
    return None


def _select_auditd_path(path_records: list[dict[str, str | None]]) -> tuple[str | None, str | None]:
    """Escolhe o registro PATH alvo (priorizando DELETE > NORMAL > CREATE sobre PARENT)."""
    if not path_records:
        return None, None

    priority = {"DELETE": 0, "NORMAL": 1, "CREATE": 2, "UNKNOWN": 3, "PARENT": 4}
    best: dict[str, str | None] | None = None
    best_rank = 999

    for rec in path_records:
        name = rec.get("name")
        if not name:
            continue
        nametype = (rec.get("nametype") or "UNKNOWN").upper()
        rank = priority.get(nametype, 3)
        if rank < best_rank:
            best_rank = rank
            best = rec

    if best is None:
        return None, None
    return best.get("name"), (best.get("nametype") or "").upper() or None


def _classify_auditd_event(
    syscall_rec: dict[str, str | None],
    nametype: str | None,
) -> tuple[str, str, str, bool, bool | None, int | None]:
    """Classifica registro auditd -> (kind, origin, severity, is_recon, success, exit_code)."""
    success_raw = (syscall_rec.get("success") or "").lower()
    success: bool | None
    if success_raw == "yes":
        success = True
    elif success_raw == "no":
        success = False
    else:
        success = None

    exit_raw = syscall_rec.get("exit")
    exit_code = _parse_int(exit_raw)
    exit_upper = (exit_raw or "").upper()

    # EACCES (-13) ou EPERM (-1) -> falha de acesso para agregação recon (§11)
    if (
        exit_code in (-13, -1)
        or exit_upper in ("-EACCES", "EACCES", "-EPERM", "EPERM")
    ):
        return "access_denied", "recon", "low", True, False, exit_code

    syscall_val = (syscall_rec.get("syscall") or "").lower()

    if nametype == "DELETE" or syscall_val in _DELETE_SYSCALLS:
        return "delete", "file", "high", False, success, exit_code

    if nametype == "CREATE" or syscall_val in _WRITE_SYSCALLS:
        return "write", "file", "high", False, success, exit_code

    # open(path, flags) usa a1; openat(dirfd, path, flags) usa a2 (hex no auditd)
    flags: int | None = None
    if syscall_val in _OPEN_SYSCALLS_A1:
        flags = _parse_int(syscall_rec.get("a1"), default_base=16)
    elif syscall_val in _OPEN_SYSCALLS_A2:
        flags = _parse_int(syscall_rec.get("a2"), default_base=16)

    if flags is not None:
        access_mode = flags & 0x3
        if access_mode in (_O_WRONLY, _O_RDWR) or (flags & (_O_CREAT | _O_TRUNC | _O_APPEND)):
            return "write", "file", "high", False, success, exit_code

    return "read", "file", "medium", False, success, exit_code


def parse_auditd_lines(
    lines: Iterable[str],
    *,
    inventory: dict[str, str] | None = None,
    resolve_symlinks: bool = True,
    symlink_resolver: Callable[[str], str] | None = None,
    as_objects: bool = False,
) -> list[dict[str, Any]] | list[NormalizedEvent]:
    """Faz parsing de linhas do `/var/log/audit/audit.log` agrupando por `msg=audit(epoch.ms:serial)`.

    Agrupa SYSCALL, PATH, CWD e PROCTITLE, combina CWD + PATH relativo, normaliza o
    caminho POSIX, extrai auid/uid, comm/exe, pid, key e classifica read/write/delete
    ou recon failure (`-13` EACCES / `-1` EPERM).
    """
    grouped: dict[tuple[str, int], dict[str, Any]] = {}

    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        m = _AUDITD_LINE_RE.match(line)
        if not m:
            continue
        rec_type, epoch_str, serial_str, body = m.groups()
        serial = int(serial_str)
        group_key = (epoch_str, serial)

        bucket = grouped.get(group_key)
        if bucket is None:
            bucket = {
                "epoch": float(epoch_str),
                "serial": serial,
                "syscall": None,
                "cwd": None,
                "paths": [],
                "proctitle": None,
            }
            grouped[group_key] = bucket

        kv = _parse_auditd_kv(body)
        rec_upper = rec_type.upper()
        if rec_upper == "SYSCALL":
            bucket["syscall"] = kv
        elif rec_upper == "CWD":
            bucket["cwd"] = kv.get("cwd")
        elif rec_upper == "PATH":
            bucket["paths"].append(kv)
        elif rec_upper == "PROCTITLE":
            bucket["proctitle"] = kv.get("proctitle")

    norm_kwargs: dict[str, Any] = {
        "platform_mode": "posix",
        "resolve_symlinks": resolve_symlinks,
        "symlink_resolver": symlink_resolver,
    }

    parsed_events: list[NormalizedEvent] = []

    for bucket in grouped.values():
        sc: dict[str, str | None] = bucket["syscall"] or {}
        if not sc and not bucket["paths"]:
            continue

        cwd = bucket["cwd"]
        raw_name, nametype = _select_auditd_path(bucket["paths"])

        combined_path: str | None = None
        if raw_name:
            if raw_name.startswith("/"):
                combined_path = raw_name
            elif cwd:
                combined_path = posixpath.join(cwd, raw_name)
            else:
                combined_path = raw_name

        norm_path = normalize_path(combined_path, **norm_kwargs) if combined_path else None

        kind, origin, severity, is_recon, success, exit_code = _classify_auditd_event(
            sc, nametype
        )

        # Usuário: prefere auid quando definido (4294967295 = unset), senão uid
        auid_raw = sc.get("auid")
        uid_raw = sc.get("uid")
        auid_int = _parse_int(auid_raw)
        uid_int = _parse_int(uid_raw)

        effective_uid: int | None
        if auid_int is not None and auid_int not in (4294967295, -1):
            effective_uid = auid_int
        else:
            effective_uid = uid_int

        user_sid = f"uid:{effective_uid}" if effective_uid is not None else None
        # Se ausearch forneceu nomes simbólicos (AUID/UID), utiliza-os; senão formata uid
        named_user = sc.get("AUID") or sc.get("UID")
        if named_user and named_user.lower() != "unset":
            user_name = named_user
        elif effective_uid == 0:
            user_name = "root"
        elif effective_uid is not None:
            user_name = f"uid:{effective_uid}"
        else:
            user_name = ""

        exe = sc.get("exe")
        comm = sc.get("comm")
        process_name = exe or comm or ""
        process_id = _parse_int(sc.get("pid"))
        audit_key = sc.get("key")

        token_id = _extract_token_id_from_key(audit_key)
        if not token_id and inventory and norm_path and not is_recon:
            token_id, norm_path = match_inventory_path(norm_path, inventory, **norm_kwargs)

        details: dict[str, Any] = {}
        if sc.get("syscall") is not None:
            details["syscall"] = sc["syscall"]
        if auid_int is not None:
            details["auid"] = auid_int
        if uid_int is not None:
            details["uid"] = uid_int
        if comm:
            details["comm"] = comm
        if exe:
            details["exe"] = exe
        if cwd:
            details["cwd"] = cwd
        if nametype:
            details["nametype"] = nametype
        if bucket["proctitle"]:
            details["proctitle"] = bucket["proctitle"]

        ev = NormalizedEvent(
            event_id=None,
            event_record=bucket["serial"],
            occurred_at=_epoch_to_iso(bucket["epoch"]),
            source="linux_auditd",
            origin=origin,
            kind=kind,
            severity=severity,
            token_id=token_id,
            user_sid=user_sid,
            user_name=user_name,
            process_name=process_name,
            process_id=process_id,
            object_name=norm_path,
            raw_object_name=combined_path,
            audit_key=audit_key,
            success=success,
            exit_code=exit_code,
            is_recon_failure=is_recon,
            details=details,
        )
        parsed_events.append(ev)

    if as_objects:
        return parsed_events
    return [ev.to_dict() for ev in parsed_events]


# ---------------------------------------------------------------------------
# Bookmarks atômicos com detecção de lacunas, rotação e truncamento (§10.4, §11)
# ---------------------------------------------------------------------------

def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=str(path.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


class EventRecordBookmark:
    """Bookmark persistente e atômico do último `EventRecordID` do Windows Security Log (§10.4).

    Detecta lacunas (salto de `EventRecordID` após rotação/overflow) e reset/truncamento
    (quando o contador reinicia abaixo do último registro salvo) para emissão de alarme `blind`.
    """

    def __init__(self, path: str | Path, *, max_allowed_gap: int = 0) -> None:
        self.path = Path(path)
        self.max_allowed_gap = max(0, int(max_allowed_gap))
        self.last_record_id: int | None = self.load()

    def load(self) -> int | None:
        if not self.path.exists():
            self.last_record_id = None
            return None
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            val = raw.get("last_record_id")
            self.last_record_id = int(val) if val is not None else None
        except (OSError, ValueError, TypeError, AttributeError):
            self.last_record_id = None
        return self.last_record_id

    def save(self, record_id: int) -> None:
        rec = int(record_id)
        payload = {
            "last_record_id": rec,
            "updated_at": _now_iso(),
        }
        _atomic_write_json(self.path, payload)
        self.last_record_id = rec

    def check_and_advance(
        self,
        record_ids: Iterable[int],
        *,
        save: bool = True,
    ) -> dict[str, Any]:
        """Verifica continuidade do lote de `record_ids` e avança o marcador atomicamente."""
        clean_ids = [int(r) for r in record_ids if r is not None]
        prev = self.last_record_id

        if not clean_ids:
            return {
                "gap_detected": False,
                "expected_min": (prev + 1) if prev is not None else None,
                "observed_min": None,
                "reset_detected": False,
                "new_last": prev,
            }

        obs_min = min(clean_ids)
        obs_max = max(clean_ids)

        if prev is None:
            if save:
                self.save(obs_max)
            else:
                self.last_record_id = obs_max
            return {
                "gap_detected": False,
                "expected_min": None,
                "observed_min": obs_min,
                "reset_detected": False,
                "new_last": obs_max,
            }

        expected_min = prev + 1

        # Log limpo / truncado / reiniciado: maior registro observado menor que o bookmark
        if obs_max < prev:
            if save:
                self.save(obs_max)
            else:
                self.last_record_id = obs_max
            return {
                "gap_detected": True,
                "expected_min": expected_min,
                "observed_min": obs_min,
                "reset_detected": True,
                "new_last": obs_max,
            }

        # Lote repetido sem registros novos
        if obs_max == prev:
            return {
                "gap_detected": False,
                "expected_min": expected_min,
                "observed_min": obs_min,
                "reset_detected": False,
                "new_last": prev,
            }

        new_ids = [r for r in clean_ids if r > prev]
        new_min = min(new_ids)
        gap_detected = new_min > (expected_min + self.max_allowed_gap)

        if save:
            self.save(obs_max)
        else:
            self.last_record_id = obs_max

        return {
            "gap_detected": gap_detected,
            "expected_min": expected_min,
            "observed_min": new_min,
            "reset_detected": False,
            "new_last": obs_max,
        }

    @staticmethod
    def build_blind_event(
        report: dict[str, Any],
        *,
        source: str = "windows_security",
        object_name: str = "Security",
    ) -> dict[str, Any]:
        """Constrói evento `blind` pronto para envio ao coletor a partir de uma lacuna/reset."""
        reason = "event_log_reset" if report.get("reset_detected") else "event_record_gap"
        return NormalizedEvent(
            event_id=None,
            event_record=report.get("observed_min"),
            occurred_at=_now_iso(),
            source=source,
            origin="blind",
            kind="blind",
            severity="high",
            object_name=object_name,
            details={
                "reason": reason,
                "expected_min": report.get("expected_min"),
                "observed_min": report.get("observed_min"),
                "reset_detected": bool(report.get("reset_detected")),
                "new_last": report.get("new_last"),
            },
        ).to_dict()


class FileOffsetBookmark:
    """Bookmark persistente de `(inode, offset)` para `/var/log/audit/audit.log` (§11).

    Detecta rotação de log (mudança de inode) e truncamento (`file_size < offset`).
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.inode: int | None = None
        self.offset: int = 0
        self.load()

    def load(self) -> tuple[int | None, int]:
        if not self.path.exists():
            self.inode = None
            self.offset = 0
            return None, 0
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            ino = raw.get("inode")
            off = raw.get("offset", 0)
            self.inode = int(ino) if ino is not None else None
            self.offset = max(0, int(off))
        except (OSError, ValueError, TypeError, AttributeError):
            self.inode = None
            self.offset = 0
        return self.inode, self.offset

    def save(self, inode: int, offset: int) -> None:
        ino = int(inode)
        off = max(0, int(offset))
        payload = {
            "inode": ino,
            "offset": off,
            "updated_at": _now_iso(),
        }
        _atomic_write_json(self.path, payload)
        self.inode = ino
        self.offset = off

    def check_state(self, inode: int, file_size: int) -> dict[str, Any]:
        """Avalia estado `(inode, file_size)` contra o bookmark atual."""
        rotated = self.inode is not None and inode != self.inode
        truncated = (not rotated) and (self.inode is not None) and (file_size < self.offset)
        if self.inode is None or rotated or truncated:
            read_offset = 0
        else:
            read_offset = self.offset

        return {
            "inode": inode,
            "file_size": file_size,
            "previous_inode": self.inode,
            "previous_offset": self.offset,
            "read_offset": read_offset,
            "rotated": rotated,
            "truncated": truncated,
            "gap_detected": rotated or truncated,
        }

    def check_file(self, log_path: str | Path) -> dict[str, Any]:
        st = os.stat(log_path)
        return self.check_state(st.st_ino, st.st_size)

    def advance(self, inode: int, new_offset: int, *, save: bool = True) -> None:
        if save:
            self.save(inode, new_offset)
        else:
            self.inode = int(inode)
            self.offset = max(0, int(new_offset))

    def read_new_lines(
        self,
        log_path: str | Path,
        *,
        save: bool = True,
    ) -> dict[str, Any]:
        """Lê incrementalmente linhas completas novas do log, detectando rotação e truncamento."""
        target = Path(log_path)
        state = self.check_file(target)
        read_offset = state["read_offset"]

        with target.open("rb") as handle:
            handle.seek(read_offset)
            chunk = handle.read()

        # Consome apenas até a última quebra de linha completa para evitar linhas truncadas
        last_nl = chunk.rfind(b"\n")
        if last_nl == -1:
            complete_bytes = b""
            new_offset = read_offset
        else:
            complete_bytes = chunk[: last_nl + 1]
            new_offset = read_offset + len(complete_bytes)

        lines = (
            complete_bytes.decode("utf-8", errors="replace").splitlines()
            if complete_bytes
            else []
        )

        self.advance(state["inode"], new_offset, save=save)
        return {
            "lines": lines,
            "inode": state["inode"],
            "offset": new_offset,
            "previous_inode": state["previous_inode"],
            "previous_offset": state["previous_offset"],
            "rotated": state["rotated"],
            "truncated": state["truncated"],
            "gap_detected": state["gap_detected"],
        }

    @staticmethod
    def build_blind_event(
        report: dict[str, Any],
        *,
        log_path: str | Path = "/var/log/audit/audit.log",
    ) -> dict[str, Any]:
        """Constrói evento `blind` para rotação ou truncamento do log Linux auditd."""
        if report.get("truncated"):
            reason = "audit_log_truncated"
        elif report.get("rotated"):
            reason = "audit_log_rotated"
        else:
            reason = "audit_log_gap"
        return NormalizedEvent(
            event_id=None,
            event_record=None,
            occurred_at=_now_iso(),
            source="linux_auditd",
            origin="blind",
            kind="blind",
            severity="high",
            object_name=str(log_path),
            details={
                "reason": reason,
                "inode": report.get("inode"),
                "previous_inode": report.get("previous_inode"),
                "offset": report.get("offset", report.get("read_offset")),
                "previous_offset": report.get("previous_offset"),
                "rotated": bool(report.get("rotated")),
                "truncated": bool(report.get("truncated")),
            },
        ).to_dict()

"""Testes unitários e adversariais para normalização de caminhos, parsers e agregação (§10, §11, §19)."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

_NO_SYMLINK = pytest.mark.skipif(
    os.name == "nt",
    reason="criação de symlink requer Developer Mode ou SeCreateSymbolicLink no Windows",
)

from melliwire.agent.aggregator import (
    DEFAULT_DENYLIST_PROCESSES,
    LocalEventTriager,
    ReconAggregator,
)
from melliwire.agent.parsers import (
    EventRecordBookmark,
    FileOffsetBookmark,
    NormalizedEvent,
    parse_auditd_lines,
    parse_windows_events_xml,
)
from melliwire.agent.path_norm import (
    build_dos_device_map,
    is_under_roots,
    match_inventory_path,
    normalize_path,
    resolve_windows_long_path,
)
from melliwire.collector import Collector
from melliwire.db import ensure_schema, get_connection

WIN_NS = "http://schemas.microsoft.com/win/2004/08/events/event"


# ---------------------------------------------------------------------------
# Helpers de fixtures XML Windows
# ---------------------------------------------------------------------------

def _win_event_xml(
    event_id: int,
    record_id: int,
    data_fields: dict[str, str],
    *,
    system_time: str = "2026-11-20T18:00:00.1234567Z",
    keywords: str = "0x8020000000000000",
    with_ns: bool = True,
    computer: str = "WIN-HOST-01.corp.local",
) -> str:
    ns_attr = f' xmlns="{WIN_NS}"' if with_ns else ""
    data_xml = "".join(
        f'<Data Name="{k}">{v}</Data>' for k, v in data_fields.items()
    )
    return (
        f"<Event{ns_attr}>"
        f"<System>"
        f"<Provider Name=\"Microsoft-Windows-Security-Auditing\"/>"
        f"<EventID>{event_id}</EventID>"
        f"<TimeCreated SystemTime=\"{system_time}\"/>"
        f"<EventRecordID>{record_id}</EventRecordID>"
        f"<Keywords>{keywords}</Keywords>"
        f"<Computer>{computer}</Computer>"
        f"</System>"
        f"<EventData>{data_xml}</EventData>"
        f"</Event>"
    )


# ---------------------------------------------------------------------------
# 1. Testes de normalização de caminhos (§10.5, §19.1, §19.2)
# ---------------------------------------------------------------------------

def test_normalize_windows_prefixes_and_device_map():
    dev_map = {
        r"\Device\HarddiskVolume1": "Z:",
        r"\Device\HarddiskVolume3": "C:",
        r"\Device\HarddiskVolume10": "D:",
    }

    assert normalize_path(r"\\?\C:\Users\Alice\Repo\.env") == r"c:\users\alice\repo\.env"
    assert normalize_path(r"\??\C:\Users\Alice\Repo\.env") == r"c:\users\alice\repo\.env"
    assert (
        normalize_path(r"\\?\UNC\FileSrv\Share\Secrets\prod.env")
        == r"\\filesrv\share\secrets\prod.env"
    )
    assert (
        normalize_path(r"\??\UNC\FileSrv\Share\Secrets\prod.env")
        == r"\\filesrv\share\secrets\prod.env"
    )
    assert (
        normalize_path(
            r"\Device\HarddiskVolume3\Users\Alice\Repo\.env",
            device_map=dev_map,
        )
        == r"c:\users\alice\repo\.env"
    )
    # Garante match pelo prefixo mais longo (Volume10 não colide com Volume1)
    assert (
        normalize_path(
            r"\Device\HarddiskVolume10\Data\token.json",
            device_map=dev_map,
        )
        == r"d:\data\token.json"
    )
    # GLOBALROOT + Device
    assert (
        normalize_path(
            r"\\?\GLOBALROOT\Device\HarddiskVolume3\Repo\keys.yaml",
            device_map=dev_map,
        )
        == r"c:\repo\keys.yaml"
    )
    # \Device\Mup\host\share -> UNC \\host\share
    assert (
        normalize_path(r"\Device\Mup\FileSrv\Finance\budget.env")
        == r"\\filesrv\finance\budget.env"
    )


def test_normalize_windows_unc_ads_short83_slashes_and_dotdot():
    # UNC preservando \\ inicial e colapsando barras internas duplicadas
    assert (
        normalize_path(r"\\FileSrv\\Share///DirA\..\DirB\\Secret.ENV")
        == r"\\filesrv\share\dirb\secret.env"
    )
    # .. não escapa acima da raiz UNC \\host\share
    assert (
        normalize_path(r"\\FileSrv\Share\sub\..\..\..\outside.txt")
        == r"\\filesrv\share\outside.txt"
    )

    # Alternate Data Streams (ADS) preservando letra de unidade C:\
    assert (
        normalize_path(r"C:\Repo\.env.local:Zone.Identifier")
        == r"c:\repo\.env.local"
    )
    assert (
        normalize_path(r"C:\Repo\.env.local:hidden:$DATA")
        == r"c:\repo\.env.local"
    )
    assert (
        normalize_path(r"C:\Repo\.env.local::$DATA")
        == r"c:\repo\.env.local"
    )
    assert (
        normalize_path(r"\\FileSrv\Share\creds.ini:stream:$DATA")
        == r"\\filesrv\share\creds.ini"
    )

    # Barras duplicadas, caixa mista, .. e separadores mistos
    assert (
        normalize_path(r"C:\\\\Users///Alice\Sub\..\Repo\\.ENV")
        == r"c:\users\alice\repo\.env"
    )

    # 8.3 short name via long_path_resolver injetável
    short_map = {
        r"C:\PROGRA~1\MELLIW~1\SECRE~1.ENV": r"C:\Program Files\MelliWIRE\secrets.env",
    }
    resolved = normalize_path(
        r"C:\PROGRA~1\MELLIW~1\SECRE~1.ENV:Zone.Identifier",
        long_path_resolver=lambda p: short_map.get(p, p),
    )
    assert resolved == r"c:\program files\melliwire\secrets.env"

    # Se long_path_resolver levantar OSError (ex.: arquivo deletado 4660), não falha
    def _failing_resolver(_p: str) -> str:
        raise FileNotFoundError("already deleted")

    assert (
        normalize_path(
            r"C:\PROGRA~1\deleted.env",
            long_path_resolver=_failing_resolver,
        )
        == r"c:\progra~1\deleted.env"
    )


@_NO_SYMLINK
def test_normalize_posix_symlinks_and_deleted_target(tmp_path: Path):
    real_dir = tmp_path / "real_repo"
    real_dir.mkdir()
    real_file = real_dir / "Token.Env"
    real_file.write_text("dummy", encoding="utf-8")

    link_dir = tmp_path / "link_repo"
    link_dir.symlink_to(real_dir)

    link_file = tmp_path / "direct_link.env"
    link_file.symlink_to(real_file)

    # Preserva caixa no modo POSIX e resolve symlink de arquivo e diretório
    expected_real = str(real_file.resolve())
    assert normalize_path(str(link_file), platform_mode="posix") == expected_real
    assert normalize_path(str(link_dir / "Token.Env"), platform_mode="posix") == expected_real

    # Alvo inexistente/deletado sob diretório symlink NÃO deve falhar (ex.: deleção)
    deleted_via_link = str(link_dir / "deleted_token.env")
    expected_deleted = str(real_dir.resolve() / "deleted_token.env")
    assert normalize_path(deleted_via_link, platform_mode="posix") == expected_deleted

    # Barras duplicadas em POSIX (incluindo '//' inicial)
    assert normalize_path("//var///log//audit/../audit/audit.log", platform_mode="posix") == (
        "/var/log/audit/audit.log"
    )


@_NO_SYMLINK
def test_match_inventory_path_and_is_under_roots_adversarial(tmp_path: Path):
    dev_map = {r"\Device\HarddiskVolume3": "C:"}
    short_map = {r"C:\REPO\SECRE~1.ENV": r"C:\Repo\secret_prod.env"}
    inventory = {
        "C:/Repo/secret_prod.env": "tok-win-01",
        r"\\filesrv\share\vault\key.pem": "tok-unc-02",
    }

    # Casa por Device\HarddiskVolume3 + ADS + caixa mista
    tok, norm = match_inventory_path(
        r"\Device\HarddiskVolume3\REPO\SECRET_PROD.ENV:Zone.Identifier",
        inventory,
        device_map=dev_map,
    )
    assert tok == "tok-win-01"
    assert norm == r"c:\repo\secret_prod.env"

    # Casa por \\?\ + 8.3
    tok2, norm2 = match_inventory_path(
        r"\\?\C:\REPO\SECRE~1.ENV",
        inventory,
        long_path_resolver=lambda p: short_map.get(p, p),
    )
    assert tok2 == "tok-win-01"
    assert norm2 == r"c:\repo\secret_prod.env"

    # Casa por \\?\UNC\
    tok3, norm3 = match_inventory_path(r"\\?\UNC\FILESRV\SHARE\Vault\key.pem", inventory)
    assert tok3 == "tok-unc-02"
    assert norm3 == r"\\filesrv\share\vault\key.pem"

    # Também aceita inventário invertido {token_id: path}
    rev_inv = {"tok-win-01": r"C:\Repo\secret_prod.env"}
    tok4, _ = match_inventory_path(r"\??\C:\repo\secret_prod.env", rev_inv)
    assert tok4 == "tok-win-01"

    # Caminho desconhecido -> None
    tok_none, norm_miss = match_inventory_path(r"C:\Repo\other.txt", inventory)
    assert tok_none is None
    assert norm_miss == r"c:\repo\other.txt"

    # Testes adversariais is_under_roots (§19.2)
    win_roots = [r"C:\Repo"]
    assert is_under_roots(r"C:\Repo\sub\.env:ads", win_roots) is True
    assert is_under_roots(r"C:\Repo_evil\.env", win_roots) is False  # prefix confusion
    assert is_under_roots(r"C:\Repo\..\Windows\win.ini", win_roots) is False  # .. escape
    assert is_under_roots(r"\\attacker\share\Repo\.env", win_roots) is False  # UNC escape
    # Junction / reparse point apontando para fora da raiz
    assert (
        is_under_roots(
            r"C:\Repo\junction_out\secret.txt",
            win_roots,
            symlink_resolver=lambda p: p.replace(r"C:\Repo\junction_out", r"C:\Outside"),
        )
        is False
    )

    # Symlink real POSIX escapando da raiz (direto e via symlink + '..')
    root_dir = tmp_path / "approved"
    outside_dir = tmp_path / "outside"
    outside_sub = outside_dir / "sub"
    root_dir.mkdir()
    outside_sub.mkdir(parents=True)
    outside_file = outside_dir / "passwd"
    outside_file.write_text("root:x:0:0", encoding="utf-8")
    escape_link = root_dir / "escape"
    escape_link.symlink_to(outside_file)
    dir_escape_link = root_dir / "link_sub"
    dir_escape_link.symlink_to(outside_sub)

    assert is_under_roots(str(escape_link), [str(root_dir)], platform_mode="posix") is False
    # VFS kernel semantics: root/link_sub/../passwd -> outside/passwd (fora da raiz!)
    assert (
        is_under_roots(str(dir_escape_link / ".." / "passwd"), [str(root_dir)], platform_mode="posix")
        is False
    )
    assert is_under_roots(str(root_dir / "ok.env"), [str(root_dir)], platform_mode="posix") is True


def test_non_windows_ctypes_helpers_safe():
    if os.name != "nt":
        assert build_dos_device_map() == {}
        assert resolve_windows_long_path(r"C:\PROGRA~1\test") == r"C:\PROGRA~1\test"


# ---------------------------------------------------------------------------
# 2. Testes do parser Windows Security XML (§10.4, §19.1)
# ---------------------------------------------------------------------------

def test_parse_windows_4663_read_write_delete_and_utf16_concatenated():
    dev_map = {r"\Device\HarddiskVolume3": "C:"}
    inventory = {r"C:\Repo\deploy\.env.local": "tok-001"}

    ev_read = _win_event_xml(
        4663,
        1001,
        {
            "SubjectUserSid": "S-1-5-21-1000-1001",
            "SubjectUserName": "alice",
            "SubjectDomainName": "CORP",
            "ObjectName": r"\Device\HarddiskVolume3\Repo\deploy\.env.local:Zone.Identifier",
            "HandleId": "0x000003a4",
            "AccessMask": "0x1",
            "ProcessId": "0x1a4",  # 420
            "ProcessName": r"C:\Windows\System32\cmd.exe",
        },
        system_time="2026-11-20T18:01:00.5000000Z",
    )
    ev_write = _win_event_xml(
        4663,
        1002,
        {
            "SubjectUserSid": "S-1-5-21-1000-1001",
            "SubjectUserName": "bob",
            "SubjectDomainName": "-",
            "ObjectName": r"\\?\UNC\FileSrv\Share\keys.ini",
            "HandleId": "0x3b0",
            "AccessMask": "0x2",
            "ProcessId": "1337",  # decimal
            "ProcessName": "",  # ProcessName vazio
        },
        with_ns=False,
    )
    ev_delete_mask = _win_event_xml(
        4663,
        1003,
        {
            "SubjectUserSid": "S-1-5-21-1000-1001",
            "SubjectUserName": "alice",
            "SubjectDomainName": "CORP",
            "ObjectName": r"C:\Repo\deploy\.env.local",
            "HandleId": "0x3c0",
            "AccessMask": "0x10000",
            "ProcessId": "0x10",
            "ProcessName": r"C:\Windows\System32\powershell.exe",
        },
    )

    # Concatenado sem wrapper <Events>, com declaração XML UTF-16, em bytes UTF-16LE com BOM
    raw_xml = '<?xml version="1.0" encoding="UTF-16"?>' + ev_read + ev_write + ev_delete_mask
    utf16_le_bytes = raw_xml.encode("utf-16")
    utf16_le_nobom = raw_xml.encode("utf-16-le")
    utf16_be_bom = b"\xfe\xff" + raw_xml.encode("utf-16-be")
    utf8_wrapped = f"<Events>{ev_read}{ev_write}{ev_delete_mask}</Events>".encode("utf-8")

    for payload in (utf16_le_bytes, utf16_le_nobom, utf16_be_bom, utf8_wrapped):
        events = parse_windows_events_xml(payload, device_map=dev_map, inventory=inventory)
        assert len(events) == 3

        e1, e2, e3 = events
        assert e1["event_id"] == 4663
        assert e1["event_record"] == 1001
        assert e1["occurred_at"] == "2026-11-20T18:01:00.5Z"
        assert e1["user_sid"] == "S-1-5-21-1000-1001"
        assert e1["user_name"] == r"CORP\alice"
        assert e1["process_id"] == 420
        assert e1["process_name"] == r"C:\Windows\System32\cmd.exe"
        assert e1["object_name"] == r"c:\repo\deploy\.env.local"
        assert e1["token_id"] == "tok-001"
        assert e1["access_mask"] == "0x1"
        assert e1["kind"] == "read"
        assert e1["origin"] == "file"

        assert e2["user_name"] == "bob"
        assert e2["process_id"] == 1337
        assert e2["process_name"] == ""
        assert e2["object_name"] == r"\\filesrv\share\keys.ini"
        assert e2["kind"] == "write"
        assert e2["severity"] == "high"

        assert e3["kind"] == "delete"
        assert e3["severity"] == "high"
        assert e3["token_id"] == "tok-001"


def test_parse_windows_4660_handle_correlation_same_and_cross_batch():
    dev_map = {r"\Device\HarddiskVolume3": "C:"}
    inventory = {r"C:\Repo\bait.env": "tok-del-1"}

    ev_4663 = _win_event_xml(
        4663,
        2001,
        {
            "SubjectUserSid": "S-1-5-21-999",
            "SubjectUserName": "mallory",
            "SubjectDomainName": "CORP",
            "ObjectName": r"\Device\HarddiskVolume3\Repo\bait.env",
            "HandleId": "0x000004f8",
            "AccessMask": "0x10000",
            "ProcessId": "0x200",
            "ProcessName": r"C:\Windows\System32\cmd.exe",
        },
    )
    ev_4660 = _win_event_xml(
        4660,
        2002,
        {
            "SubjectUserSid": "S-1-5-21-999",
            "SubjectUserName": "mallory",
            "SubjectDomainName": "CORP",
            "HandleId": "0x4f8",  # forma canônica sem zeros à esquerda
            "ProcessId": "0x200",
            "ProcessName": r"C:\Windows\System32\cmd.exe",
        },
    )

    # 1. Mesmo lote
    batch_events = parse_windows_events_xml(
        f"<Events>{ev_4663}{ev_4660}</Events>",
        device_map=dev_map,
        inventory=inventory,
    )
    assert len(batch_events) == 2
    del_ev = batch_events[1]
    assert del_ev["event_id"] == 4660
    assert del_ev["kind"] == "delete"
    assert del_ev["object_name"] == r"c:\repo\bait.env"
    assert del_ev["token_id"] == "tok-del-1"
    assert del_ev["details"]["correlated_from_handle"] is True

    # 2. Lotes separados usando handle_map persistente
    shared_handles: dict[str, str] = {}
    parse_windows_events_xml(ev_4663, device_map=dev_map, handle_map=shared_handles)
    assert "0x4f8" in shared_handles

    cross_events = parse_windows_events_xml(
        ev_4660,
        device_map=dev_map,
        handle_map=shared_handles,
        inventory=inventory,
    )
    assert len(cross_events) == 1
    assert cross_events[0]["object_name"] == r"c:\repo\bait.env"
    assert cross_events[0]["token_id"] == "tok-del-1"

    # 3. 4660 sem correlação prévia ainda faz parsing limpo como delete
    uncorr = parse_windows_events_xml(ev_4660)
    assert len(uncorr) == 1
    assert uncorr[0]["kind"] == "delete"
    assert uncorr[0]["object_name"] is None
    assert uncorr[0]["details"]["correlated_from_handle"] is False

    # 4. 4663 com AppendData (0x4) também classifica como write
    ev_append = _win_event_xml(
        4663,
        2003,
        {
            "SubjectUserSid": "S-1-5-21-999",
            "SubjectUserName": "mallory",
            "ObjectName": r"C:\Repo\bait.env",
            "AccessMask": "0x4",
            "ProcessId": "0x200",
            "ProcessName": "cmd.exe",
        },
    )
    app_events = parse_windows_events_xml(ev_append)
    assert app_events[0]["kind"] == "write"
    assert app_events[0]["severity"] == "high"


def test_parse_windows_recon_events_4663_denied_4656_and_4625():
    dev_map = {r"\Device\HarddiskVolume3": "C:"}

    ev_4663_denied = _win_event_xml(
        4663,
        3001,
        {
            "SubjectUserSid": "S-1-5-21-100",
            "SubjectUserName": "recon_user",
            "SubjectDomainName": "CORP",
            "ObjectName": r"\Device\HarddiskVolume3\Repo\secrets\a.env",
            "AccessMask": "0x1",
            "Status": "0xC0000022",
            "ProcessId": "0x300",
            "ProcessName": r"C:\Tools\scanner.exe",
        },
        keywords="0x8010000000000000",
    )
    ev_4656_denied = _win_event_xml(
        4656,
        3002,
        {
            "SubjectUserSid": "S-1-5-21-100",
            "SubjectUserName": "recon_user",
            "SubjectDomainName": "CORP",
            "ObjectName": r"\Device\HarddiskVolume3\Repo\secrets\b.env",
            "HandleId": "0x0",
            "AccessMask": "0x1",
            "Status": "0xC0000022",
            "ProcessId": "0x300",
            "ProcessName": r"C:\Tools\scanner.exe",
        },
        keywords="0x8010000000000000",
    )
    # 4656 de sucesso não deve emitir ruído de recon
    ev_4656_ok = _win_event_xml(
        4656,
        3003,
        {
            "SubjectUserSid": "S-1-5-21-100",
            "SubjectUserName": "normal",
            "ObjectName": r"C:\Repo\ok.txt",
            "HandleId": "0x999",
            "Status": "0x0",
            "ProcessId": "0x10",
            "ProcessName": "notepad.exe",
        },
        keywords="0x8020000000000000",
    )
    ev_4625 = _win_event_xml(
        4625,
        3004,
        {
            "SubjectUserSid": "S-1-5-18",
            "SubjectUserName": "WIN-HOST-01$",
            "TargetUserSid": "S-1-0-0",
            "TargetUserName": "svc_deploy",
            "TargetDomainName": "CORP",
            "Status": "0xc000006d",
            "SubStatus": "0xc000006a",
            "LogonType": "3",
            "ProcessId": "0x244",
            "ProcessName": r"C:\Windows\System32\lsass.exe",
            "IpAddress": "10.20.30.40",
            "IpPort": "54321",
        },
        keywords="0x8010000000000000",
    )

    handle_map: dict[str, str] = {}
    events = parse_windows_events_xml(
        ev_4663_denied + ev_4656_denied + ev_4656_ok + ev_4625,
        device_map=dev_map,
        handle_map=handle_map,
    )
    assert len(events) == 3
    # 4656 sucesso gravou o handle para futura correlação 4660
    assert handle_map.get("0x999") == r"c:\repo\ok.txt"

    e4663, e4656, e4625 = events
    assert e4663["kind"] == "access_denied"
    assert e4663["origin"] == "recon"
    assert e4663["is_recon_failure"] is True

    assert e4656["event_id"] == 4656
    assert e4656["kind"] == "access_denied"
    assert e4656["origin"] == "recon"
    assert e4656["object_name"] == r"c:\repo\secrets\b.env"

    assert e4625["event_id"] == 4625
    assert e4625["kind"] == "failed_logon"
    assert e4625["origin"] == "recon"
    assert e4625["is_recon_failure"] is True
    assert e4625["user_sid"] == "S-1-0-0"
    assert e4625["user_name"] == "svc_deploy"
    assert e4625["remote_addr"] == "10.20.30.40"
    assert e4625["status"] == "0xc000006d"
    assert e4625["sub_status"] == "0xc000006a"
    assert e4625["process_id"] == 0x244


def test_parse_windows_blind_events_4719_4907_1102_and_reject_dtd():
    inventory = {r"C:\Repo\.env.local": "tok-sacl-1"}
    ev_4719 = _win_event_xml(
        4719,
        4001,
        {
            "SubjectUserSid": "S-1-5-21-500",
            "SubjectUserName": "Administrator",
            "SubjectDomainName": "CORP",
            "CategoryId": "%%8278",
            "SubcategoryId": "%%12800",
            "SubcategoryGuid": "{0CCE921D-69AE-11D9-BED3-505054503030}",
            "AuditPolicyChanges": "%%8448",
        },
    )
    ev_4907 = _win_event_xml(
        4907,
        4002,
        {
            "SubjectUserSid": "S-1-5-21-500",
            "SubjectUserName": "Administrator",
            "SubjectDomainName": "CORP",
            "ObjectType": "File",
            "ObjectName": r"C:\Repo\.env.local",
            "OldSd": "S:(AU;SA;RWD;;;WD)",
            "NewSd": "S:",
            "ProcessId": "0x55",
            "ProcessName": r"C:\Windows\System32\icacls.exe",
        },
    )
    # 1102 real do Windows usa <UserData><LogFileCleared>...</LogFileCleared></UserData>
    ev_1102 = f"""
    <Event xmlns="{WIN_NS}">
      <System>
        <Provider Name="Microsoft-Windows-Eventlog"/>
        <EventID>1102</EventID>
        <TimeCreated SystemTime="2026-11-20T18:05:00Z"/>
        <EventRecordID>4003</EventRecordID>
      </System>
      <UserData>
        <LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog">
          <SubjectUserSid>S-1-5-21-500</SubjectUserSid>
          <SubjectUserName>Administrator</SubjectUserName>
          <SubjectDomainName>CORP</SubjectDomainName>
          <SubjectLogonId>0x3e7</SubjectLogonId>
        </LogFileCleared>
      </UserData>
    </Event>
    """

    events = parse_windows_events_xml(ev_4719 + ev_4907 + ev_1102, inventory=inventory)
    assert len(events) == 3

    e4719, e4907, e1102 = events
    for ev in events:
        assert ev["kind"] == "blind"
        assert ev["origin"] == "blind"
        assert ev["severity"] == "high"

    assert e4719["event_id"] == 4719
    assert e4719["details"]["reason"] == "audit_policy_changed"
    assert e4719["details"]["subcategory_guid"] == "{0CCE921D-69AE-11D9-BED3-505054503030}"

    assert e4907["event_id"] == 4907
    assert e4907["token_id"] == "tok-sacl-1"
    assert e4907["details"]["reason"] == "object_sacl_changed"
    assert e4907["details"]["new_sd"] == "S:"

    assert e1102["event_id"] == 1102
    assert e1102["user_name"] == r"CORP\Administrator"
    assert e1102["object_name"] == "Security"
    assert e1102["details"]["reason"] == "audit_log_cleared"

    # Defesa contra DOCTYPE/ENTITY (XXE/billion laughs)
    with pytest.raises(ValueError, match="DOCTYPE"):
        parse_windows_events_xml('<!DOCTYPE foo [<!ENTITY x "a">]><Event/>')

    # Modo as_objects retorna instâncias de NormalizedEvent
    objs = parse_windows_events_xml(ev_4719, as_objects=True)
    assert len(objs) == 1
    assert isinstance(objs[0], NormalizedEvent)


# ---------------------------------------------------------------------------
# 3. Testes do parser Linux auditd (§11)
# ---------------------------------------------------------------------------

def test_parse_auditd_lines_multiline_read_write_delete_and_recon():
    lines = [
        # 1. Read (openat O_RDONLY) com CWD + PATH relativo + PROCTITLE hex
        'type=SYSCALL msg=audit(1700000000.500:501): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=55a1 a2=0 a3=0 pid=2048 auid=1000 uid=1000 comm="cat" exe="/usr/bin/cat" key="melliwire_tok_lin1"',
        'type=CWD msg=audit(1700000000.500:501): cwd="/srv/app/repo"',
        'type=PATH msg=audit(1700000000.500:501): item=0 name="deploy/.env.local" nametype=NORMAL',
        'type=PROCTITLE msg=audit(1700000000.500:501): proctitle=636174006465706C6F792F2E656E762E6C6F63616C',
        # 2. Write (openat O_WRONLY|O_CREAT|O_TRUNC = 0x241)
        'type=SYSCALL msg=audit(1700000005.000:502): arch=c000003e syscall=257 success=yes exit=4 a0=ffffff9c a1=55a2 a2=241 a3=1a4 pid=2050 auid=4294967295 uid=0 comm="python3" exe="/usr/bin/python3" key="mw_tok_lin2"',
        'type=CWD msg=audit(1700000005.000:502): cwd="/srv/app"',
        'type=PATH msg=audit(1700000005.000:502): item=0 name="/srv/app/secrets.yaml" nametype=NORMAL',
        # 3. Delete (unlinkat com PARENT + DELETE)
        'type=SYSCALL msg=audit(1700000010.000:503): arch=c000003e syscall=263 success=yes exit=0 pid=2055 auid=1000 uid=1000 comm="rm" exe="/usr/bin/rm" key="melliwire_tok_lin1"',
        'type=CWD msg=audit(1700000010.000:503): cwd="/srv/app/repo"',
        'type=PATH msg=audit(1700000010.000:503): item=0 name="/srv/app/repo/deploy" nametype=PARENT',
        'type=PATH msg=audit(1700000010.000:503): item=1 name="deploy/.env.local" nametype=DELETE',
        # 4. EACCES (-13) -> recon failure
        'type=SYSCALL msg=audit(1700000015.000:504): arch=c000003e syscall=257 success=no exit=-13 a2=0 pid=2060 auid=1001 uid=1001 comm="grep" exe="/usr/bin/grep" key="mw_recon_sys1"',
        'type=CWD msg=audit(1700000015.000:504): cwd="/srv/app"',
        'type=PATH msg=audit(1700000015.000:504): item=0 name="restricted/a.key" nametype=NORMAL',
        # 5. EPERM (-1) com nome hex-encoded (com espaço) -> recon failure
        'type=SYSCALL msg=audit(1700000018.000:505): arch=c000003e syscall=257 success=no exit=-1 a2=0 pid=2060 auid=1001 uid=1001 comm="grep" exe="/usr/bin/grep" key="mw_recon_sys1"',
        'type=CWD msg=audit(1700000018.000:505): cwd="/srv/app"',
        'type=PATH msg=audit(1700000018.000:505): item=0 name=726573747269637465642F6D79206B6579 nametype=NORMAL',
    ]

    events = parse_auditd_lines(lines, resolve_symlinks=False)
    assert len(events) == 5

    e_read, e_write, e_del, e_eacces, e_eperm = events

    assert e_read["event_record"] == 501
    assert e_read["source"] == "linux_auditd"
    assert e_read["kind"] == "read"
    assert e_read["origin"] == "file"
    assert e_read["token_id"] == "tok_lin1"
    assert e_read["audit_key"] == "melliwire_tok_lin1"
    assert e_read["user_sid"] == "uid:1000"
    assert e_read["process_name"] == "/usr/bin/cat"
    assert e_read["process_id"] == 2048
    assert e_read["object_name"] == "/srv/app/repo/deploy/.env.local"
    assert e_read["success"] is True
    assert e_read["details"]["proctitle"] == "cat deploy/.env.local"

    assert e_write["kind"] == "write"
    assert e_write["severity"] == "high"
    assert e_write["token_id"] == "tok_lin2"
    # auid=4294967295 (unset) faz fallback para uid=0 -> root
    assert e_write["user_sid"] == "uid:0"
    assert e_write["user_name"] == "root"

    assert e_del["kind"] == "delete"
    assert e_del["severity"] == "high"
    assert e_del["object_name"] == "/srv/app/repo/deploy/.env.local"

    assert e_eacces["kind"] == "access_denied"
    assert e_eacces["origin"] == "recon"
    assert e_eacces["is_recon_failure"] is True
    assert e_eacces["success"] is False
    assert e_eacces["exit_code"] == -13
    assert e_eacces["token_id"] is None  # mw_recon_* não vira token_id
    assert e_eacces["object_name"] == "/srv/app/restricted/a.key"

    assert e_eperm["kind"] == "access_denied"
    assert e_eperm["origin"] == "recon"
    assert e_eperm["is_recon_failure"] is True
    assert e_eperm["exit_code"] == -1
    assert e_eperm["object_name"] == "/srv/app/restricted/my key"


def test_parse_auditd_interleaved_records_and_node_prefix():
    # Registros intercalados de dois seriais simultâneos (comum em Linux multicore)
    interleaved = [
        'node=web-01 type=SYSCALL msg=audit(1700000100.100:601): syscall=2 success=yes exit=3 a1=0 pid=100 auid=1000 uid=1000 comm="cat" exe="/usr/bin/cat" key="melliwire_tok_a"',
        'node=web-01 type=SYSCALL msg=audit(1700000100.100:602): syscall=2 success=yes exit=4 a1=1 pid=200 auid=1000 uid=1000 comm="tee" exe="/usr/bin/tee" key="melliwire_tok_b"',
        'node=web-01 type=CWD msg=audit(1700000100.100:602): cwd="/srv/b"',
        'node=web-01 type=CWD msg=audit(1700000100.100:601): cwd="/srv/a"',
        'node=web-01 type=PATH msg=audit(1700000100.100:601): item=0 name="sub/../one.env" nametype=NORMAL',
        'node=web-01 type=PATH msg=audit(1700000100.100:602): item=0 name="two.env" nametype=NORMAL',
    ]
    events = parse_auditd_lines(interleaved, resolve_symlinks=False)
    assert len(events) == 2
    assert events[0]["event_record"] == 601
    assert events[0]["kind"] == "read"
    assert events[0]["object_name"] == "/srv/a/one.env"
    assert events[0]["token_id"] == "tok_a"

    assert events[1]["event_record"] == 602
    assert events[1]["kind"] == "write"
    assert events[1]["object_name"] == "/srv/b/two.env"
    assert events[1]["token_id"] == "tok_b"


# ---------------------------------------------------------------------------
# 4. Testes de Bookmark (EventRecordBookmark e FileOffsetBookmark) (§10.4, §11, §19.2)
# ---------------------------------------------------------------------------

def test_event_record_bookmark_gap_and_reset_detection(tmp_path: Path):
    bm_path = tmp_path / "state" / "win_bookmark.json"
    bm = EventRecordBookmark(bm_path)
    assert bm.last_record_id is None

    # Primeiro lote: estabelece baseline
    r1 = bm.check_and_advance([100, 101, 102])
    assert r1 == {
        "gap_detected": False,
        "expected_min": None,
        "observed_min": 100,
        "reset_detected": False,
        "new_last": 102,
    }
    assert bm_path.exists()

    # Recarrega do disco e avança sem lacuna
    bm_reloaded = EventRecordBookmark(bm_path)
    assert bm_reloaded.last_record_id == 102
    r2 = bm_reloaded.check_and_advance([103, 104])
    assert r2["gap_detected"] is False
    assert r2["reset_detected"] is False
    assert r2["expected_min"] == 103
    assert r2["observed_min"] == 103
    assert r2["new_last"] == 104

    # Salto (lacuna de log rotacionado) -> gap_detected=True
    r3 = bm_reloaded.check_and_advance([150, 151])
    assert r3["gap_detected"] is True
    assert r3["reset_detected"] is False
    assert r3["expected_min"] == 105
    assert r3["observed_min"] == 150
    assert r3["new_last"] == 151

    blind_gap = EventRecordBookmark.build_blind_event(r3)
    assert blind_gap["kind"] == "blind"
    assert blind_gap["origin"] == "blind"
    assert blind_gap["severity"] == "high"
    assert blind_gap["details"]["reason"] == "event_record_gap"

    # Reset / truncamento do log (EventRecordID voltou para 1)
    r4 = bm_reloaded.check_and_advance([1, 2])
    assert r4["gap_detected"] is True
    assert r4["reset_detected"] is True
    assert r4["expected_min"] == 152
    assert r4["observed_min"] == 1
    assert r4["new_last"] == 2

    blind_reset = EventRecordBookmark.build_blind_event(r4)
    assert blind_reset["details"]["reason"] == "event_log_reset"

    # Lote vazio e lote duplicado não disparam falso positivo
    assert bm_reloaded.check_and_advance([])["gap_detected"] is False
    assert bm_reloaded.check_and_advance([2])["gap_detected"] is False


def test_file_offset_bookmark_incremental_rotation_and_truncation(tmp_path: Path):
    log_file = tmp_path / "audit.log"
    bm_file = tmp_path / "audit_offset.json"
    log_file.write_text("line1\nline2\npartial", encoding="utf-8")

    bm = FileOffsetBookmark(bm_file)
    res1 = bm.read_new_lines(log_file)
    # Lê apenas linhas completas até o último \n
    assert res1["lines"] == ["line1", "line2"]
    assert res1["rotated"] is False
    assert res1["truncated"] is False
    assert res1["gap_detected"] is False

    # Completa a linha parcial e adiciona outra
    with log_file.open("a", encoding="utf-8") as fh:
        fh.write("_done\nline4\n")

    bm2 = FileOffsetBookmark(bm_file)
    res2 = bm2.read_new_lines(log_file)
    assert res2["lines"] == ["partial_done", "line4"]
    assert res2["rotated"] is False
    assert res2["truncated"] is False

    # Truncamento no mesmo inode (file_size < offset)
    log_file.write_text("after_trunc\n", encoding="utf-8")
    res3 = bm2.read_new_lines(log_file)
    assert res3["truncated"] is True
    assert res3["rotated"] is False
    assert res3["gap_detected"] is True
    assert res3["lines"] == ["after_trunc"]

    blind_trunc = FileOffsetBookmark.build_blind_event(res3, log_path=log_file)
    assert blind_trunc["kind"] == "blind"
    assert blind_trunc["origin"] == "blind"
    assert blind_trunc["severity"] == "high"
    assert blind_trunc["details"]["reason"] == "audit_log_truncated"

    # Rotação de arquivo (novo inode)
    rotated_backup = tmp_path / "audit.log.1"
    log_file.rename(rotated_backup)
    log_file.write_text("new_inode_line1\nnew_inode_line2\n", encoding="utf-8")
    res4 = bm2.read_new_lines(log_file)
    assert res4["rotated"] is True
    assert res4["truncated"] is False
    assert res4["gap_detected"] is True
    assert res4["lines"] == ["new_inode_line1", "new_inode_line2"]

    blind_rot = FileOffsetBookmark.build_blind_event(res4, log_path=log_file)
    assert blind_rot["details"]["reason"] == "audit_log_rotated"


# ---------------------------------------------------------------------------
# 5. Testes de LocalEventTriager e ReconAggregator (§10.6, §11, §19.1)
# ---------------------------------------------------------------------------

def test_local_event_triager_never_suppresses_denylist_or_system_and_dedupes():
    assert "msmpeng.exe" in DEFAULT_DENYLIST_PROCESSES
    assert "searchindexer.exe" in DEFAULT_DENYLIST_PROCESSES

    now_val = [100.0]
    triager = LocalEventTriager(dedupe_window_seconds=5.0, clock=lambda: now_val[0])

    # 1. Processo em denylist (Defender): NUNCA suprimido, marcado low_priority + denylist_match
    ev_defender = {
        "token_id": "tok-1",
        "kind": "read",
        "origin": "file",
        "severity": "medium",
        "process_name": r"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe",
        "process_id": 2200,
        "access_mask": "0x1",
        "user_name": r"CORP\alice",
    }
    out_def = triager.process(ev_defender)
    assert out_def is not None
    assert out_def["low_priority"] is True
    assert out_def["denylist_match"] is True
    assert out_def["severity"] == "low"
    assert "denylist_process:msmpeng.exe" in (out_def["triage_note"] or "")

    # 2. Deduplicação local: mesmo (token_id, process_id, access_mask) dentro de 5s -> suprime duplicata
    now_val[0] = 102.0
    assert triager.process(ev_defender) is None

    # Máscara diferente dentro da janela (write 0x2) -> NÃO deduplica!
    ev_defender_write = dict(ev_defender, access_mask="0x2", kind="write")
    out_write = triager.process(ev_defender_write)
    assert out_write is not None
    assert out_write["denylist_match"] is True

    # Após expirar a janela (t=105.0) -> volta a emitir
    now_val[0] = 105.0
    assert triager.process(ev_defender) is not None

    # 3. ProcessName vazio -> NUNCA suprimido, low_priority=True + nota
    ev_empty_proc = {
        "token_id": "tok-2",
        "kind": "read",
        "origin": "file",
        "process_name": "",
        "process_id": 5000,
        "access_mask": "0x1",
        "user_name": r"CORP\alice",
    }
    out_empty = triager.process(ev_empty_proc)
    assert out_empty is not None
    assert out_empty["low_priority"] is True
    assert out_empty["denylist_match"] is False
    assert out_empty["severity"] == "low"
    assert "empty_process_name" in (out_empty["triage_note"] or "")

    # 4. SYSTEM PID (4 e 0) -> NUNCA suprimido, low_priority=True + nota
    ev_sys_pid = {
        "token_id": "tok-3",
        "kind": "read",
        "origin": "file",
        "process_name": "System",
        "process_id": 4,
        "access_mask": "0x1",
        "user_sid": "S-1-5-18",
        "user_name": r"NT AUTHORITY\SYSTEM",
    }
    out_sys = triager.process(ev_sys_pid)
    assert out_sys is not None
    assert out_sys["low_priority"] is True
    assert out_sys["severity"] == "low"
    assert "system_pid:4" in (out_sys["triage_note"] or "")

    ev_idle_pid = {
        "token_id": "tok-3b",
        "kind": "read",
        "origin": "file",
        "process_name": "Idle",
        "process_id": 0,
        "access_mask": "0x1",
        "user_name": r"CORP\alice",
    }
    out_idle = triager.process(ev_idle_pid)
    assert out_idle is not None
    assert out_idle["low_priority"] is True
    assert "system_pid:0" in (out_idle["triage_note"] or "")

    # Denylist customizada configurável
    custom_triager = LocalEventTriager(denylist_processes=["MyBackupAgent.exe"])
    out_custom = custom_triager.process(
        {
            "token_id": "tok-custom",
            "kind": "read",
            "origin": "file",
            "process_name": r"C:\Program Files\Vendor\MyBackupAgent.exe",
            "process_id": 7777,
            "access_mask": "0x1",
        }
    )
    assert out_custom is not None
    assert out_custom["denylist_match"] is True
    assert out_custom["low_priority"] is True
    assert out_custom["severity"] == "low"

    # 5. Evento blind NUNCA é rebaixado para low nem deduplicado
    ev_blind = {
        "event_id": 1102,
        "origin": "blind",
        "kind": "blind",
        "severity": "high",
        "process_name": "",
        "process_id": 4,
        "object_name": "Security",
    }
    b1 = triager.process(ev_blind)
    b2 = triager.process(ev_blind)
    assert b1 is not None and b2 is not None
    assert b1["severity"] == "high"
    assert b1["low_priority"] is False


def test_recon_aggregator_threshold_sliding_window_and_bucket_reset():
    agg = ReconAggregator(threshold=3, window_seconds=30.0)

    def _denied(filename: str, occurred_at: str, user_sid="S-1-5-21-777", proc=r"C:\Tools\enum.exe"):
        return {
            "event_id": 4656,
            "event_record": 10,
            "origin": "recon",
            "kind": "access_denied",
            "is_recon_failure": True,
            "user_sid": user_sid,
            "user_name": r"CORP\recon",
            "process_name": proc,
            "process_id": 9001,
            "object_name": rf"c:\repo\secrets\{filename}",
            "occurred_at": occurred_at,
        }

    # Eventos não-recon são ignorados
    assert agg.add({"origin": "file", "kind": "read", "object_name": r"c:\repo\a.env"}) is None

    # 1ª e 2ª falhas em 30s -> abaixo do limiar (<3)
    assert agg.add(_denied("a.env", "2026-11-20T18:00:00Z")) is None
    assert agg.add(_denied("b.env", "2026-11-20T18:00:10Z")) is None

    # Usuário diferente ou diretório diferente não mistura no mesmo bucket
    assert agg.add(_denied("c.env", "2026-11-20T18:00:12Z", user_sid="S-1-5-21-888")) is None
    assert (
        agg.add(
            {
                **_denied("c.env", "2026-11-20T18:00:13Z"),
                "object_name": r"c:\repo\other_dir\c.env",
            }
        )
        is None
    )

    # 3ª falha no mesmo (usuário, processo, diretório-pai) em 20s -> emite recon_burst!
    burst = agg.add(_denied("c.env", "2026-11-20T18:00:20Z"))
    assert burst is not None
    assert burst["kind"] == "recon_burst"
    assert burst["origin"] == "recon"
    assert burst["user_sid"] == "S-1-5-21-777"
    assert burst["user_name"] == r"CORP\recon"
    assert burst["process_name"] == r"C:\Tools\enum.exe"
    assert burst["process_id"] == 9001
    assert burst["directory"] == r"c:\repo\secrets"
    assert burst["failure_count"] == 3
    assert burst["occurred_at"] == "2026-11-20T18:00:20Z"
    assert len(burst["sample_events"]) == 3

    # Bucket limpo após emissão: 4ª e 5ª falhas NÃO inundam
    assert agg.add(_denied("d.env", "2026-11-20T18:00:21Z")) is None
    assert agg.add(_denied("e.env", "2026-11-20T18:00:22Z")) is None
    # 6ª falha completa novo grupo de 3 -> emite novamente
    burst2 = agg.add(_denied("f.env", "2026-11-20T18:00:25Z"))
    assert burst2 is not None
    assert burst2["failure_count"] == 3

    # Teste de janela deslizante expirando (>30s): t=0, t=10, t=35 -> t=0 expirou!
    agg_win = ReconAggregator(threshold=3, window_seconds=30.0)
    assert agg_win.add(_denied("x1.env", "2026-11-20T19:00:00Z")) is None
    assert agg_win.add(_denied("x2.env", "2026-11-20T19:00:10Z")) is None
    assert agg_win.add(_denied("x3.env", "2026-11-20T19:00:35Z")) is None  # x1 expirou (>30s)
    # x4 em t=38 -> x2(10), x3(35), x4(38) todos dentro de 30s -> emite!
    burst_win = agg_win.add(_denied("x4.env", "2026-11-20T19:00:38Z"))
    assert burst_win is not None
    assert burst_win["failure_count"] == 3


def test_recon_aggregator_4625_linux_eacces_and_enrolled_roots():
    agg = ReconAggregator(
        threshold=3,
        window_seconds=30.0,
        enrolled_roots=["/srv/app/repo"],
        norm_kwargs={"platform_mode": "posix"},
    )

    # Falha EACCES fora da raiz enrolada é ignorada
    out_of_root = {
        "origin": "recon",
        "kind": "access_denied",
        "is_recon_failure": True,
        "exit_code": -13,
        "user_sid": "uid:1001",
        "user_name": "uid:1001",
        "process_name": "/usr/bin/find",
        "process_id": 3000,
        "object_name": "/etc/shadow",
        "occurred_at": "2026-11-20T18:00:00Z",
    }
    for sec in (0, 5, 10):
        assert agg.add({**out_of_root, "occurred_at": f"2026-11-20T18:00:{sec:02d}Z"}) is None

    # 3 falhas EACCES/EPERM dentro da raiz enrolada -> dispara recon_burst
    in_root_events = [
        {
            "origin": "recon",
            "kind": "access_denied",
            "is_recon_failure": True,
            "exit_code": -13,
            "user_sid": "uid:1001",
            "user_name": "uid:1001",
            "process_name": "/usr/bin/find",
            "process_id": 3000,
            "object_name": f"/srv/app/repo/secrets/file_{i}.env",
            "occurred_at": f"2026-11-20T18:01:{i * 5:02d}Z",
        }
        for i in range(3)
    ]
    bursts = agg.add_batch(in_root_events)
    assert len(bursts) == 1
    assert bursts[0]["directory"] == "/srv/app/repo/secrets"
    assert bursts[0]["failure_count"] == 3

    # 3 falhas 4625 (failed logon, sem caminho de arquivo) ainda disparam mesmo com enrolled_roots
    logon_events = [
        {
            "event_id": 4625,
            "origin": "recon",
            "kind": "failed_logon",
            "is_recon_failure": True,
            "user_sid": "S-1-0-0",
            "user_name": "admin_svc",
            "process_name": r"C:\Windows\System32\lsass.exe",
            "process_id": 580,
            "remote_addr": "10.0.0.99",
            "occurred_at": f"2026-11-20T18:02:{i * 4:02d}Z",
        }
        for i in range(3)
    ]
    logon_bursts = agg.add_batch(logon_events)
    assert len(logon_bursts) == 1
    assert logon_bursts[0]["directory"] == "/logon"
    assert logon_bursts[0]["remote_addr"] == "10.0.0.99"


# ---------------------------------------------------------------------------
# 6. Compatibilidade ponta a ponta com Collector.handle_ingest_file / recon
# ---------------------------------------------------------------------------

def test_emitted_payloads_compatible_with_collector(tmp_path: Path):
    conn = get_connection(tmp_path / "collector_compat.db")
    ensure_schema(conn)
    collector = Collector(conn=conn)
    code = collector.create_enroll_code()
    enroll = collector.enroll(code=code, hostname="WIN-AGENT-01", os_name="windows")
    host_id = enroll["host_id"]

    # Insere system/token para FK de alarms.token_id
    now = "2026-11-20T18:00:00Z"
    conn.execute(
        "INSERT INTO systems (id, root, name, state, created_at, updated_at) "
        "VALUES ('sys-1', 'C:/Repo', 'repo', 'enrolled', ?, ?)",
        (now, now),
    )
    conn.execute(
        "INSERT INTO tokens (id, system_id, host_id, origin, kind, path, sha256, style, "
        "secret_hmac, state, planted_at) "
        "VALUES ('tok-e2e-1', 'sys-1', ?, 'static', 'local', 'C:/Repo/.env.local', 'h', 'env', "
        "'hmac', 'planted', ?)",
        (host_id, now),
    )
    conn.commit()

    # 1. Pipeline XML -> parse -> triage -> Collector.handle_ingest_file
    xml = _win_event_xml(
        4663,
        9001,
        {
            "SubjectUserSid": "S-1-5-21-555",
            "SubjectUserName": "attacker",
            "SubjectDomainName": "CORP",
            "ObjectName": r"\Device\HarddiskVolume3\Repo\.env.local",
            "HandleId": "0x222",
            "AccessMask": "0x1",
            "ProcessId": "0x1234",
            "ProcessName": r"C:\Windows\System32\cmd.exe",
        },
    )
    parsed = parse_windows_events_xml(
        xml,
        device_map={r"\Device\HarddiskVolume3": "C:"},
        inventory={"C:/Repo/.env.local": "tok-e2e-1"},
    )
    triaged = LocalEventTriager().process_batch(parsed)
    status_file, body_file = collector.handle_ingest_file(
        host_id=host_id,
        body_bytes=json.dumps({"events": triaged}).encode("utf-8"),
    )
    assert status_file == 200
    assert body_file["processed"] == 1

    # 2. Pipeline recon failures -> ReconAggregator -> Collector.handle_ingest_recon
    agg = ReconAggregator(threshold=3, window_seconds=30.0)
    recon_xml = "".join(
        _win_event_xml(
            4656,
            9100 + i,
            {
                "SubjectUserSid": "S-1-5-21-555",
                "SubjectUserName": "attacker",
                "SubjectDomainName": "CORP",
                "ObjectName": rf"\Device\HarddiskVolume3\Repo\secrets\f{i}.env",
                "AccessMask": "0x1",
                "Status": "0xC0000022",
                "ProcessId": "0x1234",
                "ProcessName": r"C:\Windows\System32\cmd.exe",
            },
            system_time=f"2026-11-20T18:05:{i * 5:02d}Z",
            keywords="0x8010000000000000",
        )
        for i in range(3)
    )
    recon_parsed = parse_windows_events_xml(
        recon_xml,
        device_map={r"\Device\HarddiskVolume3": "C:"},
    )
    bursts = agg.add_batch(recon_parsed)
    assert len(bursts) == 1

    status_recon, body_recon = collector.handle_ingest_recon(
        host_id=host_id,
        body_bytes=json.dumps({"events": bursts}).encode("utf-8"),
    )
    assert status_recon == 200
    assert body_recon["processed"] == 1

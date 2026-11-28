"""Agente de host Windows/Linux do MelliWIRE: enrolamento, HMAC, telemetria e heartbeat (§10, §11, §12.2).

Python 3.12+ standard library only (zero third-party runtime dependencies).
O agente nunca abre o SQLite do control plane diretamente: comunica-se apenas via HTTP/HTTPS assinado.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import logging
import os
import secrets
import socket
import ssl
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from melliwire import __version__ as MELLIWIRE_VERSION
from melliwire.agent.aggregator import LocalEventTriager, ReconAggregator
from melliwire.agent.linux_audit import InotifyFallbackWatcher, LinuxAuditManager
from melliwire.agent.parsers import (
    EventRecordBookmark,
    FileOffsetBookmark,
    parse_auditd_lines,
    parse_windows_events_xml,
)
from melliwire.agent.path_norm import (
    build_dos_device_map,
    match_inventory_path,
    resolve_windows_long_path,
)
from melliwire.agent.windows_sacl import (
    AuditPolicyManager,
    WindowsSaclManager,
    query_latest_security_record_id,
    query_security_events_xml,
)
from melliwire.collector import sign_request
from melliwire.secrets_store import (
    SecretFileStore,
    default_data_dir,
    restrict_dir_acl,
    restrict_file_acl,
    runtime_os_name,
)

logger = logging.getLogger("melliwire.agent")

AGENT_VERSION = MELLIWIRE_VERSION
DEFAULT_HEARTBEAT_INTERVAL = 30.0
DEFAULT_POLL_INTERVAL = 2.0
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _normalize_pin(pin: str) -> str:
    return pin.strip().lower().replace(":", "").replace(" ", "")


def is_loopback_url(url: str) -> bool:
    parsed = urlparse(url)
    host = (parsed.hostname or "").strip().lower()
    return host in LOOPBACK_HOSTS


def validate_collector_url(url: str) -> tuple[str, str, int, str]:
    """Valida URL do coletor exigindo HTTPS fora de loopback (§3.2, §12.2)."""
    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Esquema de URL inválido para coletor: {url!r}")
    host = parsed.hostname
    if not host:
        raise ValueError(f"Host ausente na URL do coletor: {url!r}")
    if scheme == "http" and host.lower() not in LOOPBACK_HOSTS:
        raise ValueError(
            f"Politica de seguranca: TLS (https://) e obrigatorio fora de loopback (recebido: {url!r})."
        )
    port = parsed.port or (443 if scheme == "https" else 80)
    base_path = parsed.path.rstrip("/")
    return scheme, host, port, base_path


def build_tls_context(
    *,
    ca_cert_path: str | Path | None = None,
    verify_hostname: bool = True,
) -> ssl.SSLContext:
    """Cria SSLContext seguro com TLS >= 1.2 e suporte a CA própria (§12.2)."""
    if ca_cert_path:
        ctx = ssl.create_default_context(cafile=str(ca_cert_path))
    else:
        ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = verify_hostname
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection com verificação de pin SHA-256 do certificado DER do servidor (§12.2)."""

    def __init__(
        self,
        host: str,
        port: int | None = None,
        *,
        timeout: float = 10.0,
        context: ssl.SSLContext | None = None,
        cert_pin_sha256: str | None = None,
    ):
        super().__init__(host, port=port, timeout=timeout, context=context)
        self._expected_pin = _normalize_pin(cert_pin_sha256) if cert_pin_sha256 else None

    def connect(self) -> None:
        super().connect()
        if self._expected_pin and isinstance(self.sock, ssl.SSLSocket):
            der = self.sock.getpeercert(binary_form=True)
            if not der:
                self.close()
                raise ssl.SSLCertVerificationError("Certificado do coletor ausente para validação de pin.")
            actual_pin = hashlib.sha256(der).hexdigest().lower()
            if actual_pin != self._expected_pin:
                self.close()
                raise ssl.SSLCertVerificationError(
                    f"Pin SHA-256 do certificado do coletor divergente (esperado={self._expected_pin}, obtido={actual_pin})."
                )


class CollectorClient:
    """Cliente HTTP/HTTPS assinado com HMAC-SHA256 para o Collector (§12.2)."""

    def __init__(
        self,
        collector_url: str,
        *,
        host_id: str | None = None,
        host_key: str | None = None,
        ca_cert_path: str | Path | None = None,
        cert_pin_sha256: str | None = None,
        timeout: float = 10.0,
        transport: Callable[[str, str, dict[str, str], bytes], tuple[int, bytes]] | None = None,
    ):
        self.scheme, self.host, self.port, self.base_path = validate_collector_url(collector_url)
        self.collector_url = collector_url.rstrip("/")
        self.host_id = host_id
        self.host_key = host_key
        self.ca_cert_path = str(ca_cert_path) if ca_cert_path else None
        self.cert_pin_sha256 = cert_pin_sha256
        self.timeout = float(timeout)
        self._transport = transport

    def _raw_post(self, path: str, headers: dict[str, str], body_bytes: bytes) -> tuple[int, dict[str, Any]]:
        full_path = f"{self.base_path}{path}"
        if self._transport is not None:
            status, resp_bytes = self._transport("POST", full_path, headers, body_bytes)
        else:
            conn: http.client.HTTPConnection
            if self.scheme == "https":
                ctx = build_tls_context(ca_cert_path=self.ca_cert_path)
                conn = _PinnedHTTPSConnection(
                    self.host,
                    self.port,
                    timeout=self.timeout,
                    context=ctx,
                    cert_pin_sha256=self.cert_pin_sha256,
                )
            else:
                conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
            try:
                conn.request("POST", full_path, body=body_bytes, headers=headers)
                resp = conn.getresponse()
                status = resp.status
                resp_bytes = resp.read()
            finally:
                conn.close()

        try:
            data = json.loads(resp_bytes.decode("utf-8")) if resp_bytes else {}
        except (ValueError, UnicodeDecodeError):
            data = {"raw": resp_bytes.decode("utf-8", errors="replace")}
        return status, data

    def enroll(
        self,
        code: str,
        *,
        hostname: str | None = None,
        os_name: str | None = None,
        agent_version: str = AGENT_VERSION,
        host_id: str | None = None,
    ) -> dict[str, Any]:
        """Executa POST /v1/enroll trocando código único por host_id + host_key (§12.2)."""
        payload: dict[str, Any] = {
            "code": code,
            "hostname": hostname or socket.gethostname(),
            "os": os_name or runtime_os_name(),
            "agent_version": agent_version,
        }
        if host_id:
            payload["host_id"] = host_id
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        status, data = self._raw_post(
            "/v1/enroll",
            {
                "Content-Type": "application/json; charset=utf-8",
                "User-Agent": f"Melliwire-Agent/{agent_version}",
            },
            body,
        )
        if status != 200 or data.get("status") != "ok":
            raise RuntimeError(f"Enrolamento recusado (HTTP {status}): {data.get('error') or data}")
        self.host_id = data["host_id"]
        self.host_key = data["host_key"]
        return data

    def send_signed(self, path: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """Envia POST assinado com HMAC-SHA256, timestamp UTC, nonce e body_sha256 (§12.2)."""
        if not self.host_id or not self.host_key:
            raise RuntimeError("Agente não enrolado: host_id e host_key são obrigatórios.")
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        timestamp = _utc_now_iso()
        nonce = secrets.token_hex(16)
        sign_path = f"{self.base_path}{path}"
        body_sha256, signature = sign_request(self.host_key, "POST", sign_path, timestamp, nonce, body)
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": f"Melliwire-Agent/{AGENT_VERSION}",
            "X-Host-ID": self.host_id,
            "X-Timestamp": timestamp,
            "X-Nonce": nonce,
            "X-Body-SHA256": body_sha256,
            "X-Signature": signature,
        }
        return self._raw_post(path, headers, body)

    def send_heartbeat(
        self,
        audit_state: dict[str, Any],
        *,
        sacl_tokens_count: int = 0,
        agent_version: str = AGENT_VERSION,
    ) -> tuple[int, dict[str, Any]]:
        payload = {
            "agent_version": agent_version,
            "sacl_tokens_count": sacl_tokens_count,
            "local_time": _utc_now_iso(),
            "audit_state": audit_state,
        }
        return self.send_signed("/v1/heartbeat", payload)

    def send_file_events(self, events: list[dict[str, Any]]) -> tuple[int, dict[str, Any]]:
        return self.send_signed("/v1/ingest/file", {"events": events})

    def send_recon_events(self, events: list[dict[str, Any]]) -> tuple[int, dict[str, Any]]:
        return self.send_signed("/v1/ingest/recon", {"events": events})


def default_agent_state_dir() -> Path:
    override = os.environ.get("MELLIWIRE_AGENT_STATE_DIR")
    if override:
        return Path(override)
    return default_data_dir() / "agent"


def save_watch_manifest(
    path: str | Path,
    *,
    inventory: dict[str, str],
    enrolled_roots: list[str] | None = None,
) -> Path:
    """Salva manifesto local (fora do SQLite) com os caminhos de iscas e raízes vigiadas."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    restrict_dir_acl(target.parent)
    data = {
        "inventory": dict(inventory),
        "enrolled_roots": list(enrolled_roots or []),
        "updated_at": _utc_now_iso(),
    }
    target.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    restrict_file_acl(target)
    return target


def load_watch_manifest(path: str | Path) -> tuple[dict[str, str], list[str]]:
    """Carrega manifesto local de iscas (token_id -> caminho) e raízes enroladas."""
    target = Path(path)
    if not target.is_file():
        return {}, []
    data = json.loads(target.read_text(encoding="utf-8"))
    inv = data.get("inventory") if isinstance(data, dict) else {}
    roots = data.get("enrolled_roots") if isinstance(data, dict) else []
    return (
        {str(k): str(v) for k, v in inv.items()} if isinstance(inv, dict) else {},
        [str(r) for r in roots] if isinstance(roots, list) else [],
    )


class HostAgent:
    """Agente nativo de telemetria Windows/Linux (§10, §11)."""

    def __init__(
        self,
        *,
        state_dir: str | Path | None = None,
        os_mode: str = "auto",
        collector_url: str | None = None,
        host_id: str | None = None,
        host_key: str | None = None,
        ca_cert_path: str | Path | None = None,
        cert_pin_sha256: str | None = None,
        inventory: dict[str, str] | None = None,
        enrolled_roots: list[str] | None = None,
        denylist_processes: list[str] | None = None,
        recon_threshold: int = 3,
        recon_window_seconds: float = 30.0,
        dedupe_window_seconds: float = 5.0,
        audit_log_path: str | Path = "/var/log/audit/audit.log",
        use_inotify_fallback: bool = True,
        client: CollectorClient | None = None,
        sacl_manager: WindowsSaclManager | None = None,
        policy_manager: AuditPolicyManager | None = None,
        linux_audit: LinuxAuditManager | None = None,
        inotify_watcher: InotifyFallbackWatcher | None = None,
        windows_xml_reader: Callable[[int], bytes] | None = None,
        device_map: dict[str, str] | None = None,
        long_path_resolver: Callable[[str], str] | None = None,
        clock: Callable[[], float] | None = None,
        secret_store: SecretFileStore | None = None,
    ):
        self.state_dir = Path(state_dir) if state_dir else default_agent_state_dir()
        self.os_mode = runtime_os_name() if os_mode == "auto" else os_mode.lower()
        self._clock = clock or time.time

        self.secret_store = secret_store or SecretFileStore(self.state_dir / "credentials.json")
        self.manifest_path = self.state_dir / "manifest.json"

        saved_creds = self.secret_store.load()
        eff_url = collector_url or saved_creds.get("collector_url")
        eff_host_id = host_id or saved_creds.get("host_id")
        eff_host_key = host_key or saved_creds.get("host_key")
        eff_ca = ca_cert_path or saved_creds.get("ca_cert_path")
        eff_pin = cert_pin_sha256 or saved_creds.get("cert_pin_sha256")

        if client is not None:
            self.client: CollectorClient | None = client
        elif eff_url:
            self.client = CollectorClient(
                eff_url,
                host_id=eff_host_id,
                host_key=eff_host_key,
                ca_cert_path=eff_ca,
                cert_pin_sha256=eff_pin,
            )
        else:
            self.client = None

        file_inv, file_roots = load_watch_manifest(self.manifest_path)
        self.inventory: dict[str, str] = dict(inventory) if inventory is not None else file_inv
        self.enrolled_roots: list[str] = list(enrolled_roots) if enrolled_roots is not None else file_roots
        self._audited_tokens: dict[str, str] = {}


        self.triager = LocalEventTriager(
            denylist_processes=denylist_processes,
            dedupe_window_seconds=dedupe_window_seconds,
            clock=self._clock,
        )
        self.recon_aggregator = ReconAggregator(
            threshold=recon_threshold,
            window_seconds=recon_window_seconds,
            clock=self._clock,
            enrolled_roots=list(self.enrolled_roots),
            norm_kwargs={
                "platform_mode": "windows" if self.os_mode == "windows" else "posix",
                "device_map": device_map,
                "long_path_resolver": long_path_resolver,
            },
        )

        self.win_bookmark = EventRecordBookmark(self.state_dir / "windows_bookmark.json")
        self.linux_bookmark = FileOffsetBookmark(self.state_dir / "linux_audit_bookmark.json")
        self.audit_log_path = Path(audit_log_path)
        self.use_inotify_fallback = use_inotify_fallback

        self.sacl_manager = sacl_manager
        self.policy_manager = policy_manager
        self.linux_audit = linux_audit
        self.inotify_watcher = inotify_watcher
        self._owns_inotify = False
        self._windows_xml_reader = windows_xml_reader
        self._device_map = device_map
        self._long_path_resolver = long_path_resolver
        self._handle_map: dict[str, str] = {}
        self._last_policy_state: dict[str, Any] | None = None
        self._last_heartbeat_epoch: float = 0.0

    def _get_sacl_manager(self) -> WindowsSaclManager:
        if self.sacl_manager is None:
            self.sacl_manager = WindowsSaclManager()
        return self.sacl_manager

    def _get_policy_manager(self) -> AuditPolicyManager:
        if self.policy_manager is None:
            self.policy_manager = AuditPolicyManager()
        return self.policy_manager

    def _get_linux_audit(self) -> LinuxAuditManager:
        if self.linux_audit is None:
            self.linux_audit = LinuxAuditManager(log_path=self.audit_log_path)
        return self.linux_audit

    def enroll(
        self,
        collector_url: str,
        code: str,
        *,
        hostname: str | None = None,
        host_id: str | None = None,
        ca_cert_path: str | Path | None = None,
        cert_pin_sha256: str | None = None,
        dry_run: bool = False,
        transport: Callable[[str, str, dict[str, str], bytes], tuple[int, bytes]] | None = None,
    ) -> dict[str, Any]:
        """Enrola o host no coletor e persiste credenciais protegidas (DPAPI/ACL) (§12.2)."""
        validate_collector_url(collector_url)
        if dry_run:
            return {
                "ok": True,
                "dry_run": True,
                "collector_url": collector_url,
                "hostname": hostname or socket.gethostname(),
                "os": self.os_mode,
                "credentials_path": str(self.secret_store.path),
            }

        cli = self.client if (self.client is not None and transport is None and self.client.collector_url == collector_url.rstrip("/")) else CollectorClient(
            collector_url,
            ca_cert_path=ca_cert_path,
            cert_pin_sha256=cert_pin_sha256,
            transport=transport,
        )
        res = cli.enroll(
            code=code,
            hostname=hostname,
            os_name=self.os_mode,
            agent_version=AGENT_VERSION,
            host_id=host_id,
        )
        self.client = cli
        self.secret_store.save(
            {
                "host_id": res["host_id"],
                "host_key": res["host_key"],
                "collector_url": collector_url.rstrip("/"),
                "ca_cert_path": str(ca_cert_path) if ca_cert_path else None,
                "cert_pin_sha256": cert_pin_sha256,
                "enrolled_at": _utc_now_iso(),
            }
        )
        return {
            "ok": True,
            "host_id": res["host_id"],
            "collector_url": collector_url.rstrip("/"),
            "credentials_path": str(self.secret_store.path),
        }

    def apply_token_audits(self, tokens: dict[str, str] | None = None) -> dict[str, Any]:
        """Aplica SACLs (Windows) ou regras auditd / inotify (Linux) nas iscas informadas ou no inventário completo."""
        target_tokens = self.inventory if tokens is None else tokens
        applied: list[str] = []
        errors: dict[str, str] = {}
        mode = self.os_mode

        if mode == "windows":
            sacl = self._get_sacl_manager()
            for token_id, path in target_tokens.items():
                if tokens is not None and not Path(path).exists():
                    continue
                try:
                    sacl.apply_sacl(path, verify=True)
                    self._audited_tokens[token_id] = path
                    applied.append(token_id)
                except Exception as exc:
                    errors[token_id] = str(exc)
            return {"mode": "windows_sacl", "applied": applied, "errors": errors}

        la = self._get_linux_audit()
        avail = la.is_auditd_available()
        if avail.get("available"):
            for token_id, path in target_tokens.items():
                if tokens is not None and not Path(path).exists():
                    continue
                try:
                    la.add_token_watch(path, token_id, verify=True)
                    self._audited_tokens[token_id] = path
                    applied.append(token_id)
                except Exception as exc:
                    errors[token_id] = str(exc)
            return {"mode": "linux_auditd", "applied": applied, "errors": errors}

        if self.use_inotify_fallback:
            if self.inotify_watcher is None:
                self.inotify_watcher = InotifyFallbackWatcher()
                self._owns_inotify = True
            for token_id, path in target_tokens.items():
                try:
                    if Path(path).exists():
                        self.inotify_watcher.add_watch(path, token_id=token_id)
                        self._audited_tokens[token_id] = path
                        applied.append(token_id)
                except Exception as exc:
                    errors[token_id] = str(exc)
            return {
                "mode": "linux_inotify_fallback",
                "limitation": "inotify_fallback_no_process_info",
                "applied": applied,
                "errors": errors,
            }

        return {"mode": "none", "applied": applied, "errors": {"auditd": "auditd indisponível"}}

    def sync_from_heartbeat(self, resp: Any) -> dict[str, Any]:
        """Mescla inventário/raízes devolvidos pelo Collector e aplica SACL nos tokens novos."""
        if not isinstance(resp, dict):
            return {"added_tokens": [], "added_roots": [], "audit": None}

        remote_inv = resp.get("inventory")
        remote_roots = resp.get("enrolled_roots")
        pending: dict[str, str] = {}
        added_tokens: list[str] = []
        added_roots: list[str] = []
        changed = False

        if isinstance(remote_inv, dict):
            for raw_tid, raw_path in remote_inv.items():
                if not raw_tid or not raw_path:
                    continue
                tid, path = str(raw_tid), str(raw_path)
                if self.inventory.get(tid) != path:
                    self.inventory[tid] = path
                    added_tokens.append(tid)
                    changed = True
                if self._audited_tokens.get(tid) != path:
                    pending[tid] = path

        if isinstance(remote_roots, list):
            for raw_root in remote_roots:
                if not raw_root:
                    continue
                r = str(raw_root)
                if r not in self.enrolled_roots:
                    self.enrolled_roots.append(r)
                    added_roots.append(r)
                    changed = True

        if isinstance(remote_inv, dict):
            remote_ids = {str(k) for k, v in remote_inv.items() if k and v}
            stale_ids = [tid for tid in list(self.inventory.keys()) if tid not in remote_ids]
            for tid in stale_ids:
                self.inventory.pop(tid, None)
                self._audited_tokens.pop(tid, None)
                changed = True

        if isinstance(remote_roots, list):
            remote_root_set = {str(r) for r in remote_roots if r}
            if any(r not in remote_root_set for r in self.enrolled_roots):
                self.enrolled_roots = [r for r in self.enrolled_roots if r in remote_root_set]
                changed = True

        if hasattr(self.recon_aggregator, "enrolled_roots"):
            self.recon_aggregator.enrolled_roots = list(self.enrolled_roots)

        if changed:
            try:
                save_watch_manifest(
                    self.manifest_path,
                    inventory=self.inventory,
                    enrolled_roots=self.enrolled_roots,
                )
            except OSError:
                pass

        audit_res = self.apply_token_audits(pending) if pending else None
        return {"added_tokens": added_tokens, "added_roots": added_roots, "audit": audit_res}

    def audit_status(self) -> dict[str, Any]:
        """Coleta estado atual de auditoria/SACL/drift para envio no heartbeat (§10.7)."""
        now_str = _utc_now_iso()
        if self.os_mode == "windows":
            pm = self._get_policy_manager()
            sacl = self._get_sacl_manager()
            try:
                policy = pm.get_file_system_policy()
                drift = pm.detect_gpo_drift(expected_enabled=True, previous_state=self._last_policy_state)
                self._last_policy_state = policy
            except Exception as exc:
                policy = {"enabled": False, "error": str(exc)}
                drift = {"drift": False, "error": str(exc)}

            sacl_ok_count = 0
            sacl_missing: list[str] = []
            for token_id, path in self.inventory.items():
                try:
                    res = sacl.verify_sacl(path)
                    if res.get("ok"):
                        sacl_ok_count += 1
                    else:
                        sacl_missing.append(token_id)
                except Exception:
                    sacl_missing.append(token_id)

            return {
                "os": "windows",
                "policy": "ok" if policy.get("enabled") and not drift.get("drift") else "drift",
                "policy_enabled": bool(policy.get("enabled")),
                "gpo_drift": bool(drift.get("drift")),
                "sacl": "ok" if not sacl_missing else "degraded",
                "sacl_tokens_count": sacl_ok_count,
                "sacl_missing_tokens": sacl_missing,
                "checked_at": now_str,
            }

        la = self._get_linux_audit()
        avail = la.is_auditd_available()
        if avail.get("available"):
            rules_ok = 0
            rules_missing: list[str] = []
            for token_id, path in self.inventory.items():
                try:
                    vr = la.verify_token_watch(path, token_id)
                    if vr.get("present"):
                        rules_ok += 1
                    else:
                        rules_missing.append(token_id)
                except Exception:
                    rules_missing.append(token_id)
            return {
                "os": "linux",
                "backend": "auditd",
                "policy": "ok" if avail.get("enabled") else "disabled",
                "sacl": "ok" if not rules_missing else "degraded",
                "sacl_tokens_count": rules_ok,
                "sacl_missing_tokens": rules_missing,
                "checked_at": now_str,
            }

        return {
            "os": "linux",
            "backend": "inotify" if self.inotify_watcher is not None else "unavailable",
            "limitation": "inotify_fallback_no_process_info",
            "policy": "inotify_fallback" if self.inotify_watcher is not None else "disabled",
            "sacl": "ok" if self.inotify_watcher is not None else "degraded",
            "sacl_tokens_count": len(self.inventory) if self.inotify_watcher is not None else 0,
            "checked_at": now_str,
        }

    def _collect_windows_events(self) -> list[dict[str, Any]]:
        last_id = self.win_bookmark.load()
        if last_id is None:
            if self._windows_xml_reader is None:
                latest_id = query_latest_security_record_id()
                if latest_id is not None:
                    self.win_bookmark.save(latest_id)
                    return []
            last_id = 0
        if self._windows_xml_reader is not None:
            xml_bytes = self._windows_xml_reader(last_id)
        else:
            xml_bytes = query_security_events_xml(after_record_id=last_id)

        if not xml_bytes or not xml_bytes.strip():
            return []

        dev_map = self._device_map if self._device_map is not None else build_dos_device_map()
        long_res = self._long_path_resolver if self._long_path_resolver is not None else resolve_windows_long_path

        events = parse_windows_events_xml(
            xml_bytes,
            device_map=dev_map,
            long_path_resolver=long_res,
            handle_map=self._handle_map,
            inventory=self.inventory,
        )
        record_ids = [int(ev["event_record"]) for ev in events if ev.get("event_record") is not None]
        if record_ids:
            bm_report = self.win_bookmark.check_and_advance(record_ids, save=True)
            is_blind_gap = (
                bm_report.get("reset_detected")
                or (self._windows_xml_reader is not None and bm_report.get("gap_detected"))
            )
            if is_blind_gap:
                events.append(EventRecordBookmark.build_blind_event(bm_report))
        return events

    def _collect_linux_events(self) -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = []
        if self.audit_log_path.is_file():
            read_res = self.linux_bookmark.read_new_lines(self.audit_log_path, save=True)
            if read_res.get("truncated"):
                events.append(FileOffsetBookmark.build_blind_event(read_res, log_path=self.audit_log_path))
            lines = read_res.get("lines") or []
            if lines:
                events.extend(parse_auditd_lines(lines, inventory=self.inventory))
        elif self.inotify_watcher is not None:
            raw_events = self.inotify_watcher.poll(timeout=0.0)
            for ev in raw_events:
                obj = ev.get("object_name") or ""
                tid = ev.get("token_id")
                if not tid and self.inventory and obj:
                    tid, norm = match_inventory_path(obj, self.inventory, platform_mode="posix")
                    ev["token_id"] = tid
                    ev["object_name"] = norm
                events.append(ev)
        return events

    def collect_events_once(self) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Lê, normaliza, tria e agrega eventos do SO retornando (file_or_blind, recon_bursts)."""
        raw_events = (
            self._collect_windows_events()
            if self.os_mode == "windows"
            else self._collect_linux_events()
        )
        now = self._clock()
        file_events: list[dict[str, Any]] = []
        recon_bursts: list[dict[str, Any]] = []

        for ev in raw_events:
            # 1. Eventos de reconhecimento (4625 / Access Denied / EACCES / EPERM)
            if ReconAggregator.is_recon_event(ev):
                burst = self.recon_aggregator.add(ev, now=now)
                if burst is not None:
                    recon_bursts.append(burst)
                continue

            # 2. Eventos de cegueira (4719 / 4907 / 1102 / lacuna de bookmark) sempre passam,
            # exceto 4907 gerado pelo próprio processo do agente ao configurar SACL
            if ev.get("origin") == "blind" or ev.get("kind") == "blind":
                ev_pid = ev.get("process_id")
                if ev.get("event_id") == 4907 and ev_pid is not None and int(ev_pid) == os.getpid():
                    continue
                triaged = self.triager.process(ev, now=now)
                if triaged is not None:
                    file_events.append(triaged)
                continue

            # 3. Eventos de arquivo só são enviados se casarem com o inventário de iscas (§10.4)
            if self.inventory and not ev.get("token_id"):
                obj = ev.get("object_name") or ""
                if obj:
                    tid, norm = match_inventory_path(
                        obj,
                        self.inventory,
                        platform_mode="windows" if self.os_mode == "windows" else "posix",
                    )
                    if tid:
                        ev = {**ev, "token_id": tid, "object_name": norm}
            if not ev.get("token_id"):
                continue

            triaged = self.triager.process(ev, now=now)
            if triaged is not None:
                file_events.append(triaged)

        return file_events, recon_bursts

    def run_once(self, *, send_heartbeat: bool = True) -> dict[str, Any]:
        """Executa um ciclo completo de coleta, envio assinado e heartbeat (§15 agent run --once)."""
        if self.client is None:
            raise RuntimeError("Agente não configurado: execute 'melliwire agent enroll' primeiro.")

        file_events, recon_bursts = self.collect_events_once()
        summary: dict[str, Any] = {
            "ok": True,
            "file_events_collected": len(file_events),
            "recon_bursts_collected": len(recon_bursts),
            "file_response": None,
            "recon_response": None,
            "heartbeat_response": None,
        }

        if file_events:
            status, resp = self.client.send_file_events(file_events)
            summary["file_response"] = {"status": status, "body": resp}
            if status >= 400:
                summary["ok"] = False

        if recon_bursts:
            status, resp = self.client.send_recon_events(recon_bursts)
            summary["recon_response"] = {"status": status, "body": resp}
            if status >= 400:
                summary["ok"] = False


        if send_heartbeat:
            st = self.audit_status()
            status, resp = self.client.send_heartbeat(
                audit_state=st,
                sacl_tokens_count=int(st.get("sacl_tokens_count", 0)),
            )
            self._last_heartbeat_epoch = self._clock()
            summary["heartbeat_response"] = {"status": status, "body": resp}
            if status >= 400:
                summary["ok"] = False
            else:
                summary["manifest_sync"] = self.sync_from_heartbeat(resp)
        return summary

    def run_forever(
        self,
        *,
        poll_interval: float = DEFAULT_POLL_INTERVAL,
        heartbeat_interval: float = DEFAULT_HEARTBEAT_INTERVAL,
        stop_event: threading.Event | None = None,
        max_cycles: int | None = None,
    ) -> dict[str, Any]:
        """Loop contínuo de coleta de eventos e heartbeats periódicos a cada 30s (§10.7)."""
        stopper = stop_event or threading.Event()
        cycles = 0
        total_file = 0
        total_recon = 0
        heartbeats_sent = 0

        try:
            while not stopper.is_set():
                now = self._clock()
                due_hb = (now - self._last_heartbeat_epoch) >= heartbeat_interval or heartbeats_sent == 0
                res = self.run_once(send_heartbeat=due_hb)
                cycles += 1
                total_file += res["file_events_collected"]
                total_recon += res["recon_bursts_collected"]
                if due_hb and res["heartbeat_response"] is not None:
                    heartbeats_sent += 1

                if max_cycles is not None and cycles >= max_cycles:
                    break
                stopper.wait(poll_interval)
        except KeyboardInterrupt:
            pass

        return {
            "cycles": cycles,
            "file_events_sent": total_file,
            "recon_bursts_sent": total_recon,
            "heartbeats_sent": heartbeats_sent,
        }

    def close(self) -> None:
        if self._owns_inotify and self.inotify_watcher is not None:
            self.inotify_watcher.close()
            self.inotify_watcher = None
            self._owns_inotify = False

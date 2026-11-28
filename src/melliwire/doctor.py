"""Diagnóstico operacional do MelliWIRE: privilégios, auditoria, SACL/auditd, log, coletor, relógio, heartbeat e hashes (§10.8, §11, §15).

Python 3.12+ standard library ONLY (zero dependências externas de runtime).
Todas as sondas de SO, rede e banco são injetáveis para testes determinísticos em Windows e Linux.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import ssl
import subprocess
import time
from typing import Any, Callable

from melliwire.agent.host_agent import (
    build_tls_context,
    load_watch_manifest,
    validate_collector_url,
)
from melliwire.agent.linux_audit import (
    DEFAULT_AUDIT_LOG_PATH,
    INOTIFY_LIMITATION,
    InotifyFallbackWatcher,
    LinuxAuditManager,
)
from melliwire.agent.windows_sacl import (
    AuditPolicyManager,
    FILE_SYSTEM_AUDIT_GUID,
    WindowsSaclManager,
    enable_security_privilege,
    has_security_privilege,
    is_admin,
    query_security_events_xml,
)
from melliwire.db import Database, utc_now_iso
from melliwire.secrets_store import SecretFileStore, runtime_os_name

# Exit codes padronizados (§15)
EXIT_OK = 0
EXIT_CHECK_FAILED = 2

# Limiares operacionais (§10.7, §10.8, §12.2)
CLOCK_SKEW_MAX_SECONDS = 300.0  # ±5 min (§10.7, §12.2)
CLOCK_SKEW_WARN_SECONDS = 60.0
HEARTBEAT_MAX_AGE_SECONDS = 90.0  # 3 ciclos de 30s (§10.7)
HEARTBEAT_WARN_AGE_SECONDS = 60.0  # 2 ciclos perdidos
MIN_FREE_DISK_BYTES = 100 * 1024 * 1024  # 100 MiB (falha)
WARN_FREE_DISK_BYTES = 500 * 1024 * 1024  # 500 MiB (aviso)
LOG_CAPACITY_WARN_RATIO = 0.90

# Bits de capacidade Linux (<linux/capability.h>)
CAP_AUDIT_WRITE = 29
CAP_AUDIT_CONTROL = 30
CAP_AUDIT_READ = 37

REQUIRED_CHECK_NAMES: tuple[str, ...] = (
    "privileges",
    "audit_policy",
    "sacl_and_rules",
    "security_log",
    "collector_reachability",
    "clock_sync",
    "agent_heartbeat",
    "token_hashes",
)

_VALID_SEVERITIES = frozenset({"ok", "warn", "fail"})


@dataclass
class DoctorCheck:
    """Resultado individual de uma verificação do `melliwire doctor` (§10.8)."""

    name: str
    ok: bool
    severity: str = "ok"
    detail: str = ""
    remediation: str = ""
    data: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        sev = str(self.severity).lower().strip()
        if sev not in _VALID_SEVERITIES:
            raise ValueError(f"Severidade invalida para DoctorCheck: {self.severity!r}")
        if not self.ok:
            sev = "fail"
        elif sev == "fail":
            self.ok = False
        self.severity = sev

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _normalize_pin(pin: str) -> str:
    return pin.strip().lower().replace(":", "").replace(" ", "")


def _format_bytes(num_bytes: int | float | None) -> str:
    if num_bytes is None:
        return "unknown"
    value = float(num_bytes)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(value) < 1024.0 or unit == "TiB":
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{int(num_bytes)} B"


def parse_timestamp_utc(value: str | int | float | datetime | None) -> datetime | None:
    """Converte ISO-8601, HTTP Date (RFC 7231), epoch ou datetime em datetime UTC."""
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), timezone.utc)

    raw = str(value).strip()
    if not raw:
        return None

    # 1. ISO-8601 (ex: 2026-11-20T21:00:00Z)
    try:
        iso_str = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
        dt = datetime.fromisoformat(iso_str)
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        pass

    # 2. HTTP Date header (ex: Fri, 20 Nov 2026 21:00:00 GMT)
    try:
        dt = parsedate_to_datetime(raw)
        if dt is not None:
            if dt.tzinfo is None:
                return dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
    except (TypeError, ValueError):
        pass

    # 3. Epoch numérico em string
    try:
        return datetime.fromtimestamp(float(raw), timezone.utc)
    except ValueError:
        return None


def compute_file_sha256(path: str | Path, *, chunk_size: int = 65536) -> str:
    """Calcula SHA-256 em streaming de um arquivo em disco."""
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def parse_linux_proc_capabilities(status_text: str) -> dict[str, Any]:
    """Extrai capacidades efetivas de auditoria de `/proc/self/status` (`CapEff`)."""
    match = re.search(r"^CapEff:\s*([0-9a-fA-F]+)\s*$", status_text, re.MULTILINE)
    if not match:
        return {
            "cap_eff_hex": None,
            "cap_audit_write": False,
            "cap_audit_control": False,
            "cap_audit_read": False,
        }
    cap_hex = match.group(1).lower()
    mask = int(cap_hex, 16)
    return {
        "cap_eff_hex": cap_hex,
        "cap_audit_write": bool(mask & (1 << CAP_AUDIT_WRITE)),
        "cap_audit_control": bool(mask & (1 << CAP_AUDIT_CONTROL)),
        "cap_audit_read": bool(mask & (1 << CAP_AUDIT_READ)),
    }


def default_linux_capability_probe() -> dict[str, Any]:
    """Lê capacidades efetivas do processo atual em `/proc/self/status`."""
    try:
        text = Path("/proc/self/status").read_text(encoding="utf-8", errors="replace")
        return parse_linux_proc_capabilities(text)
    except OSError:
        return {
            "cap_eff_hex": None,
            "cap_audit_write": False,
            "cap_audit_control": False,
            "cap_audit_read": False,
        }


def default_inotify_probe() -> bool:
    """Testa abertura e fechamento real de descritor `inotify` no kernel Linux."""
    try:
        with InotifyFallbackWatcher():
            return True
    except OSError:
        return False


def parse_wevtutil_log_info(text: str) -> dict[str, Any]:
    """Faz parse da saída de `wevtutil gli Security` / `wevtutil gl Security`."""
    info: dict[str, Any] = {
        "size_bytes": None,
        "max_size_bytes": None,
        "record_count": None,
        "log_file_name": None,
        "enabled": None,
    }
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        k = key.strip().lower()
        v = val.strip()
        if k == "filesize":
            try:
                info["size_bytes"] = int(v)
            except ValueError:
                pass
        elif k == "maxsize":
            try:
                info["max_size_bytes"] = int(v)
            except ValueError:
                pass
        elif k == "numberoflogrecords":
            try:
                info["record_count"] = int(v)
            except ValueError:
                pass
        elif k == "logfilename":
            info["log_file_name"] = v
        elif k == "enabled":
            info["enabled"] = v.lower() in ("true", "1", "yes")
    return info


def _extract_disk_usage(raw_usage: Any) -> dict[str, int | None]:
    if raw_usage is None:
        return {"total_bytes": None, "used_bytes": None, "free_bytes": None}
    if isinstance(raw_usage, dict):
        return {
            "total_bytes": raw_usage.get("total", raw_usage.get("total_bytes")),
            "used_bytes": raw_usage.get("used", raw_usage.get("used_bytes")),
            "free_bytes": raw_usage.get("free", raw_usage.get("free_bytes")),
        }
    return {
        "total_bytes": int(getattr(raw_usage, "total")),
        "used_bytes": int(getattr(raw_usage, "used")),
        "free_bytes": int(getattr(raw_usage, "free")),
    }


def default_windows_security_log_probe(
    *,
    runner: Callable[..., Any] = subprocess.run,
) -> dict[str, Any]:
    """Sonda o log Security no Windows via `wevtutil gli/gl/qe` (§10.8)."""
    sys_root = os.environ.get("SystemRoot", r"C:\Windows")
    default_evtx = str(Path(sys_root) / "System32" / "Winevt" / "Logs" / "Security.evtx")

    info: dict[str, Any] = {
        "readable": False,
        "path": default_evtx,
        "size_bytes": None,
        "max_size_bytes": None,
        "record_count": None,
        "error": None,
    }
    try:
        gli = runner(["wevtutil", "gli", "Security"], capture_output=True, text=True, check=False)
        if gli.returncode != 0:
            err = (gli.stderr or gli.stdout or "").strip()
            info["error"] = f"wevtutil gli Security failed (exit={gli.returncode}): {err}"
            return info

        parsed = parse_wevtutil_log_info(gli.stdout or "")
        info["size_bytes"] = parsed["size_bytes"]
        info["record_count"] = parsed["record_count"]

        gl = runner(["wevtutil", "gl", "Security"], capture_output=True, text=True, check=False)
        if gl.returncode == 0:
            gl_parsed = parse_wevtutil_log_info(gl.stdout or "")
            info["max_size_bytes"] = gl_parsed["max_size_bytes"]
            if gl_parsed["log_file_name"]:
                info["path"] = os.path.expandvars(gl_parsed["log_file_name"])

        # Valida permissão efetiva de leitura de eventos (exige SeSecurityPrivilege)
        query_security_events_xml(after_record_id=0, max_events=1, runner=runner)
        info["readable"] = True
        return info
    except Exception as exc:
        info["error"] = str(exc)
        return info


def default_linux_audit_log_probe(log_path: str | Path = DEFAULT_AUDIT_LOG_PATH) -> dict[str, Any]:
    """Sonda legibilidade e tamanho de `/var/log/audit/audit.log` no Linux (§11)."""
    target = Path(log_path)
    info: dict[str, Any] = {
        "readable": False,
        "path": str(target),
        "size_bytes": None,
        "max_size_bytes": None,
        "record_count": None,
        "error": None,
    }
    try:
        if not target.exists():
            info["error"] = f"Audit log file does not exist: {target}"
            return info
        if not target.is_file():
            info["error"] = f"Audit log path is not a regular file: {target}"
            return info
        st = target.stat()
        info["size_bytes"] = int(st.st_size)
        with open(target, "rb") as fh:
            fh.read(1)
        info["readable"] = True
        return info
    except OSError as exc:
        info["error"] = str(exc)
        return info


def default_collector_probe(
    collector_url: str,
    *,
    ca_cert_path: str | Path | None = None,
    cert_pin_sha256: str | None = None,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Testa conectividade HTTP(S), validade TLS/pin e captura timestamp do coletor (§10.8, §12.2)."""
    scheme, host, port, base_path = validate_collector_url(collector_url)
    expected_pin = _normalize_pin(cert_pin_sha256) if cert_pin_sha256 else None
    probe_path = f"{base_path}/v1/heartbeat"

    result: dict[str, Any] = {
        "reachable": False,
        "scheme": scheme,
        "host": host,
        "port": port,
        "status_code": None,
        "tls_valid": True if scheme == "https" else None,
        "tls_version": None,
        "cert_pin_match": None,
        "cert_pin_sha256": None,
        "cert_not_after": None,
        "server_time": None,
        "latency_ms": None,
        "error": None,
    }

    t0 = time.monotonic()
    conn: http.client.HTTPConnection | None = None
    try:
        if scheme == "https":
            ctx = build_tls_context(ca_cert_path=ca_cert_path)
            conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
            conn.connect()
            sock = conn.sock
            if isinstance(sock, ssl.SSLSocket):
                result["tls_version"] = sock.version()
                der = sock.getpeercert(binary_form=True)
                cert_dict = sock.getpeercert()
                if isinstance(cert_dict, dict):
                    result["cert_not_after"] = cert_dict.get("notAfter")
                if der:
                    actual_pin = hashlib.sha256(der).hexdigest().lower()
                    result["cert_pin_sha256"] = actual_pin
                    if expected_pin is not None:
                        matched = hmac.compare_digest(actual_pin, expected_pin)
                        result["cert_pin_match"] = matched
                        if not matched:
                            result["reachable"] = True
                            result["tls_valid"] = False
                            result["latency_ms"] = round((time.monotonic() - t0) * 1000.0, 2)
                            result["error"] = (
                                f"TLS certificate SHA-256 pin mismatch "
                                f"(expected={expected_pin}, observed={actual_pin})."
                            )
                            return result
                elif expected_pin is not None:
                    result["reachable"] = True
                    result["tls_valid"] = False
                    result["cert_pin_match"] = False
                    result["latency_ms"] = round((time.monotonic() - t0) * 1000.0, 2)
                    result["error"] = "Peer certificate unavailable for SHA-256 pin verification."
                    return result
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
            conn.connect()

        conn.request("GET", probe_path, headers={"User-Agent": "Melliwire-Doctor/1.0"})
        resp = conn.getresponse()
        body_bytes = resp.read(8192)
        result["reachable"] = True
        result["status_code"] = int(resp.status)
        result["latency_ms"] = round((time.monotonic() - t0) * 1000.0, 2)

        date_header = resp.getheader("Date")
        if date_header:
            result["server_time"] = date_header

        if body_bytes:
            try:
                parsed_body = json.loads(body_bytes.decode("utf-8"))
                if isinstance(parsed_body, dict):
                    ts = parsed_body.get("timestamp") or parsed_body.get("server_time")
                    if ts:
                        result["server_time"] = ts
            except (ValueError, UnicodeDecodeError):
                pass

        return result
    except ssl.SSLError as exc:
        result["tls_valid"] = False
        result["latency_ms"] = round((time.monotonic() - t0) * 1000.0, 2)
        result["error"] = f"TLS validation failed: {exc}"
        return result
    except (OSError, http.client.HTTPException) as exc:
        if scheme == "https" and isinstance(exc, FileNotFoundError):
            result["tls_valid"] = False
        result["latency_ms"] = round((time.monotonic() - t0) * 1000.0, 2)
        result["error"] = f"Collector connection failed: {exc}"
        return result
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


class Doctor:
    """Executor dos 8 diagnósticos obrigatórios do MelliWIRE (§10.8, §11)."""

    def __init__(
        self,
        *,
        os_mode: str = "auto",
        host_id: str | None = None,
        db: Database | sqlite3.Connection | None = None,
        db_path: str | Path | None = None,
        manifest_path: str | Path | None = None,
        state_dir: str | Path | None = None,
        collector_url: str | None = None,
        ca_cert_path: str | Path | None = None,
        cert_pin_sha256: str | None = None,
        tokens: list[dict[str, Any]] | None = None,
        inventory: dict[str, str] | None = None,
        audit_log_path: str | Path = DEFAULT_AUDIT_LOG_PATH,
        allow_inotify_fallback: bool = True,
        max_clock_skew_seconds: float = CLOCK_SKEW_MAX_SECONDS,
        warn_clock_skew_seconds: float = CLOCK_SKEW_WARN_SECONDS,
        heartbeat_max_age_seconds: float = HEARTBEAT_MAX_AGE_SECONDS,
        heartbeat_warn_age_seconds: float = HEARTBEAT_WARN_AGE_SECONDS,
        min_free_disk_bytes: int = MIN_FREE_DISK_BYTES,
        warn_free_disk_bytes: int = WARN_FREE_DISK_BYTES,
        probe_timeout: float = 5.0,
        previous_policy_state: dict[str, Any] | None = None,
        # Dependências injetáveis para testes 100% determinísticos
        is_admin_fn: Callable[[], bool] | None = None,
        has_security_privilege_fn: Callable[[], bool] | None = None,
        geteuid_fn: Callable[[], int] | None = None,
        linux_capability_probe: Callable[[], dict[str, Any]] | None = None,
        inotify_probe: Callable[[], bool] | None = None,
        policy_manager: AuditPolicyManager | None = None,
        sacl_manager: WindowsSaclManager | None = None,
        linux_audit: LinuxAuditManager | None = None,
        security_log_probe: Callable[[], dict[str, Any]] | None = None,
        disk_usage_fn: Callable[[str | Path], Any] | None = None,
        collector_probe: Callable[..., dict[str, Any]] | None = None,
        server_time_probe: Callable[[], datetime | str | int | float | None] | None = None,
        heartbeat_probe: Callable[[], dict[str, Any] | list[dict[str, Any]] | None] | None = None,
        file_hasher: Callable[[str | Path], str] | None = None,
        subprocess_runner: Callable[..., Any] = subprocess.run,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        raw_os = runtime_os_name() if os_mode == "auto" else str(os_mode).strip().lower()
        if raw_os not in ("windows", "linux"):
            raise ValueError(f"os_mode invalido: {os_mode!r} (esperado 'auto', 'windows' ou 'linux')")
        self.os_mode = raw_os

        self.state_dir = Path(state_dir) if state_dir is not None else None
        saved_creds: dict[str, Any] = {}
        if self.state_dir is not None:
            cred_file = self.state_dir / "credentials.json"
            if cred_file.is_file():
                try:
                    saved_creds = SecretFileStore(cred_file).load()
                except Exception:
                    saved_creds = {}

        self.host_id = host_id or saved_creds.get("host_id")
        self.collector_url = collector_url or saved_creds.get("collector_url")
        self.ca_cert_path = str(ca_cert_path or saved_creds.get("ca_cert_path") or "") or None
        self.cert_pin_sha256 = cert_pin_sha256 or saved_creds.get("cert_pin_sha256")

        self.db = db
        self.db_path = Path(db_path) if db_path is not None else None
        if manifest_path is not None:
            self.manifest_path: Path | None = Path(manifest_path)
        elif self.state_dir is not None:
            self.manifest_path = self.state_dir / "manifest.json"
        else:
            self.manifest_path = None

        self._explicit_tokens = list(tokens) if tokens is not None else None
        self._explicit_inventory = dict(inventory) if inventory is not None else None
        self.audit_log_path = Path(audit_log_path)
        self.allow_inotify_fallback = bool(allow_inotify_fallback)

        self.max_clock_skew_seconds = float(max_clock_skew_seconds)
        self.warn_clock_skew_seconds = float(warn_clock_skew_seconds)
        self.heartbeat_max_age_seconds = float(heartbeat_max_age_seconds)
        self.heartbeat_warn_age_seconds = float(heartbeat_warn_age_seconds)
        self.min_free_disk_bytes = int(min_free_disk_bytes)
        self.warn_free_disk_bytes = int(warn_free_disk_bytes)
        self.probe_timeout = float(probe_timeout)
        self._previous_policy_state = dict(previous_policy_state) if previous_policy_state is not None else None

        # Probes / managers injetáveis
        self._is_admin = is_admin_fn if is_admin_fn is not None else is_admin
        self._has_security_privilege = (
            has_security_privilege_fn if has_security_privilege_fn is not None else has_security_privilege
        )
        self._custom_sec_priv_fn = has_security_privilege_fn is not None
        self._geteuid = geteuid_fn if geteuid_fn is not None else getattr(os, "geteuid", lambda: -1)
        self._linux_capability_probe = (
            linux_capability_probe if linux_capability_probe is not None else default_linux_capability_probe
        )
        self._inotify_probe = inotify_probe if inotify_probe is not None else default_inotify_probe
        self._policy_manager = policy_manager
        self._sacl_manager = sacl_manager
        self._linux_audit = linux_audit
        self._security_log_probe = security_log_probe
        self._disk_usage = disk_usage_fn if disk_usage_fn is not None else shutil.disk_usage
        self._custom_disk_usage_fn = disk_usage_fn is not None
        self._collector_probe = collector_probe
        self._server_time_probe = server_time_probe
        self._heartbeat_probe = heartbeat_probe
        self._file_hasher = file_hasher if file_hasher is not None else compute_file_sha256
        self._custom_file_hasher = file_hasher is not None
        self._runner = subprocess_runner
        self._now_fn = now_fn if now_fn is not None else (lambda: datetime.now(timezone.utc))

        # Caches efêmeros por execução de `run()`
        self._cached_collector_result: dict[str, Any] | None = None
        self._cached_auditd_status: dict[str, Any] | None = None

    # ------------------------------------------------------------------
    # Helpers internos de DB / inventário / managers
    # ------------------------------------------------------------------

    def _now(self) -> datetime:
        dt = self._now_fn()
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)

    def _get_policy_manager(self) -> AuditPolicyManager:
        if self._policy_manager is None:
            self._policy_manager = AuditPolicyManager(runner=self._runner)
        return self._policy_manager

    def _get_sacl_manager(self) -> WindowsSaclManager:
        if self._sacl_manager is None:
            self._sacl_manager = WindowsSaclManager()
        return self._sacl_manager

    def _get_linux_audit(self) -> LinuxAuditManager:
        if self._linux_audit is None:
            self._linux_audit = LinuxAuditManager(runner=self._runner, log_path=self.audit_log_path)
        return self._linux_audit

    def _has_db_source(self) -> bool:
        if self.db is not None:
            return True
        return self.db_path is not None and self.db_path.is_file()

    def _db_query_all(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        if isinstance(self.db, Database):
            return self.db.query_all(sql, params)
        if isinstance(self.db, sqlite3.Connection):
            cur = self.db.execute(sql, params)
            cols = [desc[0] for desc in cur.description] if cur.description else []
            return [dict(zip(cols, row)) for row in cur.fetchall()]
        if self.db_path is not None and self.db_path.is_file():
            conn = sqlite3.connect(str(self.db_path), timeout=5.0)
            try:
                conn.row_factory = sqlite3.Row
                rows = conn.execute(sql, params).fetchall()
                return [dict(r) for r in rows]
            finally:
                conn.close()
        return []

    def _db_query_one(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        rows = self._db_query_all(sql, params)
        return rows[0] if rows else None

    def _load_active_tokens(self) -> tuple[list[dict[str, Any]], str]:
        """Carrega tokens ativos (`planted` ou `tampered`) de fonte injetada, DB ou manifesto."""
        if self._explicit_tokens is not None:
            active: list[dict[str, Any]] = []
            for item in self._explicit_tokens:
                state = str(item.get("state", "planted")).lower()
                if state not in ("planted", "tampered"):
                    continue
                if self.host_id and item.get("host_id") and item.get("host_id") != self.host_id:
                    continue
                active.append(
                    {
                        "id": str(item["id"]),
                        "path": str(item["path"]),
                        "sha256": item.get("sha256"),
                        "state": state,
                        "host_id": item.get("host_id"),
                    }
                )
            return active, "injected"

        if self._has_db_source():
            try:
                if self.host_id:
                    rows = self._db_query_all(
                        """SELECT id, path, sha256, state, host_id
                           FROM tokens
                           WHERE state IN ('planted', 'tampered') AND host_id = ?
                           ORDER BY id""",
                        (self.host_id,),
                    )
                else:
                    rows = self._db_query_all(
                        """SELECT id, path, sha256, state, host_id
                           FROM tokens
                           WHERE state IN ('planted', 'tampered')
                           ORDER BY id"""
                    )
                return rows, "database"
            except sqlite3.Error:
                pass

        if self._explicit_inventory is not None:
            return (
                [
                    {"id": str(tid), "path": str(p), "sha256": None, "state": "planted", "host_id": self.host_id}
                    for tid, p in sorted(self._explicit_inventory.items())
                ],
                "inventory",
            )

        if self.manifest_path is not None and self.manifest_path.is_file():
            inv, _roots = load_watch_manifest(self.manifest_path)
            manifest_hashes: dict[str, str] = {}
            try:
                raw_manifest = json.loads(self.manifest_path.read_text(encoding="utf-8"))
                if isinstance(raw_manifest, dict) and isinstance(raw_manifest.get("hashes"), dict):
                    manifest_hashes = {str(k): str(v) for k, v in raw_manifest["hashes"].items()}
            except (OSError, ValueError):
                pass
            return (
                [
                    {
                        "id": str(tid),
                        "path": str(p),
                        "sha256": manifest_hashes.get(str(tid)),
                        "state": "planted",
                        "host_id": self.host_id,
                    }
                    for tid, p in sorted(inv.items())
                ],
                "manifest",
            )

        return [], "none"

    def _load_previous_policy_state(self) -> dict[str, Any] | None:
        if self._previous_policy_state is not None:
            return self._previous_policy_state
        if self.host_id and self._has_db_source():
            try:
                row = self._db_query_one("SELECT audit_state FROM hosts WHERE id = ?", (self.host_id,))
                if row and row.get("audit_state"):
                    parsed = json.loads(row["audit_state"])
                    if isinstance(parsed, dict) and parsed:
                        return parsed
            except (sqlite3.Error, ValueError, TypeError):
                pass
        return None

    def _get_auditd_status(self, *, use_cache: bool = False) -> dict[str, Any]:
        if use_cache and self._cached_auditd_status is not None:
            return self._cached_auditd_status
        la = self._get_linux_audit()
        status = la.is_auditd_available()
        self._cached_auditd_status = status
        return status

    def _run_collector_probe(self, *, use_cache: bool = False) -> dict[str, Any]:
        if use_cache and self._cached_collector_result is not None:
            return self._cached_collector_result
        assert self.collector_url is not None
        if self._collector_probe is not None:
            res = self._collector_probe(
                self.collector_url,
                ca_cert_path=self.ca_cert_path,
                cert_pin_sha256=self.cert_pin_sha256,
                timeout=self.probe_timeout,
            )
        else:
            res = default_collector_probe(
                self.collector_url,
                ca_cert_path=self.ca_cert_path,
                cert_pin_sha256=self.cert_pin_sha256,
                timeout=self.probe_timeout,
            )
        self._cached_collector_result = dict(res) if isinstance(res, dict) else {"reachable": False}
        return self._cached_collector_result

    # ------------------------------------------------------------------
    # Check 1: privileges (§10.1, §10.8, §11)
    # ------------------------------------------------------------------

    def check_privileges(self) -> DoctorCheck:
        if self.os_mode == "windows":
            try:
                admin = bool(self._is_admin())
            except Exception as exc:
                admin = False
                admin_err = str(exc)
            else:
                admin_err = None

            try:
                sec_priv = bool(self._has_security_privilege())
                if not sec_priv and not self._custom_sec_priv_fn and os.name == "nt" and admin:
                    # Tenta ativar SeSecurityPrivilege no token local se presente mas ainda não habilitado
                    if enable_security_privilege():
                        sec_priv = bool(has_security_privilege(require_enabled=True))
            except Exception as exc:
                sec_priv = False
                priv_err = str(exc)
            else:
                priv_err = None

            data: dict[str, Any] = {
                "os": "windows",
                "is_admin": admin,
                "has_security_privilege": sec_priv,
            }
            if admin_err:
                data["admin_error"] = admin_err
            if priv_err:
                data["privilege_error"] = priv_err

            if admin and sec_priv:
                return DoctorCheck(
                    name="privileges",
                    ok=True,
                    severity="ok",
                    detail="Elevated Administrator session with SeSecurityPrivilege enabled.",
                    data=data,
                )

            missing: list[str] = []
            if not admin:
                missing.append("Administrator elevation")
            if not sec_priv:
                missing.append("SeSecurityPrivilege")
            return DoctorCheck(
                name="privileges",
                ok=False,
                severity="fail",
                detail=f"Insufficient Windows privileges: missing {', '.join(missing)}.",
                remediation=(
                    "Run MelliWIRE in an elevated Administrator shell or high-privilege "
                    "scheduled task with SeSecurityPrivilege granted."
                ),
                data=data,
            )

        # Linux
        try:
            euid = int(self._geteuid())
        except Exception:
            euid = -1

        try:
            caps = dict(self._linux_capability_probe() or {})
        except Exception as exc:
            caps = {
                "cap_eff_hex": None,
                "cap_audit_write": False,
                "cap_audit_control": False,
                "cap_audit_read": False,
                "error": str(exc),
            }

        is_root = euid == 0
        has_audit_control = bool(caps.get("cap_audit_control"))
        has_audit_read = bool(caps.get("cap_audit_read"))
        has_audit_caps = has_audit_control and has_audit_read

        data = {
            "os": "linux",
            "euid": euid,
            "is_root": is_root,
            "cap_audit_control": has_audit_control,
            "cap_audit_read": has_audit_read,
            "cap_eff_hex": caps.get("cap_eff_hex"),
        }

        if is_root:
            return DoctorCheck(
                name="privileges",
                ok=True,
                severity="ok",
                detail="Running with root privileges (euid=0) for auditd management and audit.log access.",
                data=data,
            )
        if has_audit_caps:
            return DoctorCheck(
                name="privileges",
                ok=True,
                severity="ok",
                detail=f"Running as non-root (euid={euid}) with CAP_AUDIT_CONTROL and CAP_AUDIT_READ.",
                data=data,
            )

        return DoctorCheck(
            name="privileges",
            ok=False,
            severity="fail",
            detail=(
                f"Insufficient Linux privileges (euid={euid}): root or "
                "CAP_AUDIT_CONTROL + CAP_AUDIT_READ is required for auditd rules and /var/log/audit/audit.log."
            ),
            remediation=(
                "Run with root privileges (sudo) or grant CAP_AUDIT_CONTROL and CAP_AUDIT_READ "
                "capabilities to the MelliWIRE agent process."
            ),
            data=data,
        )

    # ------------------------------------------------------------------
    # Check 2: audit_policy (§10.2, §10.8, §11)
    # ------------------------------------------------------------------

    def check_audit_policy(self) -> DoctorCheck:
        if self.os_mode == "windows":
            pm = self._get_policy_manager()
            try:
                policy = pm.get_file_system_policy()
            except Exception as exc:
                return DoctorCheck(
                    name="audit_policy",
                    ok=False,
                    severity="fail",
                    detail=f"Failed to query Windows File System audit policy ({FILE_SYSTEM_AUDIT_GUID}): {exc}",
                    remediation="Ensure auditpol.exe is accessible and run MelliWIRE with elevated privileges.",
                    data={"os": "windows", "guid": FILE_SYSTEM_AUDIT_GUID, "error": str(exc)},
                )

            enabled = bool(policy.get("enabled"))
            success = bool(policy.get("success", enabled))
            failure = bool(policy.get("failure", False))
            setting = str(policy.get("setting", ""))
            gpo_managed = bool(policy.get("gpo_managed", False))
            gpo_drift = bool(policy.get("gpo_drift", policy.get("drifted", False)))
            drift_reasons: list[str] = []

            prev = self._load_previous_policy_state()
            if prev is not None:
                prev_enabled = prev.get("enabled")
                if prev_enabled is None:
                    prev_enabled = prev.get("policy_enabled")
                if prev_enabled is True and not enabled:
                    gpo_drift = True
                    drift_reasons.append("File System auditing regressed from enabled to disabled")
                if prev.get("failure") is True and not failure:
                    gpo_drift = True
                    drift_reasons.append("Failure auditing was turned off since last check")
                if prev.get("gpo_drift") is True:
                    gpo_drift = True
                    drift_reasons.append("Previous heartbeat reported GPO policy drift")
                prev_setting = prev.get("setting")
                if prev_setting and setting and prev_setting != setting:
                    gpo_drift = True
                    drift_reasons.append(f"Policy setting changed from {prev_setting!r} to {setting!r}")

            source = "gpo" if gpo_managed else "local"
            data = {
                "os": "windows",
                "guid": FILE_SYSTEM_AUDIT_GUID,
                "enabled": enabled,
                "success": success,
                "failure": failure,
                "setting": setting,
                "source": source,
                "gpo_managed": gpo_managed,
                "gpo_drift": gpo_drift,
                "drift_reasons": drift_reasons,
            }

            if not enabled:
                extra = []
                if gpo_managed:
                    extra.append("policy is GPO-managed")
                if gpo_drift:
                    extra.append("GPO drift detected")
                suffix = f" ({'; '.join(extra)})" if extra else ""
                return DoctorCheck(
                    name="audit_policy",
                    ok=False,
                    severity="fail",
                    detail=(
                        f"Windows File System audit subcategory {FILE_SYSTEM_AUDIT_GUID} is disabled "
                        f"(setting={setting or 'No Auditing'!r}){suffix}."
                    ),
                    remediation=(
                        f"Enable via 'auditpol /set /subcategory:{FILE_SYSTEM_AUDIT_GUID} "
                        "/success:enable /failure:enable' or enforce in Domain GPO."
                    ),
                    data=data,
                )

            if gpo_managed or gpo_drift:
                notes: list[str] = []
                if gpo_managed:
                    notes.append("effective policy is managed by Domain GPO and cannot be guaranteed locally")
                if gpo_drift:
                    notes.append(
                        "; ".join(drift_reasons) if drift_reasons else "GPO policy drift was detected"
                    )
                return DoctorCheck(
                    name="audit_policy",
                    ok=True,
                    severity="warn",
                    detail=(
                        f"Windows File System audit policy {FILE_SYSTEM_AUDIT_GUID} is enabled "
                        f"(setting={setting or 'Success'!r}), WARNING: {'; '.join(notes)}."
                    ),
                    remediation=(
                        "Confirm Domain GPO keeps File System Success/Failure auditing enabled "
                        "so gpupdate/boot does not silently blind the host."
                    ),
                    data=data,
                )

            mode_desc = "Success+Failure" if failure else "Success only"
            return DoctorCheck(
                name="audit_policy",
                ok=True,
                severity="ok",
                detail=(
                    f"Windows File System audit policy {FILE_SYSTEM_AUDIT_GUID} enabled "
                    f"({mode_desc}, source={source})."
                ),
                data=data,
            )

        # Linux
        try:
            status = self._get_auditd_status(use_cache=False)
        except Exception as exc:
            return DoctorCheck(
                name="audit_policy",
                ok=False,
                severity="fail",
                detail=f"Failed to query Linux auditd status: {exc}",
                remediation="Install and start auditd (systemctl enable --now auditd).",
                data={"os": "linux", "available": False, "error": str(exc)},
            )

        available = bool(status.get("available"))
        enabled_val = int(status.get("enabled", 0) or 0)
        pid = int(status.get("pid", 0) or 0)
        lost = int(status.get("lost", 0) or 0)
        auditctl_path = status.get("auditctl_path")
        detail_msg = str(status.get("detail") or "")

        data = {
            "os": "linux",
            "available": available,
            "auditctl_path": auditctl_path,
            "enabled": enabled_val,
            "pid": pid,
            "lost": lost,
            "backlog": int(status.get("backlog", 0) or 0),
            "backlog_limit": int(status.get("backlog_limit", 0) or 0),
            "fallback_mode": None,
            "limitation": None,
        }

        if available:
            if lost > 0:
                return DoctorCheck(
                    name="audit_policy",
                    ok=True,
                    severity="warn",
                    detail=(
                        f"Linux auditd active (pid={pid}, enabled={enabled_val}) "
                        f"but {lost} lost audit events reported."
                    ),
                    remediation=(
                        "Increase audit backlog limit ('auditctl -b 8192') and check "
                        "whether auditd was restarted or overloaded."
                    ),
                    data=data,
                )
            return DoctorCheck(
                name="audit_policy",
                ok=True,
                severity="ok",
                detail=f"Linux auditd active and enabled (pid={pid}, enabled={enabled_val}, lost=0).",
                data=data,
            )

        # auditd indisponível: se auditctl não existe e fallback inotify é permitido e suportado -> warn
        inotify_ok = False
        if self.allow_inotify_fallback and auditctl_path is None:
            try:
                inotify_ok = bool(self._inotify_probe())
            except Exception:
                inotify_ok = False

        if self.allow_inotify_fallback and auditctl_path is None and inotify_ok:
            data["fallback_mode"] = "inotify"
            data["limitation"] = INOTIFY_LIMITATION
            return DoctorCheck(
                name="audit_policy",
                ok=True,
                severity="warn",
                detail=(
                    f"auditd unavailable ({detail_msg or 'not installed'}); falling back to "
                    "Linux inotify without process/PID information "
                    f"(declared limitation: {INOTIFY_LIMITATION})."
                ),
                remediation=(
                    "Install and enable auditd (apt/dnf install auditd && systemctl enable --now auditd) "
                    "to capture process name, PID, and user identity."
                ),
                data=data,
            )

        reason = detail_msg or "auditd is not enabled or not running"
        remediation = (
            "Start or restart auditd (systemctl enable --now auditd && auditctl -e 1) "
            "and verify rules survive auditd restarts."
            if auditctl_path is not None
            else "Install and enable auditd (systemctl enable --now auditd)."
        )
        return DoctorCheck(
            name="audit_policy",
            ok=False,
            severity="fail",
            detail=f"Linux auditd unavailable: {reason}.",
            remediation=remediation,
            data=data,
        )

    # ------------------------------------------------------------------
    # Check 3: sacl_and_rules (§10.3, §10.8, §11)
    # ------------------------------------------------------------------

    def check_sacl_and_rules(self) -> DoctorCheck:
        active_tokens, source = self._load_active_tokens()

        if self.os_mode == "windows":
            if not active_tokens:
                return DoctorCheck(
                    name="sacl_and_rules",
                    ok=True,
                    severity="ok",
                    detail="No active tokens registered for this host (0 SACLs to verify).",
                    data={"os": "windows", "source": source, "checked": 0, "verified": [], "failed": []},
                )

            sacl_mgr = self._get_sacl_manager()
            verified: list[str] = []
            failed: list[dict[str, Any]] = []

            for tok in active_tokens:
                tid = tok["id"]
                path = tok["path"]
                try:
                    res = sacl_mgr.verify_sacl(path)
                except Exception as exc:
                    failed.append({"token_id": tid, "path": path, "detail": str(exc)})
                    continue
                if res.get("ok"):
                    verified.append(tid)
                else:
                    failed.append(
                        {
                            "token_id": tid,
                            "path": path,
                            "mask": res.get("mask", 0),
                            "missing_bits": res.get("missing_bits"),
                            "detail": res.get("detail", "SACL missing or incomplete"),
                        }
                    )

            data = {
                "os": "windows",
                "source": source,
                "checked": len(active_tokens),
                "verified": verified,
                "failed": failed,
            }
            if failed:
                bad_ids = ", ".join(item["token_id"] for item in failed)
                return DoctorCheck(
                    name="sacl_and_rules",
                    ok=False,
                    severity="fail",
                    detail=(
                        f"{len(failed)}/{len(active_tokens)} active token(s) missing valid "
                        f"Windows SACL (ReadData|WriteData|Delete): {bad_ids}."
                    ),
                    remediation="Run 'melliwire verify --fix-sacl' with elevated SeSecurityPrivilege.",
                    data=data,
                )

            return DoctorCheck(
                name="sacl_and_rules",
                ok=True,
                severity="ok",
                detail=(
                    f"All {len(verified)} active token(s) have valid Windows SACLs "
                    "(Everyone: ReadData|WriteData|Delete)."
                ),
                data=data,
            )

        # Linux
        try:
            auditd_status = self._get_auditd_status(use_cache=True)
        except Exception as exc:
            auditd_status = {"available": False, "detail": str(exc)}

        auditd_available = bool(auditd_status.get("available"))
        if not auditd_available:
            data = {
                "os": "linux",
                "source": source,
                "auditd_available": False,
                "checked": len(active_tokens),
                "verified": [],
                "failed": [],
                "limitation": INOTIFY_LIMITATION,
            }
            if self.allow_inotify_fallback:
                return DoctorCheck(
                    name="sacl_and_rules",
                    ok=True,
                    severity="warn",
                    detail=(
                        f"auditd unavailable; cannot verify kernel auditd watch rules for "
                        f"{len(active_tokens)} active token(s) (inotify fallback has no process info)."
                    ),
                    remediation=(
                        "Install and start auditd, then apply persistent watch rules for every active token."
                    ),
                    data=data,
                )
            return DoctorCheck(
                name="sacl_and_rules",
                ok=False,
                severity="fail",
                detail=(
                    f"auditd unavailable and inotify fallback is disabled; "
                    f"cannot verify watch rules for {len(active_tokens)} active token(s)."
                ),
                remediation="Start auditd (systemctl enable --now auditd) and re-apply token watches.",
                data=data,
            )

        if not active_tokens:
            return DoctorCheck(
                name="sacl_and_rules",
                ok=True,
                severity="ok",
                detail="No active tokens registered for this host (0 auditd watch rules to verify).",
                data={
                    "os": "linux",
                    "source": source,
                    "auditd_available": True,
                    "checked": 0,
                    "verified": [],
                    "failed": [],
                },
            )

        la = self._get_linux_audit()
        verified = []
        failed = []
        for tok in active_tokens:
            tid = tok["id"]
            path = tok["path"]
            try:
                res = la.verify_token_watch(path, tid)
            except Exception as exc:
                failed.append({"token_id": tid, "path": path, "detail": str(exc)})
                continue
            if res.get("ok") or res.get("present"):
                verified.append(tid)
            else:
                failed.append(
                    {
                        "token_id": tid,
                        "path": path,
                        "key": res.get("key"),
                        "detail": res.get("detail", "auditctl watch rule not found"),
                    }
                )

        data = {
            "os": "linux",
            "source": source,
            "auditd_available": True,
            "checked": len(active_tokens),
            "verified": verified,
            "failed": failed,
        }
        if failed:
            bad_ids = ", ".join(item["token_id"] for item in failed)
            return DoctorCheck(
                name="sacl_and_rules",
                ok=False,
                severity="fail",
                detail=(
                    f"{len(failed)}/{len(active_tokens)} active token(s) missing auditd watch rules "
                    f"(may have been cleared by auditd restart): {bad_ids}."
                ),
                remediation=(
                    "Re-apply auditctl watch rules via HostAgent and persist them under "
                    "/etc/audit/rules.d/ so they survive auditd restarts."
                ),
                data=data,
            )

        return DoctorCheck(
            name="sacl_and_rules",
            ok=True,
            severity="ok",
            detail=f"All {len(verified)} active token(s) have active auditd watch rules.",
            data=data,
        )

    # ------------------------------------------------------------------
    # Check 4: security_log (§10.8, §11)
    # ------------------------------------------------------------------

    def check_security_log(self) -> DoctorCheck:
        if self._security_log_probe is not None:
            try:
                probe = dict(self._security_log_probe() or {})
            except Exception as exc:
                probe = {"readable": False, "path": str(self.audit_log_path), "error": str(exc)}
        elif self.os_mode == "windows":
            probe = default_windows_security_log_probe(runner=self._runner)
        else:
            probe = default_linux_audit_log_probe(self.audit_log_path)

        log_path = str(
            probe.get("path")
            or (r"C:\Windows\System32\Winevt\Logs\Security.evtx" if self.os_mode == "windows" else str(self.audit_log_path))
        )
        readable = bool(probe.get("readable"))
        size_bytes = probe.get("size_bytes")
        max_size_bytes = probe.get("max_size_bytes")
        record_count = probe.get("record_count")
        probe_error = probe.get("error")

        # Determina caminho existente para medição de espaço livre em disco
        disk_target: str | Path = log_path
        if not self._custom_disk_usage_fn:
            p_obj = Path(log_path)
            if not p_obj.exists():
                if p_obj.parent.exists():
                    disk_target = p_obj.parent
                else:
                    disk_target = Path.cwd()

        disk_error: str | None = None
        try:
            usage = _extract_disk_usage(self._disk_usage(disk_target))
        except Exception as exc:
            usage = {"total_bytes": None, "used_bytes": None, "free_bytes": None}
            disk_error = str(exc)

        free_bytes = usage["free_bytes"]
        data: dict[str, Any] = {
            "os": self.os_mode,
            "path": log_path,
            "readable": readable,
            "size_bytes": size_bytes,
            "max_size_bytes": max_size_bytes,
            "record_count": record_count,
            "disk_total_bytes": usage["total_bytes"],
            "disk_used_bytes": usage["used_bytes"],
            "disk_free_bytes": free_bytes,
        }
        if probe_error:
            data["error"] = probe_error
        if disk_error:
            data["disk_error"] = disk_error

        log_label = "Windows Security event log" if self.os_mode == "windows" else f"Linux audit log ({log_path})"

        if not readable:
            return DoctorCheck(
                name="security_log",
                ok=False,
                severity="fail",
                detail=f"{log_label} is not readable: {probe_error or 'access denied or unavailable'}.",
                remediation=(
                    "Ensure Windows Event Log service is running and process has SeSecurityPrivilege."
                    if self.os_mode == "windows"
                    else f"Ensure auditd is writing {log_path} and the agent has read permissions (root/CAP_AUDIT_READ)."
                ),
                data=data,
            )

        if free_bytes is not None and free_bytes < self.min_free_disk_bytes:
            return DoctorCheck(
                name="security_log",
                ok=False,
                severity="fail",
                detail=(
                    f"{log_label} is readable ({_format_bytes(size_bytes)}), but free disk space "
                    f"is critically low ({_format_bytes(free_bytes)} < {_format_bytes(self.min_free_disk_bytes)})."
                ),
                remediation="Free disk space on the audit log volume immediately to avoid event loss/truncation.",
                data=data,
            )

        warnings: list[str] = []
        if free_bytes is not None and free_bytes < self.warn_free_disk_bytes:
            warnings.append(
                f"low free disk space ({_format_bytes(free_bytes)} < {_format_bytes(self.warn_free_disk_bytes)})"
            )
        if (
            max_size_bytes
            and size_bytes is not None
            and max_size_bytes > 0
            and (size_bytes / max_size_bytes) >= LOG_CAPACITY_WARN_RATIO
        ):
            pct = (size_bytes / max_size_bytes) * 100.0
            warnings.append(f"log near max capacity ({pct:.0f}% of {_format_bytes(max_size_bytes)})")

        if warnings:
            return DoctorCheck(
                name="security_log",
                ok=True,
                severity="warn",
                detail=(
                    f"{log_label} is readable (size={_format_bytes(size_bytes)}, "
                    f"free={_format_bytes(free_bytes)}), WARNING: {'; '.join(warnings)}."
                ),
                remediation="Expand log retention capacity or free disk space to prevent rapid log rotation/gaps.",
                data=data,
            )

        return DoctorCheck(
            name="security_log",
            ok=True,
            severity="ok",
            detail=(
                f"{log_label} readable (size={_format_bytes(size_bytes)}, "
                f"free disk={_format_bytes(free_bytes)})."
            ),
            data=data,
        )

    # ------------------------------------------------------------------
    # Check 5: collector_reachability (§10.8, §12.2)
    # ------------------------------------------------------------------

    def check_collector_reachability(self) -> DoctorCheck:
        if not self.collector_url:
            return DoctorCheck(
                name="collector_reachability",
                ok=False,
                severity="fail",
                detail="Collector URL is not configured.",
                remediation="Configure collector_url or run 'melliwire agent enroll --collector URL --code CODE'.",
                data={"collector_url": None, "policy_valid": False, "reachable": False},
            )

        try:
            scheme, host, port, base_path = validate_collector_url(self.collector_url)
        except ValueError as exc:
            return DoctorCheck(
                name="collector_reachability",
                ok=False,
                severity="fail",
                detail=f"Collector URL violates transport security policy: {exc}",
                remediation=(
                    "Use https:// with a trusted CA and pinned certificate for any non-loopback collector "
                    "(http:// is permitted only on 127.0.0.1, ::1, or localhost)."
                ),
                data={"collector_url": self.collector_url, "policy_valid": False, "reachable": False},
            )

        try:
            probe = self._run_collector_probe(use_cache=False)
        except Exception as exc:
            probe = {"reachable": False, "error": str(exc)}

        reachable = bool(probe.get("reachable"))
        status_code = probe.get("status_code")
        tls_valid = probe.get("tls_valid")
        cert_pin_match = probe.get("cert_pin_match")
        latency_ms = probe.get("latency_ms")
        error = probe.get("error")

        data = {
            "collector_url": self.collector_url,
            "scheme": scheme,
            "host": host,
            "port": port,
            "base_path": base_path,
            "policy_valid": True,
            "reachable": reachable,
            "status_code": status_code,
            "tls_valid": tls_valid,
            "tls_version": probe.get("tls_version"),
            "cert_pin_configured": bool(self.cert_pin_sha256),
            "cert_pin_match": cert_pin_match,
            "cert_pin_sha256": probe.get("cert_pin_sha256"),
            "cert_not_after": probe.get("cert_not_after"),
            "latency_ms": latency_ms,
            "error": error,
        }

        if scheme == "https":
            if cert_pin_match is False:
                return DoctorCheck(
                    name="collector_reachability",
                    ok=False,
                    severity="fail",
                    detail=f"Collector TLS certificate pin mismatch at {self.collector_url}: {error or 'pin mismatch'}.",
                    remediation="Verify collector certificate fingerprint and update cert_pin_sha256 if rotated.",
                    data=data,
                )
            if tls_valid is False:
                return DoctorCheck(
                    name="collector_reachability",
                    ok=False,
                    severity="fail",
                    detail=f"Collector TLS validation failed at {self.collector_url}: {error or 'invalid certificate'}.",
                    remediation="Provide the collector CA certificate (ca_cert_path) and verify hostname/expiration.",
                    data=data,
                )

        if not reachable:
            return DoctorCheck(
                name="collector_reachability",
                ok=False,
                severity="fail",
                detail=f"Collector unreachable at {self.collector_url}: {error or 'connection failed'}.",
                remediation="Verify 'melliwire serve' is running and firewall/network routes allow access.",
                data=data,
            )

        if status_code is not None and int(status_code) >= 500:
            return DoctorCheck(
                name="collector_reachability",
                ok=False,
                severity="fail",
                detail=f"Collector at {self.collector_url} returned server error HTTP {status_code}.",
                remediation="Inspect control-plane server logs and SQLite health alarms.",
                data=data,
            )

        lat_text = f", {latency_ms:.1f}ms" if isinstance(latency_ms, (int, float)) else ""
        if scheme == "https":
            tls_note = probe.get("tls_version") or "TLS"
            pin_note = ", pin verified" if cert_pin_match is True else ""
            return DoctorCheck(
                name="collector_reachability",
                ok=True,
                severity="ok",
                detail=(
                    f"Collector reachable via HTTPS at {self.collector_url} "
                    f"({tls_note} valid{pin_note}, HTTP {status_code}{lat_text})."
                ),
                data=data,
            )

        return DoctorCheck(
            name="collector_reachability",
            ok=True,
            severity="ok",
            detail=(
                f"Collector reachable on loopback at {self.collector_url} "
                f"(HTTP {status_code}{lat_text})."
            ),
            data=data,
        )

    # ------------------------------------------------------------------
    # Check 6: clock_sync (§10.7, §10.8, §12.2)
    # ------------------------------------------------------------------

    def check_clock_sync(self) -> DoctorCheck:
        local_utc = self._now()
        raw_server_time: Any = None
        source = "none"

        if self._server_time_probe is not None:
            source = "server_time_probe"
            try:
                raw_server_time = self._server_time_probe()
            except Exception as exc:
                return DoctorCheck(
                    name="clock_sync",
                    ok=False,
                    severity="fail",
                    detail=f"Failed to retrieve collector server timestamp: {exc}",
                    remediation="Ensure collector is reachable and returning valid UTC time.",
                    data={"local_utc": utc_now_iso(local_utc), "source": source, "error": str(exc)},
                )
        elif self.collector_url:
            source = "collector_probe"
            try:
                validate_collector_url(self.collector_url)
                probe = self._run_collector_probe(use_cache=True)
                raw_server_time = probe.get("server_time")
            except Exception as exc:
                return DoctorCheck(
                    name="clock_sync",
                    ok=False,
                    severity="fail",
                    detail=f"Cannot verify clock sync because collector probe failed: {exc}",
                    remediation="Fix collector connectivity first and ensure NTP/chrony/w32time is active.",
                    data={"local_utc": utc_now_iso(local_utc), "source": source, "error": str(exc)},
                )

        server_utc = parse_timestamp_utc(raw_server_time)
        if server_utc is None:
            return DoctorCheck(
                name="clock_sync",
                ok=False,
                severity="fail",
                detail="Unable to obtain collector server UTC timestamp (Date header or response timestamp missing).",
                remediation="Ensure collector is reachable and NTP synchronization is enabled on host and server.",
                data={
                    "local_utc": utc_now_iso(local_utc),
                    "server_utc": None,
                    "raw_server_time": raw_server_time,
                    "source": source,
                },
            )

        skew_seconds = round((local_utc - server_utc).total_seconds(), 3)
        abs_skew = abs(skew_seconds)
        data = {
            "local_utc": utc_now_iso(local_utc),
            "server_utc": utc_now_iso(server_utc),
            "skew_seconds": skew_seconds,
            "abs_skew_seconds": abs_skew,
            "max_skew_seconds": self.max_clock_skew_seconds,
            "warn_skew_seconds": self.warn_clock_skew_seconds,
            "source": source,
        }

        if abs_skew > self.max_clock_skew_seconds:
            return DoctorCheck(
                name="clock_sync",
                ok=False,
                severity="fail",
                detail=(
                    f"Clock skew {skew_seconds:+.1f}s exceeds allowed ±{self.max_clock_skew_seconds:.0f}s "
                    "window (collector HMAC authentication will reject signed requests)."
                ),
                remediation=(
                    "Synchronize host clock with NTP ('w32tm /resync' on Windows; "
                    "'chronyc makestep' or 'timedatectl set-ntp true' on Linux)."
                ),
                data=data,
            )

        if abs_skew > self.warn_clock_skew_seconds:
            return DoctorCheck(
                name="clock_sync",
                ok=True,
                severity="warn",
                detail=(
                    f"Clock skew {skew_seconds:+.1f}s is within ±{self.max_clock_skew_seconds:.0f}s limit "
                    f"but exceeds {self.warn_clock_skew_seconds:.0f}s warning threshold."
                ),
                remediation="Check NTP daemon status to keep drift well under ±5 minutes.",
                data=data,
            )

        return DoctorCheck(
            name="clock_sync",
            ok=True,
            severity="ok",
            detail=(
                f"Clock synchronized with collector (skew={skew_seconds:+.1f}s, "
                f"limit=±{self.max_clock_skew_seconds:.0f}s)."
            ),
            data=data,
        )

    # ------------------------------------------------------------------
    # Check 7: agent_heartbeat (§10.7, §10.8)
    # ------------------------------------------------------------------

    def _evaluate_host_heartbeat(self, entry: dict[str, Any], now_dt: datetime) -> dict[str, Any]:
        hid = entry.get("host_id") or entry.get("id") or self.host_id or "unknown"
        state = str(entry.get("state") or "enrolled").lower()

        age_seconds: float | None = None
        last_seen_dt: datetime | None = None
        if entry.get("age_seconds") is not None:
            age_seconds = float(entry["age_seconds"])
            last_seen_dt = parse_timestamp_utc(entry.get("last_seen_at") or entry.get("last_heartbeat_at"))
        else:
            candidates = [
                parse_timestamp_utc(entry.get("last_seen_at")),
                parse_timestamp_utc(entry.get("last_heartbeat_at")),
                parse_timestamp_utc(entry.get("sent_at")),
            ]
            valid_dts = [dt for dt in candidates if dt is not None]
            if valid_dts:
                last_seen_dt = max(valid_dts)
                age_seconds = max(0.0, (now_dt - last_seen_dt).total_seconds())

        status = "ok"
        reason = "healthy"
        if state == "blind":
            status = "fail"
            reason = "host state is 'blind'"
        elif state == "removed":
            status = "fail"
            reason = "host state is 'removed'"
        elif age_seconds is None:
            status = "fail"
            reason = "no heartbeat recorded yet"
        elif age_seconds >= self.heartbeat_max_age_seconds:
            status = "fail"
            reason = f"last heartbeat {age_seconds:.1f}s ago (>= {self.heartbeat_max_age_seconds:.0f}s threshold)"
        elif age_seconds >= self.heartbeat_warn_age_seconds:
            status = "warn"
            reason = f"last heartbeat {age_seconds:.1f}s ago (approaching {self.heartbeat_max_age_seconds:.0f}s blind limit)"
        else:
            reason = f"last heartbeat {age_seconds:.1f}s ago"

        return {
            "host_id": hid,
            "state": state,
            "last_seen_at": utc_now_iso(last_seen_dt) if last_seen_dt else entry.get("last_seen_at"),
            "age_seconds": round(age_seconds, 2) if age_seconds is not None else None,
            "status": status,
            "reason": reason,
        }

    def check_agent_heartbeat(self) -> DoctorCheck:
        now_dt = self._now()
        entries: list[dict[str, Any]] = []
        source = "none"

        if self._heartbeat_probe is not None:
            source = "heartbeat_probe"
            try:
                probed = self._heartbeat_probe()
            except Exception as exc:
                return DoctorCheck(
                    name="agent_heartbeat",
                    ok=False,
                    severity="fail",
                    detail=f"Failed to query agent heartbeat status: {exc}",
                    remediation="Verify control-plane database or agent daemon health.",
                    data={"source": source, "error": str(exc)},
                )
            if probed is None:
                return DoctorCheck(
                    name="agent_heartbeat",
                    ok=False,
                    severity="fail",
                    detail=f"No heartbeat status found for host {self.host_id or '(unspecified)'}.",
                    remediation="Ensure 'melliwire agent run' is active and enrolled with the collector.",
                    data={"source": source, "host_id": self.host_id, "hosts": []},
                )
            entries = list(probed) if isinstance(probed, list) else [dict(probed)]
        elif self._has_db_source():
            source = "database"
            try:
                if self.host_id:
                    host_row = self._db_query_one(
                        "SELECT id, hostname, last_seen_at, state, agent_version FROM hosts WHERE id = ?",
                        (self.host_id,),
                    )
                    if not host_row:
                        return DoctorCheck(
                            name="agent_heartbeat",
                            ok=False,
                            severity="fail",
                            detail=f"Host '{self.host_id}' is not registered in the control-plane database.",
                            remediation="Enroll the host via 'melliwire agent enroll --collector URL --code CODE'.",
                            data={"source": source, "host_id": self.host_id, "hosts": []},
                        )
                    hb_row = self._db_query_one(
                        "SELECT sent_at FROM agent_heartbeats WHERE host_id = ? ORDER BY sent_at DESC LIMIT 1",
                        (self.host_id,),
                    )
                    if hb_row and hb_row.get("sent_at"):
                        host_row["sent_at"] = hb_row["sent_at"]
                    entries = [host_row]
                else:
                    host_rows = self._db_query_all(
                        "SELECT id, hostname, last_seen_at, state, agent_version FROM hosts WHERE state != 'removed' ORDER BY id"
                    )
                    if not host_rows:
                        return DoctorCheck(
                            name="agent_heartbeat",
                            ok=True,
                            severity="warn",
                            detail="No enrolled hosts registered in database yet.",
                            remediation="Enroll a host via 'melliwire agent enroll' and start 'melliwire agent run'.",
                            data={"source": source, "hosts": []},
                        )
                    for h in host_rows:
                        hb_row = self._db_query_one(
                            "SELECT sent_at FROM agent_heartbeats WHERE host_id = ? ORDER BY sent_at DESC LIMIT 1",
                            (h["id"],),
                        )
                        if hb_row and hb_row.get("sent_at"):
                            h["sent_at"] = hb_row["sent_at"]
                        entries.append(h)
            except sqlite3.Error as exc:
                return DoctorCheck(
                    name="agent_heartbeat",
                    ok=False,
                    severity="fail",
                    detail=f"Database error while checking agent heartbeats: {exc}",
                    remediation="Verify SQLite database integrity and permissions.",
                    data={"source": source, "error": str(exc)},
                )
        else:
            return DoctorCheck(
                name="agent_heartbeat",
                ok=True,
                severity="warn",
                detail="No control-plane database or heartbeat probe provided; heartbeat freshness not verified.",
                remediation="Run doctor on the control plane or pass db_path / heartbeat_probe.",
                data={"source": "none", "host_id": self.host_id, "hosts": []},
            )

        evaluated = [self._evaluate_host_heartbeat(e, now_dt) for e in entries]
        failed = [e for e in evaluated if e["status"] == "fail"]
        warned = [e for e in evaluated if e["status"] == "warn"]

        data = {
            "source": source,
            "threshold_seconds": self.heartbeat_max_age_seconds,
            "warn_seconds": self.heartbeat_warn_age_seconds,
            "checked": len(evaluated),
            "hosts": evaluated,
        }

        if failed:
            desc = "; ".join(f"{h['host_id']}: {h['reason']}" for h in failed)
            return DoctorCheck(
                name="agent_heartbeat",
                ok=False,
                severity="fail",
                detail=f"Agent heartbeat check failed for {len(failed)}/{len(evaluated)} host(s): {desc}.",
                remediation="Start or restart 'melliwire agent run' and verify network/clock sync with the collector.",
                data=data,
            )

        if warned:
            desc = "; ".join(f"{h['host_id']}: {h['reason']}" for h in warned)
            return DoctorCheck(
                name="agent_heartbeat",
                ok=True,
                severity="warn",
                detail=f"Agent heartbeat delayed for {len(warned)}/{len(evaluated)} host(s): {desc}.",
                remediation="Inspect host agent scheduler/network latency to keep heartbeats every 30s.",
                data=data,
            )

        desc = ", ".join(f"{h['host_id']} ({h['age_seconds']:.1f}s)" for h in evaluated)
        return DoctorCheck(
            name="agent_heartbeat",
            ok=True,
            severity="ok",
            detail=(
                f"Recent agent heartbeat verified for {len(evaluated)} host(s) "
                f"(< {self.heartbeat_max_age_seconds:.0f}s): {desc}."
            ),
            data=data,
        )

    # ------------------------------------------------------------------
    # Check 8: token_hashes (§9.2, §10.8)
    # ------------------------------------------------------------------

    def check_token_hashes(self) -> DoctorCheck:
        active_tokens, source = self._load_active_tokens()
        if not active_tokens:
            return DoctorCheck(
                name="token_hashes",
                ok=True,
                severity="ok",
                detail="No active tokens registered for this host (0 file hashes to verify).",
                data={
                    "source": source,
                    "checked": 0,
                    "matched": [],
                    "missing": [],
                    "tampered": [],
                    "errors": [],
                    "unverified_hash": [],
                },
            )

        matched: list[str] = []
        missing: list[dict[str, Any]] = []
        tampered: list[dict[str, Any]] = []
        errors: list[dict[str, Any]] = []
        unverified_hash: list[dict[str, Any]] = []

        for tok in active_tokens:
            tid = tok["id"]
            path_str = tok["path"]
            expected = tok.get("sha256")
            p = Path(path_str)

            if not expected:
                if not self._custom_file_hasher:
                    if not p.exists():
                        missing.append({"token_id": tid, "path": path_str, "expected_sha256": expected})
                    else:
                        unverified_hash.append({"token_id": tid, "path": path_str})
                    continue
                try:
                    self._file_hasher(p)
                except FileNotFoundError:
                    missing.append({"token_id": tid, "path": path_str, "expected_sha256": expected})
                except OSError as exc:
                    errors.append({"token_id": tid, "path": path_str, "error": str(exc)})
                else:
                    unverified_hash.append({"token_id": tid, "path": path_str})
                continue

            try:
                actual = self._file_hasher(p)
            except FileNotFoundError:
                missing.append({"token_id": tid, "path": path_str, "expected_sha256": expected})
                continue
            except OSError as exc:
                errors.append({"token_id": tid, "path": path_str, "error": str(exc)})
                continue

            if hmac.compare_digest(str(actual).lower(), str(expected).lower()):
                matched.append(tid)
            else:
                tampered.append(
                    {
                        "token_id": tid,
                        "path": path_str,
                        "expected_sha256": str(expected).lower(),
                        "actual_sha256": str(actual).lower(),
                    }
                )

        data = {
            "source": source,
            "checked": len(active_tokens),
            "matched": matched,
            "missing": missing,
            "tampered": tampered,
            "errors": errors,
            "unverified_hash": unverified_hash,
        }

        if missing or tampered or errors:
            parts: list[str] = []
            if tampered:
                ids = ", ".join(item["token_id"] for item in tampered)
                parts.append(f"{len(tampered)} tampered ({ids})")
            if missing:
                ids = ", ".join(item["token_id"] for item in missing)
                parts.append(f"{len(missing)} missing ({ids})")
            if errors:
                ids = ", ".join(item["token_id"] for item in errors)
                parts.append(f"{len(errors)} unreadable ({ids})")
            return DoctorCheck(
                name="token_hashes",
                ok=False,
                severity="fail",
                detail=(
                    f"Token integrity mismatch across {len(active_tokens)} active token(s): "
                    f"{'; '.join(parts)}."
                ),
                remediation=(
                    "Treat missing or tampered tokens as potential security incidents; "
                    "inspect alarms/audit logs before running 'melliwire verify' or removing tokens."
                ),
                data=data,
            )

        if unverified_hash:
            return DoctorCheck(
                name="token_hashes",
                ok=True,
                severity="warn",
                detail=(
                    f"{len(unverified_hash)} active token file(s) exist on disk, but expected SHA-256 "
                    "hashes were unavailable (manifest-only mode without control-plane DB)."
                ),
                remediation="Run doctor with control-plane DB access (--db) to compare full SHA-256 hashes.",
                data=data,
            )

        return DoctorCheck(
            name="token_hashes",
            ok=True,
            severity="ok",
            detail=f"All {len(matched)} active token file(s) matched stored SHA-256 hashes.",
            data=data,
        )

    # ------------------------------------------------------------------
    # Orquestração completa (§10.8, §15)
    # ------------------------------------------------------------------

    def run(self) -> dict[str, Any]:
        """Executa todas as 8 verificações obrigatórias e retorna relatório estruturado."""
        self._cached_collector_result = None
        self._cached_auditd_status = None

        checks: list[DoctorCheck] = [
            self.check_privileges(),
            self.check_audit_policy(),
            self.check_sacl_and_rules(),
            self.check_security_log(),
            self.check_collector_reachability(),
            self.check_clock_sync(),
            self.check_agent_heartbeat(),
            self.check_token_hashes(),
        ]

        passed = sum(1 for c in checks if c.severity == "ok")
        warned = sum(1 for c in checks if c.severity == "warn")
        failed = sum(1 for c in checks if c.severity == "fail" or not c.ok)
        overall_ok = failed == 0

        return {
            "ok": overall_ok,
            "exit_code": EXIT_OK if overall_ok else EXIT_CHECK_FAILED,
            "os": self.os_mode,
            "checked_at": utc_now_iso(self._now()),
            "summary": {
                "passed": passed,
                "warned": warned,
                "failed": failed,
            },
            "checks": [c.to_dict() for c in checks],
        }


def run_doctor(**kwargs: Any) -> dict[str, Any]:
    """Função de conveniência para executar o diagnóstico completo do MelliWIRE (§10.8)."""
    doc = Doctor(**kwargs)
    return doc.run()


def format_doctor_report(report: dict[str, Any]) -> str:
    """Formata o relatório estruturado do `doctor` para leitura humana em terminal (§15)."""
    status_label = "PASS" if report.get("ok") else "FAIL"
    os_name = report.get("os", "unknown")
    checked_at = report.get("checked_at", "-")
    exit_code = report.get("exit_code", EXIT_OK if report.get("ok") else EXIT_CHECK_FAILED)
    summary = report.get("summary") or {}
    passed = summary.get("passed", 0)
    warned = summary.get("warned", 0)
    failed = summary.get("failed", 0)

    lines = [
        f"[MelliWIRE Doctor | OS: {os_name} | Status: {status_label} (exit={exit_code}) | At: {checked_at}]",
        f"Summary: {passed} passed, {warned} warned, {failed} failed",
        "-" * 72,
    ]

    badges = {"ok": "[OK]  ", "warn": "[WARN]", "fail": "[FAIL]"}
    for item in report.get("checks") or []:
        sev = str(item.get("severity") or ("ok" if item.get("ok") else "fail")).lower()
        badge = badges.get(sev, "[FAIL]")
        name = item.get("name", "unknown")
        detail = item.get("detail", "")
        lines.append(f"  {badge} {name}: {detail}")
        remediation = item.get("remediation")
        if remediation and sev in ("warn", "fail"):
            lines.append(f"         Remediation: {remediation}")

    return "\n".join(lines)

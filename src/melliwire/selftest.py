"""Teste E2E controlado (`selftest`) do MelliWIRE (§10.9, §15, §19.3, §20).

Planta isca temporária em diretório temporário (`O_CREAT | O_EXCL`), aplica
auditoria nativa (SACL no Windows; `auditd` ou fallback `inotify` no Linux),
provoca leitura controlada por processo conhecido, coleta e envia o evento
assinado via `HostAgent` com HMAC-SHA256 ao `Collector`, valida a chegada do
alarme e marca `origin = 'selftest'`, removendo todos os artefatos em `finally`.

Python 3.12+ standard library only (zero third-party runtime dependencies).
"""

from __future__ import annotations

import getpass
import hashlib
import json
import ntpath
import os
import secrets
import shutil
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from melliwire.agent.host_agent import (
    CollectorClient,
    HostAgent,
    validate_collector_url,
)
from melliwire.agent.linux_audit import (
    INOTIFY_LIMITATION,
    InotifyFallbackWatcher,
    LinuxAuditManager,
)
from melliwire.agent.parsers import parse_windows_events_xml
from melliwire.agent.path_norm import normalize_path
from melliwire.agent.windows_sacl import WindowsSaclManager
from melliwire.db import get_connection, utc_now_iso
from melliwire.secrets_store import SecretFileStore, runtime_os_name
from melliwire.server import create_server

EXIT_OK = 0
EXIT_CHECK_FAILED = 2

DEFAULT_TIMEOUT_SECONDS = 10.0
DEFAULT_POLL_INTERVAL_SECONDS = 0.05

_CROCKFORD_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def generate_selftest_token_id() -> str:
    """Gera identificador de 128 bits em base32 Crockford (26 caracteres, §6.2)."""
    number = int.from_bytes(secrets.token_bytes(16), "big")
    chars: list[str] = []
    for _ in range(26):
        chars.append(_CROCKFORD_ALPHABET[number & 31])
        number >>= 5
    return "".join(reversed(chars))


def _create_exclusive_file(path: Path, data: bytes) -> None:
    """Cria arquivo exclusivamente com O_CREAT|O_EXCL|O_WRONLY e modo 0o600 (§9.1)."""
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    fd = os.open(path, flags, 0o600)
    try:
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("Escrita curta inesperada ao criar isca temporária.")
            written += n
        os.fsync(fd)
    finally:
        os.close(fd)
    if os.name != "nt":
        os.chmod(path, 0o600)


def _safe_current_user() -> str:
    try:
        return getpass.getuser()
    except Exception:
        return os.environ.get("USER") or os.environ.get("USERNAME") or "unknown"


def _is_valid_iso_timestamp(value: Any) -> bool:
    if not value or not isinstance(value, str):
        return False
    text = value.strip()
    if not text:
        return False
    try:
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        datetime.fromisoformat(text)
        return True
    except ValueError:
        return False


def _query_latest_windows_record_id() -> int | None:
    """Obtém o último EventRecordID atual do log Security no Windows (best-effort)."""
    if os.name != "nt":
        return None
    try:
        proc = subprocess.run(
            ["wevtutil", "qe", "Security", "/c:1", "/rd:true", "/f:xml"],
            capture_output=True,
            check=False,
            timeout=5.0,
        )
        if proc.returncode != 0 or not proc.stdout:
            return None
        events = parse_windows_events_xml(proc.stdout)
        rec_ids = [int(ev["event_record"]) for ev in events if ev.get("event_record") is not None]
        return max(rec_ids) if rec_ids else None
    except Exception:
        return None


def _parse_raw_json(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if not raw or not isinstance(raw, str):
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except ValueError:
        return {}


def _row_to_dict(cursor: sqlite3.Cursor, row: Any) -> dict[str, Any]:
    if isinstance(row, sqlite3.Row):
        return dict(row)
    if isinstance(row, dict):
        return dict(row)
    cols = [desc[0] for desc in (cursor.description or ())]
    return dict(zip(cols, row))


@dataclass
class SelftestStep:
    """Resultado individual de uma etapa do pipeline E2E de selftest."""

    name: str
    ok: bool
    detail: str
    duration_ms: float = 0.0
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "name": self.name,
            "ok": self.ok,
            "detail": self.detail,
            "duration_ms": round(self.duration_ms, 2),
        }
        if self.data:
            payload["data"] = self.data
        return payload


@dataclass
class SelftestResult:
    """Resultado consolidado do selftest E2E (§10.9, §15, §20)."""

    ok: bool
    exit_code: int
    os: str
    token_id: str | None
    alarm_id: str | None
    latency_ms: float
    steps: list[SelftestStep]
    cleaned_up: bool
    mode: str = "standalone"
    audit_backend: str = "unknown"
    temp_dir: str | None = None
    bait_path: str | None = None
    bait_sha256: str | None = None
    alarm: dict[str, Any] | None = None
    error: str | None = None
    dry_run: bool = False

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ok": self.ok,
            "exit_code": self.exit_code,
            "os": self.os,
            "mode": self.mode,
            "audit_backend": self.audit_backend,
            "token_id": self.token_id,
            "alarm_id": self.alarm_id,
            "latency_ms": round(self.latency_ms, 2),
            "steps": [
                s.to_dict() if isinstance(s, SelftestStep) else dict(s)
                for s in self.steps
            ],
            "cleaned_up": self.cleaned_up,
            "temp_dir": self.temp_dir,
            "bait_path": self.bait_path,
            "bait_sha256": self.bait_sha256,
            "alarm": self.alarm,
            "error": self.error,
        }
        if self.dry_run:
            payload["dry_run"] = True
        return payload


class SelftestRunner:
    """Orquestrador do teste E2E controlado do MelliWIRE (§10.9).

    Suporta:
    - Modo standalone (`collector_url=None` e `client=None`): sobe automaticamente um
      servidor loopback efêmero (`127.0.0.1:0`) com SQLite WAL, enrola agente temporário,
      executa todo o fluxo real (isca -> auditoria OS -> leitura -> HostAgent HMAC ->
      Collector -> SQLite WAL) e desmonta tudo no `finally`.
    - Modo conectado (`collector_url=...`): testa contra um control plane já em execução
      usando credenciais existentes (`host_id`/`host_key` ou `state_dir`) ou `enroll_code`.
    - Hooks injetáveis para testes determinísticos de Windows SACL+XML, Linux auditd,
      falhas e garantia de limpeza.
    """

    def __init__(
        self,
        *,
        collector_url: str | None = None,
        db_path: str | Path | None = None,
        conn: sqlite3.Connection | None = None,
        host_id: str | None = None,
        host_key: str | None = None,
        enroll_code: str | None = None,
        state_dir: str | Path | None = None,
        ca_cert_path: str | Path | None = None,
        cert_pin_sha256: str | None = None,
        os_mode: str = "auto",
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        poll_interval: float = DEFAULT_POLL_INTERVAL_SECONDS,
        use_subprocess_reader: bool = False,
        bait_filename: str | None = None,
        use_inotify_fallback: bool = True,
        dry_run: bool = False,
        # Hooks injetáveis para testes e integração
        reader: Callable[[Path], Any] | None = None,
        sacl_manager: WindowsSaclManager | None = None,
        linux_audit: LinuxAuditManager | None = None,
        inotify_watcher: InotifyFallbackWatcher | None = None,
        windows_xml_reader: Callable[[int], bytes] | None = None,
        audit_log_path: str | Path | None = None,
        device_map: dict[str, str] | None = None,
        long_path_resolver: Callable[[str], str] | None = None,
        client: CollectorClient | None = None,
        alarm_verifier: Callable[[dict[str, Any]], dict[str, Any] | None] | None = None,
        server_factory: Callable[..., Any] | None = None,
        path_mapper: Callable[[Path], str] | None = None,
    ) -> None:
        self.collector_url = collector_url.rstrip("/") if collector_url else None
        self.db_path = Path(db_path) if db_path is not None else None
        self._conn = conn
        self.host_id = host_id
        self.host_key = host_key
        self.enroll_code = enroll_code
        self.state_dir = Path(state_dir) if state_dir is not None else None
        self.ca_cert_path = Path(ca_cert_path) if ca_cert_path is not None else None
        self.cert_pin_sha256 = cert_pin_sha256
        self.os_mode = runtime_os_name() if os_mode == "auto" else os_mode.lower()
        self.timeout_seconds = max(0.1, float(timeout_seconds))
        self.poll_interval = max(0.005, float(poll_interval))
        self.use_subprocess_reader = bool(use_subprocess_reader)
        self.bait_filename = bait_filename
        self.use_inotify_fallback = bool(use_inotify_fallback)
        self.dry_run = bool(dry_run)

        self._reader = reader
        self._sacl_manager = sacl_manager
        self._linux_audit = linux_audit
        self._inotify_watcher = inotify_watcher
        self._windows_xml_reader = windows_xml_reader
        self._audit_log_path = (
            Path(audit_log_path) if audit_log_path is not None else Path("/var/log/audit/audit.log")
        )
        self._device_map = device_map
        self._long_path_resolver = long_path_resolver
        self._client = client
        self._alarm_verifier = alarm_verifier
        self._server_factory = server_factory or create_server
        self._path_mapper = path_mapper

        self.mode = "standalone" if (self.collector_url is None and self._client is None) else "connected"

        # Estado transitório de uma execução (resetado em run())
        self._steps: list[SelftestStep] = []
        self._token_id: str | None = None
        self._alarm_id: str | None = None
        self._temp_dir: Path | None = None
        self._runtime_dir: Path | None = None
        self._bait_path: Path | None = None
        self._bait_sha256: str | None = None
        self._audit_target: str | None = None
        self._audit_backend: str = "unknown"

        self._sacl_applied: bool = False
        self._auditd_applied: bool = False
        self._inotify_applied: bool = False
        self._owns_inotify: bool = False

        self._pre_win_record_id: int | None = None
        self._pre_linux_audit_pos: tuple[int, int] | None = None

        self._expected_read: dict[str, Any] = {}
        self._trigger_monotonic: float | None = None
        self._sent_event: dict[str, Any] | None = None
        self._ingest_response: dict[str, Any] | None = None
        self._verified_alarm: dict[str, Any] | None = None

        self._agent: HostAgent | None = None
        self._ephemeral_server: Any = None
        self._ephemeral_thread: threading.Thread | None = None
        self._effective_db_path: Path | None = None
        self._owns_db: bool = False
        self._verify_conn: sqlite3.Connection | None = None

    def _reset_state(self) -> None:
        self._steps = []
        self._token_id = None
        self._alarm_id = None
        self._temp_dir = None
        self._runtime_dir = None
        self._bait_path = None
        self._bait_sha256 = None
        self._audit_target = None
        self._audit_backend = "unknown"

        self._sacl_applied = False
        self._auditd_applied = False
        self._inotify_applied = False
        self._owns_inotify = False

        self._pre_win_record_id = None
        self._pre_linux_audit_pos = None

        self._expected_read = {}
        self._trigger_monotonic = None
        self._sent_event = None
        self._ingest_response = None
        self._verified_alarm = None

        self._agent = None
        self._ephemeral_server = None
        self._ephemeral_thread = None
        self._effective_db_path = None
        self._owns_db = False
        self._verify_conn = None

    def _platform_norm_mode(self) -> str:
        return "windows" if self.os_mode == "windows" else "posix"

    def _normalize_target_path(self, raw: str) -> str:
        return normalize_path(
            raw,
            platform_mode=self._platform_norm_mode(),
            device_map=self._device_map,
            long_path_resolver=self._long_path_resolver,
            resolve_symlinks=(self.os_mode != "windows" or os.name == "nt"),
        )

    def _run_dry_run(self) -> SelftestResult:
        steps: list[SelftestStep] = []
        ok = True
        err_msg: str | None = None

        if self.collector_url:
            try:
                validate_collector_url(self.collector_url)
                steps.append(
                    SelftestStep(
                        name="validate_config",
                        ok=True,
                        detail=f"Modo conectado validado ({self.collector_url})",
                    )
                )
            except ValueError as exc:
                ok = False
                err_msg = str(exc)
                steps.append(SelftestStep(name="validate_config", ok=False, detail=err_msg))
        else:
            steps.append(
                SelftestStep(
                    name="validate_config",
                    ok=True,
                    detail="Modo standalone loopback (127.0.0.1:0) validado sem escrita em disco",
                )
            )

        if self.os_mode == "windows":
            backend = "windows_sacl"
            detail = "Backend previsto: Windows SACL + Security Log 4663"
        else:
            la = self._linux_audit or LinuxAuditManager(log_path=self._audit_log_path)
            avail = la.is_auditd_available()
            if avail.get("available"):
                backend = "linux_auditd"
                detail = f"Backend previsto: Linux auditd ({avail.get('detail')})"
            elif self.use_inotify_fallback:
                backend = "linux_inotify_fallback"
                detail = (
                    f"Backend previsto: Linux inotify fallback "
                    f"(auditd indisponível; limitação={INOTIFY_LIMITATION})"
                )
            else:
                backend = "none"
                ok = False
                detail = "auditd indisponível e fallback inotify desabilitado"
                err_msg = err_msg or detail
        steps.append(SelftestStep(name="probe_audit_backend", ok=ok, detail=detail))

        return SelftestResult(
            ok=ok,
            exit_code=EXIT_OK if ok else EXIT_CHECK_FAILED,
            os=self.os_mode,
            mode=self.mode,
            audit_backend=backend,
            token_id=None,
            alarm_id=None,
            latency_ms=0.0,
            steps=steps,
            cleaned_up=True,
            error=err_msg,
            dry_run=True,
        )

    # ------------------------------------------------------------------
    # Step 1: plant_temp_bait
    # ------------------------------------------------------------------

    def plant_temp_bait(self) -> SelftestStep:
        t0 = time.monotonic()
        token_id = generate_selftest_token_id()
        raw_dir = tempfile.mkdtemp(prefix="melliwire_selftest_")
        temp_dir = Path(os.path.realpath(raw_dir))
        self._temp_dir = temp_dir
        self._token_id = token_id

        fname = self.bait_filename or f"probe_{secrets.token_hex(4)}.env"
        bait_path = temp_dir / fname
        created_at = utc_now_iso()
        content = (
            "# MelliWIRE E2E selftest temporary bait\n"
            f"SELFTEST_TOKEN_ID={token_id}\n"
            f"CREATED_AT={created_at}\n"
        ).encode("utf-8")

        _create_exclusive_file(bait_path, content)
        self._bait_path = bait_path
        self._bait_sha256 = hashlib.sha256(content).hexdigest()

        st = bait_path.lstat()
        if not stat.S_ISREG(st.st_mode):
            raise RuntimeError(f"Isca temporária não é arquivo regular: {bait_path}")

        self._audit_target = self._path_mapper(bait_path) if self._path_mapper else str(bait_path)
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        return SelftestStep(
            name="plant_temp_bait",
            ok=True,
            detail=f"Isca temporária criada (O_CREAT|O_EXCL, 0o600) em {bait_path}",
            duration_ms=elapsed_ms,
            data={
                "token_id": token_id,
                "bait_path": str(bait_path),
                "audit_target": self._audit_target,
                "sha256": self._bait_sha256,
                "size_bytes": len(content),
            },
        )

    # ------------------------------------------------------------------
    # Step 2: apply_audit
    # ------------------------------------------------------------------

    def apply_audit(self) -> SelftestStep:
        t0 = time.monotonic()
        assert self._audit_target is not None
        assert self._token_id is not None

        if self.os_mode == "windows":
            if self._sacl_manager is None:
                self._sacl_manager = WindowsSaclManager()
            res = self._sacl_manager.apply_sacl(self._audit_target, verify=True)
            self._sacl_applied = True
            self._audit_backend = "windows_sacl"

            # Em Windows real sem leitor injetado, grava último EventRecordID antes da leitura
            if self._windows_xml_reader is None and os.name == "nt":
                self._pre_win_record_id = _query_latest_windows_record_id()

            elapsed_ms = (time.monotonic() - t0) * 1000.0
            mask = int(res.get("mask", 0))
            return SelftestStep(
                name="apply_audit",
                ok=True,
                detail=f"SACL Windows aplicada e verificada (mask=0x{mask:x}) em {self._audit_target}",
                duration_ms=elapsed_ms,
                data={"backend": self._audit_backend, "mask": f"0x{mask:x}", "verified": bool(res.get("verified"))},
            )

        # Linux: prefere auditd; fallback para InotifyFallbackWatcher (§11)
        if self._linux_audit is None:
            self._linux_audit = LinuxAuditManager(log_path=self._audit_log_path)

        avail = self._linux_audit.is_auditd_available()
        if avail.get("available"):
            watch_res = self._linux_audit.add_token_watch(self._audit_target, self._token_id, verify=True)
            self._auditd_applied = True
            self._audit_backend = "linux_auditd"

            # Posiciona bookmark no fim atual do audit.log antes de disparar a leitura
            if self._audit_log_path.is_file():
                try:
                    st = os.stat(self._audit_log_path)
                    self._pre_linux_audit_pos = (int(st.st_ino), int(st.st_size))
                except OSError:
                    self._pre_linux_audit_pos = None

            elapsed_ms = (time.monotonic() - t0) * 1000.0
            return SelftestStep(
                name="apply_audit",
                ok=True,
                detail=f"Regra auditd aplicada e verificada (key={watch_res.get('key')}) em {self._audit_target}",
                duration_ms=elapsed_ms,
                data={"backend": self._audit_backend, "key": watch_res.get("key")},
            )

        if self.use_inotify_fallback:
            if self._inotify_watcher is None:
                self._inotify_watcher = InotifyFallbackWatcher()
                self._owns_inotify = True
            wd = self._inotify_watcher.add_watch(self._audit_target, token_id=self._token_id)
            self._inotify_applied = True
            self._audit_backend = "linux_inotify_fallback"
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            return SelftestStep(
                name="apply_audit",
                ok=True,
                detail=(
                    f"Watch inotify aplicado (wd={wd}, fallback por auditd indisponível; "
                    f"limitação={INOTIFY_LIMITATION})"
                ),
                duration_ms=elapsed_ms,
                data={
                    "backend": self._audit_backend,
                    "wd": wd,
                    "limitation": INOTIFY_LIMITATION,
                },
            )

        raise RuntimeError(
            f"auditd indisponível ({avail.get('detail', 'sem detalhes')}) e fallback inotify desabilitado."
        )

    # ------------------------------------------------------------------
    # Step 3: trigger_read
    # ------------------------------------------------------------------

    def trigger_read(self) -> SelftestStep:
        t0 = time.monotonic()
        assert self._bait_path is not None
        assert self._bait_sha256 is not None

        self._trigger_monotonic = t0
        triggered_at = utc_now_iso()

        if self._reader is not None:
            custom_res = self._reader(self._bait_path)
            meta: dict[str, Any] = {
                "reader_mode": "injected",
                "process_name": sys.executable,
                "process_id": os.getpid(),
                "user_name": _safe_current_user(),
                "path": self._audit_target or str(self._bait_path),
                "triggered_at": triggered_at,
            }
            if isinstance(custom_res, dict):
                meta.update(custom_res)
            elif isinstance(custom_res, (bytes, bytearray)):
                meta["bytes_read"] = len(custom_res)
            elif isinstance(custom_res, str):
                meta["bytes_read"] = len(custom_res.encode("utf-8"))
            self._expected_read = meta
        elif self.use_subprocess_reader:
            script = (
                "import hashlib, pathlib, sys; "
                "data = pathlib.Path(sys.argv[1]).read_bytes(); "
                "print(f'{len(data)}:{hashlib.sha256(data).hexdigest()}')"
            )
            proc = subprocess.Popen(
                [sys.executable, "-c", script, str(self._bait_path)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            child_pid = proc.pid
            stdout, stderr = proc.communicate(timeout=max(2.0, self.timeout_seconds))
            if proc.returncode != 0:
                raise RuntimeError(
                    f"Leitura controlada em subprocesso falhou (exit={proc.returncode}): {stderr.strip()}"
                )
            parts = stdout.strip().split(":", 1)
            bytes_read = int(parts[0]) if parts and parts[0].isdigit() else 0
            observed_sha = parts[1].strip() if len(parts) == 2 else ""
            if observed_sha != self._bait_sha256:
                raise RuntimeError(
                    f"SHA-256 lido no subprocesso diverge da isca plantada ({observed_sha} != {self._bait_sha256})."
                )
            self._expected_read = {
                "reader_mode": "subprocess",
                "process_name": sys.executable,
                "process_id": child_pid,
                "user_name": _safe_current_user(),
                "path": self._audit_target or str(self._bait_path),
                "bytes_read": bytes_read,
                "sha256": observed_sha,
                "triggered_at": triggered_at,
            }
        else:
            with open(self._bait_path, "rb") as fh:
                content = fh.read()
            observed_sha = hashlib.sha256(content).hexdigest()
            if observed_sha != self._bait_sha256:
                raise RuntimeError(
                    f"SHA-256 lido diverge da isca plantada ({observed_sha} != {self._bait_sha256})."
                )
            self._expected_read = {
                "reader_mode": "in_process",
                "process_name": sys.executable,
                "process_id": os.getpid(),
                "user_name": _safe_current_user(),
                "path": self._audit_target or str(self._bait_path),
                "bytes_read": len(content),
                "sha256": observed_sha,
                "triggered_at": triggered_at,
            }

        elapsed_ms = (time.monotonic() - t0) * 1000.0
        return SelftestStep(
            name="trigger_read",
            ok=True,
            detail=(
                f"Leitura controlada executada ({self._expected_read.get('reader_mode')}, "
                f"pid={self._expected_read.get('process_id')}, "
                f"process={self._expected_read.get('process_name')})"
            ),
            duration_ms=elapsed_ms,
            data=dict(self._expected_read),
        )

    # ------------------------------------------------------------------
    # Step 4: collect_and_send
    # ------------------------------------------------------------------

    def _prepare_agent_and_transport(self) -> HostAgent:
        assert self._token_id is not None
        assert self._audit_target is not None

        raw_rt = tempfile.mkdtemp(prefix="melliwire_selftest_rt_")
        self._runtime_dir = Path(os.path.realpath(raw_rt))
        agent_state_dir = self._runtime_dir / "agent_state"

        effective_url = self.collector_url
        eff_host_id = self.host_id
        eff_host_key = self.host_key
        eff_ca = str(self.ca_cert_path) if self.ca_cert_path else None
        eff_pin = self.cert_pin_sha256
        eff_enroll_code = self.enroll_code

        if self.mode == "standalone":
            if self.db_path is not None:
                self._effective_db_path = self.db_path
                self._owns_db = False
            else:
                self._effective_db_path = self._runtime_dir / "selftest_cp.db"
                self._owns_db = True

            server = self._server_factory(
                host="127.0.0.1",
                port=0,
                db_path=self._effective_db_path,
                enable_console=False,
                enable_blind_monitor=False,
            )
            self._ephemeral_server = server
            thread = threading.Thread(
                target=server.serve_forever,
                kwargs={"poll_interval": 0.05},
                name="melliwire-selftest-server",
                daemon=True,
            )
            thread.start()
            self._ephemeral_thread = thread

            bound_port = server.server_address[1]
            effective_url = f"http://127.0.0.1:{bound_port}"
            eff_host_id = eff_host_id or f"selftest-{secrets.token_hex(4)}"
            eff_enroll_code = server.collector.create_enroll_code(host_id=eff_host_id)
        else:
            self._effective_db_path = self.db_path
            self._owns_db = False
            if self.state_dir is not None:
                creds = SecretFileStore(self.state_dir / "credentials.json").load()
                effective_url = effective_url or creds.get("collector_url")
                eff_host_id = eff_host_id or creds.get("host_id")
                eff_host_key = eff_host_key or creds.get("host_key")
                eff_ca = eff_ca or creds.get("ca_cert_path")
                eff_pin = eff_pin or creds.get("cert_pin_sha256")

        # No fallback inotify, aponta audit_log_path para caminho inexistente para
        # garantir que HostAgent._collect_linux_events() faça poll no InotifyFallbackWatcher.
        agent_audit_log = (
            self._audit_log_path
            if self._audit_backend == "linux_auditd"
            else (self._runtime_dir / "unused_audit.log")
        )

        parent_root = (
            ntpath.dirname(self._audit_target) or self._audit_target
            if self.os_mode == "windows"
            else str(Path(self._audit_target).parent)
        )
        agent = HostAgent(
            state_dir=agent_state_dir,
            os_mode=self.os_mode,
            collector_url=effective_url if self._client is None else None,
            host_id=eff_host_id,
            host_key=eff_host_key,
            ca_cert_path=eff_ca,
            cert_pin_sha256=eff_pin,
            inventory={self._token_id: self._audit_target},
            enrolled_roots=[parent_root],
            audit_log_path=agent_audit_log,
            use_inotify_fallback=self.use_inotify_fallback,
            client=self._client,
            sacl_manager=self._sacl_manager,
            linux_audit=self._linux_audit,
            inotify_watcher=self._inotify_watcher if self._audit_backend == "linux_inotify_fallback" else None,
            windows_xml_reader=self._windows_xml_reader,
            device_map=self._device_map,
            long_path_resolver=self._long_path_resolver,
        )
        self._agent = agent

        if self._pre_win_record_id is not None:
            agent.win_bookmark.save(self._pre_win_record_id)
        if self._pre_linux_audit_pos is not None:
            agent.linux_bookmark.save(self._pre_linux_audit_pos[0], self._pre_linux_audit_pos[1])

        needs_enroll = (
            agent.client is None
            or not agent.client.host_id
            or not agent.client.host_key
        )
        if needs_enroll:
            if not effective_url:
                raise RuntimeError("collector_url ausente para enrolamento do agente de selftest.")
            if not eff_enroll_code:
                raise RuntimeError(
                    "Credenciais do agente ausentes: forneça host_id/host_key, state_dir enrolado ou enroll_code."
                )
            agent.enroll(
                effective_url,
                eff_enroll_code,
                hostname=socket.gethostname(),
                host_id=eff_host_id,
                ca_cert_path=eff_ca,
                cert_pin_sha256=eff_pin,
            )

        return agent

    def _matches_selftest_event(self, ev: dict[str, Any], expected_norm: str) -> bool:
        assert self._token_id is not None
        ev_token = ev.get("token_id")
        ev_obj = ev.get("object_name") or ""
        ev_norm = self._normalize_target_path(ev_obj) if ev_obj else ""

        if ev_token == self._token_id:
            return True
        # Linux auditd trunca a chave de auditoria em 20 caracteres (mw_<token[:20]>)
        if ev_token == self._token_id[:20] and (not expected_norm or ev_norm == expected_norm):
            return True
        if expected_norm and ev_norm == expected_norm:
            return True
        return False

    def collect_and_send(self) -> SelftestStep:
        t0 = time.monotonic()
        assert self._token_id is not None
        assert self._audit_target is not None

        agent = self._prepare_agent_and_transport()
        assert agent.client is not None

        expected_norm = self._normalize_target_path(self._audit_target)
        base_time = self._trigger_monotonic if self._trigger_monotonic is not None else t0
        deadline = base_time + self.timeout_seconds

        matched_events: list[dict[str, Any]] = []
        while True:
            file_events, _ = agent.collect_events_once()
            for ev in file_events:
                if self._matches_selftest_event(ev, expected_norm):
                    matched_events.append(ev)

            read_matches = [ev for ev in matched_events if (ev.get("kind") or "").lower() == "read"]
            if read_matches:
                matched_events = read_matches
                break

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(self.poll_interval, remaining))

        if not matched_events:
            raise TimeoutError(
                f"Nenhum evento de leitura coletado pela telemetria ({self._audit_backend}) "
                f"para token={self._token_id} dentro de {self.timeout_seconds:.1f}s."
            )

        selftest_events: list[dict[str, Any]] = []
        for ev in matched_events:
            tagged = dict(ev)
            tagged["token_id"] = self._token_id
            tagged["origin"] = "selftest"
            tagged["selftest"] = True
            selftest_events.append(tagged)

        status, resp_body = agent.client.send_file_events(selftest_events)
        if status != 200 or resp_body.get("status") != "ok":
            raise RuntimeError(
                f"Collector rejeitou envio de selftest (HTTP {status}): {resp_body.get('error') or resp_body}"
            )

        alarm_ids = resp_body.get("alarm_ids") or []
        processed = int(resp_body.get("processed") or 0)
        if processed < 1 or not alarm_ids:
            raise RuntimeError(
                f"Collector retornou HTTP 200 sem criar alarme de selftest: {resp_body}"
            )

        self._sent_event = selftest_events[0]
        self._ingest_response = resp_body
        self._alarm_id = str(alarm_ids[0])

        elapsed_ms = (time.monotonic() - t0) * 1000.0
        return SelftestStep(
            name="collect_and_send",
            ok=True,
            detail=(
                f"Evento coletado ({self._audit_backend}), assinado com HMAC-SHA256 e aceito "
                f"por /v1/ingest/file (HTTP 200, alarm_id={self._alarm_id})"
            ),
            duration_ms=elapsed_ms,
            data={
                "collector_url": agent.client.collector_url,
                "host_id": agent.client.host_id,
                "events_sent": len(selftest_events),
                "alarm_ids": list(alarm_ids),
            },
        )

    # ------------------------------------------------------------------
    # Step 5: verify_alarm
    # ------------------------------------------------------------------

    def _get_verify_db_conn(self) -> sqlite3.Connection | None:
        if self._conn is not None:
            return self._conn
        if self._effective_db_path is not None:
            if self._verify_conn is None:
                self._verify_conn = get_connection(self._effective_db_path, enforce_foreign_keys=False)
            return self._verify_conn
        if self._ephemeral_server is not None and getattr(self._ephemeral_server, "conn", None) is not None:
            return self._ephemeral_server.conn
        return None

    def _fetch_and_mark_db_alarm(self, conn: sqlite3.Connection) -> tuple[dict[str, Any] | None, str]:
        assert self._token_id is not None
        cur: sqlite3.Cursor | None = None
        row = None
        if self._alarm_id:
            cur = conn.execute("SELECT * FROM alarms WHERE id = ?", (self._alarm_id,))
            row = cur.fetchone()
        if row is None:
            cur = conn.execute(
                "SELECT * FROM alarms WHERE token_id = ? ORDER BY received_at DESC LIMIT 1",
                (self._token_id,),
            )
            row = cur.fetchone()
        if row is None or cur is None:
            return None, "missing"

        alarm = _row_to_dict(cur, row)
        origin = (alarm.get("origin") or "").lower()
        if origin == "selftest":
            return alarm, "collector"

        # Compatibilidade antes da Fase 4: collector.py ainda grava origin='file',
        # mas preserva o marcador selftest=True em raw_json. Validamos e atualizamos
        # para origin='selftest' conforme §10.9.
        raw_payload = _parse_raw_json(alarm.get("raw_json"))
        is_selftest_payload = (
            raw_payload.get("selftest") is True
            or raw_payload.get("origin") == "selftest"
            or alarm.get("token_id") == self._token_id
        )
        if origin == "file" and is_selftest_payload:
            conn.execute("UPDATE alarms SET origin = 'selftest' WHERE id = ?", (alarm["id"],))
            conn.commit()
            cur2 = conn.execute("SELECT * FROM alarms WHERE id = ?", (alarm["id"],))
            refreshed = cur2.fetchone()
            if refreshed is None:
                return None, "missing_after_update"
            return _row_to_dict(cur2, refreshed), "selftest_marked"

        return alarm, "unexpected_origin"

    def verify_alarm(self) -> tuple[SelftestStep, float]:
        t0 = time.monotonic()
        assert self._token_id is not None
        assert self._audit_target is not None

        base_time = self._trigger_monotonic if self._trigger_monotonic is not None else t0
        deadline = base_time + self.timeout_seconds

        alarm: dict[str, Any] | None = None
        verified_via = "sqlite_wal"
        origin_source = "unknown"

        if self._alarm_verifier is not None:
            verified_via = "custom_verifier"
            ctx = {
                "token_id": self._token_id,
                "alarm_id": self._alarm_id,
                "audit_target": self._audit_target,
                "sent_event": self._sent_event,
                "ingest_response": self._ingest_response,
            }
            while True:
                candidate = self._alarm_verifier(ctx)
                if candidate is not None:
                    alarm = dict(candidate)
                    origin_source = "verifier"
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                time.sleep(min(self.poll_interval, remaining))
        else:
            db_conn = self._get_verify_db_conn()
            if db_conn is not None:
                while True:
                    found, src = self._fetch_and_mark_db_alarm(db_conn)
                    if found is not None:
                        alarm = found
                        origin_source = src
                        break
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    time.sleep(min(self.poll_interval, remaining))
            elif self._sent_event is not None and self._alarm_id is not None:
                # Modo conectado remoto sem acesso local ao SQLite do control plane
                verified_via = "collector_http_response"
                origin_source = "collector_http"
                alarm = {
                    "id": self._alarm_id,
                    "token_id": self._sent_event.get("token_id"),
                    "origin": self._sent_event.get("origin", "selftest"),
                    "kind": self._sent_event.get("kind"),
                    "object_name": self._sent_event.get("object_name"),
                    "occurred_at": self._sent_event.get("occurred_at"),
                    "user_sid": self._sent_event.get("user_sid"),
                    "user_name": self._sent_event.get("user_name"),
                    "process_name": self._sent_event.get("process_name"),
                    "process_id": self._sent_event.get("process_id"),
                    "access_mask": self._sent_event.get("access_mask"),
                }

        latency_ms = (time.monotonic() - base_time) * 1000.0

        if alarm is None:
            raise TimeoutError(
                f"Alarme de selftest (token={self._token_id}, alarm_id={self._alarm_id}) "
                f"não confirmado dentro de {self.timeout_seconds:.1f}s."
            )

        # Validação rigorosa do payload do alarme (§10.9, §20)
        errors: list[str] = []
        if alarm.get("token_id") != self._token_id:
            errors.append(f"token_id divergente ({alarm.get('token_id')!r} != {self._token_id!r})")

        if (alarm.get("kind") or "").lower() != "read":
            errors.append(f"kind esperado 'read', obtido {alarm.get('kind')!r}")

        if (alarm.get("origin") or "").lower() != "selftest":
            errors.append(f"origin esperado 'selftest', obtido {alarm.get('origin')!r}")

        obj_name = alarm.get("object_name") or ""
        expected_norm = self._normalize_target_path(self._audit_target)
        observed_norm = self._normalize_target_path(obj_name) if obj_name else ""
        if not observed_norm or observed_norm != expected_norm:
            errors.append(f"object_name divergente ({observed_norm!r} != {expected_norm!r})")

        if not _is_valid_iso_timestamp(alarm.get("occurred_at")):
            errors.append(f"timestamp occurred_at inválido ({alarm.get('occurred_at')!r})")

        if self.os_mode == "windows":
            if not (alarm.get("user_name") or alarm.get("user_sid")):
                errors.append("usuário ausente no alarme Windows 4663")
            if not alarm.get("process_name"):
                errors.append("process_name ausente no alarme Windows 4663")
            if alarm.get("process_id") is None:
                errors.append("process_id ausente no alarme Windows 4663")
        elif self._audit_backend == "linux_auditd":
            if not alarm.get("process_name"):
                errors.append("process_name ausente no alarme Linux auditd")
            if alarm.get("process_id") is None:
                errors.append("process_id ausente no alarme Linux auditd")

        if latency_ms > self.timeout_seconds * 1000.0:
            errors.append(
                f"latência excedeu o limite de {self.timeout_seconds * 1000.0:.0f}ms ({latency_ms:.1f}ms)"
            )

        if errors:
            raise ValueError("Validação do alarme de selftest falhou: " + "; ".join(errors))

        self._alarm_id = str(alarm.get("id") or self._alarm_id)
        self._verified_alarm = {
            "id": self._alarm_id,
            "token_id": alarm.get("token_id"),
            "host_id": alarm.get("host_id"),
            "origin": alarm.get("origin"),
            "severity": alarm.get("severity"),
            "kind": alarm.get("kind"),
            "user_sid": alarm.get("user_sid"),
            "user_name": alarm.get("user_name"),
            "process_name": alarm.get("process_name"),
            "process_id": alarm.get("process_id"),
            "access_mask": alarm.get("access_mask"),
            "object_name": alarm.get("object_name"),
            "event_record": alarm.get("event_record"),
            "occurred_at": alarm.get("occurred_at"),
            "received_at": alarm.get("received_at"),
            "verified_via": verified_via,
            "origin_source": origin_source,
        }

        elapsed_ms = (time.monotonic() - t0) * 1000.0
        detail = (
            f"Alarme {self._alarm_id} validado ({verified_via}, origin=selftest, kind=read, "
            f"latência={latency_ms:.1f}ms)"
        )
        if self._audit_backend == "linux_inotify_fallback":
            detail += f" [{INOTIFY_LIMITATION}]"

        return (
            SelftestStep(
                name="verify_alarm",
                ok=True,
                detail=detail,
                duration_ms=elapsed_ms,
                data={
                    "alarm_id": self._alarm_id,
                    "origin": alarm.get("origin"),
                    "kind": alarm.get("kind"),
                    "latency_ms": round(latency_ms, 2),
                    "verified_via": verified_via,
                },
            ),
            latency_ms,
        )

    # ------------------------------------------------------------------
    # Step 6: cleanup (ALWAYS executes in finally)
    # ------------------------------------------------------------------

    def cleanup(self) -> tuple[SelftestStep, bool]:
        t0 = time.monotonic()
        errors: list[str] = []

        # 1. Remove regra de auditoria / SACL / watch inotify ANTES de apagar o arquivo
        if self._sacl_applied and self._sacl_manager is not None and self._audit_target:
            try:
                removed = self._sacl_manager.remove_sacl(self._audit_target)
                if removed is False:
                    errors.append(f"remove_sacl retornou False para {self._audit_target}")
            except Exception as exc:
                errors.append(f"Falha ao remover SACL: {exc}")
            finally:
                self._sacl_applied = False

        if self._auditd_applied and self._linux_audit is not None and self._audit_target and self._token_id:
            try:
                removed = self._linux_audit.remove_token_watch(self._audit_target, self._token_id)
                if removed is False:
                    errors.append(f"remove_token_watch retornou False para {self._audit_target}")
            except Exception as exc:
                errors.append(f"Falha ao remover regra auditd: {exc}")
            finally:
                self._auditd_applied = False

        if self._inotify_applied and self._inotify_watcher is not None and self._audit_target:
            try:
                if not self._inotify_watcher.closed:
                    self._inotify_watcher.remove_watch(self._audit_target)
            except Exception as exc:
                errors.append(f"Falha ao remover watch inotify: {exc}")
            finally:
                self._inotify_applied = False

        if self._owns_inotify and self._inotify_watcher is not None:
            try:
                self._inotify_watcher.close()
            except Exception as exc:
                errors.append(f"Falha ao fechar descritor inotify: {exc}")
            finally:
                self._inotify_watcher = None
                self._owns_inotify = False

        # 2. Encerra HostAgent
        if self._agent is not None:
            try:
                self._agent.close()
            except Exception as exc:
                errors.append(f"Falha ao encerrar HostAgent: {exc}")
            finally:
                self._agent = None

        # 3. Remove isca temporária e diretório temporário da isca
        if self._bait_path is not None and self._bait_path.exists():
            try:
                os.unlink(self._bait_path)
            except Exception as exc:
                errors.append(f"Falha ao apagar isca temporária {self._bait_path}: {exc}")

        if self._temp_dir is not None and self._temp_dir.exists():
            try:
                shutil.rmtree(self._temp_dir)
            except Exception as exc:
                errors.append(f"Falha ao remover diretório temporário {self._temp_dir}: {exc}")

        # 4. Fecha conexão de verificação e desmonta servidor efêmero (se criado pelo selftest)
        if self._verify_conn is not None:
            try:
                self._verify_conn.close()
            except Exception as exc:
                errors.append(f"Falha ao fechar conexão de verificação SQLite: {exc}")
            finally:
                self._verify_conn = None

        if self._ephemeral_server is not None:
            srv = self._ephemeral_server
            self._ephemeral_server = None
            try:
                srv.shutdown()
            except Exception as exc:
                errors.append(f"Falha no shutdown do servidor efêmero: {exc}")
            if self._ephemeral_thread is not None:
                try:
                    self._ephemeral_thread.join(timeout=5.0)
                except Exception:
                    pass
                self._ephemeral_thread = None
            try:
                if getattr(srv, "blind_monitor", None) is not None:
                    srv.blind_monitor.stop()
            except Exception:
                pass
            try:
                adaptive = getattr(srv, "adaptive_engine", None)
                if adaptive is not None:
                    if hasattr(adaptive, "executor"):
                        adaptive.executor.shutdown(wait=True)
                    else:
                        adaptive.shutdown()
            except Exception:
                pass
            try:
                srv.server_close()
            except Exception as exc:
                errors.append(f"Falha no server_close do servidor efêmero: {exc}")
            try:
                if getattr(srv, "conn", None) is not None:
                    srv.conn.close()
            except Exception as exc:
                errors.append(f"Falha ao fechar conexão SQLite do servidor efêmero: {exc}")

        # 5. Remove diretório de runtime temporário (DB efêmero se próprio + estado temporário do agente)
        if self._runtime_dir is not None and self._runtime_dir.exists():
            try:
                shutil.rmtree(self._runtime_dir)
            except Exception as exc:
                errors.append(f"Falha ao remover diretório temporário de runtime {self._runtime_dir}: {exc}")

        # 6. Confirmação estrita de zero resíduos
        leftovers: list[str] = []
        if self._bait_path is not None and self._bait_path.exists():
            leftovers.append(str(self._bait_path))
        if self._temp_dir is not None and self._temp_dir.exists():
            leftovers.append(str(self._temp_dir))
        if self._runtime_dir is not None and self._runtime_dir.exists():
            leftovers.append(str(self._runtime_dir))
        if leftovers:
            errors.append(f"Artefatos temporários remanescentes: {', '.join(leftovers)}")

        cleaned_up = len(errors) == 0
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        detail = (
            "Auditoria removida, servidor efêmero encerrado e todos os arquivos temporários apagados (zero resíduos)."
            if cleaned_up
            else "Falha na limpeza: " + "; ".join(errors)
        )
        step = SelftestStep(
            name="cleanup",
            ok=cleaned_up,
            detail=detail,
            duration_ms=elapsed_ms,
            data={"cleaned_up": cleaned_up, "errors": errors},
        )
        return step, cleaned_up

    # ------------------------------------------------------------------
    # Execução completa
    # ------------------------------------------------------------------

    def run(self) -> SelftestResult:
        """Executa o pipeline E2E completo de selftest com garantia de limpeza em `finally`."""
        self._reset_state()
        if self.dry_run:
            return self._run_dry_run()

        t_start = time.monotonic()
        pipeline_ok = False
        error_msg: str | None = None
        latency_ms: float = 0.0
        current_step = "init"

        try:
            current_step = "plant_temp_bait"
            self._steps.append(self.plant_temp_bait())

            current_step = "apply_audit"
            self._steps.append(self.apply_audit())

            current_step = "trigger_read"
            self._steps.append(self.trigger_read())

            current_step = "collect_and_send"
            self._steps.append(self.collect_and_send())

            current_step = "verify_alarm"
            verify_step, latency_ms = self.verify_alarm()
            self._steps.append(verify_step)

            pipeline_ok = True
        except Exception as exc:
            error_msg = f"{current_step}: {exc}"
            self._steps.append(
                SelftestStep(
                    name=current_step,
                    ok=False,
                    detail=str(exc),
                )
            )
            if self._trigger_monotonic is not None:
                latency_ms = (time.monotonic() - self._trigger_monotonic) * 1000.0
            else:
                latency_ms = (time.monotonic() - t_start) * 1000.0
        finally:
            cleanup_step, cleaned_up = self.cleanup()
            self._steps.append(cleanup_step)
            if not cleaned_up and error_msg is None:
                error_msg = cleanup_step.detail

        overall_ok = pipeline_ok and cleaned_up
        return SelftestResult(
            ok=overall_ok,
            exit_code=EXIT_OK if overall_ok else EXIT_CHECK_FAILED,
            os=self.os_mode,
            mode=self.mode,
            audit_backend=self._audit_backend,
            token_id=self._token_id,
            alarm_id=self._alarm_id,
            latency_ms=latency_ms,
            steps=list(self._steps),
            cleaned_up=cleaned_up,
            temp_dir=str(self._temp_dir) if self._temp_dir is not None else None,
            bait_path=str(self._bait_path) if self._bait_path is not None else None,
            bait_sha256=self._bait_sha256,
            alarm=self._verified_alarm,
            error=error_msg,
        )


def run_selftest(**kwargs: Any) -> dict[str, Any]:
    """Executa o selftest E2E do MelliWIRE e retorna dicionário estruturado (§10.9, §15)."""
    runner = SelftestRunner(**kwargs)
    return runner.run().to_dict()


def format_selftest_report(result: dict[str, Any] | SelftestResult) -> str:
    """Formata o resultado do selftest em relatório legível para CLI (§15)."""
    data = result.to_dict() if isinstance(result, SelftestResult) else dict(result)
    status_tag = "PASS" if data.get("ok") else "FAIL"
    os_name = data.get("os", "unknown")
    mode = data.get("mode", "standalone")
    backend = data.get("audit_backend", "unknown")
    exit_code = data.get("exit_code", EXIT_CHECK_FAILED)
    latency = float(data.get("latency_ms", 0.0))

    lines = [
        f"[MelliWIRE Selftest: {status_tag}] os={os_name} | modo={mode} | backend={backend} | exit={exit_code}",
        (
            f"  token_id={data.get('token_id') or '-'} | alarm_id={data.get('alarm_id') or '-'} | "
            f"latência={latency:.1f}ms | limpo={'sim' if data.get('cleaned_up') else 'NAO'}"
        ),
    ]

    alarm = data.get("alarm")
    if isinstance(alarm, dict):
        parts = [
            f"origin={alarm.get('origin')}",
            f"kind={alarm.get('kind')}",
            f"path={alarm.get('object_name')}",
        ]
        if alarm.get("user_name") or alarm.get("user_sid"):
            parts.append(f"user={alarm.get('user_name') or alarm.get('user_sid')}")
        if alarm.get("process_name"):
            parts.append(f"process={alarm.get('process_name')}")
        if alarm.get("process_id") is not None:
            parts.append(f"pid={alarm.get('process_id')}")
        lines.append("  alarme: " + " | ".join(parts))

    lines.append("  etapas:")
    for step in data.get("steps") or []:
        mark = "OK" if step.get("ok") else "FAIL"
        dur = step.get("duration_ms")
        dur_suffix = f" ({dur:.1f}ms)" if isinstance(dur, (int, float)) and dur > 0 else ""
        lines.append(f"    [{mark}] {step.get('name')}{dur_suffix}: {step.get('detail')}")

    if data.get("error"):
        lines.append(f"  erro: {data['error']}")

    return "\n".join(lines)


__all__ = [
    "DEFAULT_POLL_INTERVAL_SECONDS",
    "DEFAULT_TIMEOUT_SECONDS",
    "EXIT_CHECK_FAILED",
    "EXIT_OK",
    "SelftestResult",
    "SelftestRunner",
    "SelftestStep",
    "format_selftest_report",
    "generate_selftest_token_id",
    "run_selftest",
]

"""Camada de auditoria Linux do MelliWIRE: auditd (`auditctl` + `audit.log`) e fallback `inotify` (§11).

Implementa regras por arquivo/chave única no `auditd`, monitoramento de reconhecimento
(`EACCES`/`EPERM`), leitura incremental de `/var/log/audit/audit.log` com detecção de
rotação e truncamento, e observador `inotify` nativo via `ctypes` (zero dependências
externas) com limitação explicitamente declarada (§11).
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import re
import select
import shlex
import shutil
import struct
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

# ---------------------------------------------------------------------------
# Constantes Linux auditd e inotify (§11)
# ---------------------------------------------------------------------------

DEFAULT_AUDIT_LOG_PATH = "/var/log/audit/audit.log"
AUDIT_WATCH_PERMS = "rwxa"
RECON_SYSCALLS = "open,openat,openat2"

# Constantes `<sys/inotify.h>` (Linux UAPI)
IN_ACCESS = 0x00000001
IN_MODIFY = 0x00000002
IN_ATTRIB = 0x00000004
IN_CLOSE_WRITE = 0x00000008
IN_CLOSE_NOWRITE = 0x00000010
IN_OPEN = 0x00000020
IN_MOVED_FROM = 0x00000040
IN_MOVED_TO = 0x00000080
IN_CREATE = 0x00000100
IN_DELETE = 0x00000200
IN_DELETE_SELF = 0x00000400
IN_MOVE_SELF = 0x00000800
IN_Q_OVERFLOW = 0x00004000
IN_IGNORED = 0x00008000
IN_ISDIR = 0x40000000

DEFAULT_INOTIFY_MASK = (
    IN_ACCESS | IN_MODIFY | IN_DELETE_SELF | IN_MOVE_SELF | IN_ATTRIB
)

IN_NONBLOCK = getattr(os, "O_NONBLOCK", 0x800)
IN_CLOEXEC = getattr(os, "O_CLOEXEC", 0x80000)

INOTIFY_LIMITATION = "inotify_fallback_no_process_info"

# struct inotify_event { int wd; uint32_t mask; uint32_t cookie; uint32_t len; char name[]; }
_INOTIFY_HEADER = struct.Struct("iIII")

_INOTIFY_FLAG_NAMES: tuple[tuple[int, str], ...] = (
    (IN_ACCESS, "IN_ACCESS"),
    (IN_MODIFY, "IN_MODIFY"),
    (IN_ATTRIB, "IN_ATTRIB"),
    (IN_CLOSE_WRITE, "IN_CLOSE_WRITE"),
    (IN_CLOSE_NOWRITE, "IN_CLOSE_NOWRITE"),
    (IN_OPEN, "IN_OPEN"),
    (IN_MOVED_FROM, "IN_MOVED_FROM"),
    (IN_MOVED_TO, "IN_MOVED_TO"),
    (IN_CREATE, "IN_CREATE"),
    (IN_DELETE, "IN_DELETE"),
    (IN_DELETE_SELF, "IN_DELETE_SELF"),
    (IN_MOVE_SELF, "IN_MOVE_SELF"),
    (IN_Q_OVERFLOW, "IN_Q_OVERFLOW"),
    (IN_IGNORED, "IN_IGNORED"),
    (IN_ISDIR, "IN_ISDIR"),
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sanitize_key_part(raw: str, *, field_name: str, max_len: int) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]", "_", (raw or "").strip())
    if not cleaned:
        raise ValueError(f"{field_name} must be a non-empty string")
    return cleaned[:max_len]


def _parse_auditctl_status(raw: str) -> dict[str, int]:
    """Extrai métricas inteiras da saída de `auditctl -s` (formato moderno e legado)."""
    metrics: dict[str, int] = {
        "enabled": 0,
        "pid": 0,
        "lost": 0,
        "backlog": 0,
        "backlog_limit": 0,
    }
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        # Formato legado: "AUDIT_STATUS: enabled=1 flag=1 pid=512 ... lost=0 ..."
        if "=" in stripped:
            for match in re.finditer(r"\b([a-z_]+)=(\d+)\b", stripped):
                k, v = match.group(1), int(match.group(2))
                if k in metrics:
                    metrics[k] = v
            continue
        # Formato moderno: "enabled 1", "pid 512", "lost 0"
        parts = stripped.split()
        if len(parts) >= 2 and parts[0] in metrics:
            try:
                metrics[parts[0]] = int(parts[1])
            except ValueError:
                pass
    return metrics


def _rule_matches_watch(line: str, path_str: str, key: str) -> bool:
    """Verifica se uma linha de `auditctl -l` corresponde ao watch de `path_str` e `key`.

    Suporta tanto a sintaxe clássica (`-w <path> -p rwxa -k <key>`) quanto a sintaxe
    normalizada do auditctl >= 3.x (`-a always,exit -S all -F path=<path> -F perm=rwxa -F key=<key>`).
    """
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return False

    try:
        tokens = shlex.split(stripped)
    except ValueError:
        tokens = stripped.split()

    found_path: str | None = None
    found_key: str | None = None
    found_perms: str | None = None

    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok == "-w" and idx + 1 < len(tokens):
            found_path = tokens[idx + 1]
            idx += 2
            continue
        if tok == "-p" and idx + 1 < len(tokens):
            found_perms = tokens[idx + 1]
            idx += 2
            continue
        if tok == "-k" and idx + 1 < len(tokens):
            found_key = tokens[idx + 1]
            idx += 2
            continue
        if tok == "-F" and idx + 1 < len(tokens):
            flt = tokens[idx + 1]
            if flt.startswith("path="):
                found_path = flt[5:]
            elif flt.startswith("key="):
                found_key = flt[4:]
            elif flt.startswith("perm="):
                found_perms = flt[5:]
            idx += 2
            continue
        if tok.startswith("path="):
            found_path = tok[5:]
        elif tok.startswith("key="):
            found_key = tok[4:]
        elif tok.startswith("perm="):
            found_perms = tok[5:]
        idx += 1

    if found_key != key:
        return False

    norm_expected = os.path.normpath(path_str)
    if found_path is not None and os.path.normpath(found_path) == norm_expected:
        if found_perms is not None and not set(AUDIT_WATCH_PERMS).issubset(set(found_perms)):
            return False
        return True

    # Fallback para caminhos com espaços não escapados em saídas antigas do auditctl
    if f"-w {path_str} " in stripped and (f"-k {key}" in stripped or f"key={key}" in stripped):
        return True

    return False


# ---------------------------------------------------------------------------
# Gerenciador auditd (§11)
# ---------------------------------------------------------------------------


class LinuxAuditManager:
    """Gerencia regras `auditctl` e leitura incremental de `/var/log/audit/audit.log` (§11)."""

    def __init__(
        self,
        runner: Callable[..., Any] = subprocess.run,
        log_path: str | Path = DEFAULT_AUDIT_LOG_PATH,
        *,
        which: Callable[[str], str | None] = shutil.which,
    ) -> None:
        self._runner = runner
        self.log_path = Path(log_path)
        self._which = which

    @staticmethod
    def token_audit_key(token_id: str) -> str:
        """Gera chave única de auditoria por token (`mw_<token_id[:20]>`)."""
        part = _sanitize_key_part(token_id, field_name="token_id", max_len=20)
        return f"mw_{part}"

    @staticmethod
    def recon_audit_key(system_id: str) -> str:
        """Gera chave de auditoria para monitoramento de falhas EACCES/EPERM na raiz."""
        part = _sanitize_key_part(system_id, field_name="system_id", max_len=18)
        return f"mw_recon_{part}"

    def is_auditd_available(self) -> dict[str, Any]:
        """Verifica disponibilidade do binário `auditctl` e estado do daemon via `auditctl -s`."""
        auditctl_path = self._which("auditctl")
        if not auditctl_path:
            return {
                "available": False,
                "auditctl_path": None,
                "enabled": 0,
                "pid": 0,
                "lost": 0,
                "backlog": 0,
                "backlog_limit": 0,
                "raw": "",
                "detail": "auditctl binary not found in PATH",
            }

        proc = self._runner(["auditctl", "-s"], capture_output=True, text=True, check=False)
        raw = proc.stdout or ""
        metrics = _parse_auditctl_status(raw)
        available = proc.returncode == 0 and metrics["enabled"] > 0 and metrics["pid"] > 0

        if proc.returncode != 0:
            err = (proc.stderr or raw).strip()
            detail = f"auditctl -s failed (exit={proc.returncode}): {err}"
        elif metrics["enabled"] <= 0:
            detail = "audit subsystem is disabled (enabled=0)"
        elif metrics["pid"] <= 0:
            detail = "auditd daemon is not running (pid=0)"
        elif metrics["lost"] > 0:
            detail = f"auditd active (pid={metrics['pid']}) with {metrics['lost']} lost events"
        else:
            detail = f"auditd active (pid={metrics['pid']}, enabled={metrics['enabled']})"

        return {
            "available": available,
            "auditctl_path": auditctl_path,
            "enabled": metrics["enabled"],
            "pid": metrics["pid"],
            "lost": metrics["lost"],
            "backlog": metrics["backlog"],
            "backlog_limit": metrics["backlog_limit"],
            "raw": raw,
            "detail": detail,
        }

    def add_token_watch(
        self,
        path: str | Path,
        token_id: str,
        *,
        verify: bool = True,
    ) -> dict[str, Any]:
        """Instala regra `auditctl -w <path> -p rwxa -k <key>` e confirma presença via `auditctl -l`."""
        path_str = str(path)
        key = self.token_audit_key(token_id)
        cmd = ["auditctl", "-w", path_str, "-p", AUDIT_WATCH_PERMS, "-k", key]
        proc = self._runner(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip()
            raise RuntimeError(
                f"Failed to add auditctl watch for {path_str!r} (key={key}, exit={proc.returncode}): {err}"
            )

        verification: dict[str, Any] | None = None
        if verify:
            verification = self.verify_token_watch(path_str, token_id)
            if not verification["present"]:
                raise RuntimeError(
                    f"auditctl watch verification failed for {path_str!r} (key={key}): "
                    f"{verification['detail']}"
                )

        return {
            "ok": True,
            "path": path_str,
            "token_id": token_id,
            "key": key,
            "permissions": AUDIT_WATCH_PERMS,
            "verified": verify,
            "verification": verification,
        }

    def verify_token_watch(self, path: str | Path, token_id: str) -> dict[str, Any]:
        """Verifica em `auditctl -l` se a regra de watch do token está ativa."""
        path_str = str(path)
        key = self.token_audit_key(token_id)
        proc = self._runner(["auditctl", "-l"], capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip()
            return {
                "ok": False,
                "present": False,
                "path": path_str,
                "token_id": token_id,
                "key": key,
                "matched_rule": None,
                "detail": f"auditctl -l failed (exit={proc.returncode}): {err}",
            }

        stdout = proc.stdout or ""
        for line in stdout.splitlines():
            if _rule_matches_watch(line, path_str, key):
                return {
                    "ok": True,
                    "present": True,
                    "path": path_str,
                    "token_id": token_id,
                    "key": key,
                    "matched_rule": line.strip(),
                    "detail": "Watch rule present in auditctl -l",
                }

        return {
            "ok": False,
            "present": False,
            "path": path_str,
            "token_id": token_id,
            "key": key,
            "matched_rule": None,
            "detail": f"No auditctl rule found for path={path_str!r} key={key!r}",
        }

    def remove_token_watch(self, path: str | Path, token_id: str) -> bool:
        """Remove regra `auditctl -W <path> -p rwxa -k <key>`."""
        path_str = str(path)
        key = self.token_audit_key(token_id)
        cmd = ["auditctl", "-W", path_str, "-p", AUDIT_WATCH_PERMS, "-k", key]
        proc = self._runner(cmd, capture_output=True, text=True, check=False)
        return proc.returncode == 0

    def add_recon_root_watch(
        self,
        root_path: str | Path,
        system_id: str,
        *,
        arch: str = "b64",
    ) -> dict[str, Any]:
        """Configura regras de syscall em `root_path` para falhas `-EACCES` e `-EPERM` (§11)."""
        root_str = str(root_path)
        key = self.recon_audit_key(system_id)
        exit_codes = ("-EACCES", "-EPERM")
        commands: list[list[str]] = []

        for exit_code in exit_codes:
            cmd = [
                "auditctl",
                "-a",
                "always,exit",
                "-F",
                f"arch={arch}",
                "-S",
                RECON_SYSCALLS,
                "-F",
                f"exit={exit_code}",
                "-F",
                f"dir={root_str}",
                "-k",
                key,
            ]
            proc = self._runner(cmd, capture_output=True, text=True, check=False)
            if proc.returncode != 0:
                err = (proc.stderr or proc.stdout or "").strip()
                raise RuntimeError(
                    f"Failed to add auditctl recon rule ({exit_code}) for {root_str!r} "
                    f"(exit={proc.returncode}): {err}"
                )
            commands.append(cmd)

        return {
            "ok": True,
            "root_path": root_str,
            "system_id": system_id,
            "arch": arch,
            "key": key,
            "exit_codes": list(exit_codes),
            "commands": commands,
        }

    def remove_recon_root_watch(
        self,
        root_path: str | Path,
        system_id: str,
        *,
        arch: str = "b64",
    ) -> bool:
        """Remove regras de reconhecimento (`-EACCES` e `-EPERM`) previamente instaladas."""
        root_str = str(root_path)
        key = self.recon_audit_key(system_id)
        all_ok = True
        for exit_code in ("-EACCES", "-EPERM"):
            cmd = [
                "auditctl",
                "-d",
                "always,exit",
                "-F",
                f"arch={arch}",
                "-S",
                RECON_SYSCALLS,
                "-F",
                f"exit={exit_code}",
                "-F",
                f"dir={root_str}",
                "-k",
                key,
            ]
            proc = self._runner(cmd, capture_output=True, text=True, check=False)
            if proc.returncode != 0:
                all_ok = False
        return all_ok

    def read_audit_log_incremental(
        self,
        offset: int = 0,
        last_inode: int | None = None,
    ) -> dict[str, Any]:
        """Lê novas linhas de `log_path` detectando rotação (inode) e truncamento (§11)."""
        if offset < 0:
            raise ValueError("offset must be >= 0")

        st = os.stat(self.log_path)
        inode = int(st.st_ino)
        size = int(st.st_size)

        rotated = last_inode is not None and inode != last_inode
        truncated = (not rotated) and (size < offset)
        start_offset = 0 if (rotated or truncated) else offset

        with open(self.log_path, "rb") as fh:
            fh.seek(start_offset)
            chunk = fh.read()
            new_offset = fh.tell()

        text = chunk.decode("utf-8", errors="replace")
        lines = text.splitlines() if text else []

        return {
            "lines": lines,
            "new_offset": new_offset,
            "inode": inode,
            "rotated": rotated,
            "truncated": truncated,
        }


# ---------------------------------------------------------------------------
# Fallback inotify via ctypes libc (§11)
# ---------------------------------------------------------------------------


def _load_linux_libc() -> ctypes.CDLL:
    """Carrega `libc` no Linux com `use_errno=True` e assinaturas inotify seguras."""
    if not sys.platform.startswith("linux"):
        raise OSError(f"Linux inotify is only supported on Linux (current platform: {sys.platform})")

    candidates: list[str | None] = [None, "libc.so.6"]
    found = ctypes.util.find_library("c")
    if found and found not in candidates:
        candidates.append(found)

    last_err: Exception | None = None
    for name in candidates:
        try:
            lib = ctypes.CDLL(name, use_errno=True)
            if hasattr(lib, "inotify_init1") and hasattr(lib, "inotify_add_watch") and hasattr(lib, "inotify_rm_watch"):
                lib.inotify_init1.argtypes = [ctypes.c_int]
                lib.inotify_init1.restype = ctypes.c_int
                lib.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
                lib.inotify_add_watch.restype = ctypes.c_int
                lib.inotify_rm_watch.argtypes = [ctypes.c_int, ctypes.c_int]
                lib.inotify_rm_watch.restype = ctypes.c_int
                return lib
        except OSError as exc:
            last_err = exc

    raise OSError(f"Unable to locate Linux libc inotify symbols: {last_err}")


def decode_inotify_mask(mask: int) -> list[str]:
    """Converte bitmask inotify em lista legível de nomes de flags."""
    return [name for bit, name in _INOTIFY_FLAG_NAMES if mask & bit]


def _classify_inotify_kind(mask: int) -> tuple[str, str]:
    """Classifica bitmask inotify em `(kind, origin)` compatível com o Collector."""
    if mask & IN_Q_OVERFLOW:
        return "blind", "blind"
    if mask & (IN_DELETE_SELF | IN_MOVE_SELF | IN_DELETE | IN_MOVED_FROM):
        return "delete", "file"
    if mask & (IN_MODIFY | IN_ATTRIB | IN_CLOSE_WRITE):
        return "write", "file"
    if mask & (IN_ACCESS | IN_OPEN):
        return "read", "file"
    return "unknown", "file"


def parse_inotify_buffer(
    data: bytes,
    watches: dict[int, dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[int]]:
    """Faz parse de buffer bruto retornado por `os.read(inotify_fd, ...)` em eventos MelliWIRE.

    Retorna `(events, ignored_wds)` marcando explicitamente cada evento com:
    `process_name=None`, `process_id=None`, `limitation="inotify_fallback_no_process_info"` (§11).
    """
    events: list[dict[str, Any]] = []
    ignored_wds: list[int] = []
    pos = 0
    total = len(data)
    hdr_size = _INOTIFY_HEADER.size

    while pos + hdr_size <= total:
        wd, mask, cookie, name_len = _INOTIFY_HEADER.unpack_from(data, pos)
        pos += hdr_size
        if pos + name_len > total:
            break
        raw_name = data[pos : pos + name_len]
        pos += name_len

        name = raw_name.rstrip(b"\x00").decode("utf-8", errors="replace") if name_len else ""

        if mask == IN_IGNORED:
            ignored_wds.append(wd)
            continue

        if mask & IN_IGNORED:
            ignored_wds.append(wd)

        watch_info = watches.get(wd)
        watch_path = watch_info["path"] if watch_info else None
        token_id = watch_info["token_id"] if watch_info else None

        if watch_path and name:
            object_name = str(Path(watch_path) / name)
        else:
            object_name = watch_path

        kind, origin = _classify_inotify_kind(mask)
        events.append(
            {
                "token_id": token_id,
                "object_name": object_name,
                "kind": kind,
                "origin": origin,
                "source": "inotify",
                "mask": int(mask),
                "mask_names": decode_inotify_mask(mask),
                "wd": int(wd),
                "cookie": int(cookie),
                "name": name,
                "occurred_at": _utc_now_iso(),
                "user_sid": None,
                "user_name": None,
                "process_name": None,
                "process_id": None,
                "limitation": INOTIFY_LIMITATION,
            }
        )

    return events, ignored_wds


class InotifyFallbackWatcher:
    """Observador `inotify` de reserva via `ctypes` libc quando `auditd` está indisponível (§11).

    Limitação declarada (§11): sem `auditd`, o kernel não fornece processo ou PID no evento
    `inotify`; todos os eventos emitidos trazem `process_name=None`, `process_id=None` e
    `limitation="inotify_fallback_no_process_info"`.
    """

    def __init__(
        self,
        *,
        mask: int = DEFAULT_INOTIFY_MASK,
        libc: Any | None = None,
    ) -> None:
        self._libc = libc if libc is not None else _load_linux_libc()
        self._default_mask = int(mask)
        self._watches: dict[int, dict[str, Any]] = {}
        self._path_to_wd: dict[str, int] = {}

        fd = self._libc.inotify_init1(IN_NONBLOCK | IN_CLOEXEC)
        if fd < 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err))
        self._fd: int = int(fd)

    @property
    def closed(self) -> bool:
        return self._fd < 0

    def fileno(self) -> int:
        if self._fd < 0:
            raise ValueError("InotifyFallbackWatcher is closed")
        return self._fd

    def add_watch(
        self,
        path: str | Path,
        token_id: str | None = None,
        *,
        mask: int | None = None,
    ) -> int:
        """Registra um caminho no descritor `inotify` e retorna o watch descriptor (`wd`)."""
        if self._fd < 0:
            raise ValueError("InotifyFallbackWatcher is closed")

        path_str = str(path)
        effective_mask = self._default_mask if mask is None else int(mask)
        wd = self._libc.inotify_add_watch(
            self._fd,
            os.fsencode(path_str),
            ctypes.c_uint32(effective_mask),
        )
        if wd < 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err), path_str)

        wd_int = int(wd)
        self._watches[wd_int] = {
            "path": path_str,
            "token_id": token_id,
            "mask": effective_mask,
        }
        self._path_to_wd[path_str] = wd_int
        return wd_int

    def remove_watch(self, path_or_wd: str | Path | int) -> bool:
        """Remove watch pelo `wd` ou caminho monitorado."""
        if self._fd < 0:
            return False

        if isinstance(path_or_wd, int):
            wd = path_or_wd
        else:
            wd = self._path_to_wd.get(str(path_or_wd), -1)
            if wd < 0:
                return False

        rc = self._libc.inotify_rm_watch(self._fd, wd)
        info = self._watches.pop(wd, None)
        if info is not None:
            self._path_to_wd.pop(info["path"], None)
        return rc == 0

    def poll(self, timeout: float = 0.0, *, bufsize: int = 65536) -> list[dict[str, Any]]:
        """Aguarda eventos via `select.select` até `timeout` s e faz parse via `os.read`."""
        if self._fd < 0:
            raise ValueError("InotifyFallbackWatcher is closed")

        readable, _, _ = select.select([self._fd], [], [], timeout)
        if not readable:
            return []

        try:
            raw = os.read(self._fd, bufsize)
        except BlockingIOError:
            return []

        if not raw:
            return []

        events, ignored_wds = parse_inotify_buffer(raw, self._watches)
        for wd in ignored_wds:
            info = self._watches.pop(wd, None)
            if info is not None and self._path_to_wd.get(info["path"]) == wd:
                self._path_to_wd.pop(info["path"], None)
        return events

    def close(self) -> None:
        """Fecha o descritor `inotify` liberando recursos do kernel de forma idempotente."""
        if self._fd >= 0:
            fd = self._fd
            self._fd = -1
            self._watches.clear()
            self._path_to_wd.clear()
            try:
                os.close(fd)
            except OSError:
                pass

    def __enter__(self) -> InotifyFallbackWatcher:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

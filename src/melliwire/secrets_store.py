"""Proteção de segredos em repouso (DPAPI/ACLs) e caminhos fora do repositório (§5, §16)."""

from __future__ import annotations

import base64
import ctypes
import getpass
import json
import os
import platform
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Callable

DPAPI_PREFIX = "dpapi:"
ACL_PREFIX = "acl:"

_CRYPTPROTECT_UI_FORBIDDEN = 0x1


class SecretStoreError(RuntimeError):
    """Erro ao proteger ou recuperar segredos em repouso."""


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", ctypes.c_uint32),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
    ]


def _win_dpapi_protect(raw: bytes) -> bytes:
    """Protege bytes usando Windows DPAPI (CryptProtectData)."""
    if os.name != "nt":
        raise SecretStoreError("DPAPI nativo só está disponível no Windows.")
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    buf = (ctypes.c_ubyte * len(raw)).from_buffer_copy(raw) if raw else (ctypes.c_ubyte * 1)()
    in_blob = _DATA_BLOB(len(raw), buf if raw else None)
    out_blob = _DATA_BLOB()
    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "MelliWIRE",
        None,
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise SecretStoreError(f"CryptProtectData falhou (GetLastError={ctypes.get_last_error()}).")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def _win_dpapi_unprotect(cipher: bytes) -> bytes:
    """Desprotege bytes usando Windows DPAPI (CryptUnprotectData)."""
    if os.name != "nt":
        raise SecretStoreError("DPAPI nativo só está disponível no Windows.")
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    buf = (ctypes.c_ubyte * len(cipher)).from_buffer_copy(cipher) if cipher else (ctypes.c_ubyte * 1)()
    in_blob = _DATA_BLOB(len(cipher), buf if cipher else None)
    out_blob = _DATA_BLOB()
    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise SecretStoreError(f"CryptUnprotectData falhou (GetLastError={ctypes.get_last_error()}).")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def protect_secret(
    plaintext: str | bytes,
    *,
    backend: str = "auto",
    dpapi_protect: Callable[[bytes], bytes] | None = None,
) -> str:
    """Codifica/criptografa segredo em repouso usando DPAPI no Windows ou envelope ACL no POSIX."""
    raw = plaintext.encode("utf-8") if isinstance(plaintext, str) else bytes(plaintext)
    use_dpapi = backend == "dpapi" or (backend == "auto" and (os.name == "nt" or dpapi_protect is not None))
    if use_dpapi:
        fn = dpapi_protect or _win_dpapi_protect
        cipher = fn(raw)
        return DPAPI_PREFIX + base64.b64encode(cipher).decode("ascii")
    if backend not in ("auto", "acl"):
        raise ValueError(f"Backend de proteção inválido: {backend!r}")
    return ACL_PREFIX + base64.b64encode(raw).decode("ascii")


def unprotect_secret(
    stored: str,
    *,
    dpapi_unprotect: Callable[[bytes], bytes] | None = None,
) -> str:
    """Recupera segredo protegido em repouso (compatível com valores legados sem prefixo)."""
    if not isinstance(stored, str):
        raise TypeError("Valor armazenado deve ser string.")
    if stored.startswith(DPAPI_PREFIX):
        cipher = base64.b64decode(stored[len(DPAPI_PREFIX) :].encode("ascii"))
        fn = dpapi_unprotect or _win_dpapi_unprotect
        return fn(cipher).decode("utf-8")
    if stored.startswith(ACL_PREFIX):
        raw = base64.b64decode(stored[len(ACL_PREFIX) :].encode("ascii"))
        return raw.decode("utf-8")
    # Retrocompatibilidade com segredos em texto plano inseridos por testes legados
    return stored


def restrict_file_acl(path: str | Path) -> bool:
    """Aplica permissões restritas ao arquivo (0o600 no POSIX; icacls restrito no Windows)."""
    target = Path(path)
    if not target.exists():
        return False
    if os.name == "nt":
        user = os.environ.get("USERNAME") or getpass.getuser()
        try:
            proc = subprocess.run(
                ["icacls", str(target), "/inheritance:r", "/grant:r", f"{user}:(R,W)"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            return proc.returncode == 0
        except OSError:
            return False
    try:
        os.chmod(target, 0o600)
        return True
    except OSError:
        return False


def restrict_dir_acl(path: str | Path) -> bool:
    """Aplica permissões restritas ao diretório (0o700 no POSIX; icacls restrito no Windows)."""
    target = Path(path)
    if not target.exists():
        return False
    if os.name == "nt":
        user = os.environ.get("USERNAME") or getpass.getuser()
        try:
            proc = subprocess.run(
                ["icacls", str(target), "/inheritance:r", "/grant:r", f"{user}:(OI)(CI)F"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            return proc.returncode == 0
        except OSError:
            return False
    try:
        os.chmod(target, 0o700)
        return True
    except OSError:
        return False


def restrict_db_files(db_path: str | Path) -> list[Path]:
    """Restringe ACL do arquivo principal do SQLite e dos arquivos auxiliares WAL/SHM."""
    p = Path(db_path)
    restricted: list[Path] = []
    for candidate in (p, Path(f"{p}-wal"), Path(f"{p}-shm")):
        if candidate.exists() and restrict_file_acl(candidate):
            restricted.append(candidate)
    return restricted


def is_acl_restricted(path: str | Path) -> bool:
    """Verifica no POSIX se o arquivo não possui bits de grupo/outros (perm <= 0o600/0o700)."""
    target = Path(path)
    if not target.exists():
        return False
    if os.name == "nt":
        return True
    mode = stat.S_IMODE(target.stat().st_mode)
    return (mode & 0o077) == 0


def default_config_dir() -> Path:
    """Diretório padrão de configuração fora do repositório (§15)."""
    override = os.environ.get("MELLIWIRE_CONFIG_DIR")
    if override:
        return Path(override)
    if os.name == "nt":
        base = Path(os.environ.get("ProgramData", r"C:\ProgramData"))
    else:
        base = Path("/etc")
    return base / "melliwire"


def default_data_dir() -> Path:
    """Diretório padrão de dados/SQLite fora do repositório (§5)."""
    override = os.environ.get("MELLIWIRE_DATA_DIR")
    if override:
        return Path(override)
    if os.name == "nt":
        base = Path(os.environ.get("ProgramData", r"C:\ProgramData"))
    else:
        base = Path("/var/lib")
    return base / "melliwire"


def default_db_path() -> Path:
    """Caminho padrão do banco SQLite WAL."""
    override = os.environ.get("MELLIWIRE_DB_PATH")
    if override:
        return Path(override)
    return default_data_dir() / "melliwire.db"


def default_config_path() -> Path:
    """Caminho padrão do arquivo config.toml."""
    return default_config_dir() / "config.toml"


def ensure_outside_repo(target_path: str | Path, repo_root: str | Path | None) -> None:
    """Recusa armazenar banco/segredos dentro de uma raiz de repositório enrolada (§5)."""
    if repo_root is None or str(target_path) == ":memory:":
        return
    resolved_target = Path(target_path).resolve()
    resolved_root = Path(repo_root).resolve()
    if resolved_target == resolved_root or resolved_root in resolved_target.parents:
        raise ValueError(
            f"Politica de seguranca: '{resolved_target}' nao pode ficar dentro da raiz enrolada '{resolved_root}'."
        )


def resolve_secret_from_env(env_name: str, fallback_file: str | Path | None = None) -> str | None:
    """Lê segredo de variável de ambiente ou arquivo protegido por ACL/DPAPI."""
    val = os.environ.get(env_name)
    if val:
        return val
    if fallback_file:
        p = Path(fallback_file)
        if p.is_file():
            return unprotect_secret(p.read_text(encoding="utf-8").strip())
    return None


class SecretFileStore:
    """Armazenamento atômico em JSON com proteção de campos secretos por DPAPI/ACL."""

    def __init__(
        self,
        path: str | Path,
        *,
        secret_fields: tuple[str, ...] = ("host_key", "webhook_secret", "api_key"),
        backend: str = "auto",
        dpapi_protect: Callable[[bytes], bytes] | None = None,
        dpapi_unprotect: Callable[[bytes], bytes] | None = None,
    ):
        self.path = Path(path)
        self.secret_fields = set(secret_fields)
        self.backend = backend
        self._dpapi_protect = dpapi_protect
        self._dpapi_unprotect = dpapi_unprotect

    def save(self, data: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        restrict_dir_acl(self.path.parent)
        payload = {}
        for k, v in data.items():
            if k in self.secret_fields and isinstance(v, str) and v:
                payload[k] = protect_secret(v, backend=self.backend, dpapi_protect=self._dpapi_protect)
            else:
                payload[k] = v
        raw = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")

        fd, tmp_name = tempfile.mkstemp(prefix=".mw_sec_", dir=str(self.path.parent))
        tmp_path = Path(tmp_name)
        try:
            if os.name != "nt":
                os.fchmod(fd, 0o600)
            os.write(fd, raw)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_path, self.path)
        restrict_file_acl(self.path)

    def load(self) -> dict:
        if not self.path.is_file():
            return {}
        data = json.loads(self.path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return {}
        out = {}
        for k, v in data.items():
            if k in self.secret_fields and isinstance(v, str) and v:
                out[k] = unprotect_secret(v, dpapi_unprotect=self._dpapi_unprotect)
            else:
                out[k] = v
        return out


def runtime_os_name() -> str:
    """Normaliza nome do sistema operacional para 'windows' ou 'linux'."""
    sys_name = platform.system().lower()
    if sys_name.startswith("win"):
        return "windows"
    return "linux"

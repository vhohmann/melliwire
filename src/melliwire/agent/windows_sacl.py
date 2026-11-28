"""Camada de auditoria Windows do MelliWIRE: privilégios, SACL, auditpol e wevtutil (§10.1-§10.4).

Implementa controle nativo via `ctypes` (zero dependências externas) com estruturas
Win32 inspecionáveis também em sistemas POSIX e backends injetáveis para testes unitários
determinísticos em Linux/CI.
"""

from __future__ import annotations

import csv
import ctypes
import io
import logging
import os
import re
import subprocess
import unicodedata
from pathlib import Path
from typing import Any, Callable, Protocol

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constantes Win32 / Auditoria (§10.2, §10.3, §10.4)
# ---------------------------------------------------------------------------

# Subcategoria File System por GUID — imutável entre idiomas do Windows (§10.2)
FILE_SYSTEM_AUDIT_GUID = "{0CCE921D-69AE-11D9-BED3-505054503030}"

# Máscara mínima de SACL (§10.3): apenas ReadData | WriteData | Delete (0x10003).
# NUNCA usar FA / FILE_ALL_ACCESS / GENERIC_ALL para evitar ruído de leitura de atributos.
FILE_READ_DATA = 0x1
FILE_WRITE_DATA = 0x2
DELETE = 0x10000
MIN_SACL_MASK = FILE_READ_DATA | FILE_WRITE_DATA | DELETE  # 0x10003

# Constantes de segurança / ACL Win32
SACL_SECURITY_INFORMATION = 0x00000008
SE_FILE_OBJECT = 1
SET_AUDIT_SUCCESS = 5
SET_AUDIT_FAILURE = 6
REVOKE_ACCESS = 4

NO_INHERITANCE = 0x0
NO_MULTIPLE_TRUSTEE = 0
TRUSTEE_IS_SID = 0
TRUSTEE_IS_WELL_KNOWN_GROUP = 5

EVERYONE_SID = "S-1-1-0"

# Constantes de privilégio Win32 (§10.1)
SE_SECURITY_NAME = "SeSecurityPrivilege"
SE_PRIVILEGE_ENABLED = 0x00000002
TOKEN_QUERY = 0x0008
TOKEN_ADJUST_PRIVILEGES = 0x0020
TOKEN_INFORMATION_PRIVILEGES = 3  # TokenPrivileges

ERROR_SUCCESS = 0
ERROR_INSUFFICIENT_BUFFER = 122
ERROR_NOT_ALL_ASSIGNED = 1300

# EventIDs monitorados no log Security (§10.4)
SECURITY_EVENT_IDS: tuple[int, ...] = (4663, 4660, 4719, 4907, 4625, 4656, 1102)

# ---------------------------------------------------------------------------
# Tipos e Estruturas ctypes Win32 (ABI exata em Windows e inspecionáveis em POSIX)
# ---------------------------------------------------------------------------

DWORD = ctypes.c_uint32
ULONG = ctypes.c_uint32
LONG = ctypes.c_int32
BOOL = ctypes.c_int
HANDLE = ctypes.c_void_p
LPVOID = ctypes.c_void_p
LPCWSTR = ctypes.c_wchar_p
LPWSTR = ctypes.c_wchar_p
PSID = ctypes.c_void_p
PACL = ctypes.c_void_p
PSECURITY_DESCRIPTOR = ctypes.c_void_p


class LUID(ctypes.Structure):
    """Win32 LUID (`_LUID` em winnt.h)."""

    _fields_ = [
        ("LowPart", DWORD),
        ("HighPart", LONG),
    ]


class LUID_AND_ATTRIBUTES(ctypes.Structure):
    """Win32 LUID_AND_ATTRIBUTES (`_LUID_AND_ATTRIBUTES` em winnt.h)."""

    _fields_ = [
        ("Luid", LUID),
        ("Attributes", DWORD),
    ]


class TOKEN_PRIVILEGES(ctypes.Structure):
    """Win32 TOKEN_PRIVILEGES (`_TOKEN_PRIVILEGES` em winnt.h)."""

    _fields_ = [
        ("PrivilegeCount", DWORD),
        ("Privileges", LUID_AND_ATTRIBUTES * 1),
    ]


class TRUSTEE_W(ctypes.Structure):
    """Win32 TRUSTEE_W (`_TRUSTEE_W` em accctrl.h).

    `ptstrName` é declarado como `c_void_p` para suportar com segurança ponteiros
    `PSID` quando `TrusteeForm == TRUSTEE_IS_SID` sem tentar decodificar bytes de SID
    como string UTF-16.
    """

    _fields_ = [
        ("pMultipleTrustee", ctypes.c_void_p),
        ("MultipleTrusteeOperation", ctypes.c_int),
        ("TrusteeForm", ctypes.c_int),
        ("TrusteeType", ctypes.c_int),
        ("ptstrName", ctypes.c_void_p),
    ]


class EXPLICIT_ACCESS_W(ctypes.Structure):
    """Win32 EXPLICIT_ACCESS_W (`_EXPLICIT_ACCESS_W` em accctrl.h)."""

    _fields_ = [
        ("grfAccessPermissions", DWORD),
        ("grfAccessMode", ctypes.c_int),
        ("grfInheritance", DWORD),
        ("Trustee", TRUSTEE_W),
    ]


def build_explicit_access(
    sid_ptr: int | ctypes.c_void_p | None,
    *,
    access_mask: int = MIN_SACL_MASK,
    access_mode: int = SET_AUDIT_SUCCESS,
    inheritance: int = NO_INHERITANCE,
) -> EXPLICIT_ACCESS_W:
    """Constrói estrutura `EXPLICIT_ACCESS_W` para SID alvo (ex.: Everyone S-1-1-0)."""
    ptr_val = sid_ptr.value if isinstance(sid_ptr, ctypes.c_void_p) else sid_ptr
    trustee = TRUSTEE_W(
        pMultipleTrustee=None,
        MultipleTrusteeOperation=NO_MULTIPLE_TRUSTEE,
        TrusteeForm=TRUSTEE_IS_SID,
        TrusteeType=TRUSTEE_IS_WELL_KNOWN_GROUP,
        ptstrName=ptr_val,
    )
    return EXPLICIT_ACCESS_W(
        grfAccessPermissions=DWORD(access_mask).value,
        grfAccessMode=access_mode,
        grfInheritance=DWORD(inheritance).value,
        Trustee=trustee,
    )


# ---------------------------------------------------------------------------
# Carregamento protegido de DLLs Win32
# ---------------------------------------------------------------------------


def _load_win32_dlls() -> tuple[Any, Any]:
    """Carrega `kernel32` e `advapi32` com `use_last_error=True` e argtypes seguros."""
    if os.name != "nt":
        raise RuntimeError("Win32 ctypes API is only available on Windows (os.name == 'nt')")

    win_dll = getattr(ctypes, "WinDLL", None)
    if win_dll is None:
        raise RuntimeError("ctypes.WinDLL is unavailable in this Python runtime")

    kernel32 = win_dll("kernel32", use_last_error=True)
    advapi32 = win_dll("advapi32", use_last_error=True)

    # kernel32 signatures (64-bit safe)
    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = HANDLE
    kernel32.CloseHandle.argtypes = [HANDLE]
    kernel32.CloseHandle.restype = BOOL
    kernel32.LocalFree.argtypes = [HANDLE]
    kernel32.LocalFree.restype = HANDLE

    # advapi32 privilege signatures
    advapi32.OpenProcessToken.argtypes = [HANDLE, DWORD, ctypes.POINTER(HANDLE)]
    advapi32.OpenProcessToken.restype = BOOL
    advapi32.LookupPrivilegeValueW.argtypes = [LPCWSTR, LPCWSTR, ctypes.POINTER(LUID)]
    advapi32.LookupPrivilegeValueW.restype = BOOL
    advapi32.AdjustTokenPrivileges.argtypes = [
        HANDLE,
        BOOL,
        ctypes.POINTER(TOKEN_PRIVILEGES),
        DWORD,
        LPVOID,
        LPVOID,
    ]
    advapi32.AdjustTokenPrivileges.restype = BOOL
    advapi32.GetTokenInformation.argtypes = [
        HANDLE,
        DWORD,
        LPVOID,
        DWORD,
        ctypes.POINTER(DWORD),
    ]
    advapi32.GetTokenInformation.restype = BOOL

    # advapi32 SACL/SID signatures
    advapi32.ConvertStringSidToSidW.argtypes = [LPCWSTR, ctypes.POINTER(PSID)]
    advapi32.ConvertStringSidToSidW.restype = BOOL
    advapi32.ConvertSidToStringSidW.argtypes = [PSID, ctypes.POINTER(ctypes.c_void_p)]
    advapi32.ConvertSidToStringSidW.restype = BOOL
    advapi32.SetEntriesInAclW.argtypes = [
        ULONG,
        ctypes.POINTER(EXPLICIT_ACCESS_W),
        PACL,
        ctypes.POINTER(PACL),
    ]
    advapi32.SetEntriesInAclW.restype = DWORD
    advapi32.SetNamedSecurityInfoW.argtypes = [
        LPWSTR,
        DWORD,
        DWORD,
        PSID,
        PSID,
        PACL,
        PACL,
    ]
    advapi32.SetNamedSecurityInfoW.restype = DWORD
    advapi32.GetNamedSecurityInfoW.argtypes = [
        LPCWSTR,
        DWORD,
        DWORD,
        ctypes.POINTER(PSID),
        ctypes.POINTER(PSID),
        ctypes.POINTER(PACL),
        ctypes.POINTER(PACL),
        ctypes.POINTER(PSECURITY_DESCRIPTOR),
    ]
    advapi32.GetNamedSecurityInfoW.restype = DWORD
    advapi32.GetExplicitEntriesFromAclW.argtypes = [
        PACL,
        ctypes.POINTER(ULONG),
        ctypes.POINTER(ctypes.POINTER(EXPLICIT_ACCESS_W)),
    ]
    advapi32.GetExplicitEntriesFromAclW.restype = DWORD

    return kernel32, advapi32


# ---------------------------------------------------------------------------
# Privilégios e elevação (§10.1)
# ---------------------------------------------------------------------------


def is_admin() -> bool:
    """Retorna True se o processo está elevado (Admin no Windows ou euid==0 no POSIX)."""
    if os.name == "nt":
        try:
            shell32 = getattr(ctypes, "windll", None)
            if shell32 is None:
                return False
            return bool(shell32.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None:
        return False
    return bool(geteuid() == 0)


def _enable_security_privilege_with_api(
    kernel32: Any,
    advapi32: Any,
    *,
    get_last_error: Callable[[], int],
    set_last_error: Callable[[int], None],
) -> bool:
    """Núcleo testável de habilitação de `SeSecurityPrivilege`.

    Verifica explicitamente `GetLastError() == 0` após `AdjustTokenPrivileges`, pois
    a API Win32 retorna não-zero mesmo quando o privilégio não está atribuído
    (`ERROR_NOT_ALL_ASSIGNED == 1300`).
    """
    h_proc = kernel32.GetCurrentProcess()
    h_token = HANDLE()
    if not advapi32.OpenProcessToken(
        h_proc,
        TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
        ctypes.byref(h_token),
    ):
        return False

    try:
        luid = LUID()
        if not advapi32.LookupPrivilegeValueW(None, SE_SECURITY_NAME, ctypes.byref(luid)):
            return False

        tp = TOKEN_PRIVILEGES()
        tp.PrivilegeCount = 1
        tp.Privileges[0].Luid = luid
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED

        set_last_error(ERROR_SUCCESS)
        ok = advapi32.AdjustTokenPrivileges(
            h_token,
            False,
            ctypes.byref(tp),
            ctypes.sizeof(tp),
            None,
            None,
        )
        last_err = get_last_error()
        return bool(ok) and last_err == ERROR_SUCCESS
    finally:
        if h_token.value:
            kernel32.CloseHandle(h_token)


def enable_security_privilege() -> bool:
    """Habilita `SeSecurityPrivilege` no token do processo atual (§10.1).

    Retorna False de forma segura em sistemas não-Windows ou quando a conta não possui
    o privilégio (incluindo `ERROR_NOT_ALL_ASSIGNED`).
    """
    if os.name != "nt":
        return False
    try:
        kernel32, advapi32 = _load_win32_dlls()
        return _enable_security_privilege_with_api(
            kernel32,
            advapi32,
            get_last_error=ctypes.get_last_error,
            set_last_error=ctypes.set_last_error,
        )
    except (AttributeError, OSError, RuntimeError):
        return False


def has_security_privilege(*, require_enabled: bool = True) -> bool:
    """Verifica com segurança se `SeSecurityPrivilege` está presente/ativo no token.

    Retorna False de forma limpa em sistemas não-Windows.
    """
    if os.name != "nt":
        return False
    try:
        kernel32, advapi32 = _load_win32_dlls()
    except (AttributeError, OSError, RuntimeError):
        return False

    h_proc = kernel32.GetCurrentProcess()
    h_token = HANDLE()
    if not advapi32.OpenProcessToken(h_proc, TOKEN_QUERY, ctypes.byref(h_token)):
        return False

    try:
        target_luid = LUID()
        if not advapi32.LookupPrivilegeValueW(None, SE_SECURITY_NAME, ctypes.byref(target_luid)):
            return False

        needed = DWORD(0)
        advapi32.GetTokenInformation(
            h_token,
            TOKEN_INFORMATION_PRIVILEGES,
            None,
            0,
            ctypes.byref(needed),
        )
        if needed.value == 0:
            return False

        buf = ctypes.create_string_buffer(needed.value)
        if not advapi32.GetTokenInformation(
            h_token,
            TOKEN_INFORMATION_PRIVILEGES,
            buf,
            needed.value,
            ctypes.byref(needed),
        ):
            return False

        count = DWORD.from_buffer_copy(buf, 0).value
        offset = ctypes.sizeof(DWORD)
        step = ctypes.sizeof(LUID_AND_ATTRIBUTES)
        for i in range(count):
            pos = offset + i * step
            if pos + step > len(buf):
                break
            entry = LUID_AND_ATTRIBUTES.from_buffer_copy(buf, pos)
            if (
                entry.Luid.LowPart == target_luid.LowPart
                and entry.Luid.HighPart == target_luid.HighPart
            ):
                if not require_enabled:
                    return True
                return bool(entry.Attributes & SE_PRIVILEGE_ENABLED)
        return False
    except (AttributeError, OSError, ValueError):
        return False
    finally:
        if h_token.value:
            kernel32.CloseHandle(h_token)


# ---------------------------------------------------------------------------
# Backend SACL Win32 e Gerenciador (§10.3)
# ---------------------------------------------------------------------------


class SaclBackend(Protocol):
    """Interface de backend SACL para permitir injeção determinística em testes."""

    def enable_privilege(self) -> bool: ...

    def apply_audit_ace(
        self,
        path: str,
        sid: str,
        access_mask: int,
        access_mode: int = SET_AUDIT_SUCCESS,
    ) -> None: ...

    def get_sacl_entries(self, path: str) -> list[dict[str, Any]]: ...

    def revoke_audit_ace(self, path: str, sid: str) -> None: ...


class Win32SaclBackend:
    """Implementação Win32 real de SACL via `ctypes` (`advapi32` / `kernel32`)."""

    def __init__(self, kernel32: Any | None = None, advapi32: Any | None = None) -> None:
        self._kernel32 = kernel32
        self._advapi32 = advapi32

    def _dlls(self) -> tuple[Any, Any]:
        if self._kernel32 is not None and self._advapi32 is not None:
            return self._kernel32, self._advapi32
        return _load_win32_dlls()

    def enable_privilege(self) -> bool:
        if self._kernel32 is not None and self._advapi32 is not None:
            return _enable_security_privilege_with_api(
                self._kernel32,
                self._advapi32,
                get_last_error=getattr(ctypes, "get_last_error", lambda: 0),
                set_last_error=getattr(ctypes, "set_last_error", lambda _v: None),
            )
        return enable_security_privilege()

    def _string_to_sid(self, advapi32: Any, sid_str: str) -> PSID:
        p_sid = PSID()
        if not advapi32.ConvertStringSidToSidW(sid_str, ctypes.byref(p_sid)):
            err = ctypes.get_last_error() if hasattr(ctypes, "get_last_error") else 0
            raise OSError(f"ConvertStringSidToSidW({sid_str!r}) failed (WinError={err})")
        return p_sid

    def _sid_to_string(self, kernel32: Any, advapi32: Any, sid_ptr: int | None) -> str | None:
        if not sid_ptr:
            return None
        str_ptr = ctypes.c_void_p()
        if not advapi32.ConvertSidToStringSidW(PSID(sid_ptr), ctypes.byref(str_ptr)):
            return None
        try:
            return ctypes.wstring_at(str_ptr.value) if str_ptr.value else None
        finally:
            if str_ptr.value:
                kernel32.LocalFree(str_ptr)

    def apply_audit_ace(
        self,
        path: str,
        sid: str,
        access_mask: int,
        access_mode: int = SET_AUDIT_SUCCESS,
    ) -> None:
        kernel32, advapi32 = self._dlls()
        p_sid = self._string_to_sid(advapi32, sid)
        p_old_sacl = PACL()
        p_sd = PSECURITY_DESCRIPTOR()
        p_new_sacl = PACL()
        try:
            rc = advapi32.GetNamedSecurityInfoW(
                path,
                SE_FILE_OBJECT,
                SACL_SECURITY_INFORMATION,
                None,
                None,
                None,
                ctypes.byref(p_old_sacl),
                ctypes.byref(p_sd),
            )
            if rc != ERROR_SUCCESS:
                raise OSError(f"GetNamedSecurityInfoW failed on {path!r} (WinError={rc})")

            ea = build_explicit_access(
                p_sid,
                access_mask=access_mask,
                access_mode=access_mode,
                inheritance=NO_INHERITANCE,
            )
            rc = advapi32.SetEntriesInAclW(
                1,
                ctypes.byref(ea),
                p_old_sacl,
                ctypes.byref(p_new_sacl),
            )
            if rc != ERROR_SUCCESS:
                raise OSError(f"SetEntriesInAclW failed on {path!r} (WinError={rc})")

            rc = advapi32.SetNamedSecurityInfoW(
                path,
                SE_FILE_OBJECT,
                SACL_SECURITY_INFORMATION,
                None,
                None,
                None,
                p_new_sacl,
            )
            if rc != ERROR_SUCCESS:
                raise OSError(f"SetNamedSecurityInfoW failed on {path!r} (WinError={rc})")
        finally:
            if p_new_sacl.value:
                kernel32.LocalFree(p_new_sacl)
            if p_sd.value:
                kernel32.LocalFree(p_sd)
            if p_sid.value:
                kernel32.LocalFree(p_sid)

    def get_sacl_entries(self, path: str) -> list[dict[str, Any]]:
        kernel32, advapi32 = self._dlls()
        p_sacl = PACL()
        p_sd = PSECURITY_DESCRIPTOR()
        p_entries = ctypes.POINTER(EXPLICIT_ACCESS_W)()
        count = ULONG(0)
        try:
            rc = advapi32.GetNamedSecurityInfoW(
                path,
                SE_FILE_OBJECT,
                SACL_SECURITY_INFORMATION,
                None,
                None,
                None,
                ctypes.byref(p_sacl),
                ctypes.byref(p_sd),
            )
            if rc != ERROR_SUCCESS:
                raise OSError(f"GetNamedSecurityInfoW failed on {path!r} (WinError={rc})")

            if not p_sacl.value:
                return []

            rc = advapi32.GetExplicitEntriesFromAclW(
                p_sacl,
                ctypes.byref(count),
                ctypes.byref(p_entries),
            )
            if rc != ERROR_SUCCESS:
                raise OSError(f"GetExplicitEntriesFromAclW failed on {path!r} (WinError={rc})")

            result: list[dict[str, Any]] = []
            for idx in range(count.value):
                entry = p_entries[idx]
                sid_str: str | None = None
                if entry.Trustee.TrusteeForm == TRUSTEE_IS_SID:
                    sid_str = self._sid_to_string(kernel32, advapi32, entry.Trustee.ptstrName)
                result.append(
                    {
                        "sid": sid_str,
                        "access_mask": int(entry.grfAccessPermissions),
                        "access_mode": int(entry.grfAccessMode),
                        "inheritance": int(entry.grfInheritance),
                    }
                )
            return result
        finally:
            if p_entries:
                kernel32.LocalFree(ctypes.cast(p_entries, HANDLE))
            if p_sd.value:
                kernel32.LocalFree(p_sd)

    def revoke_audit_ace(self, path: str, sid: str) -> None:
        kernel32, advapi32 = self._dlls()
        p_sid = self._string_to_sid(advapi32, sid)
        p_old_sacl = PACL()
        p_sd = PSECURITY_DESCRIPTOR()
        p_new_sacl = PACL()
        try:
            rc = advapi32.GetNamedSecurityInfoW(
                path,
                SE_FILE_OBJECT,
                SACL_SECURITY_INFORMATION,
                None,
                None,
                None,
                ctypes.byref(p_old_sacl),
                ctypes.byref(p_sd),
            )
            if rc != ERROR_SUCCESS:
                raise OSError(f"GetNamedSecurityInfoW failed on {path!r} (WinError={rc})")

            if not p_old_sacl.value:
                return

            ea = build_explicit_access(
                p_sid,
                access_mask=0,
                access_mode=REVOKE_ACCESS,
                inheritance=NO_INHERITANCE,
            )
            rc = advapi32.SetEntriesInAclW(
                1,
                ctypes.byref(ea),
                p_old_sacl,
                ctypes.byref(p_new_sacl),
            )
            if rc != ERROR_SUCCESS:
                raise OSError(f"SetEntriesInAclW(REVOKE_ACCESS) failed on {path!r} (WinError={rc})")

            rc = advapi32.SetNamedSecurityInfoW(
                path,
                SE_FILE_OBJECT,
                SACL_SECURITY_INFORMATION,
                None,
                None,
                None,
                p_new_sacl,
            )
            if rc != ERROR_SUCCESS:
                raise OSError(f"SetNamedSecurityInfoW(revoke) failed on {path!r} (WinError={rc})")
        finally:
            if p_new_sacl.value:
                kernel32.LocalFree(p_new_sacl)
            if p_sd.value:
                kernel32.LocalFree(p_sd)
            if p_sid.value:
                kernel32.LocalFree(p_sid)


class WindowsSaclManager:
    """Gerencia aplicação, leitura de confirmação e revogação de SACL em iscas (§10.3)."""

    def __init__(
        self,
        backend: SaclBackend | None = None,
        *,
        ensure_privilege: bool = True,
    ) -> None:
        self._backend: SaclBackend = backend if backend is not None else Win32SaclBackend()
        self._ensure_privilege = ensure_privilege

    def apply_sacl(self, path: str | Path, *, verify: bool = True) -> dict[str, Any]:
        """Aplica ACE de auditoria de sucesso para Everyone com `MIN_SACL_MASK` (0x10003).

        Quando `verify=True` (padrão), relê o SACL imediatamente e levanta `RuntimeError`
        se os bits mínimos não estiverem presentes (§10.3: falha vira erro de plantio).
        """
        path_str = str(path)
        if self._ensure_privilege and not self._backend.enable_privilege():
            raise RuntimeError(
                f"Cannot apply SACL to {path_str!r}: failed to enable {SE_SECURITY_NAME}"
            )

        self._backend.apply_audit_ace(
            path_str,
            EVERYONE_SID,
            MIN_SACL_MASK,
            SET_AUDIT_SUCCESS,
        )

        verification: dict[str, Any] | None = None
        if verify:
            verification = self.verify_sacl(path_str)
            if not verification["ok"]:
                raise RuntimeError(
                    f"SACL read-back verification failed for {path_str!r}: "
                    f"expected mask 0x{MIN_SACL_MASK:x}, observed 0x{verification['mask']:x}, "
                    f"missing 0x{verification['missing_bits']:x} ({verification['detail']})"
                )

        return {
            "ok": True,
            "path": path_str,
            "sid": EVERYONE_SID,
            "mask": MIN_SACL_MASK,
            "access_mode": SET_AUDIT_SUCCESS,
            "verified": verify,
            "verification": verification,
        }

    def verify_sacl(self, path: str | Path) -> dict[str, Any]:
        """Relê o SACL do arquivo e verifica a presença de `MIN_SACL_MASK` para Everyone."""
        path_str = str(path)
        try:
            if self._ensure_privilege:
                # Tenta habilitar privilégio antes da leitura; se falhar, a leitura reportará erro
                self._backend.enable_privilege()
            entries = self._backend.get_sacl_entries(path_str)
        except Exception as exc:
            return {
                "ok": False,
                "present": False,
                "mask": 0,
                "missing_bits": MIN_SACL_MASK,
                "detail": f"Failed to read SACL: {exc}",
            }

        combined_mask = 0
        matched = False
        for entry in entries:
            sid = (entry.get("sid") or "").strip().upper()
            mode = int(entry.get("access_mode", -1))
            if sid == EVERYONE_SID and mode == SET_AUDIT_SUCCESS:
                matched = True
                combined_mask |= int(entry.get("access_mask", 0))

        if not matched:
            return {
                "ok": False,
                "present": False,
                "mask": 0,
                "missing_bits": MIN_SACL_MASK,
                "detail": "No Everyone (S-1-1-0) SET_AUDIT_SUCCESS ACE found in SACL",
            }

        missing_bits = MIN_SACL_MASK & ~combined_mask
        ok = missing_bits == 0
        detail = (
            f"SACL verified (mask=0x{combined_mask:x})"
            if ok
            else f"SACL incomplete: missing bits 0x{missing_bits:x} (observed 0x{combined_mask:x})"
        )
        return {
            "ok": ok,
            "present": True,
            "mask": combined_mask,
            "missing_bits": missing_bits,
            "detail": detail,
        }

    def remove_sacl(self, path: str | Path) -> bool:
        """Revoga a ACE de auditoria de Everyone (`REVOKE_ACCESS`) do arquivo."""
        path_str = str(path)
        if self._ensure_privilege and not self._backend.enable_privilege():
            return False
        self._backend.revoke_audit_ace(path_str, EVERYONE_SID)
        return True


# ---------------------------------------------------------------------------
# Política de Auditoria via auditpol (§10.2)
# ---------------------------------------------------------------------------

_NO_AUDIT_MARKERS = (
    "no auditing",
    "sem auditoria",
    "nenhuma auditoria",
    "sin auditoria",
    "keine uberwachung",
    "aucun audit",
    "none",
    "nenhum",
)
_SUCCESS_TOKENS = {
    "success",
    "exito",
    "sucesso",
    "acierto",
    "correcto",
    "erfolg",
    "succes",
    "reussite",
}
_FAILURE_TOKENS = {
    "failure",
    "falha",
    "error",
    "fallo",
    "fehler",
    "echec",
}


def _fold_ascii_lower(text: str) -> str:
    decomposed = unicodedata.normalize("NFKD", text)
    ascii_only = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    return ascii_only.strip().lower()


def _parse_auditpol_setting(setting_text: str) -> tuple[bool, bool]:
    """Interpreta texto localizado de `Inclusion Setting` do `auditpol /r`."""
    folded = _fold_ascii_lower(setting_text)
    if not folded or any(marker == folded or marker in folded for marker in _NO_AUDIT_MARKERS):
        return False, False
    words = set(re.findall(r"[a-z]+", folded))
    has_success = bool(words & _SUCCESS_TOKENS)
    has_failure = bool(words & _FAILURE_TOKENS)
    return has_success, has_failure


def _default_gpo_audit_detector() -> bool:
    """Verifica heurística local de política de auditoria gerenciada por GPO no Windows."""
    if os.name != "nt":
        return False
    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    gpo_audit_csv = (
        Path(system_root)
        / "System32"
        / "GroupPolicy"
        / "Machine"
        / "Microsoft"
        / "Windows NT"
        / "Audit"
        / "audit.csv"
    )
    try:
        if gpo_audit_csv.is_file():
            content = gpo_audit_csv.read_text(encoding="utf-8", errors="ignore")
            if FILE_SYSTEM_AUDIT_GUID.lower() in content.lower():
                return True
    except OSError:
        pass
    return False

def _decode_cmd_output(raw: bytes | str | None) -> str:
    """Decodifica stdout/stderr de comandos Windows (UTF-8 com fallback para OEM/cp850)."""
    if raw is None:
        return ""
    if isinstance(raw, str):
        return raw
    for enc in ("utf-8", "oem" if os.name == "nt" else "cp850"):
        try:
            return raw.decode(enc)
        except (LookupError, UnicodeDecodeError):
            continue
    return raw.decode("utf-8", errors="replace")                                                                

class AuditPolicyManager:
    """Consulta, habilita e detecta drift de GPO na política File System (§10.2)."""

    def __init__(
        self,
        runner: Callable[..., Any] = subprocess.run,
        *,
        gpo_detector: Callable[[], bool] | None = None,
    ) -> None:
        self._runner = runner
        self._gpo_detector = gpo_detector if gpo_detector is not None else _default_gpo_audit_detector

    def get_file_system_policy(self) -> dict[str, Any]:
        """Executa `auditpol /get /subcategory:{GUID} /r` e faz parsing independente de idioma."""
        cmd = [
            "auditpol",
            "/get",
            f"/subcategory:{FILE_SYSTEM_AUDIT_GUID}",
            "/r",
        ]
        proc = self._runner(cmd, capture_output=True, check=False)
        raw = _decode_cmd_output(proc.stdout)
        cleaned = raw.lstrip("\ufeff")

        guid_upper = FILE_SYSTEM_AUDIT_GUID.upper()
        rows = list(csv.reader(io.StringIO(cleaned)))
        header: list[str] | None = None
        matched_row: list[str] | None = None
        guid_col_idx: int | None = None

        for row in rows:
            if not row or not any(cell.strip() for cell in row):
                continue
            if header is None:
                header = row
            for idx, cell in enumerate(row):
                if cell.strip().upper() == guid_upper:
                    matched_row = row
                    guid_col_idx = idx
                    break
            if matched_row is not None:
                break

        setting = ""
        gpo_hint = False
        if matched_row is not None and guid_col_idx is not None:
            setting_idx = guid_col_idx + 1
            if header is not None and setting_idx >= len(matched_row):
                for h_idx, h_val in enumerate(header):
                    h_low = _fold_ascii_lower(h_val)
                    if ("setting" in h_low or "inclus" in h_low or "configura" in h_low) and "exclus" not in h_low:
                        setting_idx = h_idx
                        break
            if setting_idx < len(matched_row):
                setting = matched_row[setting_idx].strip()

            row_joined = _fold_ascii_lower(" ".join(matched_row))
            if "group policy" in row_joined or "politica de grupo" in row_joined or "gpo" in row_joined:
                gpo_hint = True

        success, failure = _parse_auditpol_setting(setting)
        # Para auditar eventos 4663/4660 de sucesso do SACL, Success precisa estar ativo.
        enabled = bool(success)
        gpo_managed = bool(gpo_hint or self._gpo_detector())

        return {
            "enabled": enabled,
            "success": success,
            "failure": failure,
            "setting": setting,
            "gpo_managed": gpo_managed,
            "raw": raw,
        }

    def ensure_file_system_policy(self, enable_if_off: bool = True) -> dict[str, Any]:
        """Habilita auditoria File System SOMENTE se estiver desligada e emite aviso (§10.2)."""
        before = self.get_file_system_policy()
        if before["enabled"]:
            return {
                "changed": False,
                "enabled": True,
                "before": before,
                "after": before,
                "warning": None,
                "gpo_managed": before["gpo_managed"],
            }

        if not enable_if_off:
            return {
                "changed": False,
                "enabled": False,
                "before": before,
                "after": before,
                "warning": None,
                "gpo_managed": before["gpo_managed"],
            }

        cmd = [
            "auditpol",
            "/set",
            f"/subcategory:{FILE_SYSTEM_AUDIT_GUID}",
            "/success:enable",
            "/failure:enable",
        ]
        proc = self._runner(cmd, capture_output=True, check=False)
        after = self.get_file_system_policy()

        gpo_managed = bool(after["gpo_managed"])
        if proc.returncode == 0 and after["enabled"]:
            warning = (
                "Machine-wide Windows File System audit policy "
                f"({FILE_SYSTEM_AUDIT_GUID}) was modified locally by MelliWIRE."
            )
            logger.warning(warning)
            changed = True
        elif proc.returncode == 0 and not after["enabled"]:
            gpo_managed = True
            warning = (
                "auditpol /set returned success, but File System audit policy remains disabled "
                "(likely overridden by Domain Group Policy / GPO)."
            )
            logger.warning(warning)
            changed = False
        else:
            err_detail = (_decode_cmd_output(proc.stderr) or _decode_cmd_output(proc.stdout)).strip()
            warning = (
                f"Failed to modify machine-wide File System audit policy "
                f"(exit={proc.returncode}): {err_detail}"
            )
            logger.warning(warning)
            changed = False

        return {
            "changed": changed,
            "enabled": after["enabled"],
            "before": before,
            "after": after,
            "warning": warning,
            "gpo_managed": gpo_managed,
            "returncode": proc.returncode,
        }

    def detect_gpo_drift(
        self,
        expected_enabled: bool = True,
        previous_state: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Detecta se GPO/alteração externa desabilitou ou sobrescreveu a política local (§10.2)."""
        current = self.get_file_system_policy()
        reasons: list[str] = []
        drifted = False
        gpo_override = False

        if expected_enabled and not current["enabled"]:
            drifted = True
            gpo_override = True
            reasons.append(
                f"File System audit policy is disabled (setting={current['setting']!r}), expected enabled"
            )

        if previous_state is not None:
            prev_enabled = bool(previous_state.get("enabled", False))
            prev_success = bool(previous_state.get("success", prev_enabled))
            prev_failure = bool(previous_state.get("failure", False))
            if prev_enabled and not current["enabled"]:
                drifted = True
                gpo_override = True
                reasons.append("Policy regressed from enabled to disabled since last check")
            elif prev_success and not current["success"]:
                drifted = True
                gpo_override = True
                reasons.append("Success auditing was turned off since last check")
            elif prev_failure and not current["failure"]:
                drifted = True
                gpo_override = True
                reasons.append("Failure auditing was turned off since last check")
            elif (
                previous_state.get("setting")
                and current["setting"]
                and previous_state["setting"] != current["setting"]
            ):
                drifted = True
                reasons.append(
                    f"Policy setting changed from {previous_state['setting']!r} to {current['setting']!r}"
                )

        if current["gpo_managed"]:
            gpo_override = True
            if not reasons:
                reasons.append("Effective policy is managed by GPO and cannot be guaranteed locally")

        blind = bool(expected_enabled and not current["enabled"])
        return {
            "drifted": drifted,
            "blind": blind,
            "gpo_override": gpo_override,
            "expected_enabled": expected_enabled,
            "current": current,
            "previous": previous_state,
            "reason": "; ".join(reasons) if reasons else "Policy matches expected state",
        }


# ---------------------------------------------------------------------------
# Leitura do Log Security via wevtutil (§10.4)
# ---------------------------------------------------------------------------


def build_security_events_query(
    after_record_id: int = 0,
    max_events: int = 256,
) -> list[str]:
    """Constrói comando exato `wevtutil qe Security` filtrado por EventIDs e EventRecordID."""
    if after_record_id < 0:
        raise ValueError("after_record_id must be >= 0")
    if max_events <= 0:
        raise ValueError("max_events must be > 0")

    id_expr = " or ".join(f"EventID={eid}" for eid in SECURITY_EVENT_IDS)
    xpath = f"*[System[({id_expr}) and (EventRecordID>{int(after_record_id)})]]"
    return [
        "wevtutil",
        "qe",
        "Security",
        f"/q:{xpath}",
        "/f:xml",
        "/rd:false",
        f"/c:{int(max_events)}",
    ]


def query_security_events_xml(
    after_record_id: int = 0,
    max_events: int = 256,
    runner: Callable[..., Any] = subprocess.run,
) -> bytes:
    """Executa `wevtutil qe Security` retornando o XML bruto (UTF-8 ou UTF-16) em bytes (§10.4)."""
    cmd = build_security_events_query(after_record_id=after_record_id, max_events=max_events)
    proc = runner(cmd, capture_output=True, check=False)
    if proc.returncode != 0:
        stderr = proc.stderr
        if isinstance(stderr, bytes):
            stderr_msg = stderr.decode("utf-8", errors="replace").strip()
        else:
            stderr_msg = str(stderr or "").strip()
        raise RuntimeError(f"wevtutil qe Security failed (exit={proc.returncode}): {stderr_msg}")

    out = proc.stdout
    if out is None:
        return b""
    if isinstance(out, str):
        return out.encode("utf-8")
    return bytes(out)


def query_latest_security_record_id(
    runner: Callable[..., Any] = subprocess.run,
) -> int | None:
    """Retorna o EventRecordID mais recente do canal Security para cold start do bookmark."""
    cmd = ["wevtutil", "qe", "Security", "/c:1", "/rd:true", "/f:xml"]
    try:
        proc = runner(cmd, capture_output=True, check=False)
    except OSError:
        return None
    if getattr(proc, "returncode", 1) != 0 or not getattr(proc, "stdout", None):
        return None
    raw = proc.stdout
    if isinstance(raw, bytes):
        text = raw.decode("utf-8", errors="ignore")
        if "\x00" in text:
            text = raw.decode("utf-16-le", errors="ignore")
    else:
        text = str(raw)
    match = re.search(r"<EventRecordID>(\d+)</EventRecordID>", text)
    return int(match.group(1)) if match else None

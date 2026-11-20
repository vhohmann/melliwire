"""Testes unitários e de integração Linux para a camada de auditoria nativa (§10, §11, §19)."""

from __future__ import annotations

import ctypes
import errno
import os
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from melliwire.agent import linux_audit, windows_sacl
from melliwire.agent.linux_audit import (
    DEFAULT_INOTIFY_MASK,
    IN_ACCESS,
    IN_ATTRIB,
    IN_DELETE_SELF,
    IN_MODIFY,
    IN_Q_OVERFLOW,
    INOTIFY_LIMITATION,
    InotifyFallbackWatcher,
    LinuxAuditManager,
    parse_inotify_buffer,
)
from melliwire.agent.windows_sacl import (
    DELETE,
    ERROR_NOT_ALL_ASSIGNED,
    ERROR_SUCCESS,
    EVERYONE_SID,
    EXPLICIT_ACCESS_W,
    FILE_READ_DATA,
    FILE_SYSTEM_AUDIT_GUID,
    FILE_WRITE_DATA,
    LUID,
    LUID_AND_ATTRIBUTES,
    MIN_SACL_MASK,
    REVOKE_ACCESS,
    SACL_SECURITY_INFORMATION,
    SE_FILE_OBJECT,
    SE_PRIVILEGE_ENABLED,
    SECURITY_EVENT_IDS,
    SET_AUDIT_FAILURE,
    SET_AUDIT_SUCCESS,
    TOKEN_PRIVILEGES,
    TRUSTEE_IS_SID,
    TRUSTEE_W,
    AuditPolicyManager,
    Win32SaclBackend,
    WindowsSaclManager,
    _enable_security_privilege_with_api,
    build_explicit_access,
    build_security_events_query,
    enable_security_privilege,
    has_security_privilege,
    is_admin,
    query_security_events_xml,
)


# ---------------------------------------------------------------------------
# Helpers de teste (fakes determinísticos para Win32 / subprocess)
# ---------------------------------------------------------------------------


class FakeSaclBackend:
    """Backend SACL em memória para testar roundtrip, falhas e revogação sem Windows."""

    def __init__(
        self,
        *,
        privilege_ok: bool = True,
        corrupt_mask_on_write: int | None = None,
        drop_on_write: bool = False,
        read_error: Exception | None = None,
    ) -> None:
        self.privilege_ok = privilege_ok
        self.corrupt_mask_on_write = corrupt_mask_on_write
        self.drop_on_write = drop_on_write
        self.read_error = read_error
        self.entries_by_path: dict[str, list[dict[str, Any]]] = {}
        self.applied_calls: list[tuple[str, str, int, int]] = []
        self.revoked_calls: list[tuple[str, str]] = []

    def enable_privilege(self) -> bool:
        return self.privilege_ok

    def apply_audit_ace(
        self,
        path: str,
        sid: str,
        access_mask: int,
        access_mode: int = SET_AUDIT_SUCCESS,
    ) -> None:
        self.applied_calls.append((path, sid, access_mask, access_mode))
        if self.drop_on_write:
            self.entries_by_path[path] = []
            return
        effective_mask = (
            self.corrupt_mask_on_write
            if self.corrupt_mask_on_write is not None
            else access_mask
        )
        entries = self.entries_by_path.setdefault(path, [])
        entries = [e for e in entries if not (e["sid"] == sid and e["access_mode"] == access_mode)]
        entries.append(
            {
                "sid": sid,
                "access_mask": effective_mask,
                "access_mode": access_mode,
                "inheritance": 0,
            }
        )
        self.entries_by_path[path] = entries

    def get_sacl_entries(self, path: str) -> list[dict[str, Any]]:
        if self.read_error is not None:
            raise self.read_error
        return list(self.entries_by_path.get(path, []))

    def revoke_audit_ace(self, path: str, sid: str) -> None:
        self.revoked_calls.append((path, sid))
        if path in self.entries_by_path:
            self.entries_by_path[path] = [
                e for e in self.entries_by_path[path] if e["sid"] != sid
            ]


def _completed(
    cmd: list[str],
    *,
    returncode: int = 0,
    stdout: str | bytes = "",
    stderr: str | bytes = "",
) -> subprocess.CompletedProcess[Any]:
    return subprocess.CompletedProcess(
        args=cmd,
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
    )


# ---------------------------------------------------------------------------
# 1. Windows SACL: Constantes, Estruturas ctypes e Privilégios (§10.1, §10.3)
# ---------------------------------------------------------------------------


def test_windows_sacl_constants_and_min_mask_not_fa() -> None:
    assert FILE_SYSTEM_AUDIT_GUID == "{0CCE921D-69AE-11D9-BED3-505054503030}"
    assert FILE_READ_DATA == 0x1
    assert FILE_WRITE_DATA == 0x2
    assert DELETE == 0x10000
    assert MIN_SACL_MASK == 0x10003
    assert MIN_SACL_MASK == (FILE_READ_DATA | FILE_WRITE_DATA | DELETE)

    # Nunca usar FA / FILE_ALL_ACCESS / GENERIC_ALL nem FILE_READ_ATTRIBUTES (§10.3)
    FILE_ALL_ACCESS = 0x001F01FF
    GENERIC_ALL = 0x10000000
    FILE_READ_ATTRIBUTES = 0x80
    assert MIN_SACL_MASK != FILE_ALL_ACCESS
    assert MIN_SACL_MASK != GENERIC_ALL
    assert (MIN_SACL_MASK & FILE_READ_ATTRIBUTES) == 0

    assert SACL_SECURITY_INFORMATION == 0x00000008
    assert SE_FILE_OBJECT == 1
    assert SET_AUDIT_SUCCESS == 5
    assert REVOKE_ACCESS == 4


def test_win32_ctypes_structure_layouts() -> None:
    assert [name for name, _ in LUID._fields_] == ["LowPart", "HighPart"]
    assert ctypes.sizeof(LUID) == 8

    assert [name for name, _ in LUID_AND_ATTRIBUTES._fields_] == ["Luid", "Attributes"]
    assert ctypes.sizeof(LUID_AND_ATTRIBUTES) == 12

    assert [name for name, _ in TOKEN_PRIVILEGES._fields_] == ["PrivilegeCount", "Privileges"]
    assert ctypes.sizeof(TOKEN_PRIVILEGES) == 16

    assert [name for name, _ in TRUSTEE_W._fields_] == [
        "pMultipleTrustee",
        "MultipleTrusteeOperation",
        "TrusteeForm",
        "TrusteeType",
        "ptstrName",
    ]
    assert [name for name, _ in EXPLICIT_ACCESS_W._fields_] == [
        "grfAccessPermissions",
        "grfAccessMode",
        "grfInheritance",
        "Trustee",
    ]

    # Construção segura de EXPLICIT_ACCESS_W também em Linux
    ea = build_explicit_access(0x1234, access_mask=MIN_SACL_MASK, access_mode=SET_AUDIT_SUCCESS)
    assert ea.grfAccessPermissions == MIN_SACL_MASK
    assert ea.grfAccessMode == SET_AUDIT_SUCCESS
    assert ea.grfInheritance == 0
    assert ea.Trustee.TrusteeForm == TRUSTEE_IS_SID
    assert ea.Trustee.ptstrName == 0x1234


def test_privilege_helpers_safe_on_posix_and_check_last_error(monkeypatch: pytest.MonkeyPatch) -> None:
    if os.name != "nt":
        assert has_security_privilege() is False
        assert enable_security_privilege() is False
        assert is_admin() == (os.geteuid() == 0)

        monkeypatch.setattr(os, "geteuid", lambda: 0)
        assert is_admin() is True
        monkeypatch.setattr(os, "geteuid", lambda: 1000)
        assert is_admin() is False

    # Testa explicitamente o comportamento crítico: AdjustTokenPrivileges retorna True
    # mesmo quando GetLastError() == ERROR_NOT_ALL_ASSIGNED (1300)!
    closed_handles: list[int] = []
    last_err_box = {"err": 0}

    class FakeKernel32:
        def GetCurrentProcess(self) -> int:
            return 0xCAFE

        def CloseHandle(self, h: ctypes.c_void_p) -> int:
            closed_handles.append(int(h.value or 0))
            return 1

    class FakeAdvapi32:
        def __init__(self, adjust_ret: int, err_after_adjust: int) -> None:
            self.adjust_ret = adjust_ret
            self.err_after_adjust = err_after_adjust
            self.seen_priv_name: str | None = None
            self.seen_tp_attrs: int | None = None

        def OpenProcessToken(self, _proc: int, _access: int, out_token: Any) -> int:
            out_token._obj.value = 0xBEEF
            return 1

        def LookupPrivilegeValueW(self, _sys: Any, name: str, out_luid: Any) -> int:
            self.seen_priv_name = name
            out_luid._obj.LowPart = 8
            out_luid._obj.HighPart = 0
            return 1

        def AdjustTokenPrivileges(
            self,
            _tok: Any,
            _disable_all: bool,
            tp_ptr: Any,
            _buf_len: int,
            _prev: Any,
            _ret_len: Any,
        ) -> int:
            self.seen_tp_attrs = tp_ptr._obj.Privileges[0].Attributes
            last_err_box["err"] = self.err_after_adjust
            return self.adjust_ret

    # Caso 1: sucesso real (return=1 e GetLastError()==0)
    adv_ok = FakeAdvapi32(adjust_ret=1, err_after_adjust=ERROR_SUCCESS)
    ok = _enable_security_privilege_with_api(
        FakeKernel32(),
        adv_ok,
        get_last_error=lambda: last_err_box["err"],
        set_last_error=lambda v: last_err_box.__setitem__("err", v),
    )
    assert ok is True
    assert adv_ok.seen_priv_name == "SeSecurityPrivilege"
    assert adv_ok.seen_tp_attrs == SE_PRIVILEGE_ENABLED
    assert closed_handles[-1] == 0xBEEF

    # Caso 2: AdjustTokenPrivileges retorna True, MAS GetLastError() == ERROR_NOT_ALL_ASSIGNED (1300)
    adv_not_assigned = FakeAdvapi32(adjust_ret=1, err_after_adjust=ERROR_NOT_ALL_ASSIGNED)
    ok_not_assigned = _enable_security_privilege_with_api(
        FakeKernel32(),
        adv_not_assigned,
        get_last_error=lambda: last_err_box["err"],
        set_last_error=lambda v: last_err_box.__setitem__("err", v),
    )
    assert ok_not_assigned is False
    assert closed_handles[-1] == 0xBEEF


# ---------------------------------------------------------------------------
# 2. WindowsSaclManager: apply, verify, mismatch -> RuntimeError, remove (§10.3)
# ---------------------------------------------------------------------------


def test_windows_sacl_manager_apply_verify_and_remove_roundtrip() -> None:
    backend = FakeSaclBackend()
    mgr = WindowsSaclManager(backend=backend)
    target = Path(r"C:\app\secrets\.env.backup")

    res = mgr.apply_sacl(target, verify=True)
    assert res["ok"] is True
    assert res["mask"] == MIN_SACL_MASK == 0x10003
    assert res["sid"] == EVERYONE_SID
    assert res["verified"] is True
    assert res["verification"]["ok"] is True
    assert res["verification"]["present"] is True
    assert res["verification"]["mask"] == 0x10003
    assert res["verification"]["missing_bits"] == 0

    assert backend.applied_calls == [(str(target), EVERYONE_SID, MIN_SACL_MASK, SET_AUDIT_SUCCESS)]

    # Leitura direta de confirmação
    ver = mgr.verify_sacl(target)
    assert ver["ok"] is True
    assert ver["present"] is True
    assert ver["mask"] == 0x10003
    assert ver["missing_bits"] == 0

    # Remoção do SACL
    assert mgr.remove_sacl(target) is True
    assert backend.revoked_calls == [(str(target), EVERYONE_SID)]

    # Após remoção, verificação detecta ausência (para detecção de blind §19.2)
    ver_after = mgr.verify_sacl(target)
    assert ver_after["ok"] is False
    assert ver_after["present"] is False
    assert ver_after["mask"] == 0
    assert ver_after["missing_bits"] == MIN_SACL_MASK


def test_windows_sacl_manager_raises_on_readback_mismatch_or_drop() -> None:
    # Caso A: leitura de volta retorna apenas ReadData|WriteData (falta DELETE = 0x10000)
    partial_backend = FakeSaclBackend(corrupt_mask_on_write=FILE_READ_DATA | FILE_WRITE_DATA)
    mgr_partial = WindowsSaclManager(backend=partial_backend)

    with pytest.raises(RuntimeError, match="verification failed"):
        mgr_partial.apply_sacl(r"C:\app\bait.conf", verify=True)

    ver = mgr_partial.verify_sacl(r"C:\app\bait.conf")
    assert ver["ok"] is False
    assert ver["present"] is True
    assert ver["mask"] == 0x3
    assert ver["missing_bits"] == DELETE

    # Caso B: escrita silenciosamente descartada (nenhuma ACE lida de volta)
    drop_backend = FakeSaclBackend(drop_on_write=True)
    mgr_drop = WindowsSaclManager(backend=drop_backend)

    with pytest.raises(RuntimeError, match="verification failed"):
        mgr_drop.apply_sacl(r"C:\app\bait2.conf", verify=True)

    # Caso C: ACE existente é apenas de FAILURE (ou outro SID), não SET_AUDIT_SUCCESS de Everyone
    wrong_mode_backend = FakeSaclBackend()
    wrong_mode_backend.entries_by_path[r"C:\app\bait3.conf"] = [
        {"sid": EVERYONE_SID, "access_mask": MIN_SACL_MASK, "access_mode": SET_AUDIT_FAILURE},
        {"sid": "S-1-5-18", "access_mask": MIN_SACL_MASK, "access_mode": SET_AUDIT_SUCCESS},
    ]
    ver_wrong = WindowsSaclManager(backend=wrong_mode_backend).verify_sacl(r"C:\app\bait3.conf")
    assert ver_wrong["ok"] is False
    assert ver_wrong["present"] is False
    assert ver_wrong["missing_bits"] == MIN_SACL_MASK

    # Caso D: falha ao habilitar SeSecurityPrivilege bloqueia plantio
    no_priv_backend = FakeSaclBackend(privilege_ok=False)
    with pytest.raises(RuntimeError, match="SeSecurityPrivilege"):
        WindowsSaclManager(backend=no_priv_backend).apply_sacl(r"C:\app\bait4.conf")


def test_win32_backend_guarded_cleanly_on_non_windows() -> None:
    if os.name != "nt":
        backend = Win32SaclBackend()
        with pytest.raises(RuntimeError, match="Windows"):
            backend.apply_audit_ace("/tmp/file", EVERYONE_SID, MIN_SACL_MASK)


# ---------------------------------------------------------------------------
# 3. AuditPolicyManager (EN / PT-BR / ensure / GPO drift) e wevtutil (§10.2, §10.4)
# ---------------------------------------------------------------------------


def test_audit_policy_parses_english_and_portuguese_csv() -> None:
    en_csv = (
        "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting\r\n"
        f"SRV01,System,File System,{FILE_SYSTEM_AUDIT_GUID},Success and Failure,\r\n"
    )
    seen_cmds: list[list[str]] = []

    def runner_en(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen_cmds.append(cmd)
        return _completed(cmd, stdout=en_csv)

    mgr_en = AuditPolicyManager(runner=runner_en, gpo_detector=lambda: False)
    pol_en = mgr_en.get_file_system_policy()
    assert seen_cmds == [["auditpol", "/get", f"/subcategory:{FILE_SYSTEM_AUDIT_GUID}", "/r"]]
    assert pol_en["enabled"] is True
    assert pol_en["success"] is True
    assert pol_en["failure"] is True
    assert pol_en["setting"] == "Success and Failure"
    assert pol_en["gpo_managed"] is False
    assert FILE_SYSTEM_AUDIT_GUID in pol_en["raw"]

    # Português (pt-BR) com BOM UTF-8 e acentuação
    pt_cases = [
        ("Êxito e Falha", True, True, True),
        ("Êxito", True, True, False),
        ("Falha", False, False, True),
        ("Sem Auditoria", False, False, False),
    ]
    for setting_str, exp_enabled, exp_success, exp_failure in pt_cases:
        pt_csv = (
            "\ufeffNome do Computador,Destino da Política,Subcategoria,GUID da Subcategoria,"
            "Configuração de Inclusão,Configuração de Exclusão\r\n"
            f"HOST-BR,Sistema,Sistema de Arquivos,{FILE_SYSTEM_AUDIT_GUID},{setting_str},\r\n"
        )
        mgr_pt = AuditPolicyManager(
            runner=lambda cmd, _out=pt_csv, **_kw: _completed(cmd, stdout=_out),
            gpo_detector=lambda: False,
        )
        pol = mgr_pt.get_file_system_policy()
        assert pol["enabled"] is exp_enabled, setting_str
        assert pol["success"] is exp_success, setting_str
        assert pol["failure"] is exp_failure, setting_str
        assert pol["setting"] == setting_str


def test_audit_policy_enables_only_when_off_and_emits_warning() -> None:
    # Caso 1: já ligada -> NÃO chama auditpol /set
    calls_on: list[list[str]] = []
    csv_on = (
        "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting\n"
        f"SRV01,System,File System,{FILE_SYSTEM_AUDIT_GUID},Success,\n"
    )

    def runner_already_on(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        calls_on.append(cmd)
        return _completed(cmd, stdout=csv_on)

    mgr_on = AuditPolicyManager(runner=runner_already_on, gpo_detector=lambda: False)
    res_on = mgr_on.ensure_file_system_policy(enable_if_off=True)
    assert res_on["changed"] is False
    assert res_on["enabled"] is True
    assert res_on["warning"] is None
    assert len(calls_on) == 1
    assert calls_on[0][1] == "/get"

    # Caso 2: desligada -> chama auditpol /set e avisa que política da máquina foi alterada
    state = {"enabled": False}
    calls_toggle: list[list[str]] = []

    def runner_toggle(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        calls_toggle.append(cmd)
        if "/set" in cmd:
            state["enabled"] = True
            return _completed(cmd, stdout="The command was successfully executed.\n")
        setting = "Success and Failure" if state["enabled"] else "No Auditing"
        out = (
            "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting\n"
            f"SRV01,System,File System,{FILE_SYSTEM_AUDIT_GUID},{setting},\n"
        )
        return _completed(cmd, stdout=out)

    mgr_toggle = AuditPolicyManager(runner=runner_toggle, gpo_detector=lambda: False)
    res_off = mgr_toggle.ensure_file_system_policy(enable_if_off=True)
    assert res_off["changed"] is True
    assert res_off["before"]["enabled"] is False
    assert res_off["after"]["enabled"] is True
    assert res_off["enabled"] is True
    assert res_off["warning"] is not None
    assert "audit policy" in res_off["warning"].lower()
    assert any("/set" in c and "/success:enable" in c for c in calls_toggle)


def test_audit_policy_detects_gpo_drift() -> None:
    csv_enabled = (
        "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting\n"
        f"SRV01,System,File System,{FILE_SYSTEM_AUDIT_GUID},Success and Failure,\n"
    )
    csv_disabled = (
        "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting\n"
        f"SRV01,System,File System,{FILE_SYSTEM_AUDIT_GUID},No Auditing,\n"
    )

    current_csv = {"text": csv_enabled}
    mgr = AuditPolicyManager(
        runner=lambda cmd, **_kw: _completed(cmd, stdout=current_csv["text"]),
        gpo_detector=lambda: False,
    )
    prev = mgr.get_file_system_policy()
    assert prev["enabled"] is True

    # Sem drift enquanto política permanece ativa
    ok_check = mgr.detect_gpo_drift(expected_enabled=True, previous_state=prev)
    assert ok_check["drifted"] is False
    assert ok_check["blind"] is False
    assert ok_check["gpo_override"] is False

    # Simula gpupdate/GPO sobrescrevendo política local para No Auditing (§10.2, §19.2)
    current_csv["text"] = csv_disabled
    drift = mgr.detect_gpo_drift(expected_enabled=True, previous_state=prev)
    assert drift["drifted"] is True
    assert drift["blind"] is True
    assert drift["gpo_override"] is True
    assert drift["current"]["enabled"] is False


def test_query_security_events_xml_command_and_bytes_return() -> None:
    cmd = build_security_events_query(after_record_id=4200, max_events=128)
    assert cmd[:3] == ["wevtutil", "qe", "Security"]
    assert "/f:xml" in cmd
    assert "/rd:false" in cmd
    assert "/c:128" in cmd

    q_arg = next(arg for arg in cmd if arg.startswith("/q:"))
    for eid in SECURITY_EVENT_IDS:
        assert f"EventID={eid}" in q_arg
    assert "EventRecordID>4200" in q_arg

    # Preserva XML bruto em UTF-16 LE bytes
    sample_utf16 = "<Event><System><EventID>4663</EventID></System></Event>".encode("utf-16")
    captured: list[list[str]] = []

    def fake_runner(c: list[str], **_kw: Any) -> subprocess.CompletedProcess[bytes]:
        captured.append(c)
        return _completed(c, returncode=0, stdout=sample_utf16)

    raw = query_security_events_xml(after_record_id=100, max_events=64, runner=fake_runner)
    assert raw == sample_utf16
    assert isinstance(raw, bytes)
    assert captured[0][0:3] == ["wevtutil", "qe", "Security"]
    assert "/c:64" in captured[0]

    # Erro do wevtutil levanta RuntimeError
    with pytest.raises(RuntimeError, match="wevtutil"):
        query_security_events_xml(
            runner=lambda c, **_kw: _completed(c, returncode=5, stderr=b"Access is denied.")
        )

    with pytest.raises(ValueError):
        build_security_events_query(after_record_id=-1)
    with pytest.raises(ValueError):
        build_security_events_query(max_events=0)


# ---------------------------------------------------------------------------
# 4. LinuxAuditManager: auditctl rules, recon watches, incremental log (§11)
# ---------------------------------------------------------------------------


def test_linux_audit_token_key_and_availability() -> None:
    key = LinuxAuditManager.token_audit_key("tok_1234567890abcdef_extra")
    assert key.startswith("mw_")
    assert len(key) <= 23
    assert key == "mw_tok_1234567890abcdef"
    assert LinuxAuditManager.token_audit_key("a") != LinuxAuditManager.token_audit_key("b")

    with pytest.raises(ValueError):
        LinuxAuditManager.token_audit_key("")

    # auditctl ausente
    mgr_missing = LinuxAuditManager(which=lambda _name: None)
    st_missing = mgr_missing.is_auditd_available()
    assert st_missing["available"] is False
    assert st_missing["auditctl_path"] is None

    # auditctl ativo (formato moderno)
    status_out = (
        "enabled 1\n"
        "failure 1\n"
        "pid 777\n"
        "rate_limit 0\n"
        "backlog_limit 8192\n"
        "lost 2\n"
        "backlog 1\n"
    )
    mgr_ok = LinuxAuditManager(
        runner=lambda cmd, **_kw: _completed(cmd, stdout=status_out),
        which=lambda _name: "/sbin/auditctl",
    )
    st_ok = mgr_ok.is_auditd_available()
    assert st_ok["available"] is True
    assert st_ok["enabled"] == 1
    assert st_ok["pid"] == 777
    assert st_ok["lost"] == 2
    assert st_ok["backlog_limit"] == 8192

    # auditd parado (pid=0) -> indisponível
    mgr_stopped = LinuxAuditManager(
        runner=lambda cmd, **_kw: _completed(cmd, stdout="enabled 1\npid 0\nlost 0\n"),
        which=lambda _name: "/sbin/auditctl",
    )
    assert mgr_stopped.is_auditd_available()["available"] is False


def test_linux_audit_add_verify_remove_watch_rules() -> None:
    rules: list[str] = []
    calls: list[list[str]] = []

    def fake_auditctl(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        if cmd[1] == "-w":
            # Simula saída normalizada do auditctl >= 3.x e clássica
            path_arg = cmd[2]
            perms_arg = cmd[4]
            key_arg = cmd[6]
            rules.append(f"-w {path_arg} -p {perms_arg} -k {key_arg}")
            return _completed(cmd)
        if cmd[1] == "-l":
            return _completed(cmd, stdout="\n".join(rules) + ("\n" if rules else ""))
        if cmd[1] == "-W":
            path_arg = cmd[2]
            key_arg = cmd[6]
            rules[:] = [r for r in rules if not (path_arg in r and key_arg in r)]
            return _completed(cmd)
        return _completed(cmd, returncode=1, stderr="unknown op")

    mgr = LinuxAuditManager(runner=fake_auditctl, which=lambda _: "/sbin/auditctl")
    target = "/srv/app/config/.db_creds.env"
    token_id = "tok_linux_01"
    expected_key = mgr.token_audit_key(token_id)

    res = mgr.add_token_watch(target, token_id)
    assert res["ok"] is True
    assert res["key"] == expected_key
    assert res["verified"] is True
    assert calls[0] == ["auditctl", "-w", target, "-p", "rwxa", "-k", expected_key]
    assert calls[1] == ["auditctl", "-l"]

    # Verifica também sintaxe normalizada de auditctl >= 3.x
    rules[:] = [f"-a always,exit -S all -F path={target} -F perm=rwxa -F key={expected_key}"]
    ver_modern = mgr.verify_token_watch(target, token_id)
    assert ver_modern["ok"] is True
    assert ver_modern["present"] is True

    # Remoção
    assert mgr.remove_token_watch(target, token_id) is True
    assert calls[-1] == ["auditctl", "-W", target, "-p", "rwxa", "-k", expected_key]
    assert mgr.verify_token_watch(target, token_id)["present"] is False

    # Se auditctl -l não listar a regra após -w, add_token_watch falha explicitamente
    mgr_broken = LinuxAuditManager(
        runner=lambda cmd, **_kw: _completed(cmd, stdout="No rules\n" if cmd[1] == "-l" else ""),
        which=lambda _: "/sbin/auditctl",
    )
    with pytest.raises(RuntimeError, match="verification failed"):
        mgr_broken.add_token_watch(target, token_id)


def test_linux_audit_recon_root_watch_rules() -> None:
    calls: list[list[str]] = []

    def fake_auditctl(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        return _completed(cmd)

    mgr = LinuxAuditManager(runner=fake_auditctl, which=lambda _: "/sbin/auditctl")
    res = mgr.add_recon_root_watch("/srv/payments", "sys-payments-01")
    assert res["ok"] is True
    assert res["exit_codes"] == ["-EACCES", "-EPERM"]
    assert len(calls) == 2

    key = mgr.recon_audit_key("sys-payments-01")
    assert calls[0] == [
        "auditctl",
        "-a",
        "always,exit",
        "-F",
        "arch=b64",
        "-S",
        "open,openat,openat2",
        "-F",
        "exit=-EACCES",
        "-F",
        "dir=/srv/payments",
        "-k",
        key,
    ]
    assert calls[1] == [
        "auditctl",
        "-a",
        "always,exit",
        "-F",
        "arch=b64",
        "-S",
        "open,openat,openat2",
        "-F",
        "exit=-EPERM",
        "-F",
        "dir=/srv/payments",
        "-k",
        key,
    ]


def test_linux_audit_log_incremental_rotation_and_truncation(tmp_path: Path) -> None:
    log_file = tmp_path / "audit.log"
    log_file.write_text(
        "type=SYSCALL msg=audit(1700000001.100:1): syscall=257 key=\"mw_tok1\"\n"
        "type=PATH msg=audit(1700000001.100:1): name=\"/srv/secret.env\"\n",
        encoding="utf-8",
    )
    mgr = LinuxAuditManager(log_path=log_file)

    # 1. Leitura inicial
    r1 = mgr.read_audit_log_incremental(offset=0, last_inode=None)
    assert len(r1["lines"]) == 2
    assert r1["rotated"] is False
    assert r1["truncated"] is False
    assert r1["new_offset"] == log_file.stat().st_size
    inode1 = r1["inode"]

    # 2. Append incremental (lê apenas linha nova)
    with open(log_file, "a", encoding="utf-8") as fh:
        fh.write("type=SYSCALL msg=audit(1700000002.200:2): syscall=257 key=\"mw_tok1\"\n")
    r2 = mgr.read_audit_log_incremental(offset=r1["new_offset"], last_inode=inode1)
    assert len(r2["lines"]) == 1
    assert "audit(1700000002.200:2)" in r2["lines"][0]
    assert r2["rotated"] is False
    assert r2["truncated"] is False
    assert r2["inode"] == inode1

    # 3. Sem novas linhas
    r_idle = mgr.read_audit_log_incremental(offset=r2["new_offset"], last_inode=inode1)
    assert r_idle["lines"] == []
    assert r_idle["new_offset"] == r2["new_offset"]
    assert r_idle["rotated"] is False
    assert r_idle["truncated"] is False

    # 4. Truncamento in-place (mesmo inode, tamanho menor que offset)
    with open(log_file, "w", encoding="utf-8") as fh:
        fh.write("type=SYSCALL msg=audit(1700000003.300:3): truncated=1\n")
    r3 = mgr.read_audit_log_incremental(offset=r2["new_offset"], last_inode=inode1)
    assert r3["truncated"] is True
    assert r3["rotated"] is False
    assert r3["inode"] == inode1
    assert len(r3["lines"]) == 1
    assert "truncated=1" in r3["lines"][0]

    # 5. Rotação de log (rename do arquivo antigo + criação de novo arquivo com novo inode)
    rotated_archive = tmp_path / "audit.log.1"
    log_file.rename(rotated_archive)
    log_file.write_text(
        "type=SYSCALL msg=audit(1700000004.400:4): rotated=1\n",
        encoding="utf-8",
    )
    r4 = mgr.read_audit_log_incremental(offset=r3["new_offset"], last_inode=inode1)
    assert r4["rotated"] is True
    assert r4["truncated"] is False
    assert r4["inode"] != inode1
    assert len(r4["lines"]) == 1
    assert "rotated=1" in r4["lines"][0]


# ---------------------------------------------------------------------------
# 5. REAL InotifyFallbackWatcher test on Linux (§11)
# ---------------------------------------------------------------------------


def test_parse_inotify_buffer_overflow_and_multi_event() -> None:
    hdr = struct.Struct("iIII")
    watches = {1: {"path": "/srv/bait.env", "token_id": "tok_ino_1", "mask": DEFAULT_INOTIFY_MASK}}

    buf = (
        hdr.pack(1, IN_ACCESS, 0, 0)
        + hdr.pack(-1, IN_Q_OVERFLOW, 0, 0)
        + hdr.pack(1, IN_DELETE_SELF, 0, 0)
    )
    events, ignored = parse_inotify_buffer(buf, watches)
    assert ignored == []
    assert len(events) == 3

    assert events[0]["kind"] == "read"
    assert events[0]["token_id"] == "tok_ino_1"
    assert events[0]["process_name"] is None
    assert events[0]["process_id"] is None
    assert events[0]["limitation"] == INOTIFY_LIMITATION

    assert events[1]["kind"] == "blind"
    assert events[1]["origin"] == "blind"
    assert "IN_Q_OVERFLOW" in events[1]["mask_names"]
    assert events[1]["limitation"] == INOTIFY_LIMITATION

    assert events[2]["kind"] == "delete"
    assert "IN_DELETE_SELF" in events[2]["mask_names"]


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Real inotify requires Linux")
def test_real_linux_inotify_fallback_watcher_end_to_end(tmp_path: Path) -> None:
    bait_file = tmp_path / "db_replica.env"
    bait_file.write_text("DB_HOST=10.0.0.5\n", encoding="utf-8")

    watcher = InotifyFallbackWatcher()
    fd_num = watcher.fileno()
    assert fd_num >= 0
    assert watcher.closed is False

    try:
        wd = watcher.add_watch(bait_file, token_id="tok_inotify_live")
        assert wd >= 1

        # Nenhum evento antes do acesso
        assert watcher.poll(timeout=0.05) == []

        # 1. Leitura real -> IN_ACCESS
        _ = bait_file.read_text(encoding="utf-8")
        read_events = watcher.poll(timeout=1.0)
        assert len(read_events) >= 1
        access_ev = next((e for e in read_events if e["mask"] & IN_ACCESS), None)
        assert access_ev is not None
        assert access_ev["kind"] == "read"
        assert access_ev["token_id"] == "tok_inotify_live"
        assert access_ev["object_name"] == str(bait_file)
        assert access_ev["process_name"] is None
        assert access_ev["process_id"] is None
        assert access_ev["limitation"] == "inotify_fallback_no_process_info"
        assert "IN_ACCESS" in access_ev["mask_names"]

        # 2. Escrita real -> IN_MODIFY
        with open(bait_file, "a", encoding="utf-8") as fh:
            fh.write("EXTRA_KEY=1\n")
        write_events = watcher.poll(timeout=1.0)
        assert len(write_events) >= 1
        modify_ev = next((e for e in write_events if e["mask"] & IN_MODIFY), None)
        assert modify_ev is not None
        assert modify_ev["kind"] == "write"
        assert modify_ev["token_id"] == "tok_inotify_live"
        assert modify_ev["object_name"] == str(bait_file)
        assert modify_ev["process_name"] is None
        assert modify_ev["process_id"] is None
        assert modify_ev["limitation"] == "inotify_fallback_no_process_info"
        assert "IN_MODIFY" in modify_ev["mask_names"]

        # 3. Alteração de atributo -> IN_ATTRIB
        os.chmod(bait_file, 0o600)
        attrib_events = watcher.poll(timeout=1.0)
        attrib_ev = next((e for e in attrib_events if e["mask"] & IN_ATTRIB), None)
        assert attrib_ev is not None
        assert attrib_ev["limitation"] == "inotify_fallback_no_process_info"
        assert attrib_ev["process_name"] is None
        assert attrib_ev["process_id"] is None

        # Remoção limpa do watch
        assert watcher.remove_watch(bait_file) is True
    finally:
        watcher.close()

    assert watcher.closed is True
    # Fechamento idempotente
    watcher.close()
    # Confirma que o descritor foi realmente liberado no kernel (EBADF)
    try:
        os.fstat(fd_num)
        raise AssertionError("Expected OSError(EBADF) on closed inotify fd")
    except OSError as exc:
        assert exc.errno == errno.EBADF


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Real inotify requires Linux")
def test_real_linux_inotify_move_delete_and_context_manager(tmp_path: Path) -> None:
    target = tmp_path / "ephemeral_token.yml"
    target.write_text("token: abc\n", encoding="utf-8")
    moved = tmp_path / "ephemeral_token_moved.yml"

    with InotifyFallbackWatcher() as watcher:
        fd_num = watcher.fileno()
        watcher.add_watch(target, token_id="tok_move_del")

        # Move -> IN_MOVE_SELF
        target.rename(moved)
        move_events = watcher.poll(timeout=1.0)
        move_ev = next((e for e in move_events if e["mask"] & linux_audit.IN_MOVE_SELF), None)
        assert move_ev is not None
        assert move_ev["kind"] == "delete"
        assert move_ev["process_name"] is None
        assert move_ev["process_id"] is None
        assert move_ev["limitation"] == INOTIFY_LIMITATION

        # Delete -> IN_DELETE_SELF (+ IN_IGNORED limpo internamente)
        moved.unlink()
        del_events = watcher.poll(timeout=1.0)
        del_ev = next((e for e in del_events if e["mask"] & IN_DELETE_SELF), None)
        assert del_ev is not None
        assert del_ev["kind"] == "delete"
        assert del_ev["process_name"] is None
        assert del_ev["process_id"] is None
        assert del_ev["limitation"] == INOTIFY_LIMITATION

    assert watcher.closed is True
    try:
        os.fstat(fd_num)
        raise AssertionError("Expected EBADF after context manager exit")
    except OSError as exc:
        assert exc.errno == errno.EBADF


def test_audit_policy_gpo_override_during_enable_and_legacy_auditctl_status() -> None:
    # Se auditpol /set retorna 0 mas leitura subsequente continua No Auditing -> GPO override
    csv_off = (
        "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting\n"
        f"SRV01,System,File System,{FILE_SYSTEM_AUDIT_GUID},No Auditing,\n"
    )
    mgr = AuditPolicyManager(
        runner=lambda cmd, **_kw: _completed(cmd, returncode=0, stdout="" if "/set" in cmd else csv_off),
        gpo_detector=lambda: False,
    )
    res = mgr.ensure_file_system_policy(enable_if_off=True)
    assert res["changed"] is False
    assert res["enabled"] is False
    assert res["gpo_managed"] is True
    assert "gpo" in (res["warning"] or "").lower()

    # Formato legado de auditctl -s
    legacy = "AUDIT_STATUS: enabled=1 flag=1 pid=404 rate_limit=0 backlog_limit=320 lost=3 backlog=0\n"
    lmgr = LinuxAuditManager(
        runner=lambda cmd, **_kw: _completed(cmd, stdout=legacy),
        which=lambda _: "/sbin/auditctl",
    )
    st = lmgr.is_auditd_available()
    assert st["available"] is True
    assert st["pid"] == 404
    assert st["lost"] == 3
    assert st["backlog_limit"] == 320


def test_win32_sacl_backend_ctypes_plumbing_and_localfree() -> None:
    """Exercita o encanamento ctypes de Win32SaclBackend com mocks Win32 e checa LocalFree."""
    freed: list[int] = []
    stored_ea: dict[str, Any] = {}

    class StubKernel32:
        def LocalFree(self, ptr: Any) -> int:
            val = ptr.value if hasattr(ptr, "value") else int(ptr or 0)
            if val:
                freed.append(val)
            return 0

    class StubAdvapi32:
        def ConvertStringSidToSidW(self, sid_str: str, out_psid: Any) -> int:
            assert sid_str == EVERYONE_SID
            out_psid._obj.value = 0x1001
            return 1

        def GetNamedSecurityInfoW(
            self,
            _path: str,
            obj_type: int,
            sec_info: int,
            _o: Any,
            _g: Any,
            _d: Any,
            out_sacl: Any,
            out_sd: Any,
        ) -> int:
            assert obj_type == SE_FILE_OBJECT
            assert sec_info == SACL_SECURITY_INFORMATION
            out_sacl._obj.value = 0x2002 if stored_ea else 0
            out_sd._obj.value = 0x3003
            return ERROR_SUCCESS

        def SetEntriesInAclW(self, count: int, ea_ptr: Any, _old_acl: Any, out_new_acl: Any) -> int:
            assert count == 1
            ea = ea_ptr._obj
            stored_ea["mask"] = ea.grfAccessPermissions
            stored_ea["mode"] = ea.grfAccessMode
            stored_ea["sid_ptr"] = ea.Trustee.ptstrName
            out_new_acl._obj.value = 0x4004
            return ERROR_SUCCESS

        def SetNamedSecurityInfoW(
            self,
            _path: str,
            obj_type: int,
            sec_info: int,
            _o: Any,
            _g: Any,
            _d: Any,
            new_sacl: Any,
        ) -> int:
            assert obj_type == SE_FILE_OBJECT
            assert sec_info == SACL_SECURITY_INFORMATION
            assert new_sacl.value == 0x4004
            return ERROR_SUCCESS

    backend = Win32SaclBackend(kernel32=StubKernel32(), advapi32=StubAdvapi32())
    backend.apply_audit_ace(r"C:\vault\bait.env", EVERYONE_SID, MIN_SACL_MASK, SET_AUDIT_SUCCESS)

    assert stored_ea == {
        "mask": MIN_SACL_MASK,
        "mode": SET_AUDIT_SUCCESS,
        "sid_ptr": 0x1001,
    }
    # p_new_sacl (0x4004), p_sd (0x3003), p_sid (0x1001) foram todos liberados via LocalFree
    assert set(freed) == {0x4004, 0x3003, 0x1001}

    # Testa revogação (REVOKE_ACCESS == 4)
    freed.clear()
    backend.revoke_audit_ace(r"C:\vault\bait.env", EVERYONE_SID)
    assert stored_ea["mode"] == REVOKE_ACCESS
    assert set(freed) == {0x4004, 0x3003, 0x1001}

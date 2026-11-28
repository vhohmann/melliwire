"""Testes E2E e unitários do módulo selftest do MelliWIRE (§10.9, §15, §19.3, §20)."""

from __future__ import annotations

import json
import os
import re
import socket
import sqlite3
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from melliwire.agent.host_agent import HostAgent
from melliwire.agent.linux_audit import INOTIFY_LIMITATION, LinuxAuditManager
from melliwire.agent.windows_sacl import (
    EVERYONE_SID,
    MIN_SACL_MASK,
    SET_AUDIT_SUCCESS,
    WindowsSaclManager,
)
from melliwire.db import get_connection
from melliwire.selftest import (
    EXIT_CHECK_FAILED,
    EXIT_OK,
    SelftestResult,
    SelftestRunner,
    _create_exclusive_file,
    format_selftest_report,
    generate_selftest_token_id,
    run_selftest,
)
from melliwire.server import create_server

_CROCKFORD_RE = re.compile(r"^[0-9A-HJKMNP-TV-Z]{26}$")


class FakeSaclBackend:
    """Backend SACL em memória para exercitar WindowsSaclManager real em Linux/CI."""

    def __init__(self, *, allow_privilege: bool = True, fail_apply: bool = False) -> None:
        self.allow_privilege = allow_privilege
        self.fail_apply = fail_apply
        self.entries: dict[str, list[dict[str, Any]]] = {}
        self.applied_calls: list[tuple[str, str, int, int]] = []
        self.revoked_calls: list[tuple[str, str]] = []

    def enable_privilege(self) -> bool:
        return self.allow_privilege

    def apply_audit_ace(
        self,
        path: str,
        sid: str,
        access_mask: int,
        access_mode: int = SET_AUDIT_SUCCESS,
    ) -> None:
        if self.fail_apply:
            raise OSError("Simulated SetNamedSecurityInfoW failure")
        self.applied_calls.append((path, sid, access_mask, access_mode))
        self.entries.setdefault(path, []).append(
            {
                "sid": sid,
                "access_mask": access_mask,
                "access_mode": access_mode,
                "inheritance": 0,
            }
        )

    def get_sacl_entries(self, path: str) -> list[dict[str, Any]]:
        return list(self.entries.get(path, []))

    def revoke_audit_ace(self, path: str, sid: str) -> None:
        self.revoked_calls.append((path, sid))
        remaining = [e for e in self.entries.get(path, []) if e.get("sid") != sid]
        if remaining:
            self.entries[path] = remaining
        else:
            self.entries.pop(path, None)


def _get_unused_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _build_windows_4663_xml(
    *,
    object_name: str,
    user_sid: str = "S-1-5-21-5001",
    domain: str = "CORP",
    username: str = "selftest_op",
    process_name: str = r"C:\Python312\python.exe",
    process_id_hex: str = "0x2468",
    access_mask: str = "0x1",
    record_id: int = 501,
    timestamp: str = "2026-11-20T18:10:00.1234567Z",
    encoding: str = "utf-16",
) -> bytes:
    xml_text = f"""<?xml version="1.0" encoding="{encoding}"?>
<Events>
  <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
    <System>
      <EventID>4663</EventID>
      <EventRecordID>{record_id}</EventRecordID>
      <TimeCreated SystemTime="{timestamp}"/>
      <Keywords>0x8020000000000000</Keywords>
      <Computer>WIN-HOST-01</Computer>
    </System>
    <EventData>
      <Data Name="SubjectUserSid">{user_sid}</Data>
      <Data Name="SubjectUserName">{username}</Data>
      <Data Name="SubjectDomainName">{domain}</Data>
      <Data Name="ObjectType">File</Data>
      <Data Name="ObjectName">{object_name}</Data>
      <Data Name="HandleId">0x3a4</Data>
      <Data Name="AccessMask">{access_mask}</Data>
      <Data Name="ProcessId">{process_id_hex}</Data>
      <Data Name="ProcessName">{process_name}</Data>
    </EventData>
  </Event>
</Events>"""
    return xml_text.encode(encoding)


def test_generate_selftest_token_id_crockford_128_bit():
    ids = {generate_selftest_token_id() for _ in range(32)}
    assert len(ids) == 32
    for tid in ids:
        assert _CROCKFORD_RE.match(tid)
        # Sem prefixo literal fixo compartilhado (§6.2 / §6.3)
        assert not tid.startswith("MW")


_LINUX_ONLY = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux inotify/auditd required")


@_LINUX_ONLY
def test_selftest_linux_standalone_live_e2e():
    """Teste E2E real completo em Linux: O_CREAT|O_EXCL -> inotify -> HostAgent HMAC -> Collector -> SQLite WAL -> cleanup."""
    result = run_selftest()

    assert result["ok"] is True
    assert result["exit_code"] == EXIT_OK
    assert result["os"] == "linux"
    assert result["mode"] == "standalone"
    assert result["audit_backend"] in ("linux_inotify_fallback", "linux_auditd")
    assert _CROCKFORD_RE.match(result["token_id"])
    assert result["alarm_id"]
    assert 0.0 <= result["latency_ms"] < 10000.0
    assert result["cleaned_up"] is True
    assert result["error"] is None

    # Confirma remoção total do arquivo-isca e do diretório temporário
    assert result["bait_path"] is not None
    assert result["temp_dir"] is not None
    assert not Path(result["bait_path"]).exists()
    assert not Path(result["temp_dir"]).exists()

    # Confirma payload do alarme verificado diretamente no SQLite WAL
    alarm = result["alarm"]
    assert alarm is not None
    assert alarm["id"] == result["alarm_id"]
    assert alarm["token_id"] == result["token_id"]
    assert alarm["origin"] == "selftest"
    assert alarm["kind"] == "read"
    assert alarm["object_name"] == result["bait_path"]
    assert alarm["occurred_at"]
    assert alarm["verified_via"] == "sqlite_wal"

    step_names = [s["name"] for s in result["steps"]]
    assert step_names == [
        "plant_temp_bait",
        "apply_audit",
        "trigger_read",
        "collect_and_send",
        "verify_alarm",
        "cleanup",
    ]
    assert all(s["ok"] is True for s in result["steps"])

    report = format_selftest_report(result)
    assert "[MelliWIRE Selftest: PASS]" in report
    assert result["token_id"] in report
    assert result["alarm_id"] in report
    assert "origin=selftest" in report
    assert "[OK] cleanup" in report


@_LINUX_ONLY
def test_selftest_linux_subprocess_reader_and_persisted_sqlite_wal(tmp_path):
    """Valida leitura em subprocesso controlado e persistência real em SQLite WAL com origin='selftest'."""
    db_file = tmp_path / "selftest_wal.db"
    result = run_selftest(db_path=db_file, use_subprocess_reader=True)

    assert result["ok"] is True
    assert result["exit_code"] == EXIT_OK
    assert result["cleaned_up"] is True
    assert result["latency_ms"] < 10000.0
    assert not Path(result["bait_path"]).exists()
    assert not Path(result["temp_dir"]).exists()

    trigger_step = next(s for s in result["steps"] if s["name"] == "trigger_read")
    assert trigger_step["data"]["reader_mode"] == "subprocess"
    assert trigger_step["data"]["process_id"] != os.getpid()

    # Inspeciona o banco SQLite WAL diretamente após o teardown do servidor efêmero
    conn = get_connection(db_file)
    try:
        mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        assert str(mode).lower() == "wal"

        row = conn.execute("SELECT * FROM alarms WHERE id = ?", (result["alarm_id"],)).fetchone()
        assert row is not None
        assert row["token_id"] == result["token_id"]
        assert row["origin"] == "selftest"
        assert row["kind"] == "read"
        assert row["object_name"] == result["bait_path"]

        raw = json.loads(row["raw_json"])
        assert raw["selftest"] is True
        assert raw["origin"] == "selftest"
    finally:
        conn.close()


@_LINUX_ONLY
def test_selftest_passes_twice_in_a_row_standalone_and_connected(tmp_path):
    """§19.3: selftest verde duas vezes seguidas (standalone e conectado ao mesmo coletor)."""
    # 1. Duas execuções seguidas em modo standalone
    r1 = run_selftest()
    r2 = run_selftest()

    for res in (r1, r2):
        assert res["ok"] is True
        assert res["exit_code"] == EXIT_OK
        assert res["cleaned_up"] is True
        assert res["latency_ms"] < 10000.0
        assert not Path(res["bait_path"]).exists()
        assert not Path(res["temp_dir"]).exists()

    assert r1["token_id"] != r2["token_id"]
    assert r1["alarm_id"] != r2["alarm_id"]
    assert r1["temp_dir"] != r2["temp_dir"]

    # 2. Duas execuções seguidas no modo conectado contra o mesmo servidor ativo
    db_file = tmp_path / "cp_connected.db"
    server = create_server(
        host="127.0.0.1",
        port=0,
        db_path=db_file,
        enable_blind_monitor=False,
        enable_console=False,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        port = server.server_address[1]
        base_url = f"http://127.0.0.1:{port}"
        code = server.collector.create_enroll_code(host_id="host-selftest-conn")

        # Enrola previamente em um state_dir persistente (simulando host já enrolado)
        agent_state = tmp_path / "prod_agent_state"
        prod_agent = HostAgent(state_dir=agent_state, os_mode="linux")
        prod_agent.enroll(base_url, code, hostname="LIN-PROD-01", host_id="host-selftest-conn")
        prod_agent.linux_bookmark.save(99999, 4096)
        prod_agent.close()

        c1 = run_selftest(collector_url=base_url, db_path=db_file, state_dir=agent_state)
        c2 = run_selftest(collector_url=base_url, db_path=db_file, state_dir=agent_state)

        for res in (c1, c2):
            assert res["ok"] is True
            assert res["exit_code"] == EXIT_OK
            assert res["mode"] == "connected"
            assert res["cleaned_up"] is True
            assert res["latency_ms"] < 10000.0
            assert not Path(res["bait_path"]).exists()
            assert not Path(res["temp_dir"]).exists()

        assert c1["token_id"] != c2["token_id"]
        assert c1["alarm_id"] != c2["alarm_id"]

        # Garante que os dois alarmes estão gravados com origin='selftest' no SQLite
        rows = server.conn.execute(
            "SELECT id, token_id, origin, kind FROM alarms WHERE origin = 'selftest' ORDER BY received_at ASC"
        ).fetchall()
        assert len(rows) == 2
        assert {r["id"] for r in rows} == {c1["alarm_id"], c2["alarm_id"]}
        assert all(r["kind"] == "read" for r in rows)

        # Bookmark do agente de produção não foi alterado pelo selftest
        bm_data = json.loads((agent_state / "linux_audit_bookmark.json").read_text(encoding="utf-8"))
        assert bm_data["inode"] == 99999
        assert bm_data["offset"] == 4096
    finally:
        server.shutdown()
        thread.join(timeout=5.0)
        server.adaptive_engine.shutdown()
        server.server_close()
        server.conn.close()


def test_selftest_windows_sacl_and_xml_4663_success_and_cleanup(tmp_path):
    """Simula fluxo completo Windows SACL + XML 4663 (UTF-16 + HarddiskVolume) e valida extração e limpeza SACL."""
    backend = FakeSaclBackend(allow_privilege=True)
    sacl_mgr = WindowsSaclManager(backend=backend, ensure_privilege=True)
    captured: dict[str, str] = {}

    def map_to_win_path(p: Path) -> str:
        win_path = f"C:\\SelftestTmp\\{p.name}"
        captured["win_path"] = win_path
        captured["nt_device_path"] = f"\\Device\\HarddiskVolume3\\SelftestTmp\\{p.name}"
        return win_path

    def fake_xml_reader(after_record_id: int) -> bytes:
        if after_record_id > 0:
            return b""
        return _build_windows_4663_xml(
            object_name=captured["nt_device_path"],
            user_sid="S-1-5-21-5001",
            domain="CORP",
            username="selftest_op",
            process_name=r"C:\Python312\python.exe",
            process_id_hex="0x2468",
            access_mask="0x1",
            record_id=777,
            encoding="utf-16",
        )

    db_file = tmp_path / "win_selftest.db"
    result = run_selftest(
        db_path=db_file,
        os_mode="windows",
        sacl_manager=sacl_mgr,
        windows_xml_reader=fake_xml_reader,
        device_map={"\\Device\\HarddiskVolume3": "C:"},
        long_path_resolver=lambda p: p,
        path_mapper=map_to_win_path,
    )

    assert result["ok"] is True
    assert result["exit_code"] == EXIT_OK
    assert result["os"] == "windows"
    assert result["audit_backend"] == "windows_sacl"
    assert result["cleaned_up"] is True
    assert result["latency_ms"] < 10000.0

    # Valida extração completa de usuário, processo, PID, caminho normalizado e origin='selftest'
    alarm = result["alarm"]
    assert alarm is not None
    assert alarm["origin"] == "selftest"
    assert alarm["kind"] == "read"
    assert alarm["user_sid"] == "S-1-5-21-5001"
    assert alarm["user_name"] == r"CORP\selftest_op"
    assert alarm["process_name"] == r"C:\Python312\python.exe"
    assert alarm["process_id"] == 0x2468
    assert alarm["object_name"] == captured["win_path"].casefold()
    assert alarm["event_record"] == 777

    # Valida aplicação (MIN_SACL_MASK) e revogação limpa da SACL no finally
    assert len(backend.applied_calls) == 1
    assert backend.applied_calls[0] == (captured["win_path"], EVERYONE_SID, MIN_SACL_MASK, SET_AUDIT_SUCCESS)
    assert backend.revoked_calls == [(captured["win_path"], EVERYONE_SID)]
    assert backend.entries == {}

    # Valida remoção completa da isca física e diretório temporário
    assert not Path(result["bait_path"]).exists()
    assert not Path(result["temp_dir"]).exists()


def test_selftest_windows_sacl_cleanup_on_failure():
    """Garante revogação da SACL e remoção de arquivos temporários quando ocorre falha após apply_audit."""
    backend = FakeSaclBackend(allow_privilege=True)
    sacl_mgr = WindowsSaclManager(backend=backend, ensure_privilege=True)
    captured: dict[str, str] = {}

    def map_to_win_path(p: Path) -> str:
        win_path = f"C:\\SelftestFail\\{p.name}"
        captured["win_path"] = win_path
        return win_path

    # XML vazio provoca timeout em collect_and_send após SACL ter sido aplicada
    result = run_selftest(
        os_mode="windows",
        timeout_seconds=0.15,
        poll_interval=0.02,
        sacl_manager=sacl_mgr,
        windows_xml_reader=lambda _after_id: b"",
        path_mapper=map_to_win_path,
    )

    assert result["ok"] is False
    assert result["exit_code"] == EXIT_CHECK_FAILED
    assert result["cleaned_up"] is True
    assert result["error"] is not None

    # SACL foi aplicada E revogada no bloco finally mesmo diante de falha
    assert len(backend.applied_calls) == 1
    assert backend.revoked_calls == [(captured["win_path"], EVERYONE_SID)]
    assert backend.entries == {}

    # Zero arquivos temporários remanescentes
    assert not Path(result["bait_path"]).exists()
    assert not Path(result["temp_dir"]).exists()

    steps_by_name = {s["name"]: s for s in result["steps"]}
    assert steps_by_name["plant_temp_bait"]["ok"] is True
    assert steps_by_name["apply_audit"]["ok"] is True
    assert steps_by_name["trigger_read"]["ok"] is True
    assert steps_by_name["collect_and_send"]["ok"] is False
    assert steps_by_name["cleanup"]["ok"] is True


@_LINUX_ONLY
def test_selftest_linux_auditd_simulated_e2e_and_cleanup(tmp_path):
    """Exercita caminho Linux auditd (com truncamento de chave de 20 chars) + remoção de regra auditctl -W."""
    audit_log = tmp_path / "audit.log"
    audit_log.write_text("", encoding="utf-8")

    installed_rules: list[str] = []
    removed_calls: list[list[str]] = []

    def fake_runner(cmd: list[str], **_kwargs: Any) -> SimpleNamespace:
        if cmd[:2] == ["auditctl", "-s"]:
            return SimpleNamespace(returncode=0, stdout="enabled 1\npid 4242\nlost 0\n", stderr="")
        if cmd[:2] == ["auditctl", "-w"]:
            # auditctl -w <path> -p rwxa -k <key>
            rule = f"-w {cmd[2]} -p {cmd[4]} -k {cmd[6]}"
            installed_rules.append(rule)
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        if cmd[:2] == ["auditctl", "-l"]:
            return SimpleNamespace(returncode=0, stdout="\n".join(installed_rules) + "\n", stderr="")
        if cmd[:2] == ["auditctl", "-W"]:
            removed_calls.append(list(cmd))
            installed_rules.clear()
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        return SimpleNamespace(returncode=1, stdout="", stderr="unexpected command")

    linux_audit = LinuxAuditManager(
        runner=fake_runner,
        log_path=audit_log,
        which=lambda name: "/usr/sbin/auditctl" if name == "auditctl" else None,
    )

    def simulated_reader(bait_path: Path) -> dict[str, Any]:
        # Lê de verdade e grava registro auditd correspondente no log temporário
        data = bait_path.read_bytes()
        assert len(installed_rules) == 1
        key = installed_rules[0].split("-k ")[-1].strip()
        epoch = f"{time.time():.3f}"
        audit_entry = (
            f'type=SYSCALL msg=audit({epoch}:901): arch=c000003e syscall=257 success=yes exit=3 '
            f'a0=ffffff9c a1=7ffc a2=0 a3=0 pid=4321 uid=1000 auid=1000 '
            f'comm="python3" exe="/usr/bin/python3" key="{key}"\n'
            f'type=CWD msg=audit({epoch}:901): cwd="{bait_path.parent}"\n'
            f'type=PATH msg=audit({epoch}:901): item=0 name="{bait_path.name}" nametype=NORMAL\n'
        )
        with audit_log.open("a", encoding="utf-8") as fh:
            fh.write(audit_entry)
        return {"bytes_read": len(data), "process_name": "/usr/bin/python3", "process_id": 4321}

    result = run_selftest(
        os_mode="linux",
        linux_audit=linux_audit,
        audit_log_path=audit_log,
        reader=simulated_reader,
    )

    assert result["ok"] is True
    assert result["exit_code"] == EXIT_OK
    assert result["audit_backend"] == "linux_auditd"
    assert result["cleaned_up"] is True
    assert result["alarm"]["origin"] == "selftest"
    assert result["alarm"]["kind"] == "read"
    assert result["alarm"]["token_id"] == result["token_id"]  # token completo de 26 chars preservado!
    assert result["alarm"]["process_name"] == "/usr/bin/python3"
    assert result["alarm"]["process_id"] == 4321
    assert len(removed_calls) == 1
    assert installed_rules == []
    assert not Path(result["bait_path"]).exists()
    assert not Path(result["temp_dir"]).exists()


@_LINUX_ONLY
def test_selftest_failure_collector_unreachable_cleans_up():
    """Coletor inalcançável deve retornar ok=False, exit_code=2 e limpar 100% dos temporários no finally."""
    closed_port = _get_unused_loopback_port()
    result = run_selftest(
        collector_url=f"http://127.0.0.1:{closed_port}",
        host_id="host-dead",
        host_key="deadbeef" * 8,
        timeout_seconds=2.0,
    )

    assert result["ok"] is False
    assert result["exit_code"] == EXIT_CHECK_FAILED
    assert result["mode"] == "connected"
    assert result["cleaned_up"] is True
    assert result["error"] is not None
    assert "collect_and_send" in result["error"]

    # Zero resíduos no filesystem
    assert result["bait_path"] is not None
    assert result["temp_dir"] is not None
    assert not Path(result["bait_path"]).exists()
    assert not Path(result["temp_dir"]).exists()

    steps_by_name = {s["name"]: s for s in result["steps"]}
    assert steps_by_name["plant_temp_bait"]["ok"] is True
    assert steps_by_name["apply_audit"]["ok"] is True
    assert steps_by_name["trigger_read"]["ok"] is True
    assert steps_by_name["collect_and_send"]["ok"] is False
    assert steps_by_name["cleanup"]["ok"] is True

    report = format_selftest_report(result)
    assert "[MelliWIRE Selftest: FAIL]" in report
    assert "[FAIL] collect_and_send" in report
    assert "[OK] cleanup" in report


def test_selftest_failure_audit_failure_cleans_up():
    """Falha na aplicação de auditoria (Windows SACL ou Linux sem auditd/inotify) limpa tudo e retorna exit_code=2."""
    # Caso A: Windows sem SeSecurityPrivilege
    no_priv_backend = FakeSaclBackend(allow_privilege=False)
    win_res = run_selftest(
        os_mode="windows",
        sacl_manager=WindowsSaclManager(backend=no_priv_backend, ensure_privilege=True),
    )
    assert win_res["ok"] is False
    assert win_res["exit_code"] == EXIT_CHECK_FAILED
    assert win_res["cleaned_up"] is True
    assert "apply_audit" in (win_res["error"] or "")
    assert not Path(win_res["bait_path"]).exists()
    assert not Path(win_res["temp_dir"]).exists()

    # Caso B: Linux com auditd indisponível e fallback inotify desabilitado
    no_auditd = LinuxAuditManager(which=lambda _name: None)
    lin_res = run_selftest(
        os_mode="linux",
        linux_audit=no_auditd,
        use_inotify_fallback=False,
    )
    assert lin_res["ok"] is False
    assert lin_res["exit_code"] == EXIT_CHECK_FAILED
    assert lin_res["cleaned_up"] is True
    assert "apply_audit" in (lin_res["error"] or "")
    assert not Path(lin_res["bait_path"]).exists()
    assert not Path(lin_res["temp_dir"]).exists()


def test_selftest_dry_run_and_tls_policy():
    """Valida modo --dry-run (§15) e política de TLS fora de loopback (§12.2)."""
    dry_ok = run_selftest(dry_run=True)
    assert dry_ok["ok"] is True
    assert dry_ok["exit_code"] == EXIT_OK
    assert dry_ok["dry_run"] is True
    assert dry_ok["cleaned_up"] is True
    assert dry_ok["bait_path"] is None
    assert dry_ok["temp_dir"] is None

    # HTTP em IP não-loopback deve ser recusado pela política TLS
    dry_bad = run_selftest(collector_url="http://10.0.0.5:8787", dry_run=True)
    assert dry_bad["ok"] is False
    assert dry_bad["exit_code"] == EXIT_CHECK_FAILED
    assert "TLS" in (dry_bad["error"] or "")


@_LINUX_ONLY
def test_selftest_runner_returns_dataclass_and_formats_report():
    runner = SelftestRunner()
    res_obj = runner.run()
    assert isinstance(res_obj, SelftestResult)
    assert res_obj.ok is True
    assert res_obj.exit_code == EXIT_OK
    assert res_obj.cleaned_up is True
    report = format_selftest_report(res_obj)
    assert "[MelliWIRE Selftest: PASS]" in report
    assert INOTIFY_LIMITATION in report or res_obj.audit_backend == "linux_auditd"


def test_create_exclusive_file_never_overwrites_and_sets_0600(tmp_path):
    target = tmp_path / "exclusive_bait.env"
    _create_exclusive_file(target, b"SELFTEST=1\n")
    assert target.read_bytes() == b"SELFTEST=1\n"
    if os.name != "nt":
        assert (target.stat().st_mode & 0o777) == 0o600

    with pytest.raises(FileExistsError):
        _create_exclusive_file(target, b"OVERWRITE\n")
    assert target.read_bytes() == b"SELFTEST=1\n"


@_LINUX_ONLY
def test_selftest_connected_mode_with_one_time_enroll_code_and_remote_http_verify(tmp_path):
    """Testa modo conectado com enroll_code de uso único (com e sem db_path local)."""
    db_file = tmp_path / "cp_enroll.db"
    server = create_server(
        host="127.0.0.1",
        port=0,
        db_path=db_file,
        enable_blind_monitor=False,
        enable_console=False,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        base_url = f"http://127.0.0.1:{server.server_address[1]}"

        # 1. Com enroll_code + db_path local
        code1 = server.collector.create_enroll_code(host_id="host-otp-1")
        r1 = run_selftest(collector_url=base_url, db_path=db_file, enroll_code=code1, host_id="host-otp-1")
        assert r1["ok"] is True
        assert r1["exit_code"] == EXIT_OK
        assert r1["mode"] == "connected"
        assert r1["cleaned_up"] is True
        assert r1["alarm"]["origin"] == "selftest"
        assert r1["alarm"]["verified_via"] == "sqlite_wal"
        assert not Path(r1["bait_path"]).exists()
        assert not Path(r1["temp_dir"]).exists()

        # 2. Com enroll_code remoto (sem db_path local — Topologia B)
        code2 = server.collector.create_enroll_code(host_id="host-otp-2")
        r2 = run_selftest(collector_url=base_url, enroll_code=code2, host_id="host-otp-2")
        assert r2["ok"] is True
        assert r2["exit_code"] == EXIT_OK
        assert r2["mode"] == "connected"
        assert r2["cleaned_up"] is True
        assert r2["alarm"]["origin"] == "selftest"
        assert r2["alarm"]["verified_via"] == "collector_http_response"
        assert not Path(r2["bait_path"]).exists()
        assert not Path(r2["temp_dir"]).exists()
    finally:
        server.shutdown()
        thread.join(timeout=5.0)
        server.adaptive_engine.shutdown()
        server.server_close()
        server.conn.close()


@_LINUX_ONLY
def test_selftest_verify_alarm_native_selftest_origin_and_payload_validation():
    """Valida compatibilidade quando o alarme já vem marcado como origin='selftest' e rejeição de payload inválido."""
    # Caso A: Alarme já marcado como origin='selftest' (compatibilidade com Fase 4)
    r_ok = run_selftest(
        alarm_verifier=lambda ctx: {
            "id": ctx["alarm_id"],
            "token_id": ctx["token_id"],
            "origin": "selftest",
            "kind": "read",
            "object_name": ctx["audit_target"],
            "occurred_at": "2026-11-20T18:15:00Z",
        }
    )
    assert r_ok["ok"] is True
    assert r_ok["exit_code"] == EXIT_OK
    assert r_ok["cleaned_up"] is True
    assert r_ok["alarm"]["origin"] == "selftest"
    assert not Path(r_ok["temp_dir"]).exists()

    # Caso B: Alarme com kind != 'read' é rejeitado na validação mas cleanup ainda roda no finally
    r_bad = run_selftest(
        alarm_verifier=lambda ctx: {
            "id": ctx["alarm_id"],
            "token_id": ctx["token_id"],
            "origin": "selftest",
            "kind": "write",
            "object_name": ctx["audit_target"],
            "occurred_at": "2026-11-20T18:15:00Z",
        }
    )
    assert r_bad["ok"] is False
    assert r_bad["exit_code"] == EXIT_CHECK_FAILED
    assert r_bad["cleaned_up"] is True
    assert "verify_alarm" in (r_bad["error"] or "")
    assert not Path(r_bad["bait_path"]).exists()
    assert not Path(r_bad["temp_dir"]).exists()


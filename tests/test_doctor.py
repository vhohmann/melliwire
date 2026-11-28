"""Testes unitários e de integração do módulo `melliwire.doctor` (§10.8, §11, §15)."""

from __future__ import annotations

import ast
from collections import namedtuple
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import threading
from unittest.mock import MagicMock

import pytest

from melliwire.agent.host_agent import HostAgent, save_watch_manifest
from melliwire.agent.linux_audit import INOTIFY_LIMITATION, LinuxAuditManager
from melliwire.agent.windows_sacl import (
    AuditPolicyManager,
    FILE_SYSTEM_AUDIT_GUID,
    MIN_SACL_MASK,
    WindowsSaclManager,
)
from melliwire.db import Database, utc_now_iso
from melliwire.doctor import (
    Doctor,
    DoctorCheck,
    EXIT_CHECK_FAILED,
    EXIT_OK,
    REQUIRED_CHECK_NAMES,
    compute_file_sha256,
    default_collector_probe,
    default_inotify_probe,
    format_doctor_report,
    parse_linux_proc_capabilities,
    parse_timestamp_utc,
    parse_wevtutil_log_info,
    run_doctor,
)
from melliwire.server import create_server

DiskUsage = namedtuple("DiskUsage", ["total", "used", "free"])

FIXED_NOW = datetime(2026, 11, 20, 21, 0, 0, tzinfo=timezone.utc)


def _proc(stdout: str = "", stderr: str = "", returncode: int = 0) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr=stderr)


def _seed_db_host_and_token(
    db: Database,
    *,
    host_id: str = "host-01",
    hostname: str = "SRV-01",
    os_name: str = "windows",
    host_state: str = "enrolled",
    last_seen_at: str | None = None,
    heartbeat_at: str | None = None,
    audit_state: dict | None = None,
    tokens: list[dict] | None = None,
) -> None:
    now_str = utc_now_iso(FIXED_NOW)
    seen = last_seen_at if last_seen_at is not None else now_str

    def _op(conn):
        conn.execute(
            """INSERT OR REPLACE INTO systems (id, root, name, state, created_at, updated_at)
               VALUES ('sys-1', '/srv/repo', 'repo', 'enrolled', ?, ?)""",
            (now_str, now_str),
        )
        conn.execute(
            """INSERT OR REPLACE INTO hosts (
                id, hostname, os, agent_version, key_fingerprint,
                enrolled_at, last_seen_at, audit_state, state
            ) VALUES (?, ?, ?, '0.1.0', 'fp-1', ?, ?, ?, ?)""",
            (
                host_id,
                hostname,
                os_name,
                now_str,
                seen,
                json.dumps(audit_state or {}),
                host_state,
            ),
        )
        if heartbeat_at is not None:
            conn.execute(
                """INSERT OR REPLACE INTO agent_heartbeats (host_id, sent_at, state_json)
                   VALUES (?, ?, '{}')""",
                (host_id, heartbeat_at),
            )
        for tok in tokens or []:
            conn.execute(
                """INSERT OR REPLACE INTO tokens (
                    id, system_id, host_id, zone_id, origin, kind, path, sha256,
                    style, secret_hmac, callback_host, state, planted_at
                ) VALUES (?, 'sys-1', ?, NULL, 'static', 'local', ?, ?, 'env', 'hmac', NULL, ?, ?)""",
                (
                    tok["id"],
                    tok.get("host_id", host_id),
                    tok["path"],
                    tok["sha256"],
                    tok.get("state", "planted"),
                    now_str,
                ),
            )

    db.write(_op, description="seed_doctor_test")


# ---------------------------------------------------------------------------
# 0. Modelo de dados e helpers
# ---------------------------------------------------------------------------


def test_doctor_check_normalization_and_validation():
    ok_check = DoctorCheck(name="privileges", ok=True, severity="ok", detail="all good")
    assert ok_check.to_dict()["severity"] == "ok"

    warn_check = DoctorCheck(name="audit_policy", ok=True, severity="warn", detail="gpo managed")
    assert warn_check.ok is True
    assert warn_check.severity == "warn"

    forced_fail = DoctorCheck(name="clock_sync", ok=False, severity="ok", detail="skewed")
    assert forced_fail.ok is False
    assert forced_fail.severity == "fail"

    forced_not_ok = DoctorCheck(name="security_log", ok=True, severity="fail", detail="unreadable")
    assert forced_not_ok.ok is False
    assert forced_not_ok.severity == "fail"

    with pytest.raises(ValueError, match="Severidade"):
        DoctorCheck(name="bad", ok=True, severity="critical")


def test_parse_timestamp_utc_formats():
    iso_dt = parse_timestamp_utc("2026-11-20T21:00:00Z")
    assert iso_dt == FIXED_NOW

    http_date_dt = parse_timestamp_utc("Fri, 20 Nov 2026 21:00:00 GMT")
    assert http_date_dt == FIXED_NOW

    epoch_dt = parse_timestamp_utc(FIXED_NOW.timestamp())
    assert epoch_dt == FIXED_NOW

    naive_dt = parse_timestamp_utc(datetime(2026, 11, 20, 21, 0, 0))
    assert naive_dt == FIXED_NOW

    assert parse_timestamp_utc("") is None
    assert parse_timestamp_utc("not-a-timestamp") is None
    assert parse_timestamp_utc(None) is None


def test_parse_linux_proc_capabilities():
    # Bit 30 (CAP_AUDIT_CONTROL) + Bit 37 (CAP_AUDIT_READ)
    mask = (1 << 30) | (1 << 37)
    status_txt = f"Name:\tpython3\nCapInh:\t0000000000000000\nCapEff:\t{mask:016x}\n"
    parsed = parse_linux_proc_capabilities(status_txt)
    assert parsed["cap_audit_control"] is True
    assert parsed["cap_audit_read"] is True
    assert parsed["cap_audit_write"] is False

    empty = parse_linux_proc_capabilities("Name:\tpython3\nCapEff:\t0000000000000000\n")
    assert empty["cap_audit_control"] is False
    assert empty["cap_audit_read"] is False


def test_parse_wevtutil_log_info():
    sample = (
        "enabled: true\n"
        "logFileName: %SystemRoot%\\System32\\Winevt\\Logs\\Security.evtx\n"
        "fileSize: 20971520\n"
        "maxSize: 134217728\n"
        "numberOfLogRecords: 4321\n"
    )
    info = parse_wevtutil_log_info(sample)
    assert info["enabled"] is True
    assert info["size_bytes"] == 20971520
    assert info["max_size_bytes"] == 134217728
    assert info["record_count"] == 4321
    assert info["log_file_name"].endswith("Security.evtx")


# ---------------------------------------------------------------------------
# 1. Check `privileges` (Windows e Linux)
# ---------------------------------------------------------------------------


def test_check_privileges_windows_pass_and_fail():
    c_ok = Doctor(
        os_mode="windows",
        is_admin_fn=lambda: True,
        has_security_privilege_fn=lambda: True,
    ).check_privileges()
    assert c_ok.ok is True
    assert c_ok.severity == "ok"
    assert c_ok.data["is_admin"] is True
    assert c_ok.data["has_security_privilege"] is True

    c_no_priv = Doctor(
        os_mode="windows",
        is_admin_fn=lambda: True,
        has_security_privilege_fn=lambda: False,
    ).check_privileges()
    assert c_no_priv.ok is False
    assert c_no_priv.severity == "fail"
    assert "SeSecurityPrivilege" in c_no_priv.detail

    c_no_admin = Doctor(
        os_mode="windows",
        is_admin_fn=lambda: False,
        has_security_privilege_fn=lambda: False,
    ).check_privileges()
    assert c_no_admin.ok is False
    assert c_no_admin.severity == "fail"
    assert "Administrator" in c_no_admin.detail
    assert "SeSecurityPrivilege" in c_no_admin.detail


def test_check_privileges_linux_root_caps_and_unprivileged():
    c_root = Doctor(
        os_mode="linux",
        geteuid_fn=lambda: 0,
        linux_capability_probe=lambda: {"cap_audit_control": False, "cap_audit_read": False},
    ).check_privileges()
    assert c_root.ok is True
    assert c_root.severity == "ok"
    assert c_root.data["is_root"] is True

    c_caps = Doctor(
        os_mode="linux",
        geteuid_fn=lambda: 1000,
        linux_capability_probe=lambda: {
            "cap_audit_control": True,
            "cap_audit_read": True,
            "cap_eff_hex": "0000002040000000",
        },
    ).check_privileges()
    assert c_caps.ok is True
    assert c_caps.severity == "ok"
    assert "CAP_AUDIT_CONTROL" in c_caps.detail

    c_fail = Doctor(
        os_mode="linux",
        geteuid_fn=lambda: 1000,
        linux_capability_probe=lambda: {"cap_audit_control": False, "cap_audit_read": True},
    ).check_privileges()
    assert c_fail.ok is False
    assert c_fail.severity == "fail"
    assert c_fail.remediation != ""


# ---------------------------------------------------------------------------
# 2. Check `audit_policy` (Windows e Linux)
# ---------------------------------------------------------------------------


def test_check_audit_policy_windows_local_gpo_warn_drift_and_disabled():
    csv_ok = (
        "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting\n"
        f"WIN01,System,Sistema de Arquivos,{FILE_SYSTEM_AUDIT_GUID},Êxito e Falha,\n"
    )
    pm_ok = AuditPolicyManager(runner=lambda *a, **k: _proc(stdout=csv_ok), gpo_detector=lambda: False)
    c_ok = Doctor(os_mode="windows", policy_manager=pm_ok).check_audit_policy()
    assert c_ok.ok is True
    assert c_ok.severity == "ok"
    assert c_ok.data["guid"] == FILE_SYSTEM_AUDIT_GUID
    assert c_ok.data["source"] == "local"

    # GPO-managed mas habilitada -> warn (§10.2)
    pm_gpo = AuditPolicyManager(runner=lambda *a, **k: _proc(stdout=csv_ok), gpo_detector=lambda: True)
    c_gpo = Doctor(os_mode="windows", policy_manager=pm_gpo).check_audit_policy()
    assert c_gpo.ok is True
    assert c_gpo.severity == "warn"
    assert c_gpo.data["gpo_managed"] is True
    assert "GPO" in c_gpo.detail

    # Drift: Failure foi desligado desde o estado anterior -> warn
    csv_success_only = (
        "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting\n"
        f"WIN01,System,File System,{FILE_SYSTEM_AUDIT_GUID},Success,\n"
    )
    pm_drift = AuditPolicyManager(runner=lambda *a, **k: _proc(stdout=csv_success_only), gpo_detector=lambda: False)
    c_drift = Doctor(
        os_mode="windows",
        policy_manager=pm_drift,
        previous_policy_state={"enabled": True, "success": True, "failure": True, "setting": "Success and Failure"},
    ).check_audit_policy()
    assert c_drift.ok is True
    assert c_drift.severity == "warn"
    assert c_drift.data["gpo_drift"] is True

    # Desabilitada -> fail
    csv_off = (
        "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting\n"
        f"WIN01,System,File System,{FILE_SYSTEM_AUDIT_GUID},No Auditing,\n"
    )
    pm_off = AuditPolicyManager(runner=lambda *a, **k: _proc(stdout=csv_off), gpo_detector=lambda: False)
    c_off = Doctor(
        os_mode="windows",
        policy_manager=pm_off,
        previous_policy_state={"enabled": True},
    ).check_audit_policy()
    assert c_off.ok is False
    assert c_off.severity == "fail"
    assert c_off.data["gpo_drift"] is True
    assert FILE_SYSTEM_AUDIT_GUID in c_off.remediation


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="inotify probe requires Linux")
def test_check_audit_policy_linux_auditd_lost_inotify_warn_and_fail():
    la_ok = LinuxAuditManager(
        runner=lambda *a, **k: _proc(stdout="enabled 1\npid 612\nlost 0\nbacklog 0\nbacklog_limit 8192\n"),
        which=lambda _cmd: "/usr/sbin/auditctl",
    )
    c_ok = Doctor(os_mode="linux", linux_audit=la_ok).check_audit_policy()
    assert c_ok.ok is True
    assert c_ok.severity == "ok"
    assert c_ok.data["pid"] == 612

    # Eventos perdidos -> warn
    la_lost = LinuxAuditManager(
        runner=lambda *a, **k: _proc(stdout="enabled 1\npid 612\nlost 17\nbacklog 128\nbacklog_limit 8192\n"),
        which=lambda _cmd: "/usr/sbin/auditctl",
    )
    c_lost = Doctor(os_mode="linux", linux_audit=la_lost).check_audit_policy()
    assert c_lost.ok is True
    assert c_lost.severity == "warn"
    assert "17 lost" in c_lost.detail

    # auditctl ausente + fallback inotify habilitado e disponível -> warn declarando limitação (§11)
    la_missing = LinuxAuditManager(runner=lambda *a, **k: _proc(), which=lambda _cmd: None)
    c_inotify = Doctor(
        os_mode="linux",
        linux_audit=la_missing,
        allow_inotify_fallback=True,
        inotify_probe=default_inotify_probe,  # Testa inotify real do kernel Linux no sandbox
    ).check_audit_policy()
    assert c_inotify.ok is True
    assert c_inotify.severity == "warn"
    assert c_inotify.data["fallback_mode"] == "inotify"
    assert c_inotify.data["limitation"] == INOTIFY_LIMITATION
    assert "without process" in c_inotify.detail.lower()

    # auditctl ausente + fallback inotify proibido -> fail
    c_no_fallback = Doctor(
        os_mode="linux",
        linux_audit=la_missing,
        allow_inotify_fallback=False,
    ).check_audit_policy()
    assert c_no_fallback.ok is False
    assert c_no_fallback.severity == "fail"

    # auditctl instalado, mas daemon auditd parado (pid=0) -> fail
    la_stopped = LinuxAuditManager(
        runner=lambda *a, **k: _proc(stdout="enabled 0\npid 0\nlost 0\n"),
        which=lambda _cmd: "/usr/sbin/auditctl",
    )
    c_stopped = Doctor(os_mode="linux", linux_audit=la_stopped, allow_inotify_fallback=True).check_audit_policy()
    assert c_stopped.ok is False
    assert c_stopped.severity == "fail"
    assert "auditd" in c_stopped.remediation


# ---------------------------------------------------------------------------
# 3. Check `sacl_and_rules` (Windows e Linux)
# ---------------------------------------------------------------------------


def test_check_sacl_and_rules_windows_pass_fail_and_empty():
    # Host limpo sem tokens ativos -> ok
    c_empty = Doctor(os_mode="windows", tokens=[]).check_sacl_and_rules()
    assert c_empty.ok is True
    assert c_empty.severity == "ok"
    assert c_empty.data["checked"] == 0

    fake_sacl = MagicMock(spec=WindowsSaclManager)
    fake_sacl.verify_sacl.return_value = {
        "ok": True,
        "present": True,
        "mask": MIN_SACL_MASK,
        "missing_bits": 0,
        "detail": "SACL verified",
    }
    toks = [
        {"id": "TOK1", "path": r"C:\repo\.env.local", "state": "planted"},
        {"id": "TOK2", "path": r"C:\repo\cfg.ini", "state": "tampered"},
        {"id": "TOK3", "path": r"C:\repo\old.env", "state": "removed"},  # inativo: ignorado
    ]
    c_ok = Doctor(os_mode="windows", tokens=toks, sacl_manager=fake_sacl).check_sacl_and_rules()
    assert c_ok.ok is True
    assert c_ok.severity == "ok"
    assert c_ok.data["checked"] == 2
    assert c_ok.data["verified"] == ["TOK1", "TOK2"]

    # Falha quando um token perde SACL
    def _verify_partial(path: str):
        if "cfg.ini" in path:
            return {"ok": False, "present": False, "mask": 0, "missing_bits": MIN_SACL_MASK, "detail": "missing"}
        return {"ok": True, "present": True, "mask": MIN_SACL_MASK, "missing_bits": 0, "detail": "ok"}

    fake_sacl.verify_sacl.side_effect = _verify_partial
    c_fail = Doctor(os_mode="windows", tokens=toks, sacl_manager=fake_sacl).check_sacl_and_rules()
    assert c_fail.ok is False
    assert c_fail.severity == "fail"
    assert "TOK2" in c_fail.detail
    assert len(c_fail.data["failed"]) == 1


def test_check_sacl_and_rules_linux_auditd_pass_fail_and_inotify_warn(tmp_path):
    token_path = str(tmp_path / ".env.local")
    key = LinuxAuditManager.token_audit_key("TOKLIN1")
    rules_stdout = f"-w {token_path} -p rwxa -k {key}\n"

    def _runner_ok(cmd, **_kwargs):
        if cmd == ["auditctl", "-s"]:
            return _proc(stdout="enabled 1\npid 400\nlost 0\n")
        if cmd == ["auditctl", "-l"]:
            return _proc(stdout=rules_stdout)
        return _proc(returncode=1)

    la_ok = LinuxAuditManager(runner=_runner_ok, which=lambda _c: "/sbin/auditctl")
    manifest_file = tmp_path / "manifest.json"
    save_watch_manifest(manifest_file, inventory={"TOKLIN1": token_path}, enrolled_roots=[str(tmp_path)])

    c_ok = Doctor(os_mode="linux", manifest_path=manifest_file, linux_audit=la_ok).check_sacl_and_rules()
    assert c_ok.ok is True
    assert c_ok.severity == "ok"
    assert c_ok.data["source"] == "manifest"
    assert c_ok.data["verified"] == ["TOKLIN1"]

    # Simula perda de regra após reinício do auditd (`auditctl -l` vazio)
    def _runner_missing(cmd, **_kwargs):
        if cmd == ["auditctl", "-s"]:
            return _proc(stdout="enabled 1\npid 401\nlost 0\n")
        if cmd == ["auditctl", "-l"]:
            return _proc(stdout="No rules\n")
        return _proc(returncode=1)

    la_missing_rule = LinuxAuditManager(runner=_runner_missing, which=lambda _c: "/sbin/auditctl")
    c_fail = Doctor(os_mode="linux", manifest_path=manifest_file, linux_audit=la_missing_rule).check_sacl_and_rules()
    assert c_fail.ok is False
    assert c_fail.severity == "fail"
    assert "TOKLIN1" in c_fail.detail

    # Sem auditd -> warn com fallback inotify
    la_none = LinuxAuditManager(runner=lambda *a, **k: _proc(), which=lambda _c: None)
    c_warn = Doctor(
        os_mode="linux",
        manifest_path=manifest_file,
        linux_audit=la_none,
        allow_inotify_fallback=True,
    ).check_sacl_and_rules()
    assert c_warn.ok is True
    assert c_warn.severity == "warn"
    assert c_warn.data["limitation"] == INOTIFY_LIMITATION

    # Sem auditd e fallback desabilitado -> fail
    c_strict_fail = Doctor(
        os_mode="linux",
        manifest_path=manifest_file,
        linux_audit=la_none,
        allow_inotify_fallback=False,
    ).check_sacl_and_rules()
    assert c_strict_fail.ok is False
    assert c_strict_fail.severity == "fail"


# ---------------------------------------------------------------------------
# 4. Check `security_log` (Windows e Linux)
# ---------------------------------------------------------------------------


def test_check_security_log_windows_pass_warn_and_fail():
    def _wevtutil_ok(cmd, **_kwargs):
        if cmd[:2] == ["wevtutil", "gli"]:
            return _proc(stdout="fileSize: 10485760\nnumberOfLogRecords: 500\n")
        if cmd[:2] == ["wevtutil", "gl"]:
            return _proc(stdout="enabled: true\nmaxSize: 104857600\nlogFileName: C:\\Windows\\Security.evtx\n")
        if cmd[:2] == ["wevtutil", "qe"]:
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout=b"", stderr=b"")
        return _proc(returncode=1)

    c_ok = Doctor(
        os_mode="windows",
        subprocess_runner=_wevtutil_ok,
        disk_usage_fn=lambda _p: DiskUsage(total=50 * 1024**3, used=10 * 1024**3, free=40 * 1024**3),
    ).check_security_log()
    assert c_ok.ok is True
    assert c_ok.severity == "ok"
    assert c_ok.data["size_bytes"] == 10485760
    assert c_ok.data["disk_free_bytes"] == 40 * 1024**3

    # Log quase cheio (>= 90%) -> warn
    c_warn_cap = Doctor(
        os_mode="windows",
        security_log_probe=lambda: {
            "readable": True,
            "path": r"C:\Windows\Security.evtx",
            "size_bytes": 95 * 1024**2,
            "max_size_bytes": 100 * 1024**2,
        },
        disk_usage_fn=lambda _p: DiskUsage(total=50 * 1024**3, used=10 * 1024**3, free=40 * 1024**3),
    ).check_security_log()
    assert c_warn_cap.ok is True
    assert c_warn_cap.severity == "warn"
    assert "capacity" in c_warn_cap.detail

    # Espaço livre baixo (aviso)
    c_warn_disk = Doctor(
        os_mode="windows",
        security_log_probe=lambda: {"readable": True, "path": r"C:\Windows\Security.evtx", "size_bytes": 1024},
        disk_usage_fn=lambda _p: DiskUsage(total=10 * 1024**3, used=9 * 1024**3, free=250 * 1024**2),
    ).check_security_log()
    assert c_warn_disk.ok is True
    assert c_warn_disk.severity == "warn"

    # Espaço livre crítico -> fail
    c_fail_disk = Doctor(
        os_mode="windows",
        security_log_probe=lambda: {"readable": True, "path": r"C:\Windows\Security.evtx", "size_bytes": 1024},
        disk_usage_fn=lambda _p: DiskUsage(total=10 * 1024**3, used=10 * 1024**3, free=10 * 1024**2),
    ).check_security_log()
    assert c_fail_disk.ok is False
    assert c_fail_disk.severity == "fail"

    # Log ilegível (Access Denied) -> fail
    c_fail_unreadable = Doctor(
        os_mode="windows",
        security_log_probe=lambda: {"readable": False, "path": r"C:\Windows\Security.evtx", "error": "Access is denied"},
        disk_usage_fn=lambda _p: DiskUsage(total=50 * 1024**3, used=10 * 1024**3, free=40 * 1024**3),
    ).check_security_log()
    assert c_fail_unreadable.ok is False
    assert c_fail_unreadable.severity == "fail"


def test_check_security_log_linux_real_file_and_failures(tmp_path):
    audit_log = tmp_path / "audit.log"
    audit_log.write_text("type=SYSCALL msg=audit(1700000000.123:1): arch=c000003e\n", encoding="utf-8")

    c_ok = Doctor(
        os_mode="linux",
        audit_log_path=audit_log,
        disk_usage_fn=lambda _p: DiskUsage(total=100 * 1024**3, used=20 * 1024**3, free=80 * 1024**3),
    ).check_security_log()
    assert c_ok.ok is True
    assert c_ok.severity == "ok"
    assert c_ok.data["readable"] is True
    assert c_ok.data["size_bytes"] == audit_log.stat().st_size

    # Arquivo ausente -> fail
    c_missing = Doctor(
        os_mode="linux",
        audit_log_path=tmp_path / "missing_audit.log",
        disk_usage_fn=lambda _p: DiskUsage(total=100 * 1024**3, used=20 * 1024**3, free=80 * 1024**3),
    ).check_security_log()
    assert c_missing.ok is False
    assert c_missing.severity == "fail"
    assert "does not exist" in c_missing.detail


# ---------------------------------------------------------------------------
# 5. Check `collector_reachability`
# ---------------------------------------------------------------------------


def test_check_collector_reachability_policy_tls_pin_and_errors():
    # Sem URL configurada -> fail
    c_none = Doctor(collector_url=None).check_collector_reachability()
    assert c_none.ok is False
    assert c_none.severity == "fail"

    # Política: HTTP fora de loopback é recusado via validate_collector_url
    c_policy = Doctor(collector_url="http://10.20.30.40:8787").check_collector_reachability()
    assert c_policy.ok is False
    assert c_policy.severity == "fail"
    assert c_policy.data["policy_valid"] is False
    assert "TLS" in c_policy.detail

    # HTTP loopback alcançável -> ok
    c_loopback = Doctor(
        collector_url="http://127.0.0.1:8787",
        collector_probe=lambda url, **kw: {
            "reachable": True,
            "status_code": 401,
            "tls_valid": None,
            "latency_ms": 1.4,
            "server_time": "Fri, 20 Nov 2026 21:00:00 GMT",
        },
    ).check_collector_reachability()
    assert c_loopback.ok is True
    assert c_loopback.severity == "ok"

    # HTTPS remoto com TLS e pin válidos -> ok
    pin = "a" * 64
    c_https_ok = Doctor(
        collector_url="https://collector.corp.internal:8443",
        cert_pin_sha256=pin,
        collector_probe=lambda url, **kw: {
            "reachable": True,
            "status_code": 401,
            "tls_valid": True,
            "tls_version": "TLSv1.3",
            "cert_pin_match": True,
            "cert_pin_sha256": pin,
            "latency_ms": 12.0,
        },
    ).check_collector_reachability()
    assert c_https_ok.ok is True
    assert c_https_ok.severity == "ok"
    assert "pin verified" in c_https_ok.detail

    # HTTPS com pin divergente -> fail
    c_pin_fail = Doctor(
        collector_url="https://collector.corp.internal:8443",
        cert_pin_sha256=pin,
        collector_probe=lambda url, **kw: {
            "reachable": True,
            "tls_valid": False,
            "cert_pin_match": False,
            "error": "pin mismatch",
        },
    ).check_collector_reachability()
    assert c_pin_fail.ok is False
    assert c_pin_fail.severity == "fail"
    assert "pin mismatch" in c_pin_fail.detail.lower()

    # HTTPS com erro de certificado CA -> fail
    c_tls_fail = Doctor(
        collector_url="https://collector.corp.internal:8443",
        collector_probe=lambda url, **kw: {
            "reachable": False,
            "tls_valid": False,
            "error": "CERTIFICATE_VERIFY_FAILED",
        },
    ).check_collector_reachability()
    assert c_tls_fail.ok is False
    assert c_tls_fail.severity == "fail"
    assert "TLS" in c_tls_fail.detail

    # Inalcançável -> fail
    c_down = Doctor(
        collector_url="http://127.0.0.1:19999",
        collector_probe=lambda url, **kw: {"reachable": False, "error": "Connection refused"},
    ).check_collector_reachability()
    assert c_down.ok is False
    assert c_down.severity == "fail"

    # HTTP 503 -> fail
    c_503 = Doctor(
        collector_url="http://127.0.0.1:8787",
        collector_probe=lambda url, **kw: {"reachable": True, "status_code": 503},
    ).check_collector_reachability()
    assert c_503.ok is False
    assert c_503.severity == "fail"


# ---------------------------------------------------------------------------
# 6. Check `clock_sync`
# ---------------------------------------------------------------------------


def test_check_clock_sync_pass_warn_fail_and_http_date():
    # +3s (HTTP Date header) -> ok
    c_ok = Doctor(
        now_fn=lambda: FIXED_NOW + timedelta(seconds=3),
        server_time_probe=lambda: "Fri, 20 Nov 2026 21:00:00 GMT",
    ).check_clock_sync()
    assert c_ok.ok is True
    assert c_ok.severity == "ok"
    assert c_ok.data["skew_seconds"] == pytest.approx(3.0)

    # -120s (> 60s warn, <= 300s limit) -> warn
    c_warn = Doctor(
        now_fn=lambda: FIXED_NOW - timedelta(seconds=120),
        server_time_probe=lambda: utc_now_iso(FIXED_NOW),
    ).check_clock_sync()
    assert c_warn.ok is True
    assert c_warn.severity == "warn"
    assert c_warn.data["skew_seconds"] == pytest.approx(-120.0)

    # +305s (> 300s) -> fail
    c_fail_ahead = Doctor(
        now_fn=lambda: FIXED_NOW + timedelta(seconds=305),
        server_time_probe=lambda: utc_now_iso(FIXED_NOW),
    ).check_clock_sync()
    assert c_fail_ahead.ok is False
    assert c_fail_ahead.severity == "fail"
    assert "300" in c_fail_ahead.detail

    # -420s (< -300s) -> fail
    c_fail_behind = Doctor(
        now_fn=lambda: FIXED_NOW - timedelta(seconds=420),
        server_time_probe=lambda: utc_now_iso(FIXED_NOW),
    ).check_clock_sync()
    assert c_fail_behind.ok is False
    assert c_fail_behind.severity == "fail"

    # Sem timestamp -> fail
    c_missing = Doctor(
        now_fn=lambda: FIXED_NOW,
        server_time_probe=lambda: None,
    ).check_clock_sync()
    assert c_missing.ok is False
    assert c_missing.severity == "fail"


# ---------------------------------------------------------------------------
# 7. Check `agent_heartbeat`
# ---------------------------------------------------------------------------


def test_check_agent_heartbeat_from_database(tmp_path):
    db = Database(tmp_path / "hb.db")
    try:
        # 1. Recente (15s atrás) -> ok
        recent = utc_now_iso(FIXED_NOW - timedelta(seconds=15))
        _seed_db_host_and_token(db, host_id="h-ok", last_seen_at=recent, heartbeat_at=recent)
        c_ok = Doctor(db=db, host_id="h-ok", now_fn=lambda: FIXED_NOW).check_agent_heartbeat()
        assert c_ok.ok is True
        assert c_ok.severity == "ok"
        assert c_ok.data["hosts"][0]["age_seconds"] == pytest.approx(15.0)

        # 2. Atrasado (70s atrás, entre 60s e 90s) -> warn
        delayed = utc_now_iso(FIXED_NOW - timedelta(seconds=70))
        _seed_db_host_and_token(db, host_id="h-warn", last_seen_at=delayed, heartbeat_at=delayed)
        c_warn = Doctor(db=db, host_id="h-warn", now_fn=lambda: FIXED_NOW).check_agent_heartbeat()
        assert c_warn.ok is True
        assert c_warn.severity == "warn"

        # 3. Expirado (120s atrás >= 90s) -> fail
        stale = utc_now_iso(FIXED_NOW - timedelta(seconds=120))
        _seed_db_host_and_token(db, host_id="h-stale", last_seen_at=stale, heartbeat_at=stale)
        c_stale = Doctor(db=db, host_id="h-stale", now_fn=lambda: FIXED_NOW).check_agent_heartbeat()
        assert c_stale.ok is False
        assert c_stale.severity == "fail"
        assert "120" in c_stale.detail

        # 4. Estado 'blind' no banco -> fail mesmo se last_seen recente
        _seed_db_host_and_token(db, host_id="h-blind", host_state="blind", last_seen_at=recent)
        c_blind = Doctor(db=db, host_id="h-blind", now_fn=lambda: FIXED_NOW).check_agent_heartbeat()
        assert c_blind.ok is False
        assert c_blind.severity == "fail"
        assert "blind" in c_blind.detail

        # 5. Host inexistente -> fail
        c_unknown = Doctor(db=db, host_id="h-nonexistent", now_fn=lambda: FIXED_NOW).check_agent_heartbeat()
        assert c_unknown.ok is False
        assert c_unknown.severity == "fail"
    finally:
        db.close()


def test_check_agent_heartbeat_probe_and_no_db():
    c_probe_ok = Doctor(
        host_id="h-probe",
        now_fn=lambda: FIXED_NOW,
        heartbeat_probe=lambda: {
            "host_id": "h-probe",
            "state": "enrolled",
            "last_seen_at": utc_now_iso(FIXED_NOW - timedelta(seconds=10)),
        },
    ).check_agent_heartbeat()
    assert c_probe_ok.ok is True
    assert c_probe_ok.severity == "ok"

    c_probe_none = Doctor(host_id="h-probe", heartbeat_probe=lambda: None).check_agent_heartbeat()
    assert c_probe_none.ok is False
    assert c_probe_none.severity == "fail"

    # Sem DB e sem probe -> warn (não pode verificar frescor do control plane)
    c_no_db = Doctor(host_id="h-remote").check_agent_heartbeat()
    assert c_no_db.ok is True
    assert c_no_db.severity == "warn"


# ---------------------------------------------------------------------------
# 8. Check `token_hashes`
# ---------------------------------------------------------------------------


def test_check_token_hashes_intact_tampered_missing_and_inactive_ignored(tmp_path):
    bait_ok = tmp_path / ".env.local"
    bait_ok.write_text("API_URL=https://tok1.example/v1\n", encoding="utf-8")
    h_ok = compute_file_sha256(bait_ok)

    bait_tamper = tmp_path / "config.local.json"
    bait_tamper.write_text('{"mode":"original"}\n', encoding="utf-8")
    h_tamper_orig = compute_file_sha256(bait_tamper)

    db = Database(tmp_path / "hashes.db")
    try:
        _seed_db_host_and_token(
            db,
            host_id="host-h1",
            tokens=[
                {"id": "TOK_OK", "path": str(bait_ok), "sha256": h_ok, "state": "planted"},
                {"id": "TOK_TAMP", "path": str(bait_tamper), "sha256": h_tamper_orig, "state": "planted"},
                # Inativos (removed / expired) não devem causar falha mesmo sem arquivo no disco
                {"id": "TOK_REM", "path": str(tmp_path / "deleted_removed.env"), "sha256": "0" * 64, "state": "removed"},
                {"id": "TOK_EXP", "path": str(tmp_path / "deleted_expired.env"), "sha256": "1" * 64, "state": "expired"},
            ],
        )

        # 1. Todos íntegros -> ok
        c_ok = Doctor(db=db, host_id="host-h1").check_token_hashes()
        assert c_ok.ok is True
        assert c_ok.severity == "ok"
        assert c_ok.data["checked"] == 2
        assert sorted(c_ok.data["matched"]) == ["TOK_OK", "TOK_TAMP"]

        # 2. Adultera um arquivo no disco -> fail reportando tampered
        bait_tamper.write_bytes(b'{"mode":"MODIFIED"}\n')
        c_tampered = Doctor(db=db, host_id="host-h1").check_token_hashes()
        assert c_tampered.ok is False
        assert c_tampered.severity == "fail"
        assert len(c_tampered.data["tampered"]) == 1
        assert c_tampered.data["tampered"][0]["token_id"] == "TOK_TAMP"
        assert c_tampered.data["tampered"][0]["actual_sha256"] == hashlib.sha256(b'{"mode":"MODIFIED"}\n').hexdigest()

        # 3. Apaga o arquivo no disco -> fail reportando missing
        bait_tamper.unlink()
        c_missing = Doctor(db=db, host_id="host-h1").check_token_hashes()
        assert c_missing.ok is False
        assert c_missing.severity == "fail"
        assert len(c_missing.data["missing"]) == 1
        assert c_missing.data["missing"][0]["token_id"] == "TOK_TAMP"
    finally:
        db.close()

    # 4. Manifesto sem hashes armazenados -> warn quando arquivo existe, fail se sumir
    manifest = tmp_path / "manifest.json"
    save_watch_manifest(manifest, inventory={"TOK_MAN": str(bait_ok)})
    c_man_warn = Doctor(manifest_path=manifest).check_token_hashes()
    assert c_man_warn.ok is True
    assert c_man_warn.severity == "warn"
    assert len(c_man_warn.data["unverified_hash"]) == 1

    bait_ok.unlink()
    c_man_missing = Doctor(manifest_path=manifest).check_token_hashes()
    assert c_man_missing.ok is False
    assert c_man_missing.severity == "fail"


# ---------------------------------------------------------------------------
# 9. Execução completa `run_doctor` + `format_doctor_report` + E2E real
# ---------------------------------------------------------------------------


def test_run_doctor_windows_all_green_warn_only_and_fail_exit_codes():
    probe_calls = {"count": 0}

    def _collector_probe(url, **kw):
        probe_calls["count"] += 1
        return {
            "reachable": True,
            "status_code": 401,
            "tls_valid": True,
            "tls_version": "TLSv1.3",
            "cert_pin_match": True,
            "server_time": utc_now_iso(FIXED_NOW - timedelta(seconds=2)),
            "latency_ms": 5.2,
        }

    csv_ok = (
        "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting\n"
        f"WIN01,System,File System,{FILE_SYSTEM_AUDIT_GUID},Success and Failure,\n"
    )
    pm_ok = AuditPolicyManager(runner=lambda *a, **k: _proc(stdout=csv_ok), gpo_detector=lambda: False)
    fake_sacl = MagicMock(spec=WindowsSaclManager)
    fake_sacl.verify_sacl.return_value = {"ok": True, "present": True, "mask": MIN_SACL_MASK, "missing_bits": 0}

    expected_hash = hashlib.sha256(b"bait-bytes").hexdigest()
    base_kwargs = dict(
        os_mode="windows",
        host_id="host-win-1",
        collector_url="https://collector.internal:8443",
        cert_pin_sha256="b" * 64,
        tokens=[{"id": "TOKW1", "path": r"C:\repo\.env.local", "sha256": expected_hash, "state": "planted"}],
        is_admin_fn=lambda: True,
        has_security_privilege_fn=lambda: True,
        policy_manager=pm_ok,
        sacl_manager=fake_sacl,
        security_log_probe=lambda: {"readable": True, "path": r"C:\Windows\Security.evtx", "size_bytes": 4096},
        disk_usage_fn=lambda _p: DiskUsage(total=50 * 1024**3, used=10 * 1024**3, free=40 * 1024**3),
        collector_probe=_collector_probe,
        heartbeat_probe=lambda: {
            "host_id": "host-win-1",
            "state": "enrolled",
            "last_seen_at": utc_now_iso(FIXED_NOW - timedelta(seconds=12)),
        },
        file_hasher=lambda _p: expected_hash,
        now_fn=lambda: FIXED_NOW,
    )

    # 1. Tudo verde -> exit_code == 0, 8/8 checks na ordem exata
    rep_ok = run_doctor(**base_kwargs)
    assert rep_ok["ok"] is True
    assert rep_ok["exit_code"] == EXIT_OK == 0
    assert rep_ok["os"] == "windows"
    assert rep_ok["checked_at"] == utc_now_iso(FIXED_NOW)
    assert rep_ok["summary"] == {"passed": 8, "warned": 0, "failed": 0}
    assert tuple(c["name"] for c in rep_ok["checks"]) == REQUIRED_CHECK_NAMES
    # Collector probe foi reaproveitada pelo clock_sync sem chamada duplicada
    assert probe_calls["count"] == 1
    # 100% serializável em JSON
    json.dumps(rep_ok)

    text_ok = format_doctor_report(rep_ok)
    assert "PASS" in text_ok
    assert "exit=0" in text_ok
    assert "[OK]" in text_ok

    # 2. Aviso de GPO apenas -> ok=True, exit_code == 0 (§15)
    pm_gpo = AuditPolicyManager(runner=lambda *a, **k: _proc(stdout=csv_ok), gpo_detector=lambda: True)
    rep_warn = run_doctor(**{**base_kwargs, "policy_manager": pm_gpo})
    assert rep_warn["ok"] is True
    assert rep_warn["exit_code"] == EXIT_OK == 0
    assert rep_warn["summary"] == {"passed": 7, "warned": 1, "failed": 0}
    text_warn = format_doctor_report(rep_warn)
    assert "[WARN]" in text_warn
    assert "Remediation:" in text_warn

    # 3. Uma falha -> ok=False, exit_code == 2 (EXIT_CHECK_FAILED)
    rep_fail = run_doctor(**{**base_kwargs, "has_security_privilege_fn": lambda: False})
    assert rep_fail["ok"] is False
    assert rep_fail["exit_code"] == EXIT_CHECK_FAILED == 2
    assert rep_fail["summary"]["failed"] == 1
    text_fail = format_doctor_report(rep_fail)
    assert "FAIL" in text_fail
    assert "exit=2" in text_fail
    assert "[FAIL]" in text_fail
    assert "Remediation:" in text_fail


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="requires Linux audit/inotify")
def test_run_doctor_linux_live_loopback_collector_db_and_real_files(tmp_path):
    """Integração real: loopback HTTP Collector + SQLite WAL + HostAgent heartbeat + arquivos reais."""
    db_file = tmp_path / "control_plane.db"
    server = create_server(
        host="127.0.0.1",
        port=0,
        db_path=db_file,
        enable_blind_monitor=False,
        enable_console=False,
    )
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()

    try:
        port = server.server_address[1]
        base_url = f"http://127.0.0.1:{port}"
        code = server.collector.create_enroll_code(host_id="host-lin-e2e")

        # Cria arquivo-isca real e audit.log real
        bait = tmp_path / "repo" / ".env.local"
        bait.parent.mkdir(parents=True)
        bait.write_text("SERVICE_TOKEN=canary_live_value\n", encoding="utf-8")
        bait_sha = compute_file_sha256(bait)

        audit_log = tmp_path / "audit.log"
        audit_log.write_text("type=SYSCALL msg=audit(1700000000.000:1): success=yes\n", encoding="utf-8")

        # Enrola agente real e envia heartbeat real assinado via HMAC-SHA256
        fake_la = LinuxAuditManager(
            runner=lambda cmd, **kw: (
                _proc(stdout="enabled 1\npid 999\nlost 0\n")
                if cmd == ["auditctl", "-s"]
                else _proc(stdout=f"-w {bait} -p rwxa -k {LinuxAuditManager.token_audit_key('TOK_E2E')}\n")
            ),
            log_path=audit_log,
            which=lambda _c: "/sbin/auditctl",
        )
        agent = HostAgent(
            state_dir=tmp_path / "agent_state",
            os_mode="linux",
            inventory={"TOK_E2E": str(bait)},
            audit_log_path=audit_log,
            linux_audit=fake_la,
        )
        try:
            agent.enroll(base_url, code, hostname="LIN-E2E", host_id="host-lin-e2e")
            hb_res = agent.run_once(send_heartbeat=True)
            assert hb_res["ok"] is True
            assert hb_res["heartbeat_response"]["status"] == 200
        finally:
            agent.close()

        # Insere sistema + token no SQLite real do coletor
        now_str = utc_now_iso()
        server.conn.execute(
            "INSERT INTO systems (id, root, name, state, created_at, updated_at) VALUES ('sys-e2e', ?, 'repo', 'enrolled', ?, ?)",
            (str(bait.parent), now_str, now_str),
        )
        server.conn.execute(
            """INSERT INTO tokens (
                id, system_id, host_id, zone_id, origin, kind, path, sha256,
                style, secret_hmac, callback_host, state, planted_at
            ) VALUES ('TOK_E2E', 'sys-e2e', 'host-lin-e2e', NULL, 'static', 'local', ?, ?, 'env', 'hmac', NULL, 'planted', ?)""",
            (str(bait), bait_sha, now_str),
        )
        server.conn.commit()

        # Executa Doctor real contra o servidor HTTP real + DB SQLite real + arquivos reais
        report = run_doctor(
            os_mode="linux",
            host_id="host-lin-e2e",
            db_path=db_file,
            state_dir=tmp_path / "agent_state",  # Carrega collector_url salvo em credentials.json!
            audit_log_path=audit_log,
            geteuid_fn=lambda: 0,
            linux_audit=fake_la,
        )
        assert report["ok"] is True
        assert report["exit_code"] == EXIT_OK
        assert report["summary"] == {"passed": 8, "warned": 0, "failed": 0}

        by_name = {c["name"]: c for c in report["checks"]}
        assert by_name["collector_reachability"]["data"]["reachable"] is True
        assert by_name["collector_reachability"]["data"]["status_code"] == 401
        assert abs(by_name["clock_sync"]["data"]["skew_seconds"]) < 10.0
        assert by_name["agent_heartbeat"]["data"]["checked"] == 1
        assert by_name["token_hashes"]["data"]["matched"] == ["TOK_E2E"]

        # Agora adultera o arquivo-isca e confirma detecção com exit_code == 2
        bait.write_text("SERVICE_TOKEN=TAMPERED\n", encoding="utf-8")
        report_tampered = run_doctor(
            os_mode="linux",
            host_id="host-lin-e2e",
            db_path=db_file,
            collector_url=base_url,
            audit_log_path=audit_log,
            geteuid_fn=lambda: 0,
            linux_audit=fake_la,
        )
        assert report_tampered["ok"] is False
        assert report_tampered["exit_code"] == EXIT_CHECK_FAILED
        t_by_name = {c["name"]: c for c in report_tampered["checks"]}
        assert t_by_name["token_hashes"]["ok"] is False
        assert t_by_name["token_hashes"]["severity"] == "fail"
    finally:
        server.shutdown()
        server.server_close()


def test_default_collector_probe_https_pin_and_tls_errors(monkeypatch):
    """Testa lógica real de verificação de pin SHA-256 e erros TLS em `default_collector_probe`."""
    import http.client
    import socket
    import ssl

    fake_der = b"synthetic-x509-der-certificate-bytes"
    good_pin = hashlib.sha256(fake_der).hexdigest()
    bad_pin = "f" * 64

    class _FakeResp:
        status = 401

        def read(self, _n=-1):
            return b'{"error": "auth required"}'

        def getheader(self, name, default=None):
            if name.lower() == "date":
                return "Fri, 20 Nov 2026 21:00:00 GMT"
            return default

    def _make_fake_ssl_sock():
        sock = MagicMock(spec=ssl.SSLSocket)
        sock.version.return_value = "TLSv1.3"
        sock.getpeercert.side_effect = lambda binary_form=False: (
            fake_der if binary_form else {"notAfter": "Dec 31 23:59:59 2030 GMT"}
        )
        return sock

    class _FakeHTTPSConn:
        def __init__(self, host, port, timeout=5.0, context=None):
            self.sock = None

        def connect(self):
            self.sock = _make_fake_ssl_sock()

        def request(self, method, path, headers=None):
            pass

        def getresponse(self):
            return _FakeResp()

        def close(self):
            pass

    monkeypatch.setattr(http.client, "HTTPSConnection", _FakeHTTPSConn)

    # 1. Pin válido (com maiúsculas e dois-pontos) -> ok
    formatted_pin = ":".join(good_pin[i : i + 2] for i in range(0, len(good_pin), 2)).upper()
    res_ok = default_collector_probe("https://collector.internal:8443", cert_pin_sha256=formatted_pin)
    assert res_ok["reachable"] is True
    assert res_ok["tls_valid"] is True
    assert res_ok["cert_pin_match"] is True
    assert res_ok["tls_version"] == "TLSv1.3"
    assert res_ok["server_time"] == "Fri, 20 Nov 2026 21:00:00 GMT"

    # 2. Pin divergente -> tls_valid=False, cert_pin_match=False
    res_bad_pin = default_collector_probe("https://collector.internal:8443", cert_pin_sha256=bad_pin)
    assert res_bad_pin["tls_valid"] is False
    assert res_bad_pin["cert_pin_match"] is False
    assert "mismatch" in (res_bad_pin["error"] or "").lower()

    # 3. Erro de verificação de certificado TLS -> tls_valid=False
    class _FailingSSLConn(_FakeHTTPSConn):
        def connect(self):
            raise ssl.SSLCertVerificationError("self-signed certificate in certificate chain")

    monkeypatch.setattr(http.client, "HTTPSConnection", _FailingSSLConn)
    res_ssl_err = default_collector_probe("https://collector.internal:8443")
    assert res_ssl_err["reachable"] is False
    assert res_ssl_err["tls_valid"] is False
    assert "TLS validation failed" in (res_ssl_err["error"] or "")

    # 4. Porta loopback fechada -> reachable=False sem exceção
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    closed_port = sock.getsockname()[1]
    sock.close()
    res_down = default_collector_probe(f"http://127.0.0.1:{closed_port}", timeout=0.5)
    assert res_down["reachable"] is False
    assert res_down["error"] is not None


def test_db_multihost_scoping_gpo_drift_and_boundaries(tmp_path):
    """Testa isolamento por host_id, drift lido do DB, multi-host heartbeat e fronteira de skew."""
    with pytest.raises(ValueError, match="os_mode"):
        Doctor(os_mode="freebsd")

    bait_h1 = tmp_path / "h1_token.env"
    bait_h1.write_text("H1=1\n", encoding="utf-8")
    h1_sha_upper = compute_file_sha256(bait_h1).upper()

    db = Database(tmp_path / "multi.db")
    try:
        # 0 hosts cadastrados (host_id=None) -> warn
        c_empty_hb = Doctor(db=db, now_fn=lambda: FIXED_NOW).check_agent_heartbeat()
        assert c_empty_hb.ok is True
        assert c_empty_hb.severity == "warn"

        recent = utc_now_iso(FIXED_NOW - timedelta(seconds=5))
        _seed_db_host_and_token(
            db,
            host_id="host-1",
            hostname="H1",
            last_seen_at=recent,
            audit_state={"enabled": True, "gpo_drift": True},
            tokens=[
                {"id": "TOK_H1", "path": str(bait_h1), "sha256": h1_sha_upper, "state": "tampered"},
            ],
        )
        _seed_db_host_and_token(
            db,
            host_id="host-2",
            hostname="H2",
            host_state="blind",
            last_seen_at=recent,
            tokens=[
                # Arquivo ausente em host-2 NÃO deve afetar host-1!
                {"id": "TOK_H2_MISSING", "path": str(tmp_path / "missing_h2.env"), "sha256": "0" * 64, "state": "planted"},
            ],
        )

        # host-1 ignora token ausente de host-2 e compara hash case-insensitive inclusive para state='tampered'
        c_h1_hashes = Doctor(db=db, host_id="host-1").check_token_hashes()
        assert c_h1_hashes.ok is True
        assert c_h1_hashes.data["matched"] == ["TOK_H1"]

        # host-1 herda gpo_drift=True salvo em hosts.audit_state
        csv_ok = (
            "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting\n"
            f"H1,System,File System,{FILE_SYSTEM_AUDIT_GUID},Success and Failure,\n"
        )
        pm = AuditPolicyManager(runner=lambda *a, **k: _proc(stdout=csv_ok), gpo_detector=lambda: False)
        c_drift_db = Doctor(os_mode="windows", db=db, host_id="host-1", policy_manager=pm).check_audit_policy()
        assert c_drift_db.ok is True
        assert c_drift_db.severity == "warn"
        assert c_drift_db.data["gpo_drift"] is True

        # Multi-host check (host_id=None) falha por causa de host-2 em estado 'blind'
        c_all_hb = Doctor(db=db, now_fn=lambda: FIXED_NOW).check_agent_heartbeat()
        assert c_all_hb.ok is False
        assert c_all_hb.severity == "fail"
        assert "host-2" in c_all_hb.detail

        # Fronteira exata de 300s no clock_sync: 300.0s -> warn (ok=True), 300.1s -> fail (ok=False)
        c_300 = Doctor(
            now_fn=lambda: FIXED_NOW + timedelta(seconds=300.0),
            server_time_probe=lambda: FIXED_NOW,
        ).check_clock_sync()
        assert c_300.ok is True
        assert c_300.severity == "warn"

        c_300_1 = Doctor(
            now_fn=lambda: FIXED_NOW + timedelta(seconds=300.1),
            server_time_probe=lambda: FIXED_NOW,
        ).check_clock_sync()
        assert c_300_1.ok is False
        assert c_300_1.severity == "fail"
    finally:
        db.close()


def test_doctor_module_uses_stdlib_only():
    """Garante zero dependências externas de runtime em src/melliwire/doctor.py (§4.4, §16)."""
    src = Path(__file__).resolve().parents[1] / "src" / "melliwire" / "doctor.py"
    tree = ast.parse(src.read_text(encoding="utf-8"))
    allowed = set(sys.stdlib_module_names) | {"melliwire", "__future__"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                assert top in allowed, f"Non-stdlib import found: {alias.name}"
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".")[0]
            assert top in allowed, f"Non-stdlib import found: {node.module}"

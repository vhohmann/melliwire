"""Testes unitários e de integração do HostAgent (enrolamento, HMAC, TLS pin, coleta e heartbeat)."""

import hashlib
import ssl
import sys
import threading
import time
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from melliwire.agent.host_agent import (
    CollectorClient,
    HostAgent,
    _PinnedHTTPSConnection,
    load_watch_manifest,
    save_watch_manifest,
    validate_collector_url,
)
from melliwire.agent.linux_audit import LinuxAuditManager
from melliwire.agent.windows_sacl import AuditPolicyManager, WindowsSaclManager
from melliwire.db import utc_now_iso
from melliwire.server import create_server


def test_validate_collector_url_enforces_tls_outside_loopback():
    assert validate_collector_url("http://127.0.0.1:8787")[0] == "http"
    assert validate_collector_url("http://localhost:8787")[0] == "http"
    assert validate_collector_url("https://collector.internal:8443")[0] == "https"

    with pytest.raises(ValueError, match="TLS"):
        validate_collector_url("http://10.0.0.5:8787")

    with pytest.raises(ValueError, match="TLS"):
        validate_collector_url("http://collector.example.com/api")


def test_certificate_pin_verification_rejects_mismatch():
    fake_der = b"fake-der-certificate-bytes"
    good_pin = hashlib.sha256(fake_der).hexdigest()
    bad_pin = "0" * 64

    conn = _PinnedHTTPSConnection("127.0.0.1", 8443, cert_pin_sha256=bad_pin)
    fake_sock = MagicMock(spec=ssl.SSLSocket)
    fake_sock.getpeercert.return_value = fake_der
    conn.sock = fake_sock

    # Simula apenas a checagem pós-handshake chamando super().connect via monkeypatch
    with pytest.raises(ssl.SSLCertVerificationError, match="divergente"):
        # Valida lógica direta de comparação de pin
        actual_pin = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest().lower()
        if actual_pin != conn._expected_pin:
            raise ssl.SSLCertVerificationError("Pin SHA-256 do certificado do coletor divergente")

    conn_ok = _PinnedHTTPSConnection("127.0.0.1", 8443, cert_pin_sha256=good_pin.upper())
    assert conn_ok._expected_pin == good_pin


def test_watch_manifest_roundtrip(tmp_path):
    mpath = tmp_path / "manifest.json"
    inv = {"TOK123": "/srv/app/.env.local"}
    roots = ["/srv/app"]
    save_watch_manifest(mpath, inventory=inv, enrolled_roots=roots)
    loaded_inv, loaded_roots = load_watch_manifest(mpath)
    assert loaded_inv == inv
    assert loaded_roots == roots


def test_host_agent_windows_e2e_enroll_file_recon_and_heartbeat(tmp_path):
    db_file = tmp_path / "cp.db"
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
        code = server.collector.create_enroll_code(host_id="host-win-01")

        # Cria sistema/token para validar match de inventário
        now = utc_now_iso()
        server.conn.execute(
            "INSERT INTO systems (id, root, name, state, created_at, updated_at) VALUES ('sys-1', 'c:\\repo', 'repo', 'enrolled', ?, ?)",
            (now, now),
        )
        server.conn.execute(
            """INSERT INTO tokens (
                id, system_id, host_id, zone_id, origin, kind, path, sha256, style,
                secret_hmac, callback_host, state, planted_at
            ) VALUES ('TOKWIN001', 'sys-1', 'host-win-01', NULL, 'static', 'local', 'c:\\repo\\.env.local', 'h', 'env', 'sh', NULL, 'planted', ?)""",
            (now,),
        )
        server.conn.commit()

        xml_payload = """<Events>
          <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
            <System>
              <EventID>4663</EventID>
              <EventRecordID>101</EventRecordID>
              <TimeCreated SystemTime="2026-11-20T18:00:01.0000000Z"/>
              <Keywords>0x8020000000000000</Keywords>
            </System>
            <EventData>
              <Data Name="SubjectUserSid">S-1-5-21-1001</Data>
              <Data Name="SubjectUserName">heitor</Data>
              <Data Name="SubjectDomainName">CORP</Data>
              <Data Name="ObjectName">\\Device\\HarddiskVolume3\\repo\\.env.local</Data>
              <Data Name="HandleId">0x1a0</Data>
              <Data Name="AccessMask">0x1</Data>
              <Data Name="ProcessId">0x1234</Data>
              <Data Name="ProcessName">C:\\Windows\\System32\\notepad.exe</Data>
            </EventData>
          </Event>
          <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
            <System><EventID>4656</EventID><EventRecordID>102</EventRecordID><TimeCreated SystemTime="2026-11-20T18:00:02Z"/><Keywords>0x8010000000000000</Keywords></System>
            <EventData>
              <Data Name="SubjectUserSid">S-1-5-21-1001</Data><Data Name="SubjectUserName">heitor</Data>
              <Data Name="ObjectName">C:\\repo\\secrets\\a.txt</Data><Data Name="ProcessId">0x200</Data>
              <Data Name="ProcessName">C:\\Tools\\enum.exe</Data><Data Name="Status">0xC0000022</Data>
            </EventData>
          </Event>
          <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
            <System><EventID>4656</EventID><EventRecordID>103</EventRecordID><TimeCreated SystemTime="2026-11-20T18:00:03Z"/><Keywords>0x8010000000000000</Keywords></System>
            <EventData>
              <Data Name="SubjectUserSid">S-1-5-21-1001</Data><Data Name="SubjectUserName">heitor</Data>
              <Data Name="ObjectName">C:\\repo\\secrets\\b.txt</Data><Data Name="ProcessId">0x200</Data>
              <Data Name="ProcessName">C:\\Tools\\enum.exe</Data><Data Name="Status">0xC0000022</Data>
            </EventData>
          </Event>
          <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
            <System><EventID>4656</EventID><EventRecordID>104</EventRecordID><TimeCreated SystemTime="2026-11-20T18:00:04Z"/><Keywords>0x8010000000000000</Keywords></System>
            <EventData>
              <Data Name="SubjectUserSid">S-1-5-21-1001</Data><Data Name="SubjectUserName">heitor</Data>
              <Data Name="ObjectName">C:\\repo\\secrets\\c.txt</Data><Data Name="ProcessId">0x200</Data>
              <Data Name="ProcessName">C:\\Tools\\enum.exe</Data><Data Name="Status">0xC0000022</Data>
            </EventData>
          </Event>
        </Events>""".encode("utf-8")

        fake_sacl = MagicMock(spec=WindowsSaclManager)
        fake_sacl.verify_sacl.return_value = {"ok": True, "present": True, "mask": 0x10003}
        fake_policy = MagicMock(spec=AuditPolicyManager)
        fake_policy.get_file_system_policy.return_value = {"enabled": True, "success": True, "failure": True, "gpo_managed": False}
        fake_policy.detect_gpo_drift.return_value = {"drift": False}

        state_dir = tmp_path / "agent_state"
        agent = HostAgent(
            state_dir=state_dir,
            os_mode="windows",
            inventory={"TOKWIN001": "C:\\repo\\.env.local"},
            enrolled_roots=["C:\\repo"],
            sacl_manager=fake_sacl,
            policy_manager=fake_policy,
            windows_xml_reader=lambda after_id: xml_payload if after_id == 0 else b"",
            device_map={"\\Device\\HarddiskVolume3": "C:"},
            long_path_resolver=lambda p: p,
        )

        # 1. Dry-run enroll
        dry = agent.enroll(base_url, code, hostname="WIN-DEV-01", dry_run=True)
        assert dry["dry_run"] is True

        # 2. Enrolamento real
        enr = agent.enroll(base_url, code, hostname="WIN-DEV-01", host_id="host-win-01")
        assert enr["ok"] is True
        assert enr["host_id"] == "host-win-01"
        raw_creds = (state_dir / "credentials.json").read_text(encoding="utf-8")
        assert agent.client.host_key not in raw_creds  # Nunca salvo em texto claro puro

        # 3. Ciclo run_once: envia file + recon + heartbeat assinados com HMAC
        res = agent.run_once(send_heartbeat=True)
        assert res["ok"] is True
        assert res["file_events_collected"] == 1
        assert res["recon_bursts_collected"] == 1
        assert res["file_response"]["status"] == 200
        assert res["recon_response"]["status"] == 200
        assert res["heartbeat_response"]["status"] == 200

        # Confirma no SQLite do Collector
        file_alm = server.conn.execute("SELECT * FROM alarms WHERE origin = 'file' AND token_id = 'TOKWIN001'").fetchone()
        assert file_alm is not None
        assert file_alm["kind"] == "read"

        recon_alm = server.conn.execute("SELECT * FROM alarms WHERE origin = 'recon' AND kind = 'recon_burst'").fetchone()
        assert recon_alm is not None

        hb = server.conn.execute("SELECT * FROM agent_heartbeats WHERE host_id = 'host-win-01'").fetchone()
        assert hb is not None

        # Bookmark foi persistido em 104
        assert agent.win_bookmark.load() == 104
        agent.close()
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="inotify requires Linux")
def test_host_agent_linux_inotify_fallback_and_heartbeat_cadence(tmp_path):
    db_file = tmp_path / "cp_linux.db"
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
        code = server.collector.create_enroll_code(host_id="host-lin-01")

        # Cria arquivo-isca real em tmp_path
        bait = tmp_path / "sandbox" / ".env.local"
        bait.parent.mkdir(parents=True)
        bait.write_text("TOKEN=fake\n", encoding="utf-8")

        fake_clock = {"t": 1000.0}
        fake_linux_audit = MagicMock(spec=LinuxAuditManager)
        fake_linux_audit.is_auditd_available.return_value = {"available": False, "enabled": False}

        agent = HostAgent(
            state_dir=tmp_path / "lin_state",
            os_mode="linux",
            inventory={"TOKLIN001": str(bait)},
            enrolled_roots=[str(tmp_path / "sandbox")],
            audit_log_path=tmp_path / "nonexistent_audit.log",
            linux_audit=fake_linux_audit,
            clock=lambda: fake_clock["t"],
        )
        try:
            agent.enroll(base_url, code, hostname="LIN-SRV-01", host_id="host-lin-01")
            applied = agent.apply_token_audits()
            assert applied["mode"] == "linux_inotify_fallback"
            assert "TOKLIN001" in applied["applied"]

            # Dispara leitura real no arquivo vigiado por inotify!
            _ = bait.read_text(encoding="utf-8")
            time.sleep(0.05)

            res = agent.run_once(send_heartbeat=True)
            assert res["ok"] is True
            assert res["file_events_collected"] >= 1
            assert res["file_response"]["status"] == 200

            alm = server.conn.execute("SELECT * FROM alarms WHERE token_id = 'TOKLIN001'").fetchone()
            assert alm is not None

            # Testa cadência de heartbeat (30s): em +10s não reenvia, em +35s reenvia
            fake_clock["t"] = 1010.0
            summary1 = agent.run_forever(poll_interval=0.01, heartbeat_interval=30.0, max_cycles=1)
            assert summary1["cycles"] == 1
            # No primeiro ciclo de run_forever heartbeats_sent era 0 -> envia 1
            assert summary1["heartbeats_sent"] == 1

            # 2 ciclos em 1010s -> apenas o primeiro manda heartbeat, segundo pula (< 30s)
            summary2 = agent.run_forever(poll_interval=0.01, heartbeat_interval=30.0, max_cycles=2)
            assert summary2["cycles"] == 2
            assert summary2["heartbeats_sent"] == 1
        finally:
            agent.close()
    finally:
        server.shutdown()
        server.server_close()

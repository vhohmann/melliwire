"""Teste E2E da Demo Encadeada (§19.3) integrando 2.3 H. + J. + V. + Eu."""

import hashlib
import http.client
import json
import subprocess
import sys
import threading
import time
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from melliwire.engine.planter import secret_hmac
from melliwire.agent.host_agent import HostAgent
from melliwire.agent.windows_sacl import AuditPolicyManager, WindowsSaclManager
from melliwire.cli import EXIT_OK, EXIT_POLICY_REFUSED, main as cli_main
from melliwire.db import Database, utc_now_iso
from melliwire.server import create_server


def _init_git_repo_with_ignored_zone(tmp_path: Path) -> Path:
    repo = tmp_path / "demo_repo"
    (repo / "deploy" / "sandbox").mkdir(parents=True)
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "main.py").write_text("def run():\n    return 1\n", encoding="utf-8")
    (repo / ".gitignore").write_text("deploy/sandbox/\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
    return repo


def _http_req(
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes = b"",
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10.0)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, resp.read()
    finally:
        conn.close()


def _run_cli(argv: list[str], capsys) -> tuple[int, str, str]:
    with pytest.raises(SystemExit) as exc:
        cli_main(argv)
    captured = capsys.readouterr()
    return int(exc.value.code), captured.out, captured.err


def test_cli_init_enroll_zone_and_selftest(tmp_path, capsys):
    db_file = tmp_path / "cp" / "melliwire.db"
    cfg_file = tmp_path / "cfg" / "config.toml"
    repo = _init_git_repo_with_ignored_zone(tmp_path)

    # 1. melliwire init --json
    code, out, _ = _run_cli(["init", "--db", str(db_file), "--config", str(cfg_file), "--json"], capsys)
    assert code == EXIT_OK
    init_res = json.loads(out)
    assert init_res["ok"] is True
    assert db_file.exists() and cfg_file.exists()

    # 2. melliwire enroll --root ... --host ... --json
    code, out, _ = _run_cli(["enroll", "--root", str(repo), "--host", "host-demo-01", "--db", str(db_file), "--json"], capsys)
    assert code == EXIT_OK
    enroll_res = json.loads(out)
    system_id = enroll_res["system_id"]

    # 3. melliwire zone add (recusa fuga de raiz com exit code 3)
    code, _, err = _run_cli(
        ["zone", "add", "--system", system_id, "--path", "../escape", "--db", str(db_file)],
        capsys,
    )
    assert code == EXIT_POLICY_REFUSED
    assert "RECUSADO POR POLÍTICA" in err

    # 4. melliwire zone add válida + zone list
    code, out, _ = _run_cli(
        [
            "zone", "add",
            "--system", system_id,
            "--host", "host-demo-01",
            "--path", "deploy/sandbox",
            "--max-tokens", "3",
            "--ttl", "12h",
            "--cooldown", "0",
            "--db", str(db_file),
            "--json",
        ],
        capsys,
    )
    assert code == EXIT_OK
    zone_res = json.loads(out)
    assert zone_res["zone"]["path_prefix"] == "deploy/sandbox"
    assert zone_res["zone"]["ttl_seconds"] == 43200

    code, out, _ = _run_cli(["zone", "list", "--system", system_id, "--db", str(db_file), "--json"], capsys)
    assert code == EXIT_OK
    assert len(json.loads(out)["zones"]) == 1

    # 5. melliwire selftest --json (execução E2E real no Linux com inotify + loopback Collector)
    if sys.platform.startswith("linux"):
        code, out, _ = _run_cli(["selftest", "--json"], capsys)
        assert code == EXIT_OK
        st_res = json.loads(out)
        assert st_res["ok"] is True
        assert st_res["cleaned_up"] is True
        assert st_res["alarm_id"] is not None
        assert st_res["latency_ms"] < 10000.0


def test_full_chained_demo_flow_h_j_v_eu(tmp_path):
    """Fluxo completo da Demo (§19.3):
    approved_zone -> recon_burst (H.) -> AdaptiveEngine planta isca (J.+V.) ->
    leitura da isca + blind 4719 (H.) -> callback Tier 1 & Tier 2 (J.+V.) ->
    Consola /api/v1/* + CSRF + cookie HttpOnly + zero vazamento (H.+Eu).
    """
    repo = _init_git_repo_with_ignored_zone(tmp_path)
    db_file = tmp_path / "control_plane" / "demo.db"

    # Prepara sistema, host, approved_zone e MapDigest no banco real via Database
    db = Database(db_file)
    try:
        enr_sys = db.enroll_system(repo, name="demo_repo", host_id="host-demo-01", hostname="SRV-DEMO-01", os_name="windows")
        sys_id = enr_sys["system_id"]
        zone = db.add_approved_zone(
            sys_id,
            "host-demo-01",
            "deploy/sandbox",
            max_tokens=5,
            ttl_seconds=3600,
            cooldown_seconds=0,
            token_budget_hourly=2000,
        )
        # MapDigest publicado (contrato V. -> J., H., Eu)
        digest_payload = {
            "languages": ["Python"],
            "tree": [{"path": "app", "dirs": []}, {"path": "deploy/sandbox", "dirs": []}],
            "configs": ["app/main.py"],
            "routes": ["/api/v1/payments"],
            "holes": [],
        }
        digest_json = json.dumps(digest_payload)
        db.execute_write(
            "INSERT INTO digests (id, system_id, content_hash, payload_json, created_at) VALUES (?, ?, ?, ?, ?)",
            ("dig-demo-1", sys_id, hashlib.sha256(digest_json.encode()).hexdigest(), digest_json, utc_now_iso()),
        )
    finally:
        db.close()

    # Sobe servidor unificado (Collector + Callback + Adaptive + Consola real em loopback)
    server = create_server(
        host="127.0.0.1",
        port=0,
        db_path=db_file,
        enable_blind_monitor=False,
        enable_console=True,
        mock=False,
    )
    # Injeta responder mockado para Tier 2 no CallbackServer (sem precisar de Ollama real)
    server.callback_server.responder_client = lambda **kwargs: json.dumps({
        "status_code": 200,
        "content_type": "application/json",
        "headers": {"X-Simulated": "true"},
        "body": json.dumps({"payments": [{"id": "pay_99", "status": "settled"}]}),
    })
    assert server.console_provider.mock is False  # Confirma modo real SQLite WAL!

    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    try:
        port = server.server_address[1]
        base_url = f"http://127.0.0.1:{port}"
        session_token = server.session_token

        # 1. Agente enrola via /v1/enroll e guarda host_key protegido (não texto claro no DB)
        enroll_code = server.collector.create_enroll_code(host_id="host-demo-01")
        fake_sacl = MagicMock(spec=WindowsSaclManager)
        fake_sacl.verify_sacl.return_value = {"ok": True, "present": True, "mask": 0x10003}
        fake_policy = MagicMock(spec=AuditPolicyManager)
        fake_policy.get_file_system_policy.return_value = {"enabled": True, "success": True, "failure": True, "gpo_managed": False}
        fake_policy.detect_gpo_drift.return_value = {"drift": False}

        # Lote 1 do agente: 3 falhas 4656 Access Denied -> recon_burst
        p_a = repo / "deploy" / "sandbox" / "a.env"
        p_b = repo / "deploy" / "sandbox" / "b.env"
        p_c = repo / "deploy" / "sandbox" / "c.env"
        recon_xml = f"""<Events>
          <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
            <System><EventID>4656</EventID><EventRecordID>10</EventRecordID><TimeCreated SystemTime="2026-11-20T18:30:01Z"/><Keywords>0x8010000000000000</Keywords></System>
            <EventData>
              <Data Name="SubjectUserSid">S-1-5-21-500</Data><Data Name="SubjectUserName">intruder</Data>
              <Data Name="ObjectName">{p_a}</Data>
              <Data Name="ProcessId">0x444</Data><Data Name="ProcessName">C:\\Tools\\scan.exe</Data><Data Name="Status">0xC0000022</Data>
            </EventData>
          </Event>
          <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
            <System><EventID>4656</EventID><EventRecordID>11</EventRecordID><TimeCreated SystemTime="2026-11-20T18:30:02Z"/><Keywords>0x8010000000000000</Keywords></System>
            <EventData>
              <Data Name="SubjectUserSid">S-1-5-21-500</Data><Data Name="SubjectUserName">intruder</Data>
              <Data Name="ObjectName">{p_b}</Data>
              <Data Name="ProcessId">0x444</Data><Data Name="ProcessName">C:\\Tools\\scan.exe</Data><Data Name="Status">0xC0000022</Data>
            </EventData>
          </Event>
          <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
            <System><EventID>4656</EventID><EventRecordID>12</EventRecordID><TimeCreated SystemTime="2026-11-20T18:30:03Z"/><Keywords>0x8010000000000000</Keywords></System>
            <EventData>
              <Data Name="SubjectUserSid">S-1-5-21-500</Data><Data Name="SubjectUserName">intruder</Data>
              <Data Name="ObjectName">{p_c}</Data>
              <Data Name="ProcessId">0x444</Data><Data Name="ProcessName">C:\\Tools\\scan.exe</Data><Data Name="Status">0xC0000022</Data>
            </EventData>
          </Event>
        </Events>""".encode("utf-8")

        xml_batches = [recon_xml]

        agent = HostAgent(
            state_dir=tmp_path / "agent_state",
            os_mode="windows",
            enrolled_roots=[str(repo)],
            sacl_manager=fake_sacl,
            policy_manager=fake_policy,
            windows_xml_reader=lambda _after: xml_batches.pop(0) if xml_batches else b"",
            device_map={},
            long_path_resolver=lambda p: p,
        )
        enr_agent = agent.enroll(base_url, enroll_code, hostname="SRV-DEMO-01", host_id="host-demo-01")
        assert enr_agent["ok"] is True
        raw_host_key = agent.client.host_key

        # Confirma que key_secret em host_keys está protegido (prefixo acl:/dpapi:, nunca plaintext)
        hk_row = server.db.query_one("SELECT key_secret FROM host_keys WHERE host_id = 'host-demo-01'")
        assert hk_row is not None
        assert hk_row["key_secret"] != raw_host_key

        # 2. Envia recon_burst + heartbeat -> aguarda AdaptiveEngine plantar isca dinâmica
        r1 = agent.run_once(send_heartbeat=True)
        assert r1["ok"] is True
        assert r1["recon_bursts_collected"] == 1

        # Aguarda thread assíncrona do AdaptiveEngine plantar a isca na approved_zone
        planted_token = None
        for _ in range(50):
            row = server.db.query_one(
                "SELECT * FROM tokens WHERE zone_id = ? AND origin = 'recon_triggered' ORDER BY planted_at DESC LIMIT 1",
                (zone["id"],),
            )
            if row:
                planted_token = row
                break
            time.sleep(0.05)
        assert planted_token is not None, "AdaptiveEngine não plantou a isca reativa na zona aprovada!"
        token_id = planted_token["id"]
        token_path = Path(planted_token["path"])
        assert token_path.exists()
        stored_secret_hmac = planted_token["secret_hmac"]

        # Recupera o segredo do arquivo plantado (linha 2 para style=env/local) para testar Tier 2
        lines = token_path.read_text(encoding="utf-8").splitlines()
        planted_secret = lines[1] if len(lines) >= 2 else "fallback"
        # Confirma que HMAC bate com CallbackServer
        assert secret_hmac(planted_secret, server.callback_server.hmac_key) == stored_secret_hmac

        # 3. Agente detecta leitura da isca plantada (4663) + alteração de política (4719 blind)
        agent.inventory[token_id] = str(token_path)
        file_and_blind_xml = f"""<Events>
          <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
            <System><EventID>4663</EventID><EventRecordID>13</EventRecordID><TimeCreated SystemTime="2026-11-20T18:31:00Z"/><Keywords>0x8020000000000000</Keywords></System>
            <EventData>
              <Data Name="SubjectUserSid">S-1-5-21-500</Data><Data Name="SubjectUserName">intruder</Data>
              <Data Name="ObjectName">{token_path}</Data><Data Name="HandleId">0x77</Data>
              <Data Name="AccessMask">0x1</Data><Data Name="ProcessId">0x555</Data>
              <Data Name="ProcessName">C:\\Windows\\System32\\cmd.exe</Data>
            </EventData>
          </Event>
          <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
            <System><EventID>4719</EventID><EventRecordID>14</EventRecordID><TimeCreated SystemTime="2026-11-20T18:31:05Z"/></System>
            <EventData>
              <Data Name="SubjectUserSid">S-1-5-21-500</Data><Data Name="SubjectUserName">intruder</Data>
              <Data Name="CategoryId">%%8274</Data><Data Name="SubcategoryGuid">{{0CCE921D-69AE-11D9-BED3-505054503030}}</Data>
            </EventData>
          </Event>
        </Events>""".encode("utf-8")
        xml_batches.append(file_and_blind_xml)

        r2 = agent.run_once(send_heartbeat=False)
        assert r2["ok"] is True
        assert r2["file_events_collected"] == 2

        # 4. Atacante usa a URL vazada: 1 hit scanner (Tier 1) + 1 hit autenticado (Tier 2 LLM)
        st_scan, hdr_scan, _ = _http_req(port, "GET", f"/t/{token_id}/health", headers={"User-Agent": "Nuclei/3.0"})
        assert st_scan == 204
        assert hdr_scan.get("x-melliwire-tier") == "Tier-1-Static"

        st_t2, hdr_t2, body_t2 = _http_req(
            port,
            "POST",
            f"/t/{token_id}/api/v1/payments",
            headers={
                "User-Agent": "CustomClient/1.0",
                "Authorization": f"Bearer {planted_secret}",
                "Content-Type": "application/json",
            },
            body=b'{"list":true}',
        )
        assert st_t2 == 200
        assert hdr_t2.get("x-melliwire-tier") == "Tier-2-LLM"
        assert b"pay_99" in body_t2

        # 5. Consola Visual & Sessão Segura (cookie HttpOnly + SameSite=Strict + CSRF)
        # Sem cookie -> 403
        st_unauth, _, _ = _http_req(port, "GET", "/api/v1/panorama")
        assert st_unauth == 403

        # Login por token na URL -> 302 + cookie HttpOnly + SameSite=Strict
        st_login, hdr_login, _ = _http_req(port, "GET", f"/?token={session_token}")
        assert st_login == 302
        set_cookie = hdr_login.get("set-cookie", "")
        assert f"melliwire_session={session_token}" in set_cookie
        assert "HttpOnly" in set_cookie
        assert "SameSite=Strict" in set_cookie

        cookie_hdr = {"Cookie": f"melliwire_session={session_token}"}

        # Valida TODOS os endpoints /api/v1/* e garante zero vazamento de segredos
        sensitive_markers = [stored_secret_hmac, raw_host_key, planted_secret]
        endpoints = [
            "/api/v1/panorama",
            "/api/v1/analytics",
            "/api/v1/heatmap",
            "/api/v1/tokens",
            "/api/v1/alarms",
            "/api/v1/alarms?origin=blind",
            "/api/v1/sessions",
            "/api/v1/repo-map",
            "/api/v1/bait-spots",
            "/api/v1/reports/html",
        ]
        results = {}
        for ep in endpoints:
            st, _, raw = _http_req(port, "GET", ep, headers=cookie_hdr)
            assert st == 200, f"Endpoint {ep} retornou {st}"
            text = raw.decode("utf-8")
            for secret_val in sensitive_markers:
                assert secret_val not in text, f"Segredo vazou no endpoint {ep}!"
            if ep != "/api/v1/reports/html":
                results[ep] = json.loads(text)

        # Verifica consistência dos dados reais agregados
        pan = results["/api/v1/panorama"]
        assert pan["pipeline_status"]["mapping"] == "active"
        assert pan["pipeline_status"]["planting"] == "active"
        assert pan["kpis"]["total_iscas"] >= 1
        assert pan["kpis"]["recon_bloqueados"] >= 1

        ana = results["/api/v1/analytics"]
        assert len(ana["topology"]["nodes"]) >= 3
        assert len(ana["topology"]["links"]) >= 2
        assert ana["tier_efficiency"]["tier2_turns"] >= 1

        hm = results["/api/v1/heatmap"]
        hm_paths = [n["path"] for n in hm["tree"]]
        assert any("deploy/sandbox" in p for p in hm_paths)
        assert any("app" in p for p in hm_paths)  # Veio do MapDigest!

        blind_alarms = results["/api/v1/alarms?origin=blind"]["alarms"]
        assert len(blind_alarms) >= 1
        assert blind_alarms[0]["severity"] == "high"
        assert blind_alarms[0]["kind"] == "blind"

        # CSRF no POST /api/v1/alarms/ack/<id>
        target_alarm_id = blind_alarms[0]["id"]
        st_no_csrf, _, _ = _http_req(port, "POST", f"/api/v1/alarms/ack/{target_alarm_id}", headers=cookie_hdr)
        assert st_no_csrf == 403

        st_evil_csrf, _, _ = _http_req(
            port,
            "POST",
            f"/api/v1/alarms/ack/{target_alarm_id}",
            headers={**cookie_hdr, "Origin": "http://evil.attacker"},
        )
        assert st_evil_csrf == 403

        st_ok_csrf, _, body_ack = _http_req(
            port,
            "POST",
            f"/api/v1/alarms/ack/{target_alarm_id}",
            headers={**cookie_hdr, "Origin": f"http://127.0.0.1:{port}"},
        )
        assert st_ok_csrf == 200
        assert json.loads(body_ack)["ok"] is True

        # Confirma audit_log consolidado (enroll, approve_zone, view_sessions, export_report, ack)
        audit_actions = {r["action"] for r in server.db.query_all("SELECT action FROM audit_log")}
        assert {"enroll", "approve_zone", "view_sessions", "export_report", "ack"} <= audit_actions

        agent.close()
    finally:
        server.shutdown()
        server.adaptive_engine.shutdown()
        server.db.close()
        server.server_close()

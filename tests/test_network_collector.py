"""Testes unitários e de integração para Collector, CallbackServer e AdaptiveEngine (§12, §13, §19)."""

import hashlib
import hmac
import json
import secrets
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from melliwire.engine.planter import secret_hmac
from melliwire.adaptive import AdaptiveEngine
from melliwire.callback import CallbackServer, extract_token_and_path
from melliwire.collector import (
    Collector,
    canonical_request,
    sign_request,
    _iso,
    _now_utc,
)
from melliwire.db import ensure_schema, get_connection
from melliwire.server import create_server


# --------------------------------------------------------------------------
# Fixtures e Helpers
# --------------------------------------------------------------------------

@pytest.fixture
def db_conn(tmp_path):
    db_file = tmp_path / "test_melliwire.db"
    conn = get_connection(db_file)
    ensure_schema(conn)
    return conn


def _setup_test_system_and_token(conn, token_id="7K9P2M4X8Q3L1V6N8R2T4W5Y9Z", secret="secret123", hmac_key=b"test-key"):
    now = _iso()
    shmac = secret_hmac(secret, hmac_key)
    conn.execute(
        "INSERT OR IGNORE INTO systems (id, root, name, state, created_at, updated_at) VALUES ('sys-1', 'C:/repo', 'repo', 'enrolled', ?, ?)",
        (now, now),
    )
    conn.execute(
        "INSERT OR IGNORE INTO hosts (id, hostname, os, agent_version, key_fingerprint, enrolled_at, last_seen_at, audit_state, state) VALUES ('host-1', 'HOST-TEST', 'windows', '1.0', 'fp', ?, ?, '{}', 'enrolled')",
        (now, now),
    )
    conn.execute(
        "INSERT OR IGNORE INTO approved_zones (id, system_id, host_id, path_prefix, max_tokens, ttl_seconds, cooldown_seconds, token_budget_hourly, state, approved_by, approved_at) VALUES ('zone-1', 'sys-1', 'host-1', 'deploy/local', 5, 3600, 60, 500, 'active', 'admin', ?)",
        (now,),
    )
    conn.execute(
        "INSERT OR IGNORE INTO tokens (id, system_id, host_id, zone_id, origin, kind, path, sha256, style, secret_hmac, callback_host, state, planted_at) VALUES (?, 'sys-1', 'host-1', 'zone-1', 'static', 'local', 'C:/repo/.env.local', 'hash', 'env', ?, ?, 'planted', ?)",
        (token_id, shmac, f"{token_id.lower()}.cb.test", now),
    )
    conn.commit()


# --------------------------------------------------------------------------
# 1. Testes de Enrolamento e Validações HMAC / Anti-Replay
# --------------------------------------------------------------------------

def test_collector_enroll_flow(db_conn):
    collector = Collector(conn=db_conn)
    code = collector.create_enroll_code()

    # Enrolamento bem-sucedido
    res = collector.enroll(code=code, hostname="AGENT-WIN-01", os_name="windows", agent_version="1.2.0")
    assert res["status"] == "ok"
    host_id = res["host_id"]
    host_key = res["host_key"]
    assert host_id is not None
    assert len(host_key) == 64

    # Código de uso único não pode ser reutilizado
    with pytest.raises(ValueError, match="ja utilizado"):
        collector.enroll(code=code, hostname="AGENT-WIN-01")

    # Código inválido
    with pytest.raises(ValueError, match="invalido"):
        collector.enroll(code="CODIGO_INEXISTENTE", hostname="AGENT-WIN-01")


def test_collector_hmac_auth_and_anti_replay(db_conn):
    collector = Collector(conn=db_conn)
    code = collector.create_enroll_code()
    enroll_info = collector.enroll(code=code, hostname="AGENT-01")
    host_id = enroll_info["host_id"]
    host_key = enroll_info["host_key"]

    method = "POST"
    path = "/v1/heartbeat"
    body = json.dumps({"agent_version": "1.2.0", "sacl_tokens_count": 3}).encode("utf-8")
    now_str = _iso()
    nonce = secrets.token_hex(16)

    body_sha256, signature = sign_request(host_key, method, path, now_str, nonce, body)

    headers = {
        "X-Host-ID": host_id,
        "X-Timestamp": now_str,
        "X-Nonce": nonce,
        "X-Body-SHA256": body_sha256,
        "X-Signature": signature,
    }

    # 1. Primeira requisição: Deve ser aceita
    ok, code_http, msg, h_id = collector.verify_request_auth(method, path, headers, body)
    assert ok is True
    assert code_http == 200
    assert h_id == host_id

    # 2. Replay com mesmo nonce: DEVE ser rejeitado com 409
    ok_replay, code_replay, msg_replay, _ = collector.verify_request_auth(method, path, headers, body)
    assert ok_replay is False
    assert code_replay == 409
    assert "Replay detectado" in msg_replay

    # 3. Corpo adulterado (tampering): DEVE falhar hash check
    tampered_body = body + b" "
    ok_tamper, code_tamper, msg_tamper, _ = collector.verify_request_auth(
        method, path, headers, tampered_body
    )
    assert ok_tamper is False
    assert code_tamper == 400
    assert "Hash do corpo divergente" in msg_tamper

    # 4. Assinatura inválida
    bad_headers = dict(headers)
    bad_headers["X-Nonce"] = secrets.token_hex(16)
    bad_headers["X-Signature"] = "bad" + signature[3:]
    ok_sig, code_sig, msg_sig, _ = collector.verify_request_auth(method, path, bad_headers, body)
    assert ok_sig is False
    assert code_sig == 401
    assert "Assinatura HMAC invalida" in msg_sig


def test_collector_timestamp_window(db_conn):
    collector = Collector(conn=db_conn)
    code = collector.create_enroll_code()
    enroll_info = collector.enroll(code=code, hostname="AGENT-01")
    host_id = enroll_info["host_id"]
    host_key = enroll_info["host_key"]

    method = "POST"
    path = "/v1/heartbeat"
    body = b"{}"

    # Timestamp muito antigo (10 minutos no passado > 300s)
    old_time = _iso(datetime.fromtimestamp(time.time() - 600, timezone.utc))
    nonce = secrets.token_hex(16)
    b_sha, sig = sign_request(host_key, method, path, old_time, nonce, body)

    headers = {
        "X-Host-ID": host_id,
        "X-Timestamp": old_time,
        "X-Nonce": nonce,
        "X-Body-SHA256": b_sha,
        "X-Signature": sig,
    }

    ok, code, msg, _ = collector.verify_request_auth(method, path, headers, body)
    assert ok is False
    assert code == 401
    assert "Timestamp fora da janela permitida" in msg


# --------------------------------------------------------------------------
# 2. Testes de Deduplicação de Alarmes (§12.3: 60s / 300s)
# --------------------------------------------------------------------------

def test_collector_file_alarm_deduplication(db_conn):
    _setup_test_system_and_token(db_conn)
    collector = Collector(conn=db_conn)

    event = {
        "token_id": "7K9P2M4X8Q3L1V6N8R2T4W5Y9Z",
        "process_id": 4120,
        "process_name": "cmd.exe",
        "user_name": "attacker",
        "kind": "read",
        "object_name": "C:/repo/.env.local",
    }
    body = json.dumps({"events": [event]}).encode("utf-8")

    # 1. Primeiro evento gera alarme
    status, res1 = collector.handle_ingest_file("host-1", body)
    assert status == 200
    assert res1["processed"] == 1
    assert res1["deduplicated"] == 0
    assert len(res1["alarm_ids"]) == 1

    # 2. Segundo evento idêntico em janela de 60s é deduplicado
    status, res2 = collector.handle_ingest_file("host-1", body)
    assert status == 200
    assert res2["processed"] == 0
    assert res2["deduplicated"] == 1
    assert len(res2["alarm_ids"]) == 0

    # 3. Evento com processo diferente NÃO é deduplicado
    event2 = dict(event, process_id=4121)
    status, res3 = collector.handle_ingest_file("host-1", json.dumps({"events": [event2]}).encode("utf-8"))
    assert status == 200
    assert res3["processed"] == 1
    assert res3["deduplicated"] == 0


def test_collector_recon_alarm_deduplication(db_conn):
    collector = Collector(conn=db_conn)

    event = {
        "user_sid": "S-1-5-21-999",
        "user_name": "dev_user",
        "process_id": 1000,
        "process_name": "dir",
        "directory": "C:/inetpub/wwwroot",
    }
    body = json.dumps({"events": [event]}).encode("utf-8")

    # 1. Primeiro recon gera alarme
    status, res1 = collector.handle_ingest_recon("host-1", body)
    assert status == 200
    assert res1["processed"] == 1
    assert res1["deduplicated"] == 0

    # 2. Segundo recon no mesmo diretório em janela de 300s é deduplicado
    status, res2 = collector.handle_ingest_recon("host-1", body)
    assert status == 200
    assert res2["processed"] == 0
    assert res2["deduplicated"] == 1


# --------------------------------------------------------------------------
# 3. Detecção de Host Blind (§10.7: 3 heartbeats perdidos = 90s)
# --------------------------------------------------------------------------

def test_collector_blind_host_detection(db_conn):
    collector = Collector(conn=db_conn)
    code = collector.create_enroll_code()
    enroll_info = collector.enroll(code=code, hostname="SERVER-DC-01")
    host_id = enroll_info["host_id"]

    # Simula último heartbeat há 100 segundos (> 90s)
    old_time = _iso(datetime.fromtimestamp(time.time() - 100, timezone.utc))
    db_conn.execute("UPDATE hosts SET last_seen_at = ?, state = 'enrolled' WHERE id = ?", (old_time, host_id))
    db_conn.commit()

    blind_hosts = collector.check_blind_hosts(threshold_seconds=90)
    assert host_id in blind_hosts

    # Confirma que host foi marcado como blind no banco
    row = db_conn.execute("SELECT state FROM hosts WHERE id = ?", (host_id,)).fetchone()
    assert row["state"] == "blind"

    # Confirma que gerou alarme de severidade alta
    alm = db_conn.execute("SELECT * FROM alarms WHERE host_id = ? AND origin = 'blind'", (host_id,)).fetchone()
    assert alm is not None
    assert alm["severity"] == "high"
    assert alm["kind"] == "blind"


def test_collector_signed_webhook(db_conn):
    received_requests = []

    class WebhookHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length)
            sig = self.headers.get("X-Melliwire-Signature")
            received_requests.append({"body": body, "sig": sig})
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), WebhookHandler)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()

    try:
        port = server.server_address[1]
        hook_secret = "hook-super-secret"
        collector = Collector(
            conn=db_conn,
            webhook_url=f"http://127.0.0.1:{port}/webhook",
            webhook_secret=hook_secret,
        )

        alarm_data = {
            "token_id": "7K9P2M4X8Q3L1V6N8R2T4W5Y9Z",
            "host_id": "host-1",
            "origin": "file",
            "severity": "high",
            "kind": "tamper",
            "dedupe_key": "unique-hook-alarm-1",
            "object_name": "/etc/shadow",
            "occurred_at": _iso(),
        }

        aid, was_dupe = collector.record_alarm(alarm_data)
        assert was_dupe is False

        # Verifica recebimento pelo webhook
        assert len(received_requests) == 1
        req = received_requests[0]
        body = req["body"]
        sig = req["sig"]
        assert sig is not None

        # Valida a assinatura HMAC-SHA256 gerada pelo coletor
        expected_sig = hmac.new(hook_secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
        assert sig == expected_sig

        payload = json.loads(body.decode("utf-8"))
        assert payload["id"] == aid
        assert payload["severity"] == "high"

        # recon_burst por padrão não deve disparar webhook (§12.3)
        recon_alarm = {
            "host_id": "host-1",
            "origin": "recon",
            "severity": "low",
            "kind": "recon_burst",
            "dedupe_key": "unique-hook-recon-1",
            "occurred_at": _iso(),
        }
        collector.record_alarm(recon_alarm)
        assert len(received_requests) == 1  # Permanece 1, não disparou para recon_burst!

    finally:
        server.shutdown()
        server.server_close()


# --------------------------------------------------------------------------
# 4. CallbackServer: Rajada de Robôs no Cache Tier 1 (< 250ms anti-DoW)
# --------------------------------------------------------------------------

def test_callback_tier1_robot_burst_cache(db_conn):
    _setup_test_system_and_token(db_conn, token_id="ROBOT1234567890ABCDEFGHJKMN")
    collector = Collector(conn=db_conn)
    cb_server = CallbackServer(conn=db_conn, collector=collector, hmac_key=b"test-key")

    path = "/t/ROBOT1234567890ABCDEFGHJKMN/api/v1/scan"
    scanner_headers = {
        "User-Agent": "Nuclei - Open-source project (github.com/projectdiscovery/nuclei)",
    }

    # 1. Primeira requisição do scanner: gera resposta estática 204 e popula cache
    t0 = time.time()
    code, ctype, hdrs, body = cb_server.handle_request(
        method="GET",
        path=path,
        headers=scanner_headers,
        remote_addr="198.51.100.5",
    )
    duration_first = time.time() - t0
    assert code == 204
    assert duration_first < 0.250  # < 250ms anti-DoW
    assert hdrs.get("X-Melliwire-Tier") == "Tier-1-Static"

    # 2. Rajada subsequente de 25 requisições do robô
    t_start = time.time()
    for _ in range(25):
        c, _, h, _ = cb_server.handle_request(
            method="GET",
            path=path,
            headers=scanner_headers,
            remote_addr="198.51.100.5",
        )
        assert c == 204
        assert h.get("X-Melliwire-Tier") == "Tier-1-Cache"
    total_duration = time.time() - t_start

    # Média por requisição em cache deve ser substancialmente menor que 10ms
    assert total_duration < 0.250

    # 3. O alarme NUNCA é suprimido (§13.1)
    alms = db_conn.execute(
        "SELECT * FROM alarms WHERE token_id = 'ROBOT1234567890ABCDEFGHJKMN' AND origin = 'callback'"
    ).fetchall()
    assert len(alms) >= 1

    # Turn count na sessão deve ter registrado as 26 tentativas
    sess = db_conn.execute(
        "SELECT * FROM callback_sessions WHERE token_id = 'ROBOT1234567890ABCDEFGHJKMN'"
    ).fetchone()
    assert sess["turn_count"] == 26
    assert sess["tokens_used"] == 0  # 0 tokens de LLM gastos no Tier 1!


# --------------------------------------------------------------------------
# 5. CallbackServer: Engajamento Stateful Tier 2 Conectado ao responder.py
# --------------------------------------------------------------------------

def test_callback_tier2_stateful_engagement_and_budget(db_conn):
    token_id = "STATEFUL1234567890ABCDEFGH"
    secret = "deploy-secret-token-xyz"
    _setup_test_system_and_token(db_conn, token_id=token_id, secret=secret, hmac_key=b"test-key")
    # Configura limite de tokens na zona para 200 a fim de testar degradação no 3o turno
    db_conn.execute("UPDATE approved_zones SET token_budget_hourly = 200 WHERE id = 'zone-1'")
    db_conn.commit()

    collector = Collector(conn=db_conn)

    # Cliente falso para simular o modelo LLM do responder.py
    calls = []

    def mock_model_client(**kwargs):
        calls.append(kwargs)
        turn_num = len(calls)
        content = json.dumps({
            "status_code": 200,
            "content_type": "application/json",
            "headers": {"X-Simulated-By": "Melliwire-LLM"},
            "body": json.dumps({"turn": turn_num, "status": "authenticated", "secret_ack": True}),
        })
        return content

    cb_server = CallbackServer(
        conn=db_conn,
        collector=collector,
        hmac_key=b"test-key",
        token_budget_hourly=300,  # Orçamento baixo para testar degradação
        responder_client=mock_model_client,
    )

    path = f"/t/{token_id}/api/v1/auth"
    auth_headers = {
        "User-Agent": "DeployCLI/2.0 (Custom Operator)",
        "Authorization": f"Bearer {secret}",
    }

    # 1. Turno 1 Tier 2 (autenticado com segredo da isca)
    code1, ctype1, hdrs1, body1 = cb_server.handle_request(
        method="POST",
        path=path,
        headers=auth_headers,
        body_bytes=b'{"action":"init"}',
        remote_addr="203.0.113.88",
    )
    assert code1 == 200
    assert hdrs1.get("X-Melliwire-Tier") == "Tier-2-LLM"
    payload1 = json.loads(body1)
    assert payload1["turn"] == 1
    assert len(calls) == 1

    # Confirma que sessão foi criada com tier2_llm e histórico
    sess1 = db_conn.execute("SELECT * FROM callback_sessions WHERE token_id = ?", (token_id,)).fetchone()
    assert sess1["tier"] == "tier2_llm"
    assert sess1["turn_count"] == 1
    assert sess1["tokens_used"] > 0
    history1 = json.loads(sess1["history_json"])
    assert len(history1) == 1

    # 2. Turno 2 (mantém estado da conversa)
    path2 = f"/t/{token_id}/api/v1/deploy"
    code2, _, hdrs2, body2 = cb_server.handle_request(
        method="POST",
        path=path2,
        headers=auth_headers,
        body_bytes=b'{"action":"pull_config"}',
        remote_addr="203.0.113.88",
    )
    assert code2 == 200
    assert hdrs2.get("X-Melliwire-Tier") == "Tier-2-LLM"
    payload2 = json.loads(body2)
    assert payload2["turn"] == 2
    assert len(calls) == 2

    # Verifica se histórico anterior foi passado ao modelo no Turno 2
    last_prompt = calls[-1]["messages"][1]["content"]
    assert "api/v1/auth" in last_prompt or "init" in last_prompt

    # 3. Turno 3: Exaustão do token_budget_hourly -> Degradação para Tier 1 Fallback
    # O orçamento era 300, e 2 turnos gastaram ~200+ tokens
    code3, _, hdrs3, body3 = cb_server.handle_request(
        method="POST",
        path=f"/t/{token_id}/api/v1/extra",
        headers=auth_headers,
        body_bytes=b'{"action":"exceed"}',
        remote_addr="203.0.113.88",
    )
    # Deve degradar graciosamente para Tier-1-Budget-Degraded sem chamar a LLM
    assert hdrs3.get("X-Melliwire-Tier") == "Tier-1-Budget-Degraded"
    assert len(calls) == 2  # Não chamou a LLM uma 3ª vez!


# --------------------------------------------------------------------------
# 6. Roteamento por Subdomínio via Header Host (<id>.<dominio>)
# --------------------------------------------------------------------------

def test_callback_subdomain_host_routing(db_conn):
    token_id = "SUBDOM1234567890ABCDEFGHJK"
    _setup_test_system_and_token(db_conn, token_id=token_id)
    collector = Collector(conn=db_conn)
    cb_server = CallbackServer(conn=db_conn, collector=collector)

    # Requisição chega na raiz '/' mas traz Host com subdomínio da isca
    host = f"{token_id}.melliwire.internal:8787"
    extracted_id, subpath = extract_token_and_path("/api/config", host_header=host)
    assert extracted_id == token_id
    assert subpath == "/api/config"

    # Testa processamento completo no CallbackServer
    code, ctype, hdrs, body = cb_server.handle_request(
        method="GET",
        path="/api/config",
        headers={"Host": host, "User-Agent": "curl/8.4.0"},
        remote_addr="10.10.10.10",
        host_header=host,
    )
    # Scanner / não autenticado gera 204 Tier-1-Static
    assert code == 204
    assert hdrs["X-Melliwire-Tier"] == "Tier-1-Static"

    # Alarme de callback registrado com sucesso
    alm = db_conn.execute("SELECT * FROM alarms WHERE token_id = ?", (token_id,)).fetchone()
    assert alm is not None
    assert alm["origin"] == "callback"


# --------------------------------------------------------------------------
# 7. Motor Adaptativo (§4.3, §12.3)
# --------------------------------------------------------------------------

def test_adaptive_engine_triggers(db_conn):
    _setup_test_system_and_token(db_conn)
    # Define o último plantio para 120s atrás para superar o cooldown de 60s
    old_time = _iso(datetime.fromtimestamp(time.time() - 120, timezone.utc))
    db_conn.execute("UPDATE tokens SET planted_at = ?", (old_time,))
    db_conn.commit()

    adaptive = AdaptiveEngine(conn=db_conn)

    # Dispara gatilho de recon
    planted = adaptive.evaluate_and_plant(
        system_id="sys-1",
        host_id="host-1",
        trigger_reason="recon",
        trigger_data={"directory": "deploy/local"},
    )
    assert len(planted) >= 1
    new_token_id = planted[0]

    # Verifica se novo token reativo foi registrado
    row = db_conn.execute("SELECT * FROM tokens WHERE id = ?", (new_token_id,)).fetchone()
    assert row is not None
    assert row["origin"] == "recon_triggered"
    assert row["kind"] in ("local", "runtime_copy")
    assert row["zone_id"] == "zone-1"

    # Testa se cooldown bloqueia plantio imediato subsequente
    planted_cooldown = adaptive.evaluate_and_plant(
        system_id="sys-1",
        host_id="host-1",
        trigger_reason="recon",
        trigger_data={"directory": "deploy/local"},
    )
    assert len(planted_cooldown) == 0  # Em cooldown!

    adaptive.shutdown()


# --------------------------------------------------------------------------
# 8. Teste E2E de Integração com ThreadingHTTPServer Ativo
# --------------------------------------------------------------------------

def test_full_server_e2e_http_integration(tmp_path):
    db_file = tmp_path / "e2e_melliwire.db"
    server = create_server(
        host="127.0.0.1",
        port=0,
        db_path=db_file,
        enable_blind_monitor=False,
        enable_console=False,
    )
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()

    try:
        port = server.server_address[1]
        base_url = f"http://127.0.0.1:{port}"

        # 1. Enrolamento via HTTP /v1/enroll
        code = server.collector.create_enroll_code()
        enroll_payload = json.dumps({"code": code, "hostname": "E2E-CLIENT", "os": "windows"}).encode("utf-8")
        req = urllib.request.Request(
            f"{base_url}/v1/enroll",
            data=enroll_payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200
            enroll_data = json.loads(resp.read().decode("utf-8"))
            host_id = enroll_data["host_id"]
            host_key = enroll_data["host_key"]

        # 2. Ingestão assinada via HTTP /v1/heartbeat
        now_str = _iso()
        nonce = secrets.token_hex(16)
        hb_body = json.dumps({"agent_version": "1.0", "sacl_tokens_count": 5}).encode("utf-8")
        b_sha, sig = sign_request(host_key, "POST", "/v1/heartbeat", now_str, nonce, hb_body)

        hb_req = urllib.request.Request(
            f"{base_url}/v1/heartbeat",
            data=hb_body,
            headers={
                "Content-Type": "application/json",
                "X-Host-ID": host_id,
                "X-Timestamp": now_str,
                "X-Nonce": nonce,
                "X-Body-SHA256": b_sha,
                "X-Signature": sig,
            },
            method="POST",
        )
        with urllib.request.urlopen(hb_req) as resp:
            assert resp.status == 200
            res = json.loads(resp.read().decode("utf-8"))
            assert res["status"] == "ok"

        # 3. Hit em rota de callback /t/<id>
        _setup_test_system_and_token(server.conn, token_id="E2ETOKEN1234567890ABCDEF")
        cb_req = urllib.request.Request(
            f"{base_url}/t/E2ETOKEN1234567890ABCDEF/config",
            headers={"User-Agent": "Scanner/1.0"},
            method="GET",
        )
        with urllib.request.urlopen(cb_req) as resp:
            assert resp.status == 204
            assert resp.headers.get("X-Melliwire-Tier") == "Tier-1-Static"

    finally:
        server.shutdown()
        server.server_close()

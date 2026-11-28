"""Testes unitários e de integração HTTP em loopback da Consola API (§12.1, §14.2-14.4, §16, §19.1)."""

from __future__ import annotations

import http.client
import http.cookies
import json
import re
import secrets
import threading
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from melliwire.api import (
    HEATMAP_STATUSES,
    ConsoleDataService,
    create_console_handler,
    strip_sensitive_fields,
    validate_bind_address,
)
from melliwire.db import Database, utc_now_iso

SECRET_HMAC_SENTINEL = "hmac-super-secret-value-9f8e7d6c5b4a"
HOST_KEY_SENTINEL = "host-private-signing-key-xyz-778899"
RAW_PRIVATE_KEY_SENTINEL = (
    "-----BEGIN PRIVATE KEY-----\n"
    "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQTestKeyData\n"
    "-----END PRIVATE KEY-----"
)
XSS_PAYLOAD = "<script>alert(1)</script>"


def _populate_rich_db(db: Database, repo_root: Path, now: datetime) -> dict[str, Any]:
    """Popula um banco SQLite WAL real com todas as entidades oficiais."""
    enrolled = db.enroll_system(
        repo_root,
        name="payments-app",
        host_id="host-web-01",
        hostname="SRV-WEB-01",
        os_name="windows",
        actor="local\\setup",
    )
    sys_id = enrolled["system_id"]
    now_iso = utc_now_iso(now)
    t_5m = utc_now_iso(now - timedelta(minutes=5))
    t_40m = utc_now_iso(now - timedelta(minutes=40))
    t_4h = utc_now_iso(now - timedelta(hours=4))
    t_48h = utc_now_iso(now - timedelta(hours=48))

    # Host 1 online com SACL OK; Host 2 blind com GPO drift; Host 3 removed (não deve aparecer)
    def _seed(conn):
        conn.execute(
            """UPDATE hosts
               SET last_seen_at = ?, audit_state = ?, agent_version = '1.0.0', state = 'enrolled'
               WHERE id = 'host-web-01'""",
            (t_5m, json.dumps({"sacl": "ok", "policy": "ok"})),
        )
        conn.execute(
            """INSERT INTO hosts (
                id, hostname, os, agent_version, key_fingerprint,
                enrolled_at, last_seen_at, audit_state, state
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                "host-db-02",
                "SRV-DB-02",
                "windows",
                "1.0.0",
                "fp-host-db-02",
                t_48h,
                t_4h,
                json.dumps({"sacl": "ok", "policy": "gpo_drift"}),
                "blind",
            ),
        )
        conn.execute(
            """INSERT INTO hosts (
                id, hostname, os, agent_version, key_fingerprint,
                enrolled_at, last_seen_at, audit_state, state
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                "host-old-03",
                "SRV-OLD-03",
                "linux",
                "0.9.0",
                "fp-old",
                t_48h,
                t_48h,
                "{}",
                "removed",
            ),
        )
        conn.execute(
            "INSERT OR IGNORE INTO system_hosts (system_id, host_id) VALUES (?, 'host-db-02')",
            (sys_id,),
        )
        conn.execute(
            "INSERT INTO agent_heartbeats (host_id, sent_at, state_json) VALUES (?, ?, ?)",
            ("host-web-01", t_5m, json.dumps({"sacl": "ok", "policy": "ok"})),
        )

        # Chaves secretas de host (JAMAIS podem vazar pela API!)
        conn.execute(
            "INSERT INTO host_keys (host_id, key_secret, created_at) VALUES (?, ?, ?)",
            ("host-web-01", HOST_KEY_SENTINEL, now_iso),
        )

        # MapDigest real com tree, configs, routes e holes
        map_digest = {
            "tree": [
                {"path": ".", "dirs": ["app", "deploy", "legacy"]},
                {"path": "app", "dirs": ["config"]},
                {"path": "app/config", "dirs": []},
                {"path": "deploy", "dirs": ["k8s", "sandbox"]},
                {"path": "deploy/k8s", "dirs": []},
                {"path": "deploy/sandbox", "dirs": []},
                {"path": "legacy", "dirs": []},
            ],
            "languages": ["Python"],
            "configs": ["deploy/k8s/values.yaml", "app/config/settings.yaml"],
            "routes": ["/api/v1/users", "/api/v1/orders"],
            "holes": ["legacy"],
        }
        conn.execute(
            """INSERT INTO digests (id, system_id, content_hash, payload_json, created_at)
               VALUES (?, ?, ?, ?, ?)""",
            ("dig-01", sys_id, "hash-dig-01", json.dumps(map_digest), t_4h),
        )

    db.write(_seed, description="seed_hosts_and_digest")

    zone1 = db.add_approved_zone(
        sys_id,
        "host-web-01",
        "deploy/sandbox",
        max_tokens=5,
        ttl_seconds=86400,
        cooldown_seconds=60,
        token_budget_hourly=4000,
        approved_by="local\\setup",
    )
    zone2 = db.add_approved_zone(
        sys_id,
        "host-web-01",
        "app/config",
        max_tokens=3,
        ttl_seconds=3600,
        cooldown_seconds=30,
        token_budget_hourly=2000,
        approved_by="local\\setup",
    )

    root_posix = str(repo_root.resolve()).replace("\\", "/")

    def _seed_tokens_alarms_sessions(conn):
        # Propostas draft
        conn.execute(
            """INSERT INTO proposals (
                id, system_id, digest_id, zone_id, source, trigger_reason,
                model_name, prompt_version, payload_json, raw_response, state, created_at
            ) VALUES (?, ?, ?, NULL, 'model', 'static', 'qwen', 'v1', ?, '{}', 'draft', ?)""",
            (
                "PROP-APPROVE-1",
                sys_id,
                "dig-01",
                json.dumps([
                    {
                        "path": "deploy/k8s/secrets.dev.yaml",
                        "kind": "decoy",
                        "style": "k8s",
                        "reason": "Alta atratividade em manifesto k8s",
                    }
                ]),
                t_40m,
            ),
        )
        conn.execute(
            """INSERT INTO proposals (
                id, system_id, digest_id, zone_id, source, trigger_reason,
                model_name, prompt_version, payload_json, raw_response, state, created_at
            ) VALUES (?, ?, ?, NULL, 'rules', 'static', NULL, 'v1', ?, '{}', 'draft', ?)""",
            (
                "PROP-REJECT-2",
                sys_id,
                "dig-01",
                json.dumps([
                    {
                        "path": "docs/runbook.md",
                        "kind": "decoy",
                        "style": "doc",
                    }
                ]),
                t_4h,
            ),
        )

        # Tokens (todos com secret_hmac realista que JAMAIS pode aparecer em respostas)
        tokens_rows = [
            (
                "TOKSTATIC00000000000000001",
                sys_id,
                "host-web-01",
                None,
                "static",
                "decoy",
                f"{root_posix}/deploy/k8s/values.yaml",
                "sha-static-1",
                "k8s",
                f"{SECRET_HMAC_SENTINEL}-1",
                "tokstatic00000000000000001.cb.melliwire.local",
                "planted",
                t_48h,
                None,
            ),
            (
                "TOKRECON000000000000000002",
                sys_id,
                "host-web-01",
                zone1["id"],
                "recon_triggered",
                "local",
                f"{root_posix}/deploy/sandbox/.env.backup",
                "sha-recon-2",
                "env",
                f"{SECRET_HMAC_SENTINEL}-2",
                None,
                "planted",
                t_40m,
                utc_now_iso(now + timedelta(hours=23)),
            ),
            (
                "TOKLATERAL0000000000000003",
                sys_id,
                "host-web-01",
                zone2["id"],
                "lateral_triggered",
                "runtime_copy",
                f"{root_posix}/app/config/payments.env",
                "sha-lateral-3",
                "env",
                f"{SECRET_HMAC_SENTINEL}-3",
                "toklateral0000000000000003.cb.melliwire.local",
                "tampered",
                t_4h,
                utc_now_iso(now + timedelta(hours=12)),
            ),
            (
                "TOKEXPIRED0000000000000004",
                sys_id,
                "host-web-01",
                zone1["id"],
                "recon_triggered",
                "local",
                f"{root_posix}/deploy/sandbox/old.env",
                "sha-expired-4",
                "env",
                f"{SECRET_HMAC_SENTINEL}-4",
                None,
                "expired",
                t_48h,
                t_4h,
            ),
        ]
        conn.executemany(
            """INSERT INTO tokens (
                id, system_id, host_id, zone_id, origin, kind, path, sha256,
                style, secret_hmac, callback_host, state, planted_at, expires_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            tokens_rows,
        )

        # Callback sessions: Tier 2 LLM (2 turnos, 310 tokens) + Tier 1 static (1 turno, 0 tokens)
        tier2_history = [
            {
                "request": f"GET /api/v1/users HTTP/1.1\nUser-Agent: {XSS_PAYLOAD}",
                "response": '{"users": [{"id": 1, "name": "svc_deploy"}]}',
                "tokens_used": 160,
            },
            {
                "request": "POST /api/v1/users/1/keys HTTP/1.1",
                "response": '{"error": "MFA required"}',
                "tokens_used": 150,
            },
        ]
        tier1_history = [
            {
                "request": "GET /.git/config HTTP/1.1\nUser-Agent: Nuclei",
                "response": "HTTP 204 (Tier 1 static anti-DoW)",
                "tokens_used": 0,
            }
        ]
        conn.execute(
            """INSERT INTO callback_sessions (
                id, token_id, remote_addr, tier, turn_count, tokens_used,
                history_json, created_at, last_seen_at
            ) VALUES (?, ?, ?, 'tier2_llm', 2, 310, ?, ?, ?)""",
            ("SESS-TIER2", "TOKLATERAL0000000000000003", "203.0.113.44", json.dumps(tier2_history), t_5m, t_5m),
        )
        conn.execute(
            """INSERT INTO callback_sessions (
                id, token_id, remote_addr, tier, turn_count, tokens_used,
                history_json, created_at, last_seen_at
            ) VALUES (?, ?, ?, 'tier1_static', 1, 0, ?, ?, ?)""",
            ("SESS-TIER1", "TOKSTATIC00000000000000001", "198.51.100.77", json.dumps(tier1_history), t_40m, t_40m),
        )

        # Alarmes distribuídos em 5m, 40m, 4h e 48h para validar janelas 15m/1h/24h/all e XSS
        alarms_rows = [
            (
                "ALM-CB-5M",
                "TOKLATERAL0000000000000003",
                "host-web-01",
                "SESS-TIER2",
                "callback",
                "high",
                "hit",
                None,
                "external",
                None,
                None,
                None,
                "/api/v1/users",
                None,
                "203.0.113.44",
                XSS_PAYLOAD,
                "dedupe-cb-5m",
                json.dumps({"raw_attack": XSS_PAYLOAD, "secret_hmac": SECRET_HMAC_SENTINEL}),
                t_5m,
                t_5m,
                "new",
            ),
            (
                "ALM-TAMPER-40M",
                "TOKLATERAL0000000000000003",
                "host-web-01",
                None,
                "file",
                "high",
                "tamper",
                "S-1-5-21-1001",
                "CORP\\alice",
                "powershell.exe",
                4821,
                "0x2",
                f"{root_posix}/app/config/payments.env",
                1002,
                "10.0.0.45",
                None,
                "dedupe-tamper-40m",
                "{}",
                t_40m,
                t_40m,
                "new",
            ),
            (
                "ALM-RECON-4H",
                None,
                "host-web-01",
                None,
                "recon",
                "low",
                "recon_burst",
                "S-1-5-21-1001",
                "CORP\\alice",
                "cmd.exe",
                4790,
                "0xC0000022",
                f"{root_posix}/deploy/sandbox",
                1001,
                "10.0.0.45",
                None,
                "dedupe-recon-4h",
                "{}",
                t_4h,
                t_4h,
                "acknowledged",
            ),
            (
                "ALM-READ-48H",
                "TOKLATERAL0000000000000003",
                "host-web-01",
                None,
                "file",
                "medium",
                "read",
                "S-1-5-21-1001",
                "CORP\\alice",
                "type.exe",
                4700,
                "0x1",
                f"{root_posix}/app/config/payments.env",
                1000,
                "10.0.0.45",
                None,
                "dedupe-read-48h",
                "{}",
                t_48h,
                t_48h,
                "new",
            ),
        ]
        conn.executemany(
            """INSERT INTO alarms (
                id, token_id, host_id, session_id, origin, severity, kind,
                user_sid, user_name, process_name, process_id, access_mask,
                object_name, event_record, remote_addr, user_agent, dedupe_key,
                raw_json, occurred_at, received_at, state
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            alarms_rows,
        )

    db.write(_seed_tokens_alarms_sessions, description="seed_tokens_alarms_sessions")
    return {
        "system_id": sys_id,
        "zone1": zone1,
        "zone2": zone2,
        "now": now,
    }


def _http_request(
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, hdrs, data
    finally:
        conn.close()


def _assert_security_headers(headers: dict[str, str], *, expect_no_store: bool = False) -> None:
    assert "content-security-policy" in headers
    assert "frame-ancestors 'none'" in headers["content-security-policy"]
    assert headers.get("x-content-type-options") == "nosniff"
    assert headers.get("x-frame-options") == "DENY"
    assert headers.get("referrer-policy") == "no-referrer"
    if expect_no_store:
        assert headers.get("cache-control") == "no-store"


@pytest.fixture
def console_env(tmp_path):
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    db_file = tmp_path / "control_plane" / "melliwire.db"
    now = datetime(2026, 11, 20, 18, 0, 0, tzinfo=timezone.utc)
    db = Database(db_file)
    meta = _populate_rich_db(db, repo_root, now)
    service = ConsoleDataService(db, now_fn=lambda: now)
    token = secrets.token_urlsafe(24)

    extra_state = {"mapped_path": None}

    def _extra_repo_map():
        return {"status": "Map ready.", "mapped_path": extra_state["mapped_path"], "secret_hmac": "must-strip"}

    def _extra_bait_spots():
        return {"status": "Map ready.", "places": [{"score": 9, "kind": "configs", "path": "deploy/k8s/values.yaml"}]}

    def _extra_post_repo_map(body):
        extra_state["mapped_path"] = body.get("path") if isinstance(body, dict) else None
        return 200, {"status": "Mapping.", "mapped_path": extra_state["mapped_path"]}

    # port=None/0 testa resolução dinâmica de porta efêmera para CSRF!
    handler_cls = create_console_handler(
        service,
        session_token=token,
        port=0,
        extra_get_routes={
            "/api/v1/repo-map": _extra_repo_map,
            "/api/v1/bait-spots": _extra_bait_spots,
        },
        extra_post_routes={
            "/api/v1/repo-map": _extra_post_repo_map,
        },
    )
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    real_port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield {
            "db": db,
            "service": service,
            "token": token,
            "port": real_port,
            "meta": meta,
            "repo_root": repo_root,
        }
    finally:
        httpd.shutdown()
        httpd.server_close()
        db.close()


# ----------------------------------------------------------------------
# 1. Políticas de bind e sanitização defensiva
# ----------------------------------------------------------------------
def test_validate_bind_address_loopback_policy():
    # Loopback permitido sem TLS
    validate_bind_address("127.0.0.1")
    validate_bind_address("::1")
    validate_bind_address("[::1]")
    validate_bind_address("localhost")
    validate_bind_address("LOCALHOST")

    # Bind externo recusado sem TLS + auth explícita (§14.4, §16)
    with pytest.raises(ValueError, match="bind externo"):
        validate_bind_address("0.0.0.0")
    with pytest.raises(ValueError):
        validate_bind_address("192.168.1.10")
    with pytest.raises(ValueError):
        validate_bind_address("")
    with pytest.raises(ValueError):
        validate_bind_address("0.0.0.0", tls_enabled=True, external_auth=False)
    with pytest.raises(ValueError):
        validate_bind_address("0.0.0.0", tls_enabled=False, external_auth=True)

    # Permitido apenas com ambos explicitamente habilitados
    validate_bind_address("0.0.0.0", tls_enabled=True, external_auth=True)


def test_strip_sensitive_fields_recursive():
    dirty = {
        "id": "tok-1",
        "secret_hmac": SECRET_HMAC_SENTINEL,
        "key_secret": HOST_KEY_SENTINEL,
        "host_key": "hk-raw",
        "nested": {
            "ok": True,
            "private_key": RAW_PRIVATE_KEY_SENTINEL,
            "items": [
                {"name": "safe", "token_secret_hmac": "drop-me"},
                {"pem_blob": f"header {RAW_PRIVATE_KEY_SENTINEL} footer"},
            ],
        },
        "key_fingerprint": "fp-allowed",
        "dedupe_key": "dk-allowed",
    }
    cleaned = strip_sensitive_fields(dirty)
    serialized = json.dumps(cleaned)

    assert "secret_hmac" not in cleaned
    assert "key_secret" not in cleaned
    assert "host_key" not in cleaned
    assert "private_key" not in cleaned["nested"]
    assert "token_secret_hmac" not in cleaned["nested"]["items"][0]
    assert SECRET_HMAC_SENTINEL not in serialized
    assert HOST_KEY_SENTINEL not in serialized
    assert "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSk" not in serialized
    assert "[REDACTED_PRIVATE_KEY]" in cleaned["nested"]["items"][1]["pem_blob"]
    # Campos legítimos preservados
    assert cleaned["key_fingerprint"] == "fp-allowed"
    assert cleaned["dedupe_key"] == "dk-allowed"


# ----------------------------------------------------------------------
# 2. Fluxo de sessão (URL -> 302 + Cookie HttpOnly; SameSite=Strict) e Auth
# ----------------------------------------------------------------------
def test_session_login_cookie_and_auth_enforcement(console_env):
    port = console_env["port"]
    token = console_env["token"]

    # Sem autenticação -> 403 com headers de segurança
    st, hdrs, _ = _http_request(port, "GET", "/")
    assert st == 403
    _assert_security_headers(hdrs)

    st, hdrs, _ = _http_request(port, "GET", "/api/v1/panorama")
    assert st == 403
    _assert_security_headers(hdrs, expect_no_store=True)

    # Token errado na URL -> 403
    st, hdrs, _ = _http_request(port, "GET", "/?token=wrong-token-value")
    assert st == 403
    _assert_security_headers(hdrs)

    # Token válido na URL -> 302 + Cookie HttpOnly; SameSite=Strict; Path=/
    st, hdrs, _ = _http_request(port, "GET", f"/?token={token}")
    assert st == 302
    assert hdrs.get("location") == "/"
    _assert_security_headers(hdrs, expect_no_store=True)

    set_cookie = hdrs.get("set-cookie", "")
    assert f"melliwire_session={token}" in set_cookie
    assert "HttpOnly" in set_cookie
    assert "SameSite=Strict" in set_cookie
    assert "Path=/" in set_cookie

    # Cookie válido libera SPA (/) e API (/api/v1/panorama)
    cookie_header = f"melliwire_session={token}"
    st, hdrs, body = _http_request(port, "GET", "/", headers={"Cookie": cookie_header})
    assert st == 200
    assert b"MelliWIRE Console" in body
    _assert_security_headers(hdrs)

    st, hdrs, body = _http_request(port, "GET", "/api/v1/panorama", headers={"Cookie": cookie_header})
    assert st == 200
    _assert_security_headers(hdrs, expect_no_store=True)
    pan = json.loads(body)
    assert pan["pipeline_status"]["mapping"] == "active"

    # Header X-Melliwire-Token também autentica (automação CLI/testes)
    st, _, _ = _http_request(port, "GET", "/api/v1/panorama", headers={"X-Melliwire-Token": token})
    assert st == 200

    # Cookie inválido -> 403
    st, _, _ = _http_request(port, "GET", "/api/v1/panorama", headers={"Cookie": "melliwire_session=bad"})
    assert st == 403

    # Path traversal em estáticos bloqueado
    st, hdrs, _ = _http_request(port, "GET", "/../../pyproject.toml", headers={"Cookie": cookie_header})
    assert st in (403, 404)
    _assert_security_headers(hdrs)
    st, _, _ = _http_request(port, "GET", "/%2e%2e/%2e%2e/pyproject.toml", headers={"Cookie": cookie_header})
    assert st in (403, 404)


# ----------------------------------------------------------------------
# 3. Todos os endpoints /api/v1/* + Zero vazamento de segredos (§19.1)
# ----------------------------------------------------------------------
def test_all_api_endpoints_and_zero_secret_leakage(console_env):
    port = console_env["port"]
    token = console_env["token"]
    auth = {"Cookie": f"melliwire_session={token}"}

    # 3.1 /api/v1/panorama
    st, hdrs, raw_pan = _http_request(port, "GET", "/api/v1/panorama", headers=auth)
    assert st == 200
    _assert_security_headers(hdrs, expect_no_store=True)
    pan = json.loads(raw_pan)
    assert pan["pipeline_status"] == {
        "mapping": "active",
        "planting": "active",
        "detection": "degraded",  # host-db-02 está blind!
        "engagement": "active",
    }
    kpis = pan["kpis"]
    assert kpis["total_iscas"] == 3  # 2 planted + 1 tampered (expired excluído)
    assert kpis["iscas_ativadas"] == 1  # TOKLATERAL ativado
    assert kpis["recon_bloqueados"] == 1
    assert kpis["sessoes_tier1_cache"] == 1
    assert kpis["sessoes_tier2_llm"] == 2  # 2 turnos Tier 2
    assert kpis["economia_cache"] == "50%"
    assert kpis["consumo_tokens_llm"] == 310
    assert kpis["teto_tokens_llm"] == 6000  # 4000 + 2000 das 2 zonas ativas
    assert kpis["hosts_online"] == 1
    assert kpis["hosts_blind"] == 1
    assert kpis["active_zones"] == 2

    # 3.2 /api/v1/analytics (janelas 15m, 1h, 24h, all + topologia + host_health)
    st, _, raw_ana_all = _http_request(port, "GET", "/api/v1/analytics?window=all", headers=auth)
    assert st == 200
    ana = json.loads(raw_ana_all)
    assert ana["coverage_donut"]["planted"] == 2
    assert ana["coverage_donut"]["tampered"] == 1
    assert ana["coverage_donut"]["expired"] == 1
    assert ana["coverage_donut"]["by_kind"] == {"local": 2, "decoy": 1, "runtime_copy": 1}
    assert ana["coverage_donut"]["by_origin"] == {
        "static": 1,
        "recon_triggered": 2,
        "lateral_triggered": 1,
    }
    assert ana["severity_distribution"] == {"low": 1, "medium": 1, "high": 2}
    assert ana["tier_efficiency"] == {
        "tier1_sessions": 1,
        "tier2_sessions": 1,
        "tier2_turns": 2,
        "cache_hit_rate": 50.0,
    }

    # Host health (exclui host removed; detecta gpo_drift e blind)
    hosts_by_id = {h["host_id"]: h for h in ana["host_health"]}
    assert set(hosts_by_id.keys()) == {"host-web-01", "host-db-02"}
    assert hosts_by_id["host-web-01"]["status"] == "online"
    assert hosts_by_id["host-web-01"]["sacl_ok"] is True
    assert hosts_by_id["host-web-01"]["gpo_drift"] is False
    assert hosts_by_id["host-db-02"]["status"] == "blind"
    assert hosts_by_id["host-db-02"]["gpo_drift"] is True

    # Topologia Node-Link real construída do DB (Source -> Host -> Dir/Zone -> Token -> Callback Tier)
    topo = ana["topology"]
    node_types = {n["type"] for n in topo["nodes"]}
    assert {"source", "host", "zone", "token", "callback"}.issubset(node_types)
    assert any(n["id"] == "host:host-web-01" for n in topo["nodes"])
    assert any(n["id"] == "token:TOKLATERAL0000000000000003" for n in topo["nodes"])
    assert any(n["id"] == "callback:tier2_llm" for n in topo["nodes"])
    assert any(n["id"] == "callback:tier1_static" for n in topo["nodes"])
    assert any(
        l["from"] == "token:TOKLATERAL0000000000000003" and l["to"] == "callback:tier2_llm"
        for l in topo["links"]
    )

    # Filtro de janela temporal no timeline_events
    def _timeline_total(win: str) -> int:
        status, _, raw = _http_request(port, "GET", f"/api/v1/analytics?window={win}", headers=auth)
        assert status == 200
        buckets = json.loads(raw)["timeline_events"]
        return sum(b["recon"] + b["file"] + b["tamper"] + b["callback"] for b in buckets)

    assert _timeline_total("15m") == 1  # apenas ALM-CB-5M
    assert _timeline_total("1h") == 2   # 5m + 40m
    assert _timeline_total("24h") == 3  # 5m + 40m + 4h
    assert _timeline_total("all") == 4  # todos (inclui 48h)

    st, _, _ = _http_request(port, "GET", "/api/v1/analytics?window=invalid", headers=auth)
    assert st == 400

    # 3.3 /api/v1/heatmap (cruza MapDigest + approved_zones + tokens + alarms)
    st, _, raw_hm = _http_request(port, "GET", "/api/v1/heatmap", headers=auth)
    assert st == 200
    hm = json.loads(raw_hm)
    assert "tree" in hm and len(hm["tree"]) > 0
    by_path = {node["path"]: node for node in hm["tree"]}
    for node in hm["tree"]:
        assert node["status"] in HEATMAP_STATUSES
        assert {"path", "status", "zone", "note", "system_id", "hit_count"}.issubset(node.keys())

    assert by_path["legacy"]["status"] == "uncovered"
    assert by_path["deploy/sandbox"]["status"] == "recon_burst"
    assert by_path["deploy/sandbox"]["hit_count"] >= 1
    assert by_path["deploy/k8s/values.yaml"]["status"] == "safe"
    assert by_path["/api/v1/users"]["status"] == "isca_tocada"
    assert by_path["/api/v1/orders"]["status"] == "safe"
    assert any(
        n["status"] == "reactive_planted" and ".env.backup" in n["path"]
        for n in hm["tree"]
    )
    assert any(
        n["status"] == "isca_tocada" and "payments.env" in n["path"]
        for n in hm["tree"]
    )

    # 3.4 /api/v1/tokens (com filtros e drafts formatados para app.js)
    st, _, raw_tok = _http_request(port, "GET", "/api/v1/tokens", headers=auth)
    assert st == 200
    tok_data = json.loads(raw_tok)
    assert len(tok_data["tokens"]) == 4
    assert len(tok_data["drafts"]) == 2
    assert len(tok_data["zones"]) == 2
    for t in tok_data["tokens"]:
        assert "secret_hmac" not in t
    first_draft = next(d for d in tok_data["drafts"] if d["id"] == "PROP-APPROVE-1")
    assert first_draft["path"] == "deploy/k8s/secrets.dev.yaml"
    assert first_draft["kind"] == "decoy"
    assert len(first_draft["items"]) == 1

    st, _, raw_tok_f = _http_request(
        port,
        "GET",
        f"/api/v1/tokens?system_id={console_env['meta']['system_id']}&state=planted",
        headers=auth,
    )
    assert st == 200
    assert len(json.loads(raw_tok_f)["tokens"]) == 2

    # 3.5 /api/v1/alarms (filtros + ordenação DESC + total)
    st, _, raw_alm = _http_request(port, "GET", "/api/v1/alarms", headers=auth)
    assert st == 200
    alm_all = json.loads(raw_alm)
    assert alm_all["total"] == 4
    assert alm_all["alarms"][0]["id"] == "ALM-CB-5M"
    assert alm_all["alarms"][-1]["id"] == "ALM-READ-48H"

    st, _, raw_alm_hi = _http_request(port, "GET", "/api/v1/alarms?severity=high&limit=1", headers=auth)
    assert st == 200
    alm_hi = json.loads(raw_alm_hi)
    assert alm_hi["total"] == 2
    assert len(alm_hi["alarms"]) == 1
    assert alm_hi["alarms"][0]["severity"] == "high"

    st, _, raw_alm_recon = _http_request(port, "GET", "/api/v1/alarms?origin=recon&kind=recon_burst", headers=auth)
    assert st == 200
    assert [a["id"] for a in json.loads(raw_alm_recon)["alarms"]] == ["ALM-RECON-4H"]

    # 3.6 /api/v1/sessions (filtros + turns parseados + audit_log view_sessions)
    st, _, raw_ses = _http_request(port, "GET", "/api/v1/sessions?tier=tier2_llm", headers=auth)
    assert st == 200
    ses_data = json.loads(raw_ses)
    assert len(ses_data["sessions"]) == 1
    assert ses_data["sessions"][0]["id"] == "SESS-TIER2"
    assert len(ses_data["sessions"][0]["turns"]) == 2

    audit_views = console_env["db"].query_all(
        "SELECT action, object, detail FROM audit_log WHERE action = 'view_sessions'"
    )
    assert len(audit_views) >= 1

    # 3.7 /api/v1/zones
    st, _, raw_zones = _http_request(port, "GET", "/api/v1/zones?active_only=true", headers=auth)
    assert st == 200
    assert len(json.loads(raw_zones)["zones"]) == 2

    # 3.8 /api/v1/reports/html + XSS escaping + audit_log export_report
    st, hdrs, raw_html = _http_request(port, "GET", "/api/v1/reports/html", headers=auth)
    assert st == 200
    _assert_security_headers(hdrs, expect_no_store=True)
    assert "script-src 'none'" in hdrs["content-security-policy"]
    assert "attachment" in hdrs.get("content-disposition", "")
    html_text = raw_html.decode("utf-8")
    assert re.search(r"<script\b", html_text, re.IGNORECASE) is None
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_text

    audit_exports = console_env["db"].query_all(
        "SELECT action, object FROM audit_log WHERE action = 'export_report'"
    )
    assert len(audit_exports) == 1

    # 3.9 Extra GET routes (extensibilidade Phase 4) + sanitização defensiva
    st, _, raw_extra = _http_request(port, "GET", "/api/v1/repo-map", headers=auth)
    assert st == 200
    extra_json = json.loads(raw_extra)
    assert extra_json["status"] == "Map ready."
    assert "secret_hmac" not in extra_json

    st, _, raw_spots = _http_request(port, "GET", "/api/v1/bait-spots", headers=auth)
    assert st == 200
    assert len(json.loads(raw_spots)["places"]) == 1

    # 3.10 Verificação GLOBAL de zero vazamento de secret_hmac / key_secret em TODOS os payloads (§19.1)
    all_bodies = [
        raw_pan.decode("utf-8"),
        raw_ana_all.decode("utf-8"),
        raw_hm.decode("utf-8"),
        raw_tok.decode("utf-8"),
        raw_alm.decode("utf-8"),
        raw_ses.decode("utf-8"),
        raw_zones.decode("utf-8"),
        html_text,
        raw_extra.decode("utf-8"),
    ]
    for payload_text in all_bodies:
        assert SECRET_HMAC_SENTINEL not in payload_text
        assert HOST_KEY_SENTINEL not in payload_text
        assert "secret_hmac" not in payload_text
        assert "key_secret" not in payload_text


# ----------------------------------------------------------------------
# 4. Proteção CSRF e operações de escrita via WriteQueue + audit_log
# ----------------------------------------------------------------------
def test_csrf_protection_and_post_mutations(console_env):
    port = console_env["port"]
    token = console_env["token"]
    db = console_env["db"]
    sys_id = console_env["meta"]["system_id"]
    cookie_hdr = f"melliwire_session={token}"
    valid_origin = f"http://127.0.0.1:{port}"

    # POST sem Origin nem Referer -> 403
    st, hdrs, _ = _http_request(
        port, "POST", "/api/v1/drafts/approve/PROP-APPROVE-1", headers={"Cookie": cookie_hdr}
    )
    assert st == 403
    _assert_security_headers(hdrs, expect_no_store=True)

    # POST com Origin externo malicioso -> 403
    st, _, _ = _http_request(
        port,
        "POST",
        "/api/v1/drafts/approve/PROP-APPROVE-1",
        headers={"Cookie": cookie_hdr, "Origin": "http://evil.com"},
    )
    assert st == 403

    # POST com porta errada em loopback -> 403
    st, _, _ = _http_request(
        port,
        "POST",
        "/api/v1/drafts/approve/PROP-APPROVE-1",
        headers={"Cookie": cookie_hdr, "Origin": f"http://127.0.0.1:{port + 1}"},
    )
    assert st == 403

    # POST com Referer prefix-spoofed (sem Origin) -> 403
    st, _, _ = _http_request(
        port,
        "POST",
        "/api/v1/drafts/approve/PROP-APPROVE-1",
        headers={"Cookie": cookie_hdr, "Referer": f"http://127.0.0.1:{port}9/evil"},
    )
    assert st == 403

    # POST com X-CSRF-Token inválido mesmo com Origin válido -> 403
    st, _, _ = _http_request(
        port,
        "POST",
        "/api/v1/drafts/approve/PROP-APPROVE-1",
        headers={"Cookie": cookie_hdr, "Origin": valid_origin, "X-CSRF-Token": "forged"},
    )
    assert st == 403

    # GET em rota de mutação -> 405 Method Not Allowed e estado intocado (§16)
    st, hdrs, _ = _http_request(
        port, "GET", "/api/v1/drafts/approve/PROP-APPROVE-1", headers={"Cookie": cookie_hdr}
    )
    assert st == 405
    assert hdrs.get("allow") == "POST"
    assert db.query_one("SELECT state FROM proposals WHERE id = 'PROP-APPROVE-1'")["state"] == "draft"

    # POST approve com Origin loopback válido (porta dinâmica!) -> 200 + DB atualizado + audit_log
    st, _, body = _http_request(
        port,
        "POST",
        "/api/v1/drafts/approve/PROP-APPROVE-1",
        headers={"Cookie": cookie_hdr, "Origin": valid_origin, "X-CSRF-Token": token},
    )
    assert st == 200
    assert json.loads(body)["ok"] is True
    prop1 = db.query_one("SELECT state, decided_by, decided_at FROM proposals WHERE id = 'PROP-APPROVE-1'")
    assert prop1["state"] == "approved"
    assert prop1["decided_by"] == "local\\console"
    assert prop1["decided_at"] is not None

    # Re-aprovar já aprovado -> 404
    st, _, _ = _http_request(
        port,
        "POST",
        "/api/v1/drafts/approve/PROP-APPROVE-1",
        headers={"Cookie": cookie_hdr, "Origin": valid_origin},
    )
    assert st == 404

    # POST reject com Referer loopback válido (localhost:<port>) -> 200 + DB atualizado + audit_log
    st, _, body = _http_request(
        port,
        "POST",
        "/api/v1/drafts/reject/PROP-REJECT-2",
        headers={"Cookie": cookie_hdr, "Referer": f"http://localhost:{port}/"},
    )
    assert st == 200
    assert json.loads(body)["ok"] is True
    assert db.query_one("SELECT state FROM proposals WHERE id = 'PROP-REJECT-2'")["state"] == "rejected"

    # POST ack alarme -> 200 + DB atualizado + audit_log
    st, _, body = _http_request(
        port,
        "POST",
        "/api/v1/alarms/ack/ALM-TAMPER-40M",
        headers={"Cookie": cookie_hdr, "Origin": valid_origin},
    )
    assert st == 200
    assert json.loads(body)["ok"] is True
    assert db.query_one("SELECT state FROM alarms WHERE id = 'ALM-TAMPER-40M'")["state"] == "acknowledged"

    # POST /api/v1/zones recusa path traversal com 400
    bad_zone = json.dumps({
        "system_id": sys_id,
        "host_id": "host-web-01",
        "path_prefix": "../escape",
    }).encode("utf-8")
    st, _, _ = _http_request(
        port,
        "POST",
        "/api/v1/zones",
        headers={"Cookie": cookie_hdr, "Origin": valid_origin, "Content-Type": "application/json"},
        body=bad_zone,
    )
    assert st == 400

    # POST /api/v1/zones válido -> 201 + DB atualizado + audit_log
    good_zone = json.dumps({
        "system_id": sys_id,
        "host_id": "host-web-01",
        "path_prefix": "deploy/staging/",
        "max_tokens": 4,
        "ttl_seconds": "12h",
        "cooldown_seconds": 45,
        "token_budget_hourly": 3000,
    }).encode("utf-8")
    st, _, body = _http_request(
        port,
        "POST",
        "/api/v1/zones",
        headers={"Cookie": cookie_hdr, "Origin": valid_origin, "Content-Type": "application/json"},
        body=good_zone,
    )
    assert st == 201
    zone_resp = json.loads(body)
    assert zone_resp["ok"] is True
    assert zone_resp["zone"]["path_prefix"] == "deploy/staging"
    assert zone_resp["zone"]["ttl_seconds"] == 43200

    # Extra POST route também protegida por CSRF
    st, _, _ = _http_request(
        port,
        "POST",
        "/api/v1/repo-map",
        headers={"Cookie": cookie_hdr, "Content-Type": "application/json"},
        body=b'{"path": "/tmp/repo"}',
    )
    assert st == 403

    st, _, body = _http_request(
        port,
        "POST",
        "/api/v1/repo-map",
        headers={"Cookie": cookie_hdr, "Origin": valid_origin, "Content-Type": "application/json"},
        body=b'{"path": "/tmp/repo"}',
    )
    assert st == 200
    assert json.loads(body)["mapped_path"] == "/tmp/repo"

    # Confirma entradas append-only no audit_log para cada mutação
    actions = {r["action"] for r in db.query_all("SELECT action FROM audit_log")}
    assert {"approve", "reject", "ack", "approve_zone"}.issubset(actions)


# ----------------------------------------------------------------------
# 5. Banco vazio: estados idle/standby e relatório HTML limpo
# ----------------------------------------------------------------------
def test_empty_database_panorama_analytics_heatmap_and_report(tmp_path):
    db = Database(tmp_path / "empty.db")
    try:
        service = ConsoleDataService(db)
        pan = service.get_panorama()
        assert pan["pipeline_status"] == {
            "mapping": "idle",
            "planting": "idle",
            "detection": "idle",
            "engagement": "standby",
        }
        assert pan["kpis"]["total_iscas"] == 0
        assert pan["kpis"]["economia_cache"] == "0%"

        ana = service.get_analytics(window="24h")
        assert ana["timeline_events"] == []
        assert ana["host_health"] == []
        assert ana["topology"] == {"nodes": [], "links": []}
        assert ana["tier_efficiency"]["cache_hit_rate"] == 0.0

        assert service.get_heatmap() == {"tree": []}
        assert service.get_tokens() == {"tokens": [], "drafts": [], "zones": []}
        assert service.get_alarms() == {"alarms": [], "total": 0}
        assert service.get_sessions(record_audit=False) == {"sessions": []}

        html_doc = service.render_html_report(record_audit=False)
        assert "<!DOCTYPE html>" in html_doc
        assert "<script" not in html_doc.lower()
    finally:
        db.close()


# ----------------------------------------------------------------------
# 6. Edge cases: detection=online, TLS cookie/CSRF, SQLi, JSON corrompido, concorrência
# ----------------------------------------------------------------------
def test_online_detection_sqli_filters_malformed_json_and_methods(console_env):
    port = console_env["port"]
    token = console_env["token"]
    db = console_env["db"]
    auth = {"Cookie": f"melliwire_session={token}"}
    valid_origin = f"http://127.0.0.1:{port}"

    # Marca host-db-02 como enrolled -> detection deve virar "online"
    db.execute_write("UPDATE hosts SET state = 'enrolled' WHERE id = 'host-db-02'")
    st, _, raw = _http_request(port, "GET", "/api/v1/panorama", headers=auth)
    assert st == 200
    assert json.loads(raw)["pipeline_status"]["detection"] == "online"

    # Filtros parametrizados bloqueiam SQL injection em /api/v1/alarms
    st, _, raw = _http_request(
        port, "GET", "/api/v1/alarms?severity=%27%20OR%20%271%27=%271", headers=auth
    )
    assert st == 200
    assert json.loads(raw) == {"alarms": [], "total": 0}

    # history_json corrompido em callback_sessions não derruba /api/v1/sessions
    now_iso = utc_now_iso()
    db.execute_write(
        """INSERT INTO callback_sessions (
            id, token_id, remote_addr, tier, turn_count, tokens_used,
            history_json, created_at, last_seen_at
        ) VALUES ('SESS-BROKEN', 'TOKSTATIC00000000000000001', '198.51.100.99', 'tier1_static', 0, 0, '{broken', ?, ?)""",
        (now_iso, now_iso),
    )
    st, _, raw = _http_request(port, "GET", "/api/v1/sessions?token_id=TOKSTATIC00000000000000001", headers=auth)
    assert st == 200
    broken = next(s for s in json.loads(raw)["sessions"] if s["id"] == "SESS-BROKEN")
    assert broken["turns"] == []

    # PUT/DELETE sem auth -> 403; com auth -> 405
    st, _, _ = _http_request(port, "DELETE", "/api/v1/alarms/ALM-CB-5M")
    assert st == 403
    st, hdrs, _ = _http_request(port, "DELETE", "/api/v1/alarms/ALM-CB-5M", headers=auth)
    assert st == 405
    assert hdrs.get("allow") == "GET, POST"

    # POST JSON inválido -> 400; payload acima de 256 KB -> 413
    st, _, _ = _http_request(
        port,
        "POST",
        "/api/v1/zones",
        headers={**auth, "Origin": valid_origin, "Content-Type": "application/json"},
        body=b"{not-json",
    )
    assert st == 400

    oversized = b"x" * (256 * 1024 + 10)
    st, _, _ = _http_request(
        port,
        "POST",
        "/api/v1/zones",
        headers={**auth, "Origin": valid_origin, "Content-Type": "application/json"},
        body=oversized,
    )
    assert st == 413


def test_tls_cookie_secure_and_https_csrf_origin(tmp_path):
    db = Database(tmp_path / "tls.db")
    try:
        service = ConsoleDataService(db)
        token = secrets.token_urlsafe(16)
        handler_cls = create_console_handler(service, session_token=token, port=0, tls_enabled=True)
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        real_port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            st, hdrs, _ = _http_request(real_port, "GET", f"/?token={token}")
            assert st == 302
            assert "Secure" in hdrs.get("set-cookie", "")
            assert "HttpOnly" in hdrs.get("set-cookie", "")
            assert "SameSite=Strict" in hdrs.get("set-cookie", "")

            # Com tls_enabled=True, Origin http:// é recusado e https:// é aceito
            cookie_hdr = f"melliwire_session={token}"
            st, _, _ = _http_request(
                real_port,
                "POST",
                "/api/v1/alarms/ack/NONE",
                headers={"Cookie": cookie_hdr, "Origin": f"http://127.0.0.1:{real_port}"},
            )
            assert st == 403

            st, _, _ = _http_request(
                real_port,
                "POST",
                "/api/v1/alarms/ack/NONE",
                headers={"Cookie": cookie_hdr, "Origin": f"https://127.0.0.1:{real_port}"},
            )
            assert st == 404  # Passou CSRF, apenas alarme inexistente
        finally:
            httpd.shutdown()
            httpd.server_close()
    finally:
        db.close()


def test_concurrent_http_reads_and_writes_over_wal(console_env):
    port = console_env["port"]
    token = console_env["token"]
    auth = {"Cookie": f"melliwire_session={token}"}
    valid_origin = f"http://127.0.0.1:{port}"
    errors: list[Exception] = []

    def reader():
        try:
            for endpoint in ("/api/v1/panorama", "/api/v1/analytics", "/api/v1/heatmap", "/api/v1/tokens"):
                st, _, _ = _http_request(port, "GET", endpoint, headers=auth)
                assert st == 200
        except Exception as exc:
            errors.append(exc)

    def writer(idx: int):
        try:
            st, _, _ = _http_request(port, "GET", "/api/v1/sessions", headers=auth)
            assert st == 200
            payload = json.dumps({
                "system_id": console_env["meta"]["system_id"],
                "host_id": "host-web-01",
                "path_prefix": f"deploy/conc_{idx}",
            }).encode("utf-8")
            st, _, _ = _http_request(
                port,
                "POST",
                "/api/v1/zones",
                headers={**auth, "Origin": valid_origin, "Content-Type": "application/json"},
                body=payload,
            )
            assert st == 201
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=reader) for _ in range(6)]
    threads += [threading.Thread(target=writer, args=(i,)) for i in range(4)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=10)

    assert not errors, f"Falhas sob concorrência HTTP/WAL: {errors}"
    assert console_env["db"].writer.writes_failed == 0


def test_heatmap_cleanup_and_optional_token_alarm_filters(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    db = Database(tmp_path / "filters.db")
    try:
        enrolled = db.enroll_system(repo, name="app", host_id="h1", hostname="SRV-1", os_name="windows")
        sys_id = enrolled["system_id"]
        now = datetime.now(timezone.utc)

        def _seed(conn):
            conn.executemany(
                """INSERT INTO tokens (
                    id, system_id, host_id, zone_id, origin, kind, path, sha256,
                    style, secret_hmac, callback_host, state, planted_at, expires_at
                ) VALUES (?, ?, ?, NULL, 'static', 'decoy', ?, 'sha', 'env', ?, NULL, ?, ?, NULL)""",
                [
                    ("TOK-PLANTED", sys_id, "h1", str(repo / "active.env"), "hmac-1", "planted", utc_now_iso(now)),
                    ("TOK-REMOVED", sys_id, "h1", str(repo / "gone.env"), "hmac-2", "removed", utc_now_iso(now - timedelta(hours=1))),
                    ("TOK-EXPIRED", sys_id, "h1", str(repo / "old.env"), "hmac-3", "expired", utc_now_iso(now - timedelta(hours=2))),
                ],
            )
            alarms = [
                ("ALM-ACTIVE", "TOK-PLANTED", "h1", "file", "medium", "read", str(repo / "active.env"), utc_now_iso(now), "new"),
                ("ALM-REM-TOK", "TOK-REMOVED", "h1", "file", "high", "tamper", str(repo / "gone.env"), utc_now_iso(now), "new"),
                ("ALM-BLIND-4907", None, "h1", "blind", "high", "blind", "object_sacl", utc_now_iso(now), "new"),
                ("ALM-BLIND-GAP", None, "h1", "blind", "high", "blind", "Security", utc_now_iso(now), "new"),
                ("ALM-SELFTEST", None, "h1", "selftest", "low", "read", "C:/selftest/probe.env", utc_now_iso(now), "new"),
                ("ALM-ACK-ORPHAN", None, "h1", "file", "medium", "read", "C:/old/acked.env", utc_now_iso(now), "acknowledged"),
            ]
            for idx in range(25):
                ts = utc_now_iso(now - timedelta(minutes=idx))
                alarms.append((f"ALM-ORPHAN-{idx:02d}", None, "h1", "file", "medium", "read", f"C:/orphan/file_{idx:02d}.env", ts, "new"))

            conn.executemany(
                """INSERT INTO alarms (
                    id, token_id, host_id, session_id, origin, severity, kind,
                    object_name, dedupe_key, raw_json, occurred_at, received_at, state
                ) VALUES (?, ?, ?, NULL, ?, ?, ?, ?, ?, '{}', ?, ?, ?)""",
                [
                    (aid, tid, hid, origin, sev, kind, obj, f"dk-{aid}", occ, occ, st)
                    for aid, tid, hid, origin, sev, kind, obj, occ, st in alarms
                ],
            )

        db.write(_seed, description="seed_cleanup_and_filters")
        service = ConsoleDataService(db)
        token = secrets.token_urlsafe(16)
        handler_cls = create_console_handler(service, session_token=token, port=0)
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            auth = {"Cookie": f"melliwire_session={token}"}

            st, _, raw_hm = _http_request(port, "GET", "/api/v1/heatmap", headers=auth)
            assert st == 200
            hm_paths = [n["path"] for n in json.loads(raw_hm)["tree"]]
            assert any(p.endswith("active.env") for p in hm_paths)
            assert not any(p.endswith("gone.env") or p.endswith("old.env") for p in hm_paths)
            assert "object_sacl" not in hm_paths
            assert "Security" not in hm_paths
            assert "C:/selftest/probe.env" not in hm_paths
            assert "C:/old/acked.env" not in hm_paths
            orphan_paths = [p for p in hm_paths if p.startswith("C:/orphan/file_")]
            assert len(orphan_paths) == 20
            assert "C:/orphan/file_00.env" in orphan_paths
            assert "C:/orphan/file_24.env" not in orphan_paths

            st, _, raw_tok_all = _http_request(port, "GET", "/api/v1/tokens", headers=auth)
            assert st == 200
            assert len(json.loads(raw_tok_all)["tokens"]) == 3

            st, _, raw_tok_filtered = _http_request(port, "GET", "/api/v1/tokens?exclude_removed=1", headers=auth)
            assert st == 200
            tok_ids = {t["id"] for t in json.loads(raw_tok_filtered)["tokens"]}
            assert tok_ids == {"TOK-PLANTED", "TOK-EXPIRED"}

            st, _, raw_alm_all = _http_request(port, "GET", "/api/v1/alarms", headers=auth)
            assert st == 200
            assert json.loads(raw_alm_all)["total"] == 31

            st, _, raw_alm_filtered = _http_request(
                port,
                "GET",
                "/api/v1/alarms?state=new&exclude_origins=blind,selftest&hide_removed=1&limit=50",
                headers=auth,
            )
            assert st == 200
            alm_ids = {a["id"] for a in json.loads(raw_alm_filtered)["alarms"]}
            assert "ALM-ACTIVE" in alm_ids
            assert "ALM-REM-TOK" not in alm_ids
            assert "ALM-BLIND-4907" not in alm_ids
            assert "ALM-BLIND-GAP" not in alm_ids
            assert "ALM-SELFTEST" not in alm_ids
            assert "ALM-ACK-ORPHAN" not in alm_ids
        finally:
            httpd.shutdown()
            httpd.server_close()
    finally:
        db.close()



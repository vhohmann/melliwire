import hmac
import http.server
import json
import os
import secrets
import socketserver
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from http import cookies
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from honeywire.ui import EMPTY, map_view
from melliwire.reports.html_export import generate_html_report

DEFAULT_PORT = 8787
STATIC_DIR = Path(__file__).resolve().parent / "static"
_BAIT_KINDS = {"Config files": "configs", "Folders": "folders"}


def bait_places(view: dict) -> list[dict]:
    places = []
    for section in view.get("sections") or []:
        kind = _BAIT_KINDS.get(section.get("title"))
        if kind is None:
            continue
        for line in section.get("lines") or []:
            if not isinstance(line, str) or line == EMPTY:
                continue
            places.append({"score": section["score"], "kind": kind, "path": line})
    return places


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _default_db_path() -> Path:
    if os.name == "nt":
        base = Path(os.environ.get("ProgramData", r"C:\ProgramData"))
    else:
        base = Path("/var/lib")
    return base / "melliwire" / "melliwire.db"


def _build_mock_store() -> dict:
    """Banco de dados simulado com as colunas oficiais exigidas."""
    return {
        "hosts": [
            {
                "id": "host-01",
                "hostname": "SERVER-WEB-01",
                "os": "windows",
                "last_seen_at": _utc_now(),
                "audit_state": '{"sacl": "ok", "policy": "ok"}',
                "state": "enrolled",
            },
            {
                "id": "host-02",
                "hostname": "DB-MAIN-02",
                "os": "windows",
                "last_seen_at": "2026-11-16T12:10:00Z",
                "audit_state": '{"sacl": "ok", "policy": "gpo_drift"}',
                "state": "blind",
            },
        ],
        "approved_zones": [
            {
                "id": "zone-01",
                "system_id": "sys-01",
                "host_id": "host-01",
                "path_prefix": "/var/www/html",
                "max_tokens": 5,
                "ttl_seconds": 86400,
                "cooldown_seconds": 60,
                "token_budget_hourly": 5000,
                "state": "active",
            }
        ],
        "proposals": [
            {
                "id": "PROP-041",
                "system_id": "sys-01",
                "source": "model",
                "trigger_reason": "static",
                "payload_json": json.dumps(
                    [{"path": "deploy/k8s/secrets.dev.yaml", "kind": "decoy", "style": "k8s"}]
                ),
                "state": "draft",
                "created_at": _utc_now(),
            }
        ],
        "tokens": [
            {
                "id": "7K9P2M4X8Q3L1V6N8R2T4W5Y9Z",
                "system_id": "sys-01",
                "host_id": "host-01",
                "zone_id": "zone-01",
                "origin": "lateral_triggered",
                "kind": "runtime_copy",
                "path": "/var/www/html/.env.local",
                "style": "env",
                "callback_host": "7k9p2m4x8q3l1v6n8r2t4w5y9z.cb.melliwire.local",
                "state": "tampered",
                "planted_at": "2026-11-16T10:14:00Z",
                "expires_at": "2026-11-17T10:14:00Z",
            },
            {
                "id": "3N8V5R1W9Z2B4C6D8F1G3H5J7K",
                "system_id": "sys-01",
                "host_id": "host-01",
                "zone_id": None,
                "origin": "static",
                "kind": "decoy",
                "path": "/etc/kube/config.yml",
                "style": "k8s",
                "callback_host": "3n8v5r1w9z2b4c6d8f1g3h5j7k.cb.melliwire.local",
                "state": "planted",
                "planted_at": "2026-11-16T09:00:00Z",
                "expires_at": None,
            },
            {
                "id": "9B4C6D2F8H1J3K5L7M9N2P4Q6R",
                "system_id": "sys-01",
                "host_id": "host-01",
                "zone_id": "zone-01",
                "origin": "recon_triggered",
                "kind": "local",
                "path": "/var/www/html/db_dump.sql",
                "style": "config",
                "callback_host": None,
                "state": "planted",
                "planted_at": "2026-11-16T10:06:00Z",
                "expires_at": "2026-11-17T10:06:00Z",
            },
        ],
        "alarms": [
            {
                "id": "ALM-103",
                "token_id": "7K9P2M4X8Q3L1V6N8R2T4W5Y9Z",
                "host_id": "host-01",
                "session_id": "SESS-A1B2",
                "origin": "callback",
                "severity": "high",
                "kind": "hit",
                "user_name": "external",
                "process_name": "curl/8.4.0",
                "process_id": None,
                "object_name": "/var/www/html/.env.local",
                "remote_addr": "203.0.113.44",
                "user_agent": "curl/8.4.0",
                "occurred_at": "2026-11-16T10:32:18Z",
                "state": "new",
            },
            {
                "id": "ALM-102",
                "token_id": "7K9P2M4X8Q3L1V6N8R2T4W5Y9Z",
                "host_id": "host-01",
                "session_id": None,
                "origin": "file",
                "severity": "high",
                "kind": "tamper",
                "user_name": "www-data",
                "process_name": "bash",
                "process_id": 4821,
                "object_name": "/var/www/html/.env.local",
                "remote_addr": "10.0.0.45",
                "user_agent": None,
                "occurred_at": "2026-11-16T10:15:30Z",
                "state": "new",
            },
            {
                "id": "ALM-101",
                "token_id": "7K9P2M4X8Q3L1V6N8R2T4W5Y9Z",
                "host_id": "host-01",
                "session_id": None,
                "origin": "file",
                "severity": "medium",
                "kind": "read",
                "user_name": "www-data",
                "process_name": "cat",
                "process_id": 4819,
                "object_name": "/var/www/html/.env.local",
                "remote_addr": "10.0.0.45",
                "user_agent": None,
                "occurred_at": "2026-11-16T10:12:05Z",
                "state": "acknowledged",
            },
            {
                "id": "ALM-100",
                "token_id": None,
                "host_id": "host-01",
                "session_id": None,
                "origin": "recon",
                "severity": "low",
                "kind": "recon_burst",
                "user_name": "www-data",
                "process_name": "find",
                "process_id": 4790,
                "object_name": "/var/www/html",
                "remote_addr": "10.0.0.45",
                "user_agent": None,
                "occurred_at": "2026-11-16T10:05:00Z",
                "state": "acknowledged",
            },
        ],
        "callback_sessions": [
            {
                "id": "SESS-A1B2",
                "token_id": "7K9P2M4X8Q3L1V6N8R2T4W5Y9Z",
                "remote_addr": "203.0.113.44",
                "tier": "tier2_llm",
                "turn_count": 2,
                "tokens_used": 257,
                "created_at": "2026-11-16T10:32:18Z",
                "last_seen_at": "2026-11-16T10:33:05Z",
                "history_json": json.dumps(
                    [
                        {
                            "request": "GET /api/v1/users HTTP/1.1\nHost: api-internal.melliwire.local\nAuthorization: Bearer mk_live_99a8f...",
                            "response": 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"users": [{"id": 1, "user": "deploy_svc", "role": "operator"}]}',
                            "tokens_used": 145,
                        },
                        {
                            "request": 'POST /api/v1/users/1/keys HTTP/1.1\nHost: api-internal.melliwire.local\n\n{"scope": "admin:*"}',
                            "response": 'HTTP/1.1 403 Forbidden\nContent-Type: application/json\n\n{"error": "MFA hardware token required."}',
                            "tokens_used": 112,
                        },
                    ]
                ),
            },
            {
                "id": "SESS-BOT9",
                "token_id": "3N8V5R1W9Z2B4C6D8F1G3H5J7K",
                "remote_addr": "198.51.100.77",
                "tier": "tier1_static",
                "turn_count": 1,
                "tokens_used": 0,
                "created_at": "2026-11-16T10:29:04Z",
                "last_seen_at": "2026-11-16T10:29:04Z",
                "history_json": json.dumps(
                    [
                        {
                            "request": "GET /.git/config HTTP/1.1\nUser-Agent: Nuclei - Open-source project",
                            "response": "HTTP/1.1 404 Not Found (Cache Tier 1 em 3ms — 0 tokens LLM)",
                            "tokens_used": 0,
                        }
                    ]
                ),
            },
        ],
        "audit_log": [],
    }


class ConsoleDataProvider:
    """Motor de dados da Consola Visual. Opera via SQLite WAL ou Mock Memory."""

    def __init__(self, db_path: Path | None = None, mock: bool = False):
        self.db_path = db_path or _default_db_path()
        self.mock = mock or not self.db_path.exists()
        self._mock_store = _build_mock_store() if self.mock else None
        self._repo_lock = threading.Lock()
        self._repo_mapping = False
        self._repo_status = "Choose a folder."
        self._repo_view = map_view({})

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def log_audit(self, actor: str, action: str, obj: str, detail: str = "") -> None:
        entry = {
            "id": str(uuid.uuid4()),
            "actor": actor,
            "action": action,
            "object": obj,
            "detail": detail,
            "at": _utc_now(),
        }
        if self.mock:
            self._mock_store["audit_log"].append(entry)
            return
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO audit_log (id, actor, action, object, detail, at) VALUES (?, ?, ?, ?, ?, ?)",
                (entry["id"], entry["actor"], entry["action"], entry["object"], entry["detail"], entry["at"]),
            )

    def get_panorama(self) -> dict:
        if self.mock:
            tokens = self._mock_store["tokens"]
            alarms = self._mock_store["alarms"]
            sessions = self._mock_store["callback_sessions"]
            zones = self._mock_store["approved_zones"]
            hosts = self._mock_store["hosts"]
        else:
            with self._connect() as conn:
                tokens = [dict(r) for r in conn.execute("SELECT id, origin, kind, state FROM tokens").fetchall()]
                alarms = [dict(r) for r in conn.execute("SELECT id, origin, kind, severity FROM alarms").fetchall()]
                sessions = [dict(r) for r in conn.execute("SELECT id, tier, turn_count, tokens_used FROM callback_sessions").fetchall()]
                zones = [dict(r) for r in conn.execute("SELECT token_budget_hourly FROM approved_zones WHERE state='active'").fetchall()]
                hosts = [dict(r) for r in conn.execute("SELECT id, state FROM hosts WHERE state != 'removed'").fetchall()]

        active_tokens = [t for t in tokens if t["state"] in ("planted", "tampered")]
        triggered_tokens = [t for t in tokens if t["state"] in ("tampered", "missing")]
        recon_count = sum(1 for a in alarms if a["kind"] == "recon_burst" or a["origin"] == "recon")
        tier1_count = sum(1 for s in sessions if s["tier"] == "tier1_static")
        tier2_turns = sum(int(s.get("turn_count", 0)) for s in sessions if s["tier"] == "tier2_llm")
        total_sess = max(len(sessions), 1)
        cache_rate = f"{round((tier1_count / total_sess) * 100)}%"
        tokens_used = sum(int(s.get("tokens_used", 0)) for s in sessions)
        budget = sum(int(z.get("token_budget_hourly", 0)) for z in zones) or 5000
        online_hosts = sum(1 for h in hosts if h["state"] == "enrolled")

        return {
            "pipeline_status": {
                "mapping": "active",
                "planting": "active" if active_tokens else "idle",
                "detection": "online" if online_hosts > 0 else "degraded",
                "engagement": "active",
            },
            "kpis": {
                "total_iscas": len(active_tokens),
                "iscas_ativadas": max(len(triggered_tokens), sum(1 for a in alarms if a["origin"] in ("file", "callback"))),
                "recon_bloqueados": recon_count,
                "sessoes_tier1_cache": tier1_count,
                "sessoes_tier2_llm": tier2_turns,
                "economia_cache": cache_rate,
                "consumo_tokens_llm": tokens_used,
                "teto_tokens_llm": budget,
            },
        }

    def get_analytics(self) -> dict:
        if self.mock:
            tokens = self._mock_store["tokens"]
            hosts = self._mock_store["hosts"]
            alarms = self._mock_store["alarms"]
        else:
            with self._connect() as conn:
                tokens = [dict(r) for r in conn.execute("SELECT state FROM tokens").fetchall()]
                hosts = [dict(r) for r in conn.execute("SELECT hostname, last_seen_at, audit_state, state FROM hosts WHERE state != 'removed'").fetchall()]
                alarms = [dict(r) for r in conn.execute("SELECT origin, kind, occurred_at FROM alarms ORDER BY occurred_at ASC LIMIT 200").fetchall()]

        buckets: dict[str, dict] = {}
        for a in alarms:
            ts = str(a.get("occurred_at", ""))
            label = ts[11:16] if len(ts) >= 16 else "00:00"
            b = buckets.setdefault(label, {"time": label, "recon": 0, "file": 0, "tamper": 0, "callback": 0})
            if a["kind"] == "recon_burst" or a["origin"] == "recon":
                b["recon"] += 1
            elif a["kind"] == "tamper":
                b["tamper"] += 1
            elif a["origin"] == "callback":
                b["callback"] += 1
            else:
                b["file"] += 1

        timeline = list(buckets.values()) or [{"time": "00:00", "recon": 0, "file": 0, "tamper": 0, "callback": 0}]

        coverage = {
            "planted": sum(1 for t in tokens if t["state"] == "planted"),
            "tampered": sum(1 for t in tokens if t["state"] in ("tampered", "missing")),
            "expired": sum(1 for t in tokens if t["state"] in ("expired", "removed")),
        }

        host_health = []
        for h in hosts:
            host_health.append({
                "hostname": h["hostname"],
                "status": "online" if h["state"] == "enrolled" else "blind",
                "last_heartbeat": h.get("last_seen_at") or "nunca",
                "audit": h.get("audit_state") or "desconhecido",
            })

        return {
            "timeline_events": timeline,
            "coverage_donut": coverage,
            "host_health": host_health,
        }

    def get_heatmap(self) -> dict:
        if self.mock:
            zones = self._mock_store["approved_zones"]
            tokens = self._mock_store["tokens"]
            alarms = self._mock_store["alarms"]
        else:
            with self._connect() as conn:
                zones = [dict(r) for r in conn.execute("SELECT path_prefix, state FROM approved_zones").fetchall()]
                tokens = [dict(r) for r in conn.execute("SELECT path, kind, origin, state FROM tokens").fetchall()]
                alarms = [dict(r) for r in conn.execute("SELECT object_name, kind FROM alarms").fetchall()]

        tree = []
        seen_paths = set()

        for z in zones:
            p = z["path_prefix"]
            seen_paths.add(p)
            has_recon = any(a.get("object_name") == p and a.get("kind") == "recon_burst" for a in alarms)
            tree.append({
                "path": p,
                "status": "recon_burst" if has_recon else "safe",
                "zone": f"approved_zone ({z['state']})",
                "note": "Sondagem detectada -> plantio reativo habilitado" if has_recon else "Zona sandbox pré-aprovada",
            })

        for t in tokens:
            p = t["path"]
            if p in seen_paths:
                continue
            seen_paths.add(p)
            touched = t["state"] in ("tampered", "missing") or any(a.get("object_name") == p for a in alarms)
            tree.append({
                "path": p,
                "status": "isca_tocada" if touched else "safe",
                "zone": t["origin"],
                "note": f"Isca {t['kind']} ({t['state']})",
            })

        return {"tree": tree}

    def get_repo_map(self) -> dict:
        with self._repo_lock:
            return {"status": self._repo_status, **self._repo_view}

    def get_bait_spots(self) -> dict:
        view = self.get_repo_map()
        return {"status": view.get("status") or "Choose a folder.", "places": bait_places(view)}

    def start_repo_map(self, path: str) -> dict:
        path = path.strip() if isinstance(path, str) else ""
        with self._repo_lock:
            if self._repo_mapping:
                return {"status": self._repo_status, **self._repo_view}
            if not path:
                self._repo_status = "Choose a folder."
                return {"status": self._repo_status, **self._repo_view}
            self._repo_mapping = True
            self._repo_status = "Mapping."
            current = {"status": self._repo_status, **self._repo_view}

        def work():
            from honeywire.__main__ import MapError, map_folder

            try:
                payload = map_folder(path)
            except MapError as exc:
                with self._repo_lock:
                    self._repo_status = str(exc)
                    self._repo_mapping = False
                return
            view = map_view(payload)
            with self._repo_lock:
                self._repo_view = view
                self._repo_status = "Map ready."
                self._repo_mapping = False

        threading.Thread(target=work, daemon=True).start()
        return current

    def get_tokens_and_drafts(self) -> dict:
        if self.mock:
            tokens = self._mock_store["tokens"]
            drafts = [p for p in self._mock_store["proposals"] if p["state"] == "draft"]
        else:
            with self._connect() as conn:
                tokens = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT id, system_id, host_id, zone_id, origin, kind, path, style, callback_host, state, planted_at, expires_at FROM tokens"
                    ).fetchall()
                ]
                drafts = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT id, system_id, source, trigger_reason, payload_json, state, created_at FROM proposals WHERE state = 'draft'"
                    ).fetchall()
                ]

        formatted_drafts = []
        for d in drafts:
            try:
                items = json.loads(d.get("payload_json", "[]"))
                first = items[0] if items else {}
            except json.JSONDecodeError:
                first = {}
            formatted_drafts.append({
                "id": d["id"],
                "path": first.get("path", "<proposta>"),
                "kind": first.get("kind", "decoy"),
                "reason": f"Origem: {d.get('source')} ({d.get('trigger_reason') or 'static'})",
            })

        return {"tokens": tokens, "drafts": formatted_drafts}

    def get_alarms(self) -> dict:
        if self.mock:
            alarms = self._mock_store["alarms"]
        else:
            with self._connect() as conn:
                alarms = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT id, token_id, host_id, session_id, origin, severity, kind, user_name, process_name, process_id, object_name, remote_addr, user_agent, occurred_at, state FROM alarms ORDER BY occurred_at DESC LIMIT 200"
                    ).fetchall()
                ]
        return {"alarms": alarms}

    def get_sessions(self) -> dict:
        if self.mock:
            sessions = self._mock_store["callback_sessions"]
        else:
            with self._connect() as conn:
                sessions = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT id, token_id, remote_addr, tier, turn_count, tokens_used, history_json, created_at, last_seen_at FROM callback_sessions ORDER BY last_seen_at DESC LIMIT 50"
                    ).fetchall()
                ]

        parsed = []
        for s in sessions:
            try:
                turns = json.loads(s.get("history_json") or "[]")
            except json.JSONDecodeError:
                turns = []
            parsed.append({
                "id": s["id"],
                "token_id": s["token_id"],
                "tier": s["tier"],
                "remote_addr": s["remote_addr"],
                "created_at": s["created_at"],
                "tokens_used": s["tokens_used"],
                "turns": turns,
            })
        return {"sessions": parsed}

    def approve_proposal(self, proposal_id: str, actor: str = "local\\console") -> bool:
        now = _utc_now()
        if self.mock:
            for p in self._mock_store["proposals"]:
                if p["id"] == proposal_id and p["state"] == "draft":
                    p["state"] = "approved"
                    self.log_audit(actor, "approve", proposal_id, "Aprovado via Consola Local")
                    return True
            return False

        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE proposals SET state = 'approved', decided_by = ?, decided_at = ? WHERE id = ? AND state = 'draft'",
                (actor, now, proposal_id),
            )
            if cur.rowcount > 0:
                self.log_audit(actor, "approve", proposal_id, "Aprovado via Consola Local")
                return True
        return False

    def ack_alarm(self, alarm_id: str, actor: str = "local\\console") -> bool:
        if self.mock:
            for a in self._mock_store["alarms"]:
                if a["id"] == alarm_id:
                    a["state"] = "acknowledged"
                    self.log_audit(actor, "ack", alarm_id, "Alarme reconhecido via Consola Local")
                    return True
            return False

        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE alarms SET state = 'acknowledged' WHERE id = ? AND state = 'new'",
                (alarm_id,),
            )
            if cur.rowcount > 0:
                self.log_audit(actor, "ack", alarm_id, "Alarme reconhecido via Consola Local")
                return True
        return False

    def build_report_payload(self) -> dict:
        pan = self.get_panorama()
        ana = self.get_analytics()
        alm = self.get_alarms()
        ses = self.get_sessions()
        
        alarms_fmt = [
            {
                "time": a.get("occurred_at", ""),
                "severity": a.get("severity", ""),
                "type": a.get("kind", ""),
                "user": a.get("user_name") or "-",
                "process": a.get("process_name") or "-",
                "ip": a.get("remote_addr") or "-",
                "target": a.get("object_name") or "-",
            }
            for a in alm["alarms"]
        ]
        sessions_fmt = [
            {
                "session_id": s["id"],
                "tier": s["tier"],
                "attacker_ip": s["remote_addr"],
                "turns": s["turns"],
            }
            for s in ses["sessions"]
        ]
        return {
            "kpis": pan["kpis"],
            "coverage_donut": ana["coverage_donut"],
            "alarms": alarms_fmt,
            "sessions": sessions_fmt,
        }


class ReusableThreadingTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def create_handler(provider: ConsoleDataProvider, session_token: str, port: int):
    allowed_origins = {f"http://127.0.0.1:{port}", f"http://localhost:{port}"}

    class ConsoleRequestHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def _send_security_headers(self):
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'",
            )
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")

        def _is_authenticated(self) -> bool:
            raw_cookie = self.headers.get("Cookie", "")
            if raw_cookie:
                c = cookies.SimpleCookie()
                c.load(raw_cookie)
                if "melliwire_session" in c and hmac.compare_digest(c["melliwire_session"].value, session_token):
                    return True
            header_tok = self.headers.get("X-Melliwire-Token", "")
            if header_tok and hmac.compare_digest(header_tok, session_token):
                return True
            return False

        def _check_csrf_origin(self) -> bool:
            origin = self.headers.get("Origin", "")
            if origin:
                return origin in allowed_origins
            referer = self.headers.get("Referer", "")
            return any(referer.startswith(o) for o in allowed_origins)

        def _send_json(self, status: int, payload: dict):
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self._send_security_headers()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _serve_static(self, rel_path: str):
            clean = rel_path.lstrip("/") or "index.html"
            target = (STATIC_DIR / clean).resolve()
            if not str(target).startswith(str(STATIC_DIR.resolve())) or not target.is_file():
                self.send_error(404, "Arquivo nao encontrado")
                return

            mime = "application/octet-stream"
            if target.suffix == ".html":
                mime = "text/html; charset=utf-8"
            elif target.suffix == ".css":
                mime = "text/css; charset=utf-8"
            elif target.suffix == ".js":
                mime = "application/javascript; charset=utf-8"
            elif target.suffix == ".svg":
                mime = "image/svg+xml"
            elif target.suffix == ".woff2":
                mime = "font/woff2"

            data = target.read_bytes()
            self.send_response(200)
            self._send_security_headers()
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if path == "/" and "token" in qs:
                provided = qs["token"][0]
                if hmac.compare_digest(provided, session_token):
                    self.send_response(302)
                    self._send_security_headers()
                    self.send_header(
                        "Set-Cookie",
                        f"melliwire_session={session_token}; HttpOnly; SameSite=Strict; Path=/",
                    )
                    self.send_header("Location", "/")
                    self.end_headers()
                    return
                self.send_error(403, "Token de sessao invalido")
                return

            if not self._is_authenticated():
                self.send_error(403, "Acesso negado: abra a URL autenticada exibida no terminal do Melliwire.")
                return

            if path == "/api/v1/panorama":
                self._send_json(200, provider.get_panorama())
            elif path == "/api/v1/analytics":
                self._send_json(200, provider.get_analytics())
            elif path == "/api/v1/heatmap":
                self._send_json(200, provider.get_heatmap())
            elif path == "/api/v1/repo-map":
                self._send_json(200, provider.get_repo_map())
            elif path == "/api/v1/bait-spots":
                self._send_json(200, provider.get_bait_spots())
            elif path == "/api/v1/tokens":
                self._send_json(200, provider.get_tokens_and_drafts())
            elif path == "/api/v1/alarms":
                self._send_json(200, provider.get_alarms())
            elif path == "/api/v1/sessions":
                provider.log_audit("local\\console", "view_sessions", "callback_sessions", "Inspecao via API")
                self._send_json(200, provider.get_sessions())
            elif path == "/api/v1/reports/html":
                provider.log_audit("local\\console", "export_report", "html", "Exportacao via Consola")
                html_doc = generate_html_report(provider.build_report_payload()).encode("utf-8")
                self.send_response(200)
                self._send_security_headers()
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="melliwire_dossie.html"')
                self.send_header("Content-Length", str(len(html_doc)))
                self.end_headers()
                self.wfile.write(html_doc)
            else:
                self._serve_static(path)

        def do_POST(self):
            if not self._is_authenticated():
                self._send_json(403, {"error": "nao_autenticado"})
                return

            if not self._check_csrf_origin():
                self._send_json(403, {"error": "csrf_origin_invalido"})
                return

            path = urlparse(self.path).path
            if path == "/api/v1/repo-map":
                try:
                    length = int(self.headers.get("Content-Length", "0") or "0")
                except ValueError:
                    length = 0
                raw = self.rfile.read(length) if length else b""
                try:
                    body = json.loads(raw.decode() or "{}")
                except (json.JSONDecodeError, UnicodeDecodeError):
                    body = {}
                folder = body.get("path") if isinstance(body, dict) else ""
                self._send_json(200, provider.start_repo_map(folder if isinstance(folder, str) else ""))
            elif path.startswith("/api/v1/drafts/approve/"):
                prop_id = path.split("/")[-1]
                ok = provider.approve_proposal(prop_id)
                self._send_json(200 if ok else 404, {"ok": ok})
            elif path.startswith("/api/v1/alarms/ack/"):
                alm_id = path.split("/")[-1]
                ok = provider.ack_alarm(alm_id)
                self._send_json(200 if ok else 404, {"ok": ok})
            else:
                self._send_json(404, {"error": "rota_nao_encontrada"})

    return ConsoleRequestHandler


def run_console_server(
    host: str = "127.0.0.1",
    port: int = DEFAULT_PORT,
    db_path: Path | None = None,
    mock: bool = False,
):
    if host not in ("127.0.0.1", "::1", "localhost"):
        raise ValueError("Recusado por politica: bind externo exige TLS e autenticacao explicita.")

    provider = ConsoleDataProvider(db_path=db_path, mock=mock)
    session_token = secrets.token_urlsafe(32)
    handler = create_handler(provider, session_token=session_token, port=port)

    mode_label = "MOCK (dados simulados)" if provider.mock else f"SQLite WAL ({provider.db_path})"
    with ReusableThreadingTCPServer((host, port), handler) as httpd:
        print(f"[+] Melliwire Console ativa [{mode_label}]")
        print(f"[!] Abra esta URL autenticada no navegador:\n    http://127.0.0.1:{port}/?token={session_token}")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\n[-] Melliwire Console encerrada.")


if __name__ == "__main__":
    run_console_server(mock=True)
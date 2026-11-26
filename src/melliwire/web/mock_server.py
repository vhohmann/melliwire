import hashlib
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

from honeywire.map_adapter import save_digest
from honeywire.planner import PROMPT_VERSION, wants_create
from honeywire.planter import new_id, plant, render, secret_hmac
from honeywire.redact import SecretInDigest
from honeywire.ui import EMPTY, map_view
from melliwire.api import ConsoleDataService, create_console_handler, validate_bind_address
from melliwire.db import Database, canonical_root
from melliwire.reports.html_export import generate_html_report

DEFAULT_PORT = 8787
STATIC_DIR = Path(__file__).resolve().parent / "static"
_BAIT_KINDS = {"Config files": "configs", "Folders": "folders"}
_CREATE_FILE = ".env.backup"
_PLANT_HMAC = b"melliwire-secret-key"
_ORIGIN = {"static": "static", "recon": "recon_triggered", "lateral": "lateral_triggered"}


def _folder_path(line: str, stack: list[str]) -> str:
    raw = line.replace("\\", "/")
    indent = len(raw) - len(raw.lstrip(" "))
    depth = indent // 2
    name = raw.strip().strip("/")
    if not name:
        return ""
    if depth > len(stack):
        depth = len(stack)
    del stack[depth:]
    stack.append(name)
    return "/".join(stack)


def bait_places(view: dict) -> list[dict]:
    raw = []
    for section in view.get("sections") or []:
        kind = _BAIT_KINDS.get(section.get("title"))
        if kind is None:
            continue
        stack: list[str] = []
        for line in section.get("lines") or []:
            if not isinstance(line, str) or line == EMPTY:
                continue
            path = _folder_path(line, stack) if kind == "folders" else line.replace("\\", "/").strip()
            if path:
                raw.append((section["score"], kind, path))
    existing = {path for _score, _kind, path in raw}
    places = []
    seen = set()

    def add(score, kind, path, create):
        if not path or path in seen or (create and path in existing):
            return
        seen.add(path)
        item = {"score": score, "kind": kind, "path": path, "create": create}
        if create:
            item["style"] = "env"
        places.append(item)

    for score, kind, path in raw:
        add(score, kind, path, False)
        if kind == "configs":
            parent, _sep, _name = path.rpartition("/")
            suggestion = f"{parent}/{_CREATE_FILE}" if parent else _CREATE_FILE
        else:
            suggestion = f"{path}/{_CREATE_FILE}"
        add(score, kind, suggestion, True)
    return places


def chosen_indexes(indexes) -> set[int] | None:
    if not isinstance(indexes, list) or not indexes:
        return None
    chosen = set()
    for value in indexes:
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            continue
        chosen.add(value)
    return chosen or None


def split_placements(items, indexes) -> tuple[list[dict], list[dict]] | None:
    chosen = chosen_indexes(indexes)
    if chosen is None or not isinstance(items, list):
        return None
    selected = []
    rest = []
    for index, item in enumerate(items):
        if not isinstance(item, dict) or not wants_create(item):
            continue
        if index in chosen:
            selected.append(item)
        else:
            rest.append(item)
    if not selected:
        return None
    return selected, rest


def _plant_item(item: dict) -> dict:
    return {
        "path": str(item.get("path") or "").replace("\\", "/"),
        "style": item.get("style") or "env",
        "kind": item.get("kind") or "local",
        "trigger_reason": item.get("trigger_reason") or "static",
        "host_id": item.get("host_id"),
        "zone_id": item.get("zone_id"),
        "suggested_name": item.get("suggested_name") or "",
        "reason": item.get("reason") or "",
    }


def _token_row(item: dict, system_id: str, now: str, root: Path | None) -> dict:
    planted = _plant_item(item)
    token_id = new_id()
    secret = secrets.token_urlsafe(32)
    body = render(planted["style"], token_id, secret, planted["kind"])
    path = planted["path"]
    if root is not None:
        path = str((root.resolve() / path).resolve())
    return {
        "id": token_id,
        "system_id": system_id,
        "host_id": planted["host_id"],
        "zone_id": planted["zone_id"],
        "origin": _ORIGIN.get(planted["trigger_reason"], "static"),
        "kind": planted["kind"],
        "path": path,
        "sha256": hashlib.sha256(body).hexdigest(),
        "style": planted["style"],
        "secret_hmac": secret_hmac(secret, _PLANT_HMAC),
        "callback_host": None,
        "state": "planted",
        "planted_at": now,
        "expires_at": None,
    }


def draft_view(row: dict) -> dict:
    try:
        items = json.loads(row.get("payload_json") or "[]")
    except json.JSONDecodeError:
        items = []
    if not isinstance(items, list):
        items = []
    shown = []
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            continue
        shown.append(
            {
                "index": index,
                "path": item.get("path") or "<proposta>",
                "kind": item.get("kind") or item.get("style") or "decoy",
                "style": item.get("style") or "",
                "name": item.get("suggested_name") or "",
                "reason": item.get("reason") or "",
                "create": wants_create(item),
            }
        )
    return {
        "id": row["id"],
        "reason": f"Origem: {row.get('source')} ({row.get('trigger_reason') or 'static'})",
        "items": shown,
    }


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _dbg(hypothesis: str, location: str, message: str, data: dict) -> None:
    # #region agent log
    try:
        with open(r"c:\Users\toravi21\Desktop\honeywire\.cursor\debug-d5c802.log", "a", encoding="utf-8") as handle:
            handle.write(
                json.dumps(
                    {
                        "sessionId": "d5c802",
                        "runId": "post-fix",
                        "hypothesisId": hypothesis,
                        "location": location,
                        "message": message,
                        "data": data,
                        "timestamp": int(datetime.now(timezone.utc).timestamp() * 1000),
                    },
                    ensure_ascii=False,
                )
                + "\n"
            )
    except OSError:
        pass
    # #endregion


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
                    [
                        {
                            "path": "deploy/k8s/secrets.dev.yaml",
                            "kind": "decoy",
                            "style": "k8s",
                            "suggested_name": "secrets.dev.yaml",
                            "reason": "values local ao lado do deploy",
                            "create": True,
                        },
                        {
                            "path": "config/payments.local.json",
                            "kind": "decoy",
                            "style": "config",
                            "suggested_name": "payments.local.json",
                            "reason": "config local nova",
                            "create": True,
                        },
                        {
                            "path": ".env.backup",
                            "kind": "local",
                            "style": "env",
                            "suggested_name": ".env.backup",
                            "reason": "backup de ambiente que ainda não existe",
                            "create": True,
                        },
                        {
                            "path": "README.md",
                            "kind": "decoy",
                            "style": "doc",
                            "suggested_name": "README.md",
                            "reason": "arquivo que já está no repositório",
                            "create": False,
                        },
                    ],
                    ensure_ascii=False,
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
    """Motor de dados da Consola Visual. Opera via SQLite WAL (ConsoleDataService) ou Mock Memory."""

    def __init__(self, db_path: Path | None = None, mock: bool = False, db: Database | None = None):
        self.db_path = db_path or (db.db_path if db and db.db_path else _default_db_path())
        self._owns_db = False
        self._db: Database | None = None
        self._service: ConsoleDataService | None = None

        if mock:
            self.mock = True
        elif db is not None:
            self.mock = False
            self._db = db
            self._service = ConsoleDataService(db)
        elif self.db_path.exists():
            self.mock = False
            self._db = Database(self.db_path, enforce_foreign_keys=False)
            self._owns_db = True
            self._service = ConsoleDataService(self._db)
        else:
            self.mock = True

        self._mock_store = _build_mock_store() if self.mock else None
        self._repo_lock = threading.Lock()
        self._repo_mapping = False
        self._repo_status = "Choose a folder."
        self._repo_view = map_view({})
        self._repo_system_id: str | None = None

    def close(self) -> None:
        if self._owns_db and self._db is not None:
            self._db.close()
            self._db = None
            self._service = None

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def log_audit(self, actor: str, action: str, obj: str, detail: str = "") -> None:
        if not self.mock and self._db is not None:
            self._db.append_audit(actor, action, obj, detail)
            return
        entry = {
            "id": str(uuid.uuid4()),
            "actor": actor,
            "action": action,
            "object": obj,
            "detail": detail,
            "at": _utc_now(),
        }
        self._mock_store["audit_log"].append(entry)

    def get_panorama(self) -> dict:
        if not self.mock and self._service is not None:
            return self._service.get_panorama()
        tokens = self._mock_store["tokens"]
        alarms = self._mock_store["alarms"]
        sessions = self._mock_store["callback_sessions"]
        zones = self._mock_store["approved_zones"]
        hosts = self._mock_store["hosts"]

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

    def get_analytics(self, window: str = "24h") -> dict:
        if not self.mock and self._service is not None:
            return self._service.get_analytics(window=window)
        tokens = self._mock_store["tokens"]
        hosts = self._mock_store["hosts"]
        alarms = self._mock_store["alarms"]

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
        if not self.mock and self._service is not None:
            return self._service.get_heatmap()
        zones = self._mock_store["approved_zones"]
        tokens = self._mock_store["tokens"]
        alarms = self._mock_store["alarms"]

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

    def _approved_paths(self) -> set[str]:
        if self.mock:
            rows = [p for p in self._mock_store["proposals"] if p.get("state") == "approved"]
        elif self._db is not None:
            rows = self._db.query_all("SELECT payload_json FROM proposals WHERE state = 'approved'")
        else:
            with self._connect() as conn:
                rows = [
                    dict(r)
                    for r in conn.execute("SELECT payload_json FROM proposals WHERE state = 'approved'")
                ]
        paths = set()
        for row in rows:
            try:
                items = json.loads(row.get("payload_json") or "[]")
            except json.JSONDecodeError:
                continue
            if not isinstance(items, list):
                continue
            for item in items:
                if isinstance(item, dict) and isinstance(item.get("path"), str):
                    paths.add(item["path"])
        return paths

    def get_bait_spots(self) -> dict:
        view = self.get_repo_map()
        used = self._approved_paths()
        places = [
            place
            for place in bait_places(view)
            if not (place.get("create") and place["path"] in used)
        ]
        return {"status": view.get("status") or "Choose a folder.", "places": places}

    def _persist_repo_digest(self, path: str, payload: dict) -> str | None:
        counts = {
            key: len(payload.get(key) or [])
            for key in ("tree", "configs", "routes", "calls", "languages", "hotspots", "holes")
            if isinstance(payload, dict)
        }
        if self.mock or self._db is None:
            # #region agent log
            _dbg("B", "mock_server.py:_persist_repo_digest", "skip save", {"mock": self.mock, "has_db": self._db is not None, "counts": counts})
            # #endregion
            return None
        try:
            target = canonical_root(path)
        except OSError:
            # #region agent log
            _dbg("E", "mock_server.py:_persist_repo_digest", "root failed", {"counts": counts})
            # #endregion
            return None
        system_id = None
        systems = 0
        for row in self._db.query_all("SELECT id, root FROM systems"):
            systems += 1
            try:
                if canonical_root(row["root"]) == target:
                    system_id = row["id"]
                    break
            except OSError:
                continue
        enrolled_now = False
        if not system_id:
            try:
                system_id = self._db.enroll_system(path, actor="local\\console")["system_id"]
                enrolled_now = True
            except (OSError, ValueError):
                return None
        # #region agent log
        _dbg("A", "mock_server.py:_persist_repo_digest", "enroll match", {"systems": systems, "matched": bool(system_id), "enrolled_now": enrolled_now, "counts": counts})
        # #endregion
        now = _utc_now()
        self._db.write(
            lambda conn: save_digest(conn, system_id, payload, created_at=now),
            description="save_digest",
        )
        return system_id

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
                system_id = self._persist_repo_digest(path, payload)
            except (MapError, SecretInDigest) as exc:
                # #region agent log
                _dbg("E", "mock_server.py:start_repo_map", "map failed", {"error": type(exc).__name__})
                # #endregion
                with self._repo_lock:
                    self._repo_status = (
                        "O mapa tinha um segredo e foi descartado."
                        if isinstance(exc, SecretInDigest)
                        else str(exc)
                    )
                    self._repo_mapping = False
                return
            view = map_view(payload)
            # #region agent log
            _dbg("C", "mock_server.py:start_repo_map", "view ready", {"empty": bool(view.get("empty")), "sections": len(view.get("sections") or []), "saved": bool(system_id)})
            # #endregion
            with self._repo_lock:
                self._repo_view = view
                self._repo_system_id = system_id
                self._repo_status = "Map ready."
                self._repo_mapping = False

        threading.Thread(target=work, daemon=True).start()
        return current

    def get_tokens_and_drafts(self) -> dict:
        if not self.mock and self._service is not None:
            return self._service.get_tokens()
        tokens = self._mock_store["tokens"]
        drafts = [p for p in self._mock_store["proposals"] if p["state"] == "draft"]

        return {"tokens": tokens, "drafts": [draft_view(d) for d in drafts]}

    def get_alarms(self, **filters) -> dict:
        if not self.mock and self._service is not None:
            return self._service.get_alarms(**filters)
        return {"alarms": self._mock_store["alarms"]}

    def get_sessions(self, *, token_id: str | None = None, tier: str | None = None, record_audit: bool = False) -> dict:
        if not self.mock and self._service is not None:
            return self._service.get_sessions(token_id=token_id, tier=tier, record_audit=record_audit)
        sessions = self._mock_store["callback_sessions"]

        parsed = []
        for s in sessions:
            if token_id and s.get("token_id") != token_id:
                continue
            if tier and s.get("tier") != tier:
                continue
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

    def _system_root(self, system_id: str | None, conn) -> Path | None:
        if conn is None or not system_id:
            return None
        row = conn.execute("SELECT root FROM systems WHERE id = ?", (system_id,)).fetchone()
        if row is None or not row["root"]:
            return None
        root = Path(row["root"])
        return root if root.is_dir() else None

    def _write_token(self, token: dict, conn) -> None:
        if self.mock or conn is None:
            self._mock_store["tokens"].append(token)
            return
        conn.execute(
            """INSERT INTO tokens (
                id, system_id, host_id, zone_id, origin, kind, path, sha256, style,
                secret_hmac, callback_host, state, planted_at, expires_at
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                token["id"],
                token["system_id"],
                token["host_id"],
                token["zone_id"],
                token["origin"],
                token["kind"],
                token["path"],
                token["sha256"],
                token["style"],
                token["secret_hmac"],
                token["callback_host"],
                token["state"],
                token["planted_at"],
                token["expires_at"],
            ),
        )

    def _record_plants(self, items, system_id: str | None, conn, now: str) -> None:
        root = self._system_root(system_id, conn)
        for item in items:
            if not isinstance(item, dict) or not wants_create(item):
                continue
            planted = _plant_item(item)
            if conn is not None and root is not None:
                target = str((root.resolve() / planted["path"]).resolve())
                try:
                    plant(
                        conn,
                        system_id=system_id,
                        root=root,
                        item=planted,
                        approved=True,
                        hmac_key=_PLANT_HMAC,
                    )
                    # #region agent log
                    _dbg("D", "mock_server.py:_record_plants", "plant ok", {"rel": planted["path"], "exists": Path(target).is_file()})
                    # #endregion
                    continue
                except Exception as exc:
                    # #region agent log
                    _dbg("D", "mock_server.py:_record_plants", "plant failed", {"error": type(exc).__name__, "code": str(exc)[:80] if isinstance(exc, ValueError) else ""})
                    # #endregion
                    row = conn.execute(
                        "SELECT id FROM tokens WHERE system_id = ? AND path = ?",
                        (system_id, target),
                    ).fetchone()
                    if row is not None:
                        continue
            try:
                self._write_token(_token_row(item, system_id or "", now, root), conn)
            except sqlite3.IntegrityError:
                continue

    def approve_proposal(self, proposal_id: str, indexes=None, actor: str = "local\\console") -> str:
        now = _utc_now()
        if self.mock:
            for p in self._mock_store["proposals"]:
                if p["id"] != proposal_id or p["state"] != "draft":
                    continue
                try:
                    items = json.loads(p.get("payload_json") or "[]")
                except json.JSONDecodeError:
                    items = []
                parts = split_placements(items, indexes)
                if parts is None:
                    return "empty"
                selected, rest = parts
                p["payload_json"] = json.dumps(selected, ensure_ascii=False)
                p["state"] = "approved"
                if rest:
                    self._mock_store["proposals"].append(
                        {
                            "id": str(uuid.uuid4()),
                            "system_id": p.get("system_id"),
                            "source": p.get("source"),
                            "trigger_reason": p.get("trigger_reason"),
                            "payload_json": json.dumps(rest, ensure_ascii=False),
                            "state": "draft",
                            "created_at": now,
                        }
                    )
                self._record_plants(selected, p.get("system_id"), None, now)
                self.log_audit(actor, "approve", proposal_id, "Aprovado via Consola Local")
                return "ok"
            return "missing"

        def _op(conn: sqlite3.Connection) -> str:
            row = conn.execute(
                "SELECT * FROM proposals WHERE id = ? AND state = 'draft'",
                (proposal_id,),
            ).fetchone()
            if row is None:
                return "missing"
            try:
                items = json.loads(row["payload_json"] or "[]")
            except json.JSONDecodeError:
                items = []
            parts = split_placements(items, indexes)
            if parts is None:
                return "empty"
            selected, rest = parts
            cur = conn.execute(
                """UPDATE proposals
                   SET payload_json = ?, state = 'approved', decided_by = ?, decided_at = ?
                   WHERE id = ? AND state = 'draft'""",
                (json.dumps(selected, ensure_ascii=False), actor, now, proposal_id),
            )
            if cur.rowcount == 0:
                return "missing"
            if rest:
                conn.execute(
                    """INSERT INTO proposals (
                        id, system_id, digest_id, zone_id, source, trigger_reason, model_name,
                        prompt_version, payload_json, raw_response, state, created_at
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        str(uuid.uuid4()),
                        row["system_id"],
                        row["digest_id"],
                        row["zone_id"],
                        row["source"],
                        row["trigger_reason"],
                        row["model_name"],
                        row["prompt_version"],
                        json.dumps(rest, ensure_ascii=False),
                        None,
                        "draft",
                        now,
                    ),
                )
            self._record_plants(selected, row["system_id"], conn, now)
            return "ok"

        if self._db is not None:
            result = self._db.write(_op, description="approve_proposal")
        else:
            with self._connect() as conn:
                result = _op(conn)
        if result == "ok":
            self.log_audit(actor, "approve", proposal_id, "Aprovado via Consola Local")
        # #region agent log
        _dbg("C", "mock_server.py:approve_proposal", "draft result", {"result": result})
        # #endregion
        return result

    def apply_create_places(self, paths, actor: str = "local\\console") -> str:
        if not isinstance(paths, list) or not paths:
            # #region agent log
            _dbg("C", "mock_server.py:apply_create_places", "apply empty", {"reason": "no-paths"})
            # #endregion
            return "empty"
        allowed = {
            place["path"]: place
            for place in self.get_bait_spots()["places"]
            if wants_create(place)
        }
        chosen = []
        seen = set()
        for path in paths:
            if not isinstance(path, str):
                continue
            path = path.strip()
            place = allowed.get(path)
            if place is None or path in seen:
                continue
            seen.add(path)
            chosen.append(
                {
                    "path": path,
                    "style": place.get("style") or "env",
                    "suggested_name": path.rsplit("/", 1)[-1],
                    "reason": "criar arquivo aqui",
                    "create": True,
                    "kind": "local",
                }
            )
        if not chosen:
            # #region agent log
            _dbg("C", "mock_server.py:apply_create_places", "apply empty", {"reason": "no-match", "paths": len(paths), "allowed": len(allowed)})
            # #endregion
            return "empty"
        proposal_id = str(uuid.uuid4())
        payload = json.dumps(chosen, ensure_ascii=False)
        now = _utc_now()
        if self.mock:
            self._mock_store["proposals"].append(
                {
                    "id": proposal_id,
                    "system_id": "sys-01",
                    "source": "map",
                    "trigger_reason": "static",
                    "payload_json": payload,
                    "state": "approved",
                    "created_at": now,
                }
            )
            self._record_plants(chosen, "sys-01", None, now)
            self.log_audit(actor, "approve", proposal_id, "Lugares para criar arquivo")
            return "ok"

        def _op(conn: sqlite3.Connection) -> str:
            system = None
            with self._repo_lock:
                preferred = self._repo_system_id
            if preferred:
                system = conn.execute("SELECT id FROM systems WHERE id = ?", (preferred,)).fetchone()
            if system is None:
                system = conn.execute("SELECT id FROM systems LIMIT 1").fetchone()
            if system is None:
                return "empty"
            try:
                conn.execute(
                    """INSERT INTO proposals (
                        id, system_id, digest_id, zone_id, source, trigger_reason, model_name,
                        prompt_version, payload_json, raw_response, state, decided_by, decided_at, created_at
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        proposal_id,
                        system["id"],
                        None,
                        None,
                        "map",
                        "static",
                        None,
                        PROMPT_VERSION,
                        payload,
                        None,
                        "approved",
                        actor,
                        now,
                        now,
                    ),
                )
            except sqlite3.IntegrityError:
                return "empty"
            self._record_plants(chosen, system["id"], conn, now)
            return "ok"

        if self._db is not None:
            result = self._db.write(_op, description="apply_create_places")
        else:
            with self._connect() as conn:
                result = _op(conn)
        if result == "ok":
            self.log_audit(actor, "approve", proposal_id, "Lugares para criar arquivo")
        # #region agent log
        _dbg(
            "C",
            "mock_server.py:apply_create_places",
            "apply result",
            {
                "result": result,
                "chosen": len(chosen),
                "has_system": bool(getattr(self, "_repo_system_id", None)),
                "db": self._db is not None,
            },
        )
        # #endregion
        return result

    def reject_proposal(self, proposal_id: str, actor: str = "local\\console") -> bool:
        if not self.mock and self._service is not None:
            return self._service.reject_proposal(proposal_id, actor=actor)
        for p in self._mock_store["proposals"]:
            if p["id"] == proposal_id and p["state"] == "draft":
                p["state"] = "rejected"
                self.log_audit(actor, "reject", proposal_id, "Rejeitado via Consola Local")
                return True
        return False

    def ack_alarm(self, alarm_id: str, actor: str = "local\\console") -> bool:
        if not self.mock and self._service is not None:
            return self._service.ack_alarm(alarm_id, actor=actor)
        for a in self._mock_store["alarms"]:
            if a["id"] == alarm_id:
                a["state"] = "acknowledged"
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


def create_handler(provider: ConsoleDataProvider, session_token: str, port: int | None = None):
    if not provider.mock and provider._service is not None:
        def _apply_places(body):
            res = provider.apply_create_places(body.get("paths") if isinstance(body, dict) else None)
            return (200 if res == "ok" else 400, {"ok": res == "ok"})

        return create_console_handler(
            provider._service,
            session_token=session_token,
            port=port,
            static_dir=STATIC_DIR,
            extra_get_routes={
                "/api/v1/repo-map": lambda _qs=None: (200, provider.get_repo_map()),
                "/api/v1/bait-spots": lambda _qs=None: (200, provider.get_bait_spots()),
            },
            extra_post_routes={
                "/api/v1/repo-map": lambda body: (
                    200,
                    provider.start_repo_map(body.get("path", "") if isinstance(body, dict) and isinstance(body.get("path"), str) else ""),
                ),
                "/api/v1/bait-spots/apply": _apply_places,
            },
            approve_proposal_fn=provider.approve_proposal,
        )

    class ConsoleRequestHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def _allowed_origins(self) -> set[str]:
            real_port = port if (port is not None and port > 0) else (
                self.server.server_address[1] if getattr(self, "server", None) else DEFAULT_PORT
            )
            return {f"http://127.0.0.1:{real_port}", f"http://localhost:{real_port}", f"http://[::1]:{real_port}"}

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
            allowed = self._allowed_origins()
            origin = self.headers.get("Origin", "")
            if origin:
                return origin in allowed
            referer = self.headers.get("Referer", "")
            return any(referer.startswith(o) for o in allowed)

        def _read_json(self) -> dict:
            try:
                length = int(self.headers.get("Content-Length", "0") or "0")
            except ValueError:
                length = 0
            raw = self.rfile.read(length) if length else b""
            try:
                body = json.loads(raw.decode() or "{}")
            except (json.JSONDecodeError, UnicodeDecodeError):
                return {}
            return body if isinstance(body, dict) else {}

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
                result = provider.approve_proposal(prop_id, self._read_json().get("indexes"))
                status = {"ok": 200, "empty": 400, "missing": 404}[result]
                self._send_json(status, {"ok": result == "ok"})
            elif path == "/api/v1/bait-spots/apply":
                result = provider.apply_create_places(self._read_json().get("paths"))
                self._send_json(200 if result == "ok" else 400, {"ok": result == "ok"})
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
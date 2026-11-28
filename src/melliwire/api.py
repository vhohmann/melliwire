"""Backend da Consola Visual Local e API analítica segura (§12.1, §14.2-14.4, §16)."""

from __future__ import annotations

import hmac
import http.cookies
import http.server
import inspect
import json
import re
import socketserver
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, unquote, urlparse

from melliwire.db import Database, parse_ttl_seconds, utc_now_iso
from melliwire.reports.html_export import generate_html_report

DEFAULT_STATIC_DIR = Path(__file__).resolve().parent / "web" / "static"
DEFAULT_TOKEN_BUDGET_HOURLY = 5000
MAX_POST_BODY_BYTES = 256 * 1024  # 256 KB
MAX_HEATMAP_ORPHANS = 20

_HEATMAP_IGNORED_ORIGINS = frozenset({"blind", "selftest"})
_HEATMAP_IGNORED_ORPHAN_OBJECTS = frozenset({"object_sacl", "security", "audit_policy"})

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})

ANALYTICS_WINDOWS: dict[str, int | None] = {
    "15m": 15 * 60,
    "1h": 60 * 60,
    "24h": 24 * 60 * 60,
    "all": None,
}

HEATMAP_STATUSES = frozenset({
    "safe",
    "recon_burst",
    "reactive_planted",
    "isca_tocada",
    "uncovered",
})

SENSITIVE_FIELD_NAMES = frozenset({
    "secret_hmac",
    "key_secret",
    "host_key",
    "private_key",
    "raw_private_key",
    "tls_private_key",
    "signing_key",
    "webhook_secret",
    "api_key",
    "model_api_key",
    "session_token",
    "raw_secret",
    "secret",
})

_SENSITIVE_KEY_SUBSTRINGS = (
    "secret_hmac",
    "key_secret",
    "host_key",
    "private_key",
)

_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)

_MIME_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".woff2": "font/woff2",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".json": "application/json; charset=utf-8",
}

_CONSOLE_CSP = (
    "default-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "script-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'"
)

_REPORT_CSP = (
    "default-src 'none'; "
    "style-src 'unsafe-inline'; "
    "script-src 'none'; "
    "img-src 'self' data:; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'"
)

_POST_ONLY_PREFIXES = (
    "/api/v1/drafts/approve/",
    "/api/v1/drafts/reject/",
    "/api/v1/alarms/ack/",
)


def _is_sensitive_key(key: Any) -> bool:
    if not isinstance(key, str):
        return False
    lowered = key.strip().lower()
    if lowered in SENSITIVE_FIELD_NAMES:
        return True
    return any(part in lowered for part in _SENSITIVE_KEY_SUBSTRINGS)


def strip_sensitive_fields(obj: Any) -> Any:
    """Remove recursivamente segredos, HMACs e chaves privadas de qualquer payload (§19.1)."""
    if isinstance(obj, dict):
        cleaned: dict[Any, Any] = {}
        for k, v in obj.items():
            if _is_sensitive_key(k):
                continue
            cleaned[k] = strip_sensitive_fields(v)
        return cleaned
    if isinstance(obj, list):
        return [strip_sensitive_fields(item) for item in obj]
    if isinstance(obj, tuple):
        return tuple(strip_sensitive_fields(item) for item in obj)
    if isinstance(obj, str):
        if "PRIVATE KEY-----" in obj:
            return _PEM_PRIVATE_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", obj)
        return obj
    return obj


def validate_bind_address(
    host: str,
    *,
    tls_enabled: bool = False,
    external_auth: bool = False,
) -> None:
    """Impõe política de bind estrito em loopback, salvo TLS + auth explícita (§14.4, §16)."""
    normalized = (host or "").strip().lower()
    if normalized.startswith("[") and normalized.endswith("]"):
        normalized = normalized[1:-1]
    if normalized in LOOPBACK_HOSTS:
        return
    if tls_enabled and external_auth:
        return
    raise ValueError(
        f"Recusado por politica: bind externo ({host!r}) exige TLS e autenticacao explicita."
    )


def _parse_iso_utc(raw: str | None) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _norm_slash(path: str | None) -> str:
    if not path:
        return ""
    cleaned = str(path).strip().replace("\\", "/")
    while "//" in cleaned and not cleaned.startswith("//"):
        cleaned = cleaned.replace("//", "/")
    if len(cleaned) > 1:
        cleaned = cleaned.rstrip("/")
    return cleaned


def _to_relative_path(raw_path: str, system_root: str | None) -> str:
    norm = _norm_slash(raw_path)
    if not norm:
        return ""
    if system_root:
        root_norm = _norm_slash(system_root)
        if root_norm:
            cmp_norm = norm.lower() if re.match(r"^[a-z]:/", norm.lower()) else norm
            cmp_root = root_norm.lower() if re.match(r"^[a-z]:/", root_norm.lower()) else root_norm
            if cmp_norm == cmp_root:
                return "."
            prefix = cmp_root.rstrip("/") + "/"
            if cmp_norm.startswith(prefix):
                rel = norm[len(prefix):]
                return rel or "."
    if norm.startswith("./"):
        norm = norm[2:]
    return norm or "."


def _parent_dir(path: str | None) -> str:
    norm = _norm_slash(path)
    if not norm or norm == ".":
        return "."
    if "/" not in norm:
        return "."
    parent = norm.rsplit("/", 1)[0]
    return parent or "/"


def _basename(path: str | None) -> str:
    norm = _norm_slash(path)
    if not norm:
        return "-"
    if "/" not in norm:
        return norm
    return norm.rsplit("/", 1)[-1] or norm


def _parse_host_audit(raw_audit: str | None, host_state: str, has_heartbeat: bool) -> tuple[str, bool, bool]:
    """Interpreta hosts.audit_state JSON devolvendo (resumo, sacl_ok, gpo_drift)."""
    audit_text = raw_audit if (raw_audit and str(raw_audit).strip()) else "desconhecido"
    if not raw_audit:
        return audit_text, bool(host_state == "enrolled" and has_heartbeat), False

    try:
        parsed = json.loads(raw_audit)
    except (json.JSONDecodeError, TypeError):
        lowered = str(raw_audit).lower()
        gpo_drift = "drift" in lowered or "gpo" in lowered
        sacl_ok = "ok" in lowered and "missing" not in lowered and "fail" not in lowered
        return audit_text, sacl_ok, gpo_drift

    if not isinstance(parsed, dict):
        return audit_text, bool(host_state == "enrolled" and has_heartbeat), False

    policy_val = str(parsed.get("policy", parsed.get("audit_policy", ""))).lower()
    gpo_drift = bool(
        parsed.get("gpo_drift") is True
        or parsed.get("drift") is True
        or "drift" in policy_val
        or policy_val in ("disabled", "off", "overridden")
    )

    if "sacl_ok" in parsed:
        sacl_ok = bool(parsed["sacl_ok"])
    elif "sacl_verified" in parsed:
        sacl_ok = bool(parsed["sacl_verified"])
    elif "sacl" in parsed:
        sacl_val = parsed["sacl"]
        if isinstance(sacl_val, bool):
            sacl_ok = sacl_val
        else:
            sacl_ok = str(sacl_val).lower() in ("ok", "true", "verified", "present", "active")
    elif "tokens_with_sacl" in parsed and "tokens_total" in parsed:
        try:
            sacl_ok = int(parsed["tokens_with_sacl"]) >= int(parsed["tokens_total"])
        except (TypeError, ValueError):
            sacl_ok = False
    else:
        sacl_ok = bool(host_state == "enrolled" and has_heartbeat and not gpo_drift)

    return audit_text, sacl_ok, gpo_drift


def _normalize_turns(raw_history: str | None) -> list[dict[str, Any]]:
    if not raw_history:
        return []
    try:
        parsed = json.loads(raw_history)
    except (json.JSONDecodeError, TypeError):
        return []
    if not isinstance(parsed, list):
        return []

    turns: list[dict[str, Any]] = []
    for item in parsed:
        if isinstance(item, dict):
            try:
                tok_used = int(item.get("tokens_used", 0) or 0)
            except (TypeError, ValueError):
                tok_used = 0
            turn = dict(item)
            turn["request"] = str(item.get("request", ""))
            turn["response"] = str(item.get("response", ""))
            turn["tokens_used"] = tok_used
            turns.append(turn)
        else:
            turns.append({"request": str(item), "response": "", "tokens_used": 0})
    return turns


class ConsoleDataService:
    """Camada de leitura analítica (WAL) e escrita serializada (WriteQueue) da Consola."""

    def __init__(
        self,
        db: Database,
        *,
        default_token_budget_hourly: int = DEFAULT_TOKEN_BUDGET_HOURLY,
        now_fn: Callable[[], datetime] | None = None,
    ):
        if not isinstance(db, Database):
            raise TypeError("ConsoleDataService exige uma instância de melliwire.db.Database.")
        self.db = db
        self.default_token_budget_hourly = int(default_token_budget_hourly)
        self._now_fn = now_fn or (lambda: datetime.now(timezone.utc))

    def _now(self) -> datetime:
        dt = self._now_fn()
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)

    # ------------------------------------------------------------------
    # Leitura: Panorama (§12.1, §14.2)
    # ------------------------------------------------------------------
    def get_panorama(self) -> dict[str, Any]:
        digest_row = self.db.query_one("SELECT COUNT(*) AS cnt FROM digests")
        digests_count = int(digest_row["cnt"]) if digest_row else 0

        tokens = self.db.query_all(
            "SELECT id, origin, kind, state FROM tokens"
        )
        alarms = self.db.query_all(
            "SELECT id, token_id, origin, kind, severity, state FROM alarms"
        )
        sessions = self.db.query_all(
            "SELECT id, tier, turn_count, tokens_used FROM callback_sessions"
        )
        zones = self.db.query_all(
            "SELECT id, token_budget_hourly FROM approved_zones WHERE state = 'active'"
        )
        hosts = self.db.query_all(
            "SELECT id, state FROM hosts WHERE state != 'removed'"
        )

        active_tokens = [t for t in tokens if t["state"] in ("planted", "tampered")]
        activated_token_ids = {t["id"] for t in tokens if t["state"] in ("tampered", "missing")}
        orphan_activation_alarms = 0
        for a in alarms:
            if a.get("origin") in ("file", "callback"):
                if a.get("token_id"):
                    activated_token_ids.add(a["token_id"])
                else:
                    orphan_activation_alarms += 1
        iscas_ativadas = len(activated_token_ids) + orphan_activation_alarms

        recon_count = sum(
            1 for a in alarms if a.get("kind") == "recon_burst" or a.get("origin") == "recon"
        )
        tier1_sessions = sum(1 for s in sessions if str(s.get("tier", "")).startswith("tier1"))
        tier2_turns = sum(
            int(s.get("turn_count") or 0) for s in sessions if s.get("tier") == "tier2_llm"
        )
        cache_pct = round((tier1_sessions / len(sessions)) * 100) if sessions else 0
        tokens_used = sum(int(s.get("tokens_used") or 0) for s in sessions)
        budget = sum(int(z.get("token_budget_hourly") or 0) for z in zones) or self.default_token_budget_hourly

        hosts_online = sum(1 for h in hosts if h["state"] == "enrolled")
        hosts_blind = sum(1 for h in hosts if h["state"] == "blind")

        if not hosts:
            detection_status = "idle"
        elif hosts_blind > 0:
            detection_status = "degraded"
        elif hosts_online > 0:
            detection_status = "online"
        else:
            detection_status = "degraded"

        payload = {
            "pipeline_status": {
                "mapping": "active" if digests_count > 0 else "idle",
                "planting": "active" if active_tokens else "idle",
                "detection": detection_status,
                "engagement": "active" if sessions else "standby",
            },
            "kpis": {
                "total_iscas": len(active_tokens),
                "iscas_ativadas": iscas_ativadas,
                "recon_bloqueados": recon_count,
                "sessoes_tier1_cache": tier1_sessions,
                "sessoes_tier2_llm": tier2_turns,
                "economia_cache": f"{cache_pct}%",
                "consumo_tokens_llm": tokens_used,
                "teto_tokens_llm": budget,
                "hosts_online": hosts_online,
                "hosts_blind": hosts_blind,
                "active_zones": len(zones),
                "digests_count": digests_count,
                "static_tokens": sum(1 for t in active_tokens if t.get("origin") == "static"),
                "reactive_tokens": sum(
                    1 for t in active_tokens if t.get("origin") in ("recon_triggered", "lateral_triggered")
                ),
            },
        }
        return strip_sensitive_fields(payload)

    # ------------------------------------------------------------------
    # Leitura: Analytics, Timeline, Donut, Host Health e Topologia (§14.3)
    # ------------------------------------------------------------------
    def _build_timeline(self, alarms: list[dict[str, Any]], window: str) -> list[dict[str, Any]]:
        window_seconds = ANALYTICS_WINDOWS[window]
        now = self._now()
        cutoff = (now - timedelta(seconds=window_seconds)) if window_seconds is not None else None

        filtered: list[tuple[datetime | None, dict[str, Any]]] = []
        for a in alarms:
            dt = _parse_iso_utc(a.get("occurred_at"))
            if cutoff is not None:
                if dt is None or dt < cutoff:
                    continue
            filtered.append((dt, a))

        if not filtered:
            return []

        valid_dts = [dt for dt, _ in filtered if dt is not None]
        span_seconds = (max(valid_dts) - min(valid_dts)).total_seconds() if len(valid_dts) >= 2 else 0.0

        buckets: dict[tuple[str, str], dict[str, Any]] = {}
        for dt, a in filtered:
            if dt is None:
                sort_key = str(a.get("occurred_at") or "0000-00-00T00:00")
                label = sort_key[11:16] if len(sort_key) >= 16 else "00:00"
            elif window == "15m":
                sort_key = dt.strftime("%Y-%m-%dT%H:%M")
                label = dt.strftime("%H:%M")
            elif window == "1h":
                minute_bucket = (dt.minute // 5) * 5
                sort_key = dt.strftime("%Y-%m-%dT%H:") + f"{minute_bucket:02d}"
                label = dt.strftime("%H:") + f"{minute_bucket:02d}"
            elif window == "24h":
                sort_key = dt.strftime("%Y-%m-%dT%H:00")
                label = dt.strftime("%H:00")
            else:
                if span_seconds > 48 * 3600:
                    sort_key = dt.strftime("%Y-%m-%d")
                    label = sort_key
                elif span_seconds > 24 * 3600:
                    sort_key = dt.strftime("%Y-%m-%dT%H:00")
                    label = dt.strftime("%m-%d %H:00")
                else:
                    sort_key = dt.strftime("%Y-%m-%dT%H:%M")
                    label = dt.strftime("%H:%M")

            bucket = buckets.setdefault(
                (sort_key, label),
                {"time": label, "recon": 0, "file": 0, "tamper": 0, "callback": 0},
            )
            kind = a.get("kind") or ""
            origin = a.get("origin") or ""
            if kind == "recon_burst" or origin == "recon":
                bucket["recon"] += 1
            elif kind in ("tamper", "write", "delete"):
                bucket["tamper"] += 1
            elif origin == "callback" or kind == "hit":
                bucket["callback"] += 1
            else:
                bucket["file"] += 1

        return [buckets[key] for key in sorted(buckets.keys(), key=lambda item: item[0])]

    def _build_topology(
        self,
        hosts: list[dict[str, Any]],
        zones: list[dict[str, Any]],
        tokens: list[dict[str, Any]],
        alarms: list[dict[str, Any]],
        sessions: list[dict[str, Any]],
    ) -> dict[str, Any]:
        hosts_by_id = {h["id"]: h for h in hosts}
        zones_by_id = {z["id"]: z for z in zones}
        tokens_by_id = {t["id"]: t for t in tokens}

        nodes: dict[str, dict[str, Any]] = {}
        links: dict[tuple[str, str], dict[str, Any]] = {}

        stage_colors = {
            "source": "var(--accent-orange)",
            "host": "var(--bg-hover)",
            "zone": "var(--accent-blue)",
            "token": "var(--accent-pink)",
            "callback": "var(--accent-purple)",
        }
        stage_cols = {
            "source": 0,
            "host": 1,
            "zone": 2,
            "token": 3,
            "callback": 4,
        }

        def add_node(node_id: str, label: str, stage: str, **meta: Any) -> str:
            if node_id not in nodes:
                nodes[node_id] = {
                    "id": node_id,
                    "label": label,
                    "type": stage,
                    "column": stage_cols[stage],
                    "color": stage_colors[stage],
                    **meta,
                }
            return node_id

        def add_link(src: str, dst: str, kind: str) -> None:
            if not src or not dst or src == dst:
                return
            key = (src, dst)
            if key not in links:
                links[key] = {"from": src, "to": dst, "kind": kind, "count": 1}
            else:
                links[key]["count"] += 1

        def ensure_host_node(host_id: str | None) -> str | None:
            if not host_id:
                return None
            h = hosts_by_id.get(host_id)
            label = h["hostname"] if h else host_id
            status = ("online" if h["state"] == "enrolled" else "blind") if h else "unknown"
            return add_node(f"host:{host_id}", label, "host", host_id=host_id, status=status)

        def ensure_zone_node(zone_id: str | None, fallback_path: str | None) -> str | None:
            if zone_id and zone_id in zones_by_id:
                z = zones_by_id[zone_id]
                return add_node(
                    f"zone:{zone_id}",
                    z["path_prefix"],
                    "zone",
                    zone_id=zone_id,
                    path=z["path_prefix"],
                )
            norm = _norm_slash(fallback_path)
            if not norm:
                return None
            return add_node(f"dir:{norm}", norm, "zone", path=norm)

        def ensure_token_node(token_id: str | None, fallback_path: str | None = None) -> str | None:
            if not token_id:
                return None
            t = tokens_by_id.get(token_id)
            if t:
                label = _basename(t["path"])
                return add_node(
                    f"token:{token_id}",
                    label,
                    "token",
                    token_id=token_id,
                    path=t["path"],
                    token_kind=t["kind"],
                    origin=t["origin"],
                    state=t["state"],
                )
            label = _basename(fallback_path) if fallback_path else token_id
            return add_node(f"token:{token_id}", label, "token", token_id=token_id)

        def source_for_alarm(a: dict[str, Any]) -> str:
            user = (a.get("user_name") or "").strip()
            proc = (a.get("process_name") or "").strip()
            ip = (a.get("remote_addr") or "").strip()
            if ip and user and user != "external":
                label = f"{user} ({ip})"
                key = f"{user}@{ip}"
            elif user and proc:
                label = f"{user} / {proc}"
                key = f"{user}:{proc}"
            elif ip:
                label = ip
                key = ip
            elif user:
                label = user
                key = user
            elif proc:
                label = proc
                key = proc
            else:
                label = "unknown"
                key = "unknown"
            return add_node(
                f"src:{key}",
                label,
                "source",
                user_name=user or None,
                process_name=proc or None,
                remote_addr=ip or None,
            )

        def ensure_callback_node(tier: str, session_id: str | None = None) -> str:
            norm_tier = tier or "tier1_static"
            label = "Tier 2 (LLM)" if norm_tier == "tier2_llm" else "Tier 1 (Cache/Static)"
            node_id = f"callback:{norm_tier}"
            if node_id not in nodes:
                add_node(node_id, label, "callback", tier=norm_tier, session_ids=[])
            if session_id and session_id not in nodes[node_id]["session_ids"]:
                nodes[node_id]["session_ids"].append(session_id)
            return node_id

        sessions_by_id = {s["id"]: s for s in sessions}

        # 1. Percorre alarmes para construir cadeias Source -> Host -> Dir/Zone -> Token -> Callback
        for a in alarms:
            src_node = source_for_alarm(a)
            token_id = a.get("token_id")
            tok = tokens_by_id.get(token_id) if token_id else None
            host_id = a.get("host_id") or (tok.get("host_id") if tok else None)
            host_node = ensure_host_node(host_id)

            origin = a.get("origin") or ""
            kind = a.get("kind") or ""
            obj_name = a.get("object_name")

            if origin == "recon" or kind == "recon_burst":
                # Procura zona correspondente ao diretório sondado
                matched_zone_id = None
                norm_obj = _norm_slash(obj_name)
                for z in zones:
                    zp = _norm_slash(z["path_prefix"])
                    if zp and (norm_obj == zp or norm_obj.endswith("/" + zp)):
                        matched_zone_id = z["id"]
                        break
                zone_node = ensure_zone_node(matched_zone_id, obj_name)
                if host_node:
                    add_link(src_node, host_node, "recon")
                    if zone_node:
                        add_link(host_node, zone_node, "probe")
                elif zone_node:
                    add_link(src_node, zone_node, "probe")
                # Liga zona sondada às iscas reativas plantadas nela
                if matched_zone_id and zone_node:
                    for t in tokens:
                        if t.get("zone_id") == matched_zone_id and t.get("origin") in (
                            "recon_triggered",
                            "lateral_triggered",
                        ):
                            t_node = ensure_token_node(t["id"])
                            if t_node:
                                add_link(zone_node, t_node, "reactive_plant")
                continue

            zone_id = tok.get("zone_id") if tok else None
            fallback_dir = _parent_dir(tok["path"]) if tok else _parent_dir(obj_name)
            zone_node = ensure_zone_node(zone_id, fallback_dir)
            token_node = ensure_token_node(token_id, obj_name)

            if origin == "callback":
                sess = sessions_by_id.get(a.get("session_id") or "")
                cb_node = ensure_callback_node(
                    sess["tier"] if sess else "tier1_static",
                    a.get("session_id"),
                )
                if host_node and zone_node:
                    add_link(host_node, zone_node, "zone")
                if zone_node and token_node:
                    add_link(zone_node, token_node, "token")
                if token_node:
                    add_link(token_node, cb_node, "callback")
                if host_node:
                    add_link(src_node, host_node, "callback_origin")
                elif token_node:
                    add_link(src_node, token_node, "callback_origin")
                else:
                    add_link(src_node, cb_node, "callback_origin")
            else:
                chain = [n for n in (src_node, host_node, zone_node, token_node) if n]
                for i in range(len(chain) - 1):
                    add_link(chain[i], chain[i + 1], kind or origin or "access")

        # 2. Garante que todas as callback_sessions apareçam conectadas ao token / tier
        for s in sessions:
            tok = tokens_by_id.get(s["token_id"])
            host_node = ensure_host_node(tok.get("host_id") if tok else None)
            zone_node = ensure_zone_node(
                tok.get("zone_id") if tok else None,
                _parent_dir(tok["path"]) if tok else None,
            )
            token_node = ensure_token_node(s["token_id"])
            cb_node = ensure_callback_node(s["tier"], s["id"])
            if host_node and zone_node:
                add_link(host_node, zone_node, "zone")
            if zone_node and token_node:
                add_link(zone_node, token_node, "token")
            if token_node:
                add_link(token_node, cb_node, "callback")
            else:
                src_node = add_node(
                    f"src:{s['remote_addr']}",
                    s["remote_addr"],
                    "source",
                    remote_addr=s["remote_addr"],
                )
                add_link(src_node, cb_node, "callback")

        # 2b. Limita nós de zona/diretório aos mais relevantes (máx. 8), priorizando zonas com tokens ou incidentes
        max_zone_nodes = 8
        zone_nodes = [n for n in nodes.values() if n["type"] == "zone"]
        if len(zone_nodes) > max_zone_nodes:
            token_zone_ids = {t.get("zone_id") for t in tokens if t.get("zone_id")}
            link_counts: dict[str, int] = {}
            has_token_link: set[str] = set()
            for (src, dst), link in links.items():
                cnt = int(link.get("count", 1))
                link_counts[src] = link_counts.get(src, 0) + cnt
                link_counts[dst] = link_counts.get(dst, 0) + cnt
                if src in nodes and dst in nodes:
                    if nodes[dst]["type"] == "token":
                        has_token_link.add(src)
                    if nodes[src]["type"] == "token":
                        has_token_link.add(dst)

            def _zone_rank(zn: dict[str, Any]) -> tuple[int, int, int, int, str]:
                nid = zn["id"]
                zid = zn.get("zone_id")
                has_tok = 1 if (nid in has_token_link or (zid and zid in token_zone_ids)) else 0
                incidents = link_counts.get(nid, 0)
                is_approved = 1 if nid.startswith("zone:") else 0
                return (has_tok, 1 if incidents > 0 else 0, incidents, is_approved, nid)

            ranked_zones = sorted(zone_nodes, key=_zone_rank, reverse=True)
            pruned_zone_ids = {zn["id"] for zn in ranked_zones[max_zone_nodes:]}
            for pid in pruned_zone_ids:
                nodes.pop(pid, None)
            links = {
                k: v for k, v in links.items()
                if v["from"] in nodes and v["to"] in nodes
            }
            connected_sources = {v["from"] for v in links.values()}
            for nid in [k for k, v in nodes.items() if v["type"] == "source" and k not in connected_sources]:
                nodes.pop(nid, None)

        # 3. Calcula layout determinístico (5 colunas x altura dinâmica) para renderização SVG direta
        col_x = {0: 70, 1: 220, 2: 400, 3: 580, 4: 740}
        by_col: dict[int, list[dict[str, Any]]] = {c: [] for c in range(5)}
        for node in nodes.values():
            by_col[node["column"]].append(node)
        max_col_nodes = max((len(col_nodes) for col_nodes in by_col.values()), default=1)
        svg_height = max(240, max_col_nodes * 72 + 40)
        for col, col_nodes in by_col.items():
            col_nodes.sort(key=lambda item: item["id"])
            count = len(col_nodes)
            for idx, node in enumerate(col_nodes):
                node["x"] = col_x[col]
                node["y"] = round(((idx + 1) / (count + 1)) * svg_height)

        ordered_nodes = sorted(nodes.values(), key=lambda item: (item["column"], item["id"]))
        ordered_links = sorted(links.values(), key=lambda item: (item["from"], item["to"]))
        return {"nodes": ordered_nodes, "links": ordered_links}

    def get_analytics(self, window: str = "24h") -> dict[str, Any]:
        norm_window = (window or "24h").strip().lower()
        if norm_window not in ANALYTICS_WINDOWS:
            raise ValueError(
                f"Janela analitica invalida: {window!r}. Use um de: {', '.join(ANALYTICS_WINDOWS)}."
            )

        tokens = self.db.query_all(
            "SELECT id, system_id, host_id, zone_id, origin, kind, path, state FROM tokens"
        )
        hosts = self.db.query_all(
            """SELECT id, hostname, os, agent_version, last_seen_at, audit_state, state
               FROM hosts
               WHERE state != 'removed'
               ORDER BY hostname ASC"""
        )
        hb_rows = self.db.query_all(
            "SELECT host_id, MAX(sent_at) AS last_sent_at FROM agent_heartbeats GROUP BY host_id"
        )
        hb_by_host = {r["host_id"]: r["last_sent_at"] for r in hb_rows}

        zones = self.db.query_all(
            "SELECT id, system_id, host_id, path_prefix, state FROM approved_zones"
        )
        alarms = self.db.query_all(
            """SELECT id, token_id, host_id, session_id, origin, severity, kind,
                      user_name, process_name, process_id, object_name, remote_addr,
                      occurred_at, state
               FROM alarms
               ORDER BY occurred_at ASC"""
        )
        sessions = self.db.query_all(
            """SELECT id, token_id, remote_addr, tier, turn_count, tokens_used,
                      created_at, last_seen_at
               FROM callback_sessions"""
        )

        timeline = self._build_timeline(alarms, norm_window)

        by_kind: dict[str, int] = {"local": 0, "decoy": 0, "runtime_copy": 0}
        by_origin: dict[str, int] = {
            "static": 0,
            "recon_triggered": 0,
            "lateral_triggered": 0,
        }
        for t in tokens:
            k = t.get("kind") or "unknown"
            by_kind[k] = by_kind.get(k, 0) + 1
            o = t.get("origin") or "unknown"
            by_origin[o] = by_origin.get(o, 0) + 1

        coverage_donut = {
            "planted": sum(1 for t in tokens if t["state"] == "planted"),
            "tampered": sum(1 for t in tokens if t["state"] in ("tampered", "missing")),
            "expired": sum(1 for t in tokens if t["state"] in ("expired", "removed")),
            "by_kind": by_kind,
            "by_origin": by_origin,
        }

        host_health = []
        for h in hosts:
            last_hb = h.get("last_seen_at") or hb_by_host.get(h["id"])
            audit_summary, sacl_ok, gpo_drift = _parse_host_audit(
                h.get("audit_state"),
                h["state"],
                has_heartbeat=bool(last_hb),
            )
            host_health.append({
                "host_id": h["id"],
                "hostname": h["hostname"],
                "os": h["os"],
                "status": "online" if h["state"] == "enrolled" else "blind",
                "last_heartbeat": last_hb or "nunca",
                "audit": audit_summary,
                "sacl_ok": sacl_ok,
                "gpo_drift": gpo_drift,
            })

        severity_distribution = {"low": 0, "medium": 0, "high": 0}
        for a in alarms:
            sev = str(a.get("severity") or "").lower()
            if sev in severity_distribution:
                severity_distribution[sev] += 1

        tier1_sessions = sum(1 for s in sessions if str(s.get("tier", "")).startswith("tier1"))
        tier2_sessions = sum(1 for s in sessions if s.get("tier") == "tier2_llm")
        tier2_turns = sum(
            int(s.get("turn_count") or 0) for s in sessions if s.get("tier") == "tier2_llm"
        )
        total_sessions = len(sessions)
        cache_hit_rate = round((tier1_sessions / total_sessions) * 100.0, 2) if total_sessions else 0.0

        tier_efficiency = {
            "tier1_sessions": tier1_sessions,
            "tier2_sessions": tier2_sessions,
            "tier2_turns": tier2_turns,
            "cache_hit_rate": cache_hit_rate,
        }

        topology = self._build_topology(hosts, zones, tokens, alarms, sessions)

        payload = {
            "window": norm_window,
            "timeline_events": timeline,
            "coverage_donut": coverage_donut,
            "host_health": host_health,
            "topology": topology,
            "severity_distribution": severity_distribution,
            "tier_efficiency": tier_efficiency,
        }
        return strip_sensitive_fields(payload)

    # ------------------------------------------------------------------
    # Leitura: Heatmap cruzando MapDigest + Zonas + Tokens + Alarmes (§14.2)
    # ------------------------------------------------------------------
    def get_heatmap(self) -> dict[str, Any]:
        systems = self.db.query_all("SELECT id, root, name, state FROM systems")
        roots_by_sys = {s["id"]: s["root"] for s in systems}

        # Último MapDigest por sistema
        digests = self.db.query_all(
            """SELECT id, system_id, payload_json, created_at
               FROM digests
               ORDER BY created_at DESC"""
        )
        latest_digest_by_sys: dict[str, dict[str, Any]] = {}
        for d in digests:
            sid = d["system_id"]
            if sid not in latest_digest_by_sys:
                try:
                    parsed = json.loads(d.get("payload_json") or "{}")
                except (json.JSONDecodeError, TypeError):
                    parsed = {}
                if isinstance(parsed, dict):
                    latest_digest_by_sys[sid] = parsed

        zones = self.db.query_all(
            "SELECT id, system_id, host_id, path_prefix, state FROM approved_zones"
        )
        tokens = self.db.query_all(
            """SELECT id, system_id, host_id, zone_id, origin, kind, path, state
               FROM tokens
               WHERE LOWER(state) NOT IN ('removed', 'expired')"""
        )
        alarms = self.db.query_all(
            """SELECT id, token_id, host_id, origin, kind, object_name, severity, occurred_at, state
               FROM alarms
               ORDER BY occurred_at DESC, received_at DESC"""
        )

        # Indexa alarmes por token_id e por caminho normalizado (e relativo)
        alarms_by_token: dict[str, list[dict[str, Any]]] = {}
        for a in alarms:
            a_origin = str(a.get("origin") or "").lower()
            a_kind = str(a.get("kind") or "").lower()
            if a_origin in _HEATMAP_IGNORED_ORIGINS or a_kind in _HEATMAP_IGNORED_ORIGINS:
                continue
            if a.get("token_id"):
                alarms_by_token.setdefault(a["token_id"], []).append(a)

        def matching_alarms(entry_path: str, system_id: str | None) -> list[dict[str, Any]]:
            sys_root = roots_by_sys.get(system_id) if system_id else None
            target_norm = _norm_slash(entry_path)
            target_rel = _to_relative_path(entry_path, sys_root)
            matched = []
            for a in alarms:
                a_origin = str(a.get("origin") or "").lower()
                a_kind = str(a.get("kind") or "").lower()
                if a_origin in _HEATMAP_IGNORED_ORIGINS or a_kind in _HEATMAP_IGNORED_ORIGINS:
                    continue
                obj = a.get("object_name")
                if not obj:
                    continue
                obj_norm = _norm_slash(obj)
                obj_rel = _to_relative_path(obj, sys_root)
                if obj_norm == target_norm or obj_rel == target_rel:
                    matched.append(a)
                elif target_rel not in ("", ".") and obj_rel.startswith(target_rel + "/"):
                    matched.append(a)
            return matched

        def path_is_hole(rel_path: str, holes: list[str]) -> bool:
            norm = _norm_slash(rel_path)
            for h in holes:
                hn = _norm_slash(h)
                if not hn:
                    continue
                if hn == ".":
                    return True
                if norm == hn or norm.startswith(hn + "/"):
                    return True
            return False

        # Mapa de entrada única por (system_id, canonical_display_path)
        entries: dict[tuple[str | None, str], dict[str, Any]] = {}
        entry_order: list[tuple[str | None, str]] = []

        def upsert_entry(
            system_id: str | None,
            path: str,
            *,
            status: str,
            zone: str,
            note: str,
            hit_count: int,
        ) -> None:
            if status not in HEATMAP_STATUSES:
                status = "safe"
            key = (system_id, path)
            priority = {
                "safe": 0,
                "uncovered": 1,
                "recon_burst": 2,
                "reactive_planted": 3,
                "isca_tocada": 4,
            }
            if key not in entries:
                entries[key] = {
                    "path": path,
                    "status": status,
                    "zone": zone,
                    "note": note,
                    "system_id": system_id,
                    "hit_count": hit_count,
                }
                entry_order.append(key)
            else:
                cur = entries[key]
                cur["hit_count"] = max(cur["hit_count"], hit_count)
                if priority[status] > priority[cur["status"]]:
                    cur["status"] = status
                    cur["note"] = note
                if cur["zone"].startswith("map_digest") and not zone.startswith("map_digest"):
                    cur["zone"] = zone

        # Indexa zonas por (system_id, relative path_prefix)
        zones_by_sys_path: dict[tuple[str, str], dict[str, Any]] = {}
        for z in zones:
            sys_root = roots_by_sys.get(z["system_id"])
            z_rel = _to_relative_path(z["path_prefix"], sys_root)
            zones_by_sys_path[(z["system_id"], z_rel)] = z

        # Indexa tokens por system_id e caminhos relativos
        tokens_by_sys: dict[str, list[tuple[str, dict[str, Any]]]] = {}
        for t in tokens:
            sys_root = roots_by_sys.get(t["system_id"])
            t_rel = _to_relative_path(t["path"], sys_root)
            tokens_by_sys.setdefault(t["system_id"], []).append((t_rel, t))

        # 1. Entradas vindas do MapDigest (tree, configs, routes, holes)
        for sid, digest in latest_digest_by_sys.items():
            raw_holes = digest.get("holes") or []
            holes = [str(h) for h in raw_holes if isinstance(h, str) and h.strip()]

            # 1a. Árvore de diretórios
            for node in digest.get("tree") or []:
                if isinstance(node, dict):
                    raw_p = node.get("path")
                elif isinstance(node, str):
                    raw_p = node
                else:
                    continue
                if not isinstance(raw_p, str) or not raw_p.strip():
                    continue
                rel = _norm_slash(raw_p)
                if rel == "." and len(digest.get("tree") or []) > 1 and not path_is_hole(".", holes):
                    continue
                is_hole = path_is_hole(rel, holes)
                z = zones_by_sys_path.get((sid, rel))
                m_alarms = matching_alarms(rel, sid)
                sys_toks = [
                    t for t_rel, t in tokens_by_sys.get(sid, [])
                    if t_rel == rel or (rel != "." and t_rel.startswith(rel + "/"))
                ]
                has_touched = any(
                    a.get("origin") in ("file", "callback") or a.get("kind") in ("tamper", "read", "write", "delete", "hit")
                    for a in m_alarms
                ) or any(t["state"] in ("tampered", "missing") for t in sys_toks)
                has_recon = any(
                    a.get("kind") == "recon_burst" or a.get("origin") == "recon"
                    for a in m_alarms
                )
                has_reactive = any(
                    t.get("origin") in ("recon_triggered", "lateral_triggered") and t["state"] == "planted"
                    for t in sys_toks
                )

                if has_touched:
                    status = "isca_tocada"
                    note = "Atividade em isca detectada neste diretório (MapDigest)"
                elif has_recon:
                    status = "recon_burst"
                    note = (
                        "Sondagem detectada -> plantio reativo habilitado"
                        if z
                        else "Sondagem detectada neste diretório (MapDigest)"
                    )
                elif has_reactive:
                    status = "reactive_planted"
                    note = "Isca dinâmica semeada reativamente neste diretório"
                elif is_hole:
                    status = "uncovered"
                    note = "Caminho não coberto pelo índice (MapDigest hole)"
                elif z:
                    status = "safe"
                    note = "Zona sandbox pré-aprovada (MapDigest)"
                else:
                    status = "safe"
                    note = "Diretório mapeado (MapDigest)"

                zone_label = (
                    f"approved_zone ({z['state']})"
                    if z
                    else ("uncovered" if status == "uncovered" else "map_digest")
                )
                upsert_entry(sid, rel, status=status, zone=zone_label, note=note, hit_count=len(m_alarms))

            # 1b. Configs descobertos no MapDigest
            for cfg in digest.get("configs") or []:
                if not isinstance(cfg, str) or not cfg.strip():
                    continue
                rel = _norm_slash(cfg)
                is_hole = path_is_hole(rel, holes)
                m_alarms = matching_alarms(rel, sid)
                direct_tok = next((t for t_rel, t in tokens_by_sys.get(sid, []) if t_rel == rel), None)
                if direct_tok and direct_tok["state"] in ("tampered", "missing"):
                    status = "isca_tocada"
                    note = f"Config isca {direct_tok['kind']} ({direct_tok['state']})"
                elif any(a.get("origin") in ("file", "callback") for a in m_alarms):
                    status = "isca_tocada"
                    note = "Configuração acessada/ativada (MapDigest)"
                elif direct_tok and direct_tok.get("origin") in ("recon_triggered", "lateral_triggered"):
                    status = "reactive_planted"
                    note = f"Isca reativa {direct_tok['kind']} (MapDigest config)"
                elif any(a.get("kind") == "recon_burst" or a.get("origin") == "recon" for a in m_alarms):
                    status = "recon_burst"
                    note = "Sondagem em arquivo de configuração (MapDigest)"
                elif is_hole:
                    status = "uncovered"
                    note = "Config fora da cobertura do índice (MapDigest hole)"
                else:
                    status = "safe"
                    note = "Arquivo de configuração mapeado (MapDigest)"
                zone_label = direct_tok["origin"] if direct_tok else ("uncovered" if status == "uncovered" else "map_digest (config)")
                upsert_entry(sid, rel, status=status, zone=zone_label, note=note, hit_count=len(m_alarms))

            # 1c. Rotas descobertas no MapDigest
            for route in digest.get("routes") or []:
                if not isinstance(route, str) or not route.strip():
                    continue
                r_path = route.strip()
                r_prefix = r_path.rstrip("/") + "/"
                m_alarms = [
                    a for a in alarms
                    if a.get("object_name") == r_path
                    or (
                        a.get("origin") == "callback"
                        and str(a.get("object_name") or "").startswith(r_prefix)
                    )
                ]
                status = "isca_tocada" if m_alarms else "safe"
                note = (
                    "Rota explorada em sessão de callback (MapDigest)"
                    if m_alarms
                    else "Rota de API mapeada (MapDigest)"
                )
                upsert_entry(sid, r_path, status=status, zone="map_digest (route)", note=note, hit_count=len(m_alarms))

            # 1d. Buracos explícitos de cobertura (holes) que não apareceram em tree/configs
            for hole in holes:
                rel = _norm_slash(hole)
                if not rel:
                    continue
                m_alarms = matching_alarms(rel, sid)
                status = "isca_tocada" if any(a.get("origin") in ("file", "callback") for a in m_alarms) else "uncovered"
                upsert_entry(
                    sid,
                    rel,
                    status=status,
                    zone="uncovered",
                    note="Caminho não coberto pelo índice (MapDigest hole) — plantio bloqueado",
                    hit_count=len(m_alarms),
                )

        # 2. Zonas aprovadas
        for z in zones:
            sid = z["system_id"]
            sys_root = roots_by_sys.get(sid)
            display_path = _to_relative_path(z["path_prefix"], sys_root) if (sid, _to_relative_path(z["path_prefix"], sys_root)) in entries else _norm_slash(z["path_prefix"])
            m_alarms = matching_alarms(z["path_prefix"], sid)
            zone_tokens = [t for t in tokens if t.get("zone_id") == z["id"]]
            direct_recon = any(
                a.get("kind") == "recon_burst" or a.get("origin") == "recon"
                for a in m_alarms
            )
            direct_touch = any(
                a.get("origin") in ("file", "callback") and _norm_slash(a.get("object_name")) == _norm_slash(z["path_prefix"])
                for a in m_alarms
            )
            has_reactive = any(
                t.get("origin") in ("recon_triggered", "lateral_triggered") and t["state"] == "planted"
                for t in zone_tokens
            )
            if direct_touch:
                status = "isca_tocada"
                note = "Toque direto em zona aprovada"
            elif direct_recon:
                status = "recon_burst"
                note = "Sondagem detectada -> plantio reativo habilitado"
            elif has_reactive:
                status = "reactive_planted"
                note = "Zona pré-aprovada com iscas dinâmicas plantadas"
            else:
                status = "safe"
                note = "Zona sandbox pré-aprovada"
            upsert_entry(
                sid,
                display_path,
                status=status,
                zone=f"approved_zone ({z['state']})",
                note=note,
                hit_count=len(m_alarms),
            )

        # 3. Iscas (tokens)
        for t in tokens:
            sid = t["system_id"]
            sys_root = roots_by_sys.get(sid)
            rel = _to_relative_path(t["path"], sys_root)
            display_path = rel if (sid, rel) in entries else _norm_slash(t["path"])
            t_alarms = list(alarms_by_token.get(t["id"], []))
            # Evita perder alarmes que casam por object_name sem token_id
            seen_ids = {a["id"] for a in t_alarms}
            for a in alarms:
                if a["id"] in seen_ids:
                    continue
                if a.get("object_name") and (
                    _norm_slash(a["object_name"]) == _norm_slash(t["path"])
                    or _to_relative_path(a["object_name"], sys_root) == rel
                ):
                    t_alarms.append(a)
                    seen_ids.add(a["id"])

            touched = t["state"] in ("tampered", "missing") or any(
                a.get("origin") in ("file", "callback")
                or a.get("kind") in ("read", "write", "delete", "tamper", "hit")
                for a in t_alarms
            )
            if touched:
                status = "isca_tocada"
                note = f"Isca {t['kind']} ({t['state']}) — ativada"
            elif t.get("origin") in ("recon_triggered", "lateral_triggered"):
                status = "reactive_planted"
                note = f"Isca reativa {t['kind']} ({t['origin']})"
            else:
                status = "safe"
                note = f"Isca {t['kind']} ({t['state']})"

            upsert_entry(
                sid,
                display_path,
                status=status,
                zone=t["origin"],
                note=note,
                hit_count=len(t_alarms),
            )

        # 4. Alarmes órfãos cujo object_name não apareceu em nenhum nó acima
        known_paths = {entries[k]["path"] for k in entry_order}
        known_rel_paths = set()
        for k in entry_order:
            sid, p = k
            known_rel_paths.add(_to_relative_path(p, roots_by_sys.get(sid) if sid else None))

        orphan_groups: dict[str, list[dict[str, Any]]] = {}
        for a in alarms:
            if str(a.get("state") or "").lower() == "acknowledged":
                continue
            a_origin = str(a.get("origin") or "").lower()
            a_kind = str(a.get("kind") or "").lower()
            if a_origin in _HEATMAP_IGNORED_ORIGINS or a_kind in _HEATMAP_IGNORED_ORIGINS:
                continue
            obj = _norm_slash(a.get("object_name"))
            if (
                not obj
                or obj.lower() in _HEATMAP_IGNORED_ORPHAN_OBJECTS
                or obj in known_paths
                or obj in known_rel_paths
                or a.get("token_id")
            ):
                continue
            orphan_groups.setdefault(obj, []).append(a)

        sorted_orphans = sorted(
            orphan_groups.items(),
            key=lambda kv: max((str(item.get("occurred_at") or "") for item in kv[1]), default=""),
            reverse=True,
        )[:MAX_HEATMAP_ORPHANS]

        for obj, group in sorted_orphans:
            has_non_recon = any(
                a.get("origin") not in ("recon",) and a.get("kind") != "recon_burst"
                for a in group
            )
            status = "isca_tocada" if has_non_recon else "recon_burst"
            first = group[0]
            upsert_entry(
                None,
                obj,
                status=status,
                zone=first.get("origin") or "telemetry",
                note=f"Evento {first.get('kind')} ({first.get('severity')})",
                hit_count=len(group),
            )

        tree = [entries[k] for k in entry_order]
        return strip_sensitive_fields({"tree": tree})

    # ------------------------------------------------------------------
    # Leitura: Tokens, Drafts e Zonas (§12.1, §14.2)
    # ------------------------------------------------------------------
    def get_tokens(
        self,
        system_id: str | None = None,
        state: str | None = None,
        *,
        exclude_removed: bool = False,
    ) -> dict[str, Any]:
        tok_clauses: list[str] = []
        tok_params: list[Any] = []
        if system_id:
            tok_clauses.append("system_id = ?")
            tok_params.append(system_id)
        if state:
            tok_clauses.append("state = ?")
            tok_params.append(state)
        elif exclude_removed:
            tok_clauses.append("LOWER(state) != 'removed'")
        tok_where = f" WHERE {' AND '.join(tok_clauses)}" if tok_clauses else ""

        # Projeção explícita: NUNCA seleciona secret_hmac!
        tokens = self.db.query_all(
            f"""SELECT id, system_id, host_id, zone_id, origin, kind, path, sha256,
                       style, callback_host, state, planted_at, expires_at,
                       verified_at, removed_at
                FROM tokens{tok_where}
                ORDER BY planted_at DESC""",
            tok_params,
        )

        prop_clauses = ["state = 'draft'"]
        prop_params: list[Any] = []
        if system_id:
            prop_clauses.append("system_id = ?")
            prop_params.append(system_id)
        prop_where = f" WHERE {' AND '.join(prop_clauses)}"
        raw_drafts = self.db.query_all(
            f"""SELECT id, system_id, digest_id, zone_id, source, trigger_reason,
                       model_name, prompt_version, payload_json, state, created_at
                FROM proposals{prop_where}
                ORDER BY created_at DESC""",
            prop_params,
        )

        from melliwire.engine.planner import wants_create

        drafts: list[dict[str, Any]] = []
        for d in raw_drafts:
            try:
                parsed = json.loads(d.get("payload_json") or "[]")
            except (json.JSONDecodeError, TypeError):
                parsed = []
            if isinstance(parsed, dict) and isinstance(parsed.get("placements"), list):
                items = parsed["placements"]
            elif isinstance(parsed, list):
                items = parsed
            else:
                items = []
            shown_items = []
            for idx, item in enumerate(items):
                if not isinstance(item, dict):
                    continue
                shown_items.append({
                    **item,
                    "index": idx,
                    "path": item.get("path") or "<proposta>",
                    "kind": item.get("kind") or item.get("style") or "decoy",
                    "reason": item.get("reason") or "",
                    "create": wants_create(item),
                })
            first = shown_items[0] if shown_items else {}
            reason = (
                first.get("reason")
                or f"Origem: {d.get('source')} ({d.get('trigger_reason') or 'static'})"
            )
            drafts.append({
                "id": d["id"],
                "system_id": d["system_id"],
                "source": d["source"],
                "trigger_reason": d.get("trigger_reason") or "static",
                "path": first.get("path", "<proposta>"),
                "kind": first.get("kind", "decoy"),
                "reason": reason,
                "items": shown_items,
                "state": d["state"],
                "created_at": d["created_at"],
            })

        zones = self.db.list_approved_zones(system_id=system_id)
        return strip_sensitive_fields({"tokens": tokens, "drafts": drafts, "zones": zones})

    def list_zones(
        self,
        *,
        system_id: str | None = None,
        host_id: str | None = None,
        active_only: bool = False,
    ) -> dict[str, Any]:
        zones = self.db.list_approved_zones(
            system_id=system_id,
            host_id=host_id,
            active_only=active_only,
        )
        return strip_sensitive_fields({"zones": zones})

    # ------------------------------------------------------------------
    # Leitura: Alarmes com filtros (§12.1, §14.2)
    # ------------------------------------------------------------------
    def get_alarms(
        self,
        *,
        severity: str | None = None,
        origin: str | None = None,
        kind: str | None = None,
        state: str | None = None,
        token_kind: str | None = None,
        exclude_origins: str | list[str] | tuple[str, ...] | None = None,
        hide_removed: bool = False,
        limit: int = 200,
    ) -> dict[str, Any]:
        safe_limit = max(1, min(int(limit), 1000))
        clauses: list[str] = []
        params: list[Any] = []

        if severity:
            clauses.append("LOWER(a.severity) = LOWER(?)")
            params.append(severity.strip())
        if origin:
            clauses.append("LOWER(a.origin) = LOWER(?)")
            params.append(origin.strip())
        if kind:
            clauses.append("LOWER(a.kind) = LOWER(?)")
            params.append(kind.strip())
        if state:
            clauses.append("LOWER(a.state) = LOWER(?)")
            params.append(state.strip())
        if token_kind:
            clauses.append("LOWER(t.kind) = LOWER(?)")
            params.append(token_kind.strip())

        if exclude_origins:
            if isinstance(exclude_origins, str):
                raw_excluded = exclude_origins.split(",")
            else:
                raw_excluded = list(exclude_origins)
            excluded = [item.strip().lower() for item in raw_excluded if isinstance(item, str) and item.strip()]
            if excluded:
                placeholders = ", ".join("?" for _ in excluded)
                clauses.append(f"LOWER(a.origin) NOT IN ({placeholders})")
                params.extend(excluded)

        if hide_removed:
            clauses.append("(a.token_id IS NULL OR (t.id IS NOT NULL AND LOWER(t.state) != 'removed'))")

        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""

        count_row = self.db.query_one(
            f"SELECT COUNT(*) AS cnt FROM alarms a LEFT JOIN tokens t ON a.token_id = t.id{where}",
            params,
        )
        total = int(count_row["cnt"]) if count_row else 0

        alarms = self.db.query_all(
            f"""SELECT a.id, a.token_id, a.host_id, a.session_id, a.origin, a.severity,
                       a.kind, a.user_sid, a.user_name, a.process_name, a.process_id,
                       a.access_mask, a.object_name, a.event_record, a.remote_addr,
                       a.user_agent, a.dedupe_key, a.occurred_at, a.received_at,
                       a.state, t.kind AS token_kind, t.origin AS token_origin
                FROM alarms a
                LEFT JOIN tokens t ON a.token_id = t.id{where}
                ORDER BY a.occurred_at DESC, a.received_at DESC
                LIMIT ?""",
            [*params, safe_limit],
        )
        return strip_sensitive_fields({"alarms": alarms, "total": total})

    # ------------------------------------------------------------------
    # Leitura: Sessões de Callback + Auditoria (§12.1, §14.4, §18)
    # ------------------------------------------------------------------
    def get_sessions(
        self,
        *,
        token_id: str | None = None,
        tier: str | None = None,
        limit: int = 50,
        actor: str = "local\\console",
        record_audit: bool = True,
    ) -> dict[str, Any]:
        safe_limit = max(1, min(int(limit), 500))
        clauses: list[str] = []
        params: list[Any] = []

        if token_id:
            clauses.append("token_id = ?")
            params.append(token_id.strip())
        if tier:
            tier_clean = tier.strip().lower()
            if tier_clean in ("tier1", "tier2"):
                clauses.append("LOWER(tier) LIKE ?")
                params.append(f"{tier_clean}%")
            else:
                clauses.append("LOWER(tier) = ?")
                params.append(tier_clean)

        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self.db.query_all(
            f"""SELECT id, token_id, remote_addr, tier, turn_count, tokens_used,
                       history_json, created_at, last_seen_at, closed_at
                FROM callback_sessions{where}
                ORDER BY last_seen_at DESC
                LIMIT ?""",
            [*params, safe_limit],
        )

        parsed: list[dict[str, Any]] = []
        for s in rows:
            turns = _normalize_turns(s.get("history_json"))
            parsed.append({
                "id": s["id"],
                "token_id": s["token_id"],
                "tier": s["tier"],
                "remote_addr": s["remote_addr"],
                "turn_count": int(s.get("turn_count") or len(turns)),
                "tokens_used": int(s.get("tokens_used") or 0),
                "created_at": s["created_at"],
                "last_seen_at": s["last_seen_at"],
                "closed_at": s.get("closed_at"),
                "turns": turns,
            })

        if record_audit:
            self.db.append_audit(
                actor,
                "view_sessions",
                token_id or "callback_sessions",
                f"tier={tier or 'all'}; count={len(parsed)}",
            )

        return strip_sensitive_fields({"sessions": parsed})

    # ------------------------------------------------------------------
    # Escritas serializadas via WriteQueue + audit_log (§8, §12.4, §14.4)
    # ------------------------------------------------------------------
    def approve_proposal(self, proposal_id: str, actor: str = "local\\console") -> bool:
        now = utc_now_iso(self._now())

        def _op(conn: sqlite3.Connection) -> bool:
            cur = conn.execute(
                """UPDATE proposals
                   SET state = 'approved', decided_by = ?, decided_at = ?
                   WHERE id = ? AND state = 'draft'""",
                (actor, now, proposal_id),
            )
            if cur.rowcount > 0:
                conn.execute(
                    """INSERT INTO audit_log (id, actor, action, object, detail, at)
                       VALUES (?, ?, 'approve', ?, 'Aprovado via Consola Local', ?)""",
                    (str(uuid.uuid4()), actor, proposal_id, now),
                )
                return True
            return False

        return bool(self.db.write(_op, description="approve_proposal"))

    def reject_proposal(self, proposal_id: str, actor: str = "local\\console") -> bool:
        now = utc_now_iso(self._now())

        def _op(conn: sqlite3.Connection) -> bool:
            cur = conn.execute(
                """UPDATE proposals
                   SET state = 'rejected', decided_by = ?, decided_at = ?
                   WHERE id = ? AND state = 'draft'""",
                (actor, now, proposal_id),
            )
            if cur.rowcount > 0:
                conn.execute(
                    """INSERT INTO audit_log (id, actor, action, object, detail, at)
                       VALUES (?, ?, 'reject', ?, 'Rejeitado via Consola Local', ?)""",
                    (str(uuid.uuid4()), actor, proposal_id, now),
                )
                return True
            return False

        return bool(self.db.write(_op, description="reject_proposal"))

    def ack_alarm(self, alarm_id: str, actor: str = "local\\console") -> bool:
        now = utc_now_iso(self._now())

        def _op(conn: sqlite3.Connection) -> bool:
            cur = conn.execute(
                "UPDATE alarms SET state = 'acknowledged' WHERE id = ? AND state = 'new'",
                (alarm_id,),
            )
            if cur.rowcount > 0:
                conn.execute(
                    """INSERT INTO audit_log (id, actor, action, object, detail, at)
                       VALUES (?, ?, 'ack', ?, 'Alarme reconhecido via Consola Local', ?)""",
                    (str(uuid.uuid4()), actor, alarm_id, now),
                )
                return True
            return False

        return bool(self.db.write(_op, description="ack_alarm"))

    def create_zone(
        self,
        system_id: str,
        host_id: str,
        path_prefix: str,
        *,
        max_tokens: int = 5,
        ttl_seconds: int | str = 86400,
        cooldown_seconds: int = 60,
        token_budget_hourly: int = 5000,
        actor: str = "local\\console",
    ) -> dict[str, Any]:
        ttl_sec = parse_ttl_seconds(ttl_seconds) if isinstance(ttl_seconds, str) else int(ttl_seconds)
        zone = self.db.add_approved_zone(
            system_id,
            host_id,
            path_prefix,
            max_tokens=int(max_tokens),
            ttl_seconds=ttl_sec,
            cooldown_seconds=int(cooldown_seconds),
            token_budget_hourly=int(token_budget_hourly),
            approved_by=actor,
        )
        return strip_sensitive_fields(zone)

    # ------------------------------------------------------------------
    # Relatório HTML/SVG autônomo (§14.3, §14.4)
    # ------------------------------------------------------------------
    def build_report_payload(self) -> dict[str, Any]:
        pan = self.get_panorama()
        ana = self.get_analytics(window="all")
        alm = self.get_alarms(limit=200)
        ses = self.get_sessions(limit=50, record_audit=False)

        alarms_fmt = []
        for a in alm["alarms"]:
            proc = (a.get("process_name") or "").strip()
            ua = (a.get("user_agent") or "").strip()
            if proc and ua and ua != proc:
                proc_label = f"{proc} | {ua}"
            elif proc:
                proc_label = proc
            elif ua:
                proc_label = ua
            else:
                proc_label = "-"
            alarms_fmt.append({
                "time": a.get("occurred_at") or "",
                "severity": a.get("severity") or "",
                "type": a.get("kind") or "",
                "user": a.get("user_name") or "-",
                "process": proc_label,
                "ip": a.get("remote_addr") or "-",
                "target": a.get("object_name") or "-",
            })

        sessions_fmt = [
            {
                "session_id": s["id"],
                "tier": s["tier"],
                "attacker_ip": s["remote_addr"],
                "turns": s["turns"],
            }
            for s in ses["sessions"]
        ]

        return strip_sensitive_fields({
            "kpis": pan["kpis"],
            "coverage_donut": ana["coverage_donut"],
            "topology": ana["topology"],
            "alarms": alarms_fmt,
            "sessions": sessions_fmt,
        })

    def render_html_report(
        self,
        *,
        actor: str = "local\\console",
        record_audit: bool = True,
    ) -> str:
        payload = self.build_report_payload()
        html_doc = generate_html_report(payload)
        if record_audit:
            self.db.append_audit(actor, "export_report", "html", "Exportacao via Consola")
        return html_doc


class ReusableThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    """ThreadingHTTPServer com reuso de porta e threads daemon."""

    allow_reuse_address = True
    daemon_threads = True


def _invoke_extra_get(fn: Callable, qs: dict[str, list[str]]) -> tuple[int, dict[str, Any]]:
    sig = inspect.signature(fn)
    params = [
        p for p in sig.parameters.values()
        if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    result = fn(qs) if params else fn()
    if isinstance(result, tuple) and len(result) == 2:
        return int(result[0]), result[1]
    return 200, result


def _invoke_extra_post(fn: Callable, body: Any) -> tuple[int, dict[str, Any]]:
    sig = inspect.signature(fn)
    params = [
        p for p in sig.parameters.values()
        if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    result = fn(body) if params else fn()
    if isinstance(result, tuple) and len(result) == 2:
        return int(result[0]), result[1]
    return 200, result


def create_console_handler(
    service: ConsoleDataService,
    *,
    session_token: str,
    port: int | None = None,
    static_dir: Path | None = None,
    tls_enabled: bool = False,
    extra_get_routes: dict[str, Callable] | None = None,
    extra_post_routes: dict[str, Callable] | None = None,
    approve_proposal_fn: Callable[[str, Any], str] | None = None,
) -> type[http.server.BaseHTTPRequestHandler]:
    """Cria classe HTTP RequestHandler segura com sessão HttpOnly, CSRF e CSP (§14.4, §16)."""
    if not session_token or not isinstance(session_token, str):
        raise ValueError("session_token obrigatorio para iniciar o handler da consola.")

    static_root = (static_dir or DEFAULT_STATIC_DIR).resolve()
    get_extras = dict(extra_get_routes or {})
    post_extras = dict(extra_post_routes or {})

    class ConsoleRequestHandler(http.server.BaseHTTPRequestHandler):
        server_version = "MelliwireConsole/1.0"

        def log_message(self, format: str, *args: Any) -> None:
            pass

        def _resolve_port(self) -> int:
            if port is not None and port > 0:
                return int(port)
            srv = getattr(self, "server", None)
            addr = getattr(srv, "server_address", None)
            if addr and len(addr) >= 2 and int(addr[1]) > 0:
                return int(addr[1])
            return 8787

        def _allowed_origins(self) -> set[str]:
            scheme = "https" if tls_enabled else "http"
            real_port = self._resolve_port()
            return {
                f"{scheme}://127.0.0.1:{real_port}",
                f"{scheme}://localhost:{real_port}",
                f"{scheme}://[::1]:{real_port}",
            }

        def _send_security_headers(self, *, csp: str = _CONSOLE_CSP, no_store: bool = False) -> None:
            self.send_header("Content-Security-Policy", csp)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            if no_store:
                self.send_header("Cache-Control", "no-store")

        def _is_authenticated(self) -> bool:
            raw_cookie = self.headers.get("Cookie", "")
            if raw_cookie:
                jar = http.cookies.SimpleCookie()
                try:
                    jar.load(raw_cookie)
                except http.cookies.CookieError:
                    jar = http.cookies.SimpleCookie()
                morsel = jar.get("melliwire_session")
                if morsel is not None and hmac.compare_digest(morsel.value, session_token):
                    return True

            header_tok = self.headers.get("X-Melliwire-Token", "")
            if header_tok and hmac.compare_digest(header_tok, session_token):
                return True
            return False

        def _check_csrf(self) -> bool:
            allowed = self._allowed_origins()
            origin = (self.headers.get("Origin") or "").strip()
            referer = (self.headers.get("Referer") or "").strip()

            origin_ok = False
            if origin:
                origin_ok = origin in allowed
            elif referer:
                rp = urlparse(referer)
                if rp.scheme and rp.netloc:
                    origin_ok = f"{rp.scheme}://{rp.netloc}" in allowed

            if not origin_ok:
                return False

            csrf_header = self.headers.get("X-CSRF-Token")
            if csrf_header is not None and not hmac.compare_digest(csrf_header, session_token):
                return False
            return True

        def _send_json(
            self,
            status: int,
            payload: Any,
            *,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            safe_payload = strip_sensitive_fields(payload)
            body = json.dumps(safe_payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self._send_security_headers(no_store=True)
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _send_text(
            self,
            status: int,
            message: str,
            *,
            content_type: str = "text/plain; charset=utf-8",
            no_store: bool = True,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            body = message.encode("utf-8")
            self.send_response(status)
            self._send_security_headers(no_store=no_store)
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self) -> tuple[bool, Any, int]:
            raw_len = self.headers.get("Content-Length", "0") or "0"
            try:
                length = int(raw_len)
            except ValueError:
                return False, {"error": "content_length_invalido"}, 400
            if length < 0 or length > MAX_POST_BODY_BYTES:
                return False, {"error": "payload_excede_limite"}, 413
            if length == 0:
                return True, {}, 200
            raw = self.rfile.read(length)
            try:
                data = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return False, {"error": "json_invalido"}, 400
            return True, data, 200

        def _serve_static(self, raw_path: str) -> None:
            decoded = unquote(raw_path)
            if "\x00" in decoded:
                self._send_text(403, "Caminho invalido")
                return
            rel = decoded.lstrip("/") or "index.html"
            rel_parts = Path(rel).parts
            if any(part == ".." for part in rel_parts):
                self._send_text(403, "Traversal bloqueado")
                return

            try:
                target = (static_root / rel).resolve()
            except OSError:
                self._send_text(404, "Arquivo nao encontrado")
                return

            if not target.is_relative_to(static_root) or not target.is_file():
                self._send_text(404, "Arquivo nao encontrado")
                return

            mime = _MIME_TYPES.get(target.suffix.lower(), "application/octet-stream")
            data = target.read_bytes()
            self.send_response(200)
            self._send_security_headers(no_store=False)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _qs_first(self, qs: dict[str, list[str]], key: str) -> str | None:
            vals = qs.get(key)
            if not vals:
                return None
            val = vals[0].strip()
            return val if val else None

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            # 1. Troca de token de sessão na URL por cookie HttpOnly + SameSite=Strict (§14.4)
            if path == "/" and "token" in qs:
                provided = qs["token"][0]
                if hmac.compare_digest(provided, session_token):
                    cookie_flags = "HttpOnly; SameSite=Strict; Path=/"
                    if tls_enabled:
                        cookie_flags += "; Secure"
                    self.send_response(302)
                    self._send_security_headers(no_store=True)
                    self.send_header("Set-Cookie", f"melliwire_session={session_token}; {cookie_flags}")
                    self.send_header("Location", "/")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self._send_text(403, "Token de sessao invalido")
                return

            # 2. Exige autenticação para todas as rotas (/, /api/v1/*, estáticos)
            if not self._is_authenticated():
                if path.startswith("/api/"):
                    self._send_json(403, {"error": "nao_autenticado"})
                else:
                    self._send_text(
                        403,
                        "Acesso negado: abra a URL autenticada exibida no terminal do Melliwire.",
                    )
                return

            # 3. Bloqueia GET em rotas de escrita (§16)
            if any(path.startswith(prefix) for prefix in _POST_ONLY_PREFIXES):
                self._send_json(
                    405,
                    {"error": "metodo_nao_permitido"},
                    extra_headers={"Allow": "POST"},
                )
                return

            # 4. Rotas da API v1 (§12.1)
            if path == "/api/v1/panorama":
                self._send_json(200, service.get_panorama())
                return

            if path == "/api/v1/analytics":
                window = self._qs_first(qs, "window") or "24h"
                try:
                    data = service.get_analytics(window=window)
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                    return
                self._send_json(200, data)
                return

            if path == "/api/v1/heatmap":
                self._send_json(200, service.get_heatmap())
                return

            if path == "/api/v1/tokens":
                exclude_removed_raw = (self._qs_first(qs, "exclude_removed") or "").lower()
                exclude_removed = exclude_removed_raw in ("1", "true", "yes")
                self._send_json(
                    200,
                    service.get_tokens(
                        system_id=self._qs_first(qs, "system_id"),
                        state=self._qs_first(qs, "state"),
                        exclude_removed=exclude_removed,
                    ),
                )
                return

            if path == "/api/v1/alarms":
                raw_limit = self._qs_first(qs, "limit")
                try:
                    limit = int(raw_limit) if raw_limit is not None else 200
                except ValueError:
                    self._send_json(400, {"error": "limit_invalido"})
                    return
                hide_removed_raw = (self._qs_first(qs, "hide_removed") or "").lower()
                hide_removed = hide_removed_raw in ("1", "true", "yes")
                self._send_json(
                    200,
                    service.get_alarms(
                        severity=self._qs_first(qs, "severity"),
                        origin=self._qs_first(qs, "origin"),
                        kind=self._qs_first(qs, "kind"),
                        state=self._qs_first(qs, "state"),
                        token_kind=self._qs_first(qs, "token_kind"),
                        exclude_origins=self._qs_first(qs, "exclude_origins"),
                        hide_removed=hide_removed,
                        limit=limit,
                    ),
                )
                return

            if path == "/api/v1/sessions":
                raw_limit = self._qs_first(qs, "limit")
                try:
                    limit = int(raw_limit) if raw_limit is not None else 50
                except ValueError:
                    self._send_json(400, {"error": "limit_invalido"})
                    return
                self._send_json(
                    200,
                    service.get_sessions(
                        token_id=self._qs_first(qs, "token_id"),
                        tier=self._qs_first(qs, "tier"),
                        limit=limit,
                        actor="local\\console",
                        record_audit=True,
                    ),
                )
                return

            if path == "/api/v1/zones":
                active_raw = (self._qs_first(qs, "active_only") or "").lower()
                active_only = active_raw in ("1", "true", "yes")
                self._send_json(
                    200,
                    service.list_zones(
                        system_id=self._qs_first(qs, "system_id"),
                        host_id=self._qs_first(qs, "host_id"),
                        active_only=active_only,
                    ),
                )
                return

            if path == "/api/v1/reports/html":
                html_doc = service.render_html_report(actor="local\\console", record_audit=True)
                body = html_doc.encode("utf-8")
                self.send_response(200)
                self._send_security_headers(csp=_REPORT_CSP, no_store=True)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="melliwire_dossie.html"')
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if path in get_extras:
                status, payload = _invoke_extra_get(get_extras[path], qs)
                self._send_json(status, payload)
                return

            if path.startswith("/api/"):
                self._send_json(404, {"error": "rota_nao_encontrada"})
                return

            # 5. Arquivos estáticos da SPA
            self._serve_static(path)

        def do_POST(self) -> None:
            if not self._is_authenticated():
                self._send_json(403, {"error": "nao_autenticado"})
                return

            if not self._check_csrf():
                self._send_json(403, {"error": "csrf_origin_invalido"})
                return

            path = urlparse(self.path).path

            if path.startswith("/api/v1/drafts/approve/"):
                prop_id = unquote(path[len("/api/v1/drafts/approve/"):]).strip()
                if not prop_id or "/" in prop_id:
                    self._send_json(400, {"ok": False, "error": "proposal_id_invalido"})
                    return
                ok_body, body, err_status = self._read_json_body()
                if not ok_body:
                    self._send_json(err_status, body)
                    return
                if approve_proposal_fn is not None and isinstance(body, dict) and "indexes" in body:
                    result = approve_proposal_fn(prop_id, body.get("indexes"))
                    status = {"ok": 200, "empty": 400, "missing": 404}[result]
                    self._send_json(status, {"ok": result == "ok", "proposal_id": prop_id})
                    return
                ok = service.approve_proposal(prop_id, actor="local\\console")
                self._send_json(200 if ok else 404, {"ok": ok, "proposal_id": prop_id})
                return

            if path.startswith("/api/v1/drafts/reject/"):
                prop_id = unquote(path[len("/api/v1/drafts/reject/"):]).strip()
                if not prop_id or "/" in prop_id:
                    self._send_json(400, {"ok": False, "error": "proposal_id_invalido"})
                    return
                ok = service.reject_proposal(prop_id, actor="local\\console")
                self._send_json(200 if ok else 404, {"ok": ok, "proposal_id": prop_id})
                return

            if path.startswith("/api/v1/alarms/ack/"):
                alm_id = unquote(path[len("/api/v1/alarms/ack/"):]).strip()
                if not alm_id or "/" in alm_id:
                    self._send_json(400, {"ok": False, "error": "alarm_id_invalido"})
                    return
                ok = service.ack_alarm(alm_id, actor="local\\console")
                self._send_json(200 if ok else 404, {"ok": ok, "alarm_id": alm_id})
                return

            if path == "/api/v1/zones":
                ok_body, body, err_status = self._read_json_body()
                if not ok_body:
                    self._send_json(err_status, body)
                    return
                if not isinstance(body, dict):
                    self._send_json(400, {"ok": False, "error": "objeto_json_esperado"})
                    return
                system_id = body.get("system_id")
                host_id = body.get("host_id")
                path_prefix = body.get("path_prefix")
                if not all(isinstance(v, str) and v.strip() for v in (system_id, host_id, path_prefix)):
                    self._send_json(
                        400,
                        {"ok": False, "error": "system_id, host_id e path_prefix sao obrigatorios"},
                    )
                    return
                try:
                    ttl_raw = body.get("ttl_seconds", body.get("ttl", 86400))
                    zone = service.create_zone(
                        system_id.strip(),
                        host_id.strip(),
                        path_prefix.strip(),
                        max_tokens=int(body.get("max_tokens", 5)),
                        ttl_seconds=ttl_raw,
                        cooldown_seconds=int(body.get("cooldown_seconds", 60)),
                        token_budget_hourly=int(body.get("token_budget_hourly", 5000)),
                        actor="local\\console",
                    )
                except (ValueError, TypeError) as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                self._send_json(201, {"ok": True, "zone": zone})
                return

            if path in post_extras:
                ok_body, body, err_status = self._read_json_body()
                if not ok_body:
                    self._send_json(err_status, body)
                    return
                status, payload = _invoke_extra_post(post_extras[path], body)
                self._send_json(status, payload)
                return

            self._send_json(404, {"error": "rota_nao_encontrada"})

        def _method_not_allowed(self) -> None:
            if not self._is_authenticated():
                self._send_json(403, {"error": "nao_autenticado"})
                return
            self._send_json(
                405,
                {"error": "metodo_nao_permitido"},
                extra_headers={"Allow": "GET, POST"},
            )

        def do_PUT(self) -> None:
            self._method_not_allowed()

        def do_DELETE(self) -> None:
            self._method_not_allowed()

        def do_PATCH(self) -> None:
            self._method_not_allowed()

    return ConsoleRequestHandler

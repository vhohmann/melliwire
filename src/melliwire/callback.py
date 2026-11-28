"""Servidor de Callback e Roteador de Decepção Híbrido (§13 do plan_v3.md)."""

import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from melliwire.engine.responder import FALLBACK, respond
from melliwire.collector import Collector, _iso, _now_utc, _parse_timestamp
from melliwire.db import ensure_schema, get_connection

# Assinaturas conhecidas de scanners, crawlers e link-previews (§13)
SCANNER_REGEX = re.compile(
    r"(?i)(nuclei|nikto|sqlmap|nmap|masscan|zgrab|nessus|acunetix|openvas|"
    r"censys|shodan|slackbot|discordbot|twitterbot|facebookexternalhit|"
    r"telegrambot|whatsapp|preview|crawler|spider|bot\b|search)"
)

CROCKFORD_REGEX = re.compile(r"^[0-9A-HJKMNP-TV-Z]{26}$", re.IGNORECASE)


def extract_token_and_path(path: str, host_header: str | None = None) -> tuple[str | None, str]:
    """Extrai token_id e subpath a partir do caminho /t/<id>/* ou do subdomínio <id>.<dominio> (§13)."""
    # 1. Checa subdomínio no header Host: <id>.<dominio>[:porta]
    if host_header:
        host_no_port = host_header.split(":")[0].strip()
        parts = host_no_port.split(".")
        if len(parts) >= 2:
            candidate = parts[0]
            if CROCKFORD_REGEX.match(candidate) or len(candidate) == 26:
                return candidate.upper(), path

    # 2. Checa rotas /t/<id> e /t/<id>/*
    if path.startswith("/t/"):
        remainder = path[3:].lstrip("/")
        if remainder:
            parts = remainder.split("/", 1)
            token_id = parts[0]
            subpath = "/" + parts[1] if len(parts) > 1 else "/"
            return token_id.upper(), subpath
    elif path == "/t":
        return None, "/"

    return None, path


def extract_provided_secret(headers: dict, body_str: str = "", query_params: dict | None = None) -> str | None:
    """Procura credenciais/segredos fornecidos na requisição."""
    norm = {k.lower(): v for k, v in headers.items()}

    # Authorization header (Bearer ou Basic)
    auth = norm.get("authorization", "")
    if auth.startswith("Bearer "):
        return auth[7:].strip()
    if auth.startswith("Basic "):
        return auth[6:].strip()

    # Headers de API Key
    for hdr in ("x-api-key", "x-token", "x-secret", "api-key"):
        if hdr in norm:
            return norm[hdr].strip()

    # Query params
    if query_params:
        for q in ("token", "secret", "key", "api_key", "access_token"):
            if q in query_params:
                val = query_params[q]
                return val[0] if isinstance(val, list) else str(val)

    # Procura no corpo (ex: {"secret": "...", "token": "..."})
    if body_str and ("secret" in body_str or "token" in body_str):
        try:
            data = json.loads(body_str)
            if isinstance(data, dict):
                for k in ("secret", "token", "key", "api_key"):
                    if k in data and isinstance(data[k], str):
                        return data[k].strip()
        except Exception:
            pass

    return None


class Tier1Cache:
    """Cache de respostas determinísticas (< 250ms anti-DoW) (§13)."""

    def __init__(self, ttl_seconds: float = 3600.0):
        self.ttl_seconds = ttl_seconds
        self._cache: dict[tuple[str, str, str, str], tuple[dict, float]] = {}
        self._lock = threading.Lock()

    def get(self, token_id: str, method: str, path: str, body_sha256: str) -> dict | None:
        key = (token_id, method.upper(), path, body_sha256)
        now = time.time()
        with self._lock:
            entry = self._cache.get(key)
            if entry:
                resp, exp = entry
                if now < exp:
                    return resp
                del self._cache[key]
        return None

    def set(self, token_id: str, method: str, path: str, body_sha256: str, response: dict) -> None:
        key = (token_id, method.upper(), path, body_sha256)
        with self._lock:
            self._cache[key] = (response, time.time() + self.ttl_seconds)

    def clear(self) -> None:
        with self._lock:
            self._cache.clear()


class CallbackServer:
    """Implementa o DeceptionRouter e CallbackServer (Tier 1 e Tier 2) (§13)."""

    def __init__(
        self,
        conn=None,
        db_path: str | Path | None = None,
        collector: Collector | None = None,
        hmac_key: bytes = b"melliwire-secret-key",
        model_base_url: str | None = None,
        model_name: str | None = None,
        token_budget_hourly: int = 5000,
        responder_client=None,
    ):
        self.conn = conn or get_connection(db_path)
        ensure_schema(self.conn)
        self.collector = collector or Collector(conn=self.conn)
        self.hmac_key = hmac_key
        self.model_base_url = model_base_url or "http://127.0.0.1:11434/v1"
        self.model_name = model_name or "local"
        self.default_token_budget_hourly = token_budget_hourly
        self.responder_client = responder_client
        self.tier1_cache = Tier1Cache()
        self._lock = threading.RLock()

    def _get_token(self, token_id: str) -> dict | None:
        """Busca o token no inventário do banco."""
        with self._lock:
            row = self.conn.execute("SELECT * FROM tokens WHERE id = ?", (token_id,)).fetchone()
            if row:
                return dict(row)
            # Tenta busca case-insensitive
            row = self.conn.execute("SELECT * FROM tokens WHERE UPPER(id) = UPPER(?)", (token_id,)).fetchone()
            return dict(row) if row else None

    def _get_or_create_session(self, token_id: str, remote_addr: str) -> dict:
        """Recupera ou inicializa callback_session stateful (§5, §13)."""
        now_str = _iso(_now_utc())
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM callback_sessions WHERE token_id = ? AND remote_addr = ?",
                (token_id, remote_addr),
            ).fetchone()
            if row:
                return dict(row)

            sess_id = f"SESS-{secrets.token_hex(4).upper()}"
            self.conn.execute(
                """INSERT INTO callback_sessions (
                    id, token_id, remote_addr, tier, turn_count, tokens_used,
                    history_json, created_at, last_seen_at
                ) VALUES (?, ?, ?, 'tier1_static', 0, 0, '[]', ?, ?)""",
                (sess_id, token_id, remote_addr, now_str, now_str),
            )
            self.conn.commit()
            return {
                "id": sess_id,
                "token_id": token_id,
                "remote_addr": remote_addr,
                "tier": "tier1_static",
                "turn_count": 0,
                "tokens_used": 0,
                "history_json": "[]",
                "created_at": now_str,
                "last_seen_at": now_str,
            }

    def _update_session(
        self,
        session_id: str,
        tier: str,
        turn_count: int,
        tokens_used: int,
        history: list,
    ) -> None:
        """Atualiza a sessão com novo turno e estado."""
        now_str = _iso(_now_utc())
        with self._lock:
            self.conn.execute(
                """UPDATE callback_sessions SET
                     tier = ?,
                     turn_count = ?,
                     tokens_used = ?,
                     history_json = ?,
                     last_seen_at = ?
                   WHERE id = ?""",
                (tier, turn_count, tokens_used, json.dumps(history, ensure_ascii=False), now_str, session_id),
            )
            self.conn.commit()

    def _get_hourly_tokens_spent(self, session_id: str, zone_id: str | None = None) -> int:
        """Calcula tokens LLM gastos na última hora para controle de orçamento (§13)."""
        one_hour_ago = _iso(datetime.fromtimestamp(time.time() - 3600, timezone.utc))
        with self._lock:
            if zone_id:
                # Soma tokens de todas as sessões ligadas a tokens desta zona
                row = self.conn.execute(
                    """SELECT COALESCE(SUM(cs.tokens_used), 0) as total
                       FROM callback_sessions cs
                       JOIN tokens t ON cs.token_id = t.id
                       WHERE t.zone_id = ? AND cs.last_seen_at >= ?""",
                    (zone_id, one_hour_ago),
                ).fetchone()
                return int(row["total"]) if row else 0
            else:
                row = self.conn.execute(
                    "SELECT tokens_used FROM callback_sessions WHERE id = ?",
                    (session_id,),
                ).fetchone()
                return int(row["tokens_used"]) if row else 0

    def _get_system_digest(self, system_id: str | None) -> dict:
        """Recupera MapDigest do repositório para contextualizar o simulador LLM (§7.2, §13)."""
        if not system_id:
            return {"holes": [], "languages": ["python"]}
        with self._lock:
            row = self.conn.execute(
                "SELECT payload_json FROM digests WHERE system_id = ? ORDER BY created_at DESC LIMIT 1",
                (system_id,),
            ).fetchone()
            if row and row["payload_json"]:
                try:
                    return json.loads(row["payload_json"])
                except Exception:
                    pass
        return {"holes": [], "languages": ["python"]}

    def handle_request(
        self,
        method: str,
        path: str,
        headers: dict,
        body_bytes: bytes = b"",
        remote_addr: str = "127.0.0.1",
        host_header: str | None = None,
    ) -> tuple[int, str, dict, bytes]:
        """Processa requisição HTTP de callback roteando entre Tier 1 e Tier 2 (§13).
        Retorna (status_code, content_type, response_headers, body_bytes).
        """
        # Extrai token_id e subpath a partir do caminho /t/<id>/* ou do header Host
        token_id, subpath = extract_token_and_path(path, host_header)
        body_str = body_bytes.decode("utf-8", errors="replace")
        body_sha256 = hashlib.sha256(body_bytes).hexdigest()
        user_agent = headers.get("User-Agent") or headers.get("user-agent") or ""

        if not token_id:
            # Não é rota de isca válida
            return 404, "application/json", {"Cache-Control": "no-store"}, b'{"error":"not_found"}'

        token = self._get_token(token_id)
        session = self._get_or_create_session(token_id, remote_addr)

        # Registro garantido de alarme de callback (§13)
        # "todo hit gera alarme callback na tabela alarms com IP, User-Agent, método, caminho..."
        dedupe_key = f"{token_id}:{remote_addr}:{method.upper()}:{subpath}:callback"
        alm_data = {
            "token_id": token_id,
            "host_id": token.get("host_id") if token else None,
            "session_id": session["id"],
            "origin": "callback",
            "severity": "high",
            "kind": "hit",
            "object_name": subpath,
            "remote_addr": remote_addr,
            "user_agent": user_agent,
            "dedupe_key": dedupe_key,
            "raw_json": json.dumps(
                {
                    "method": method,
                    "path": subpath,
                    "host": host_header,
                    "headers": {k: v for k, v in headers.items() if k.lower() != "authorization"},
                    "body_snippet": body_str[:512],
                },
                ensure_ascii=False,
            ),
            "occurred_at": _iso(),
        }
        self.collector.record_alarm(alm_data)

        # -------------------------------------------------------------
        # Camada 1 — Filtro Determinístico e Cache (Tier 1) (< 250ms)
        # -------------------------------------------------------------
        cached_resp = self.tier1_cache.get(token_id, method, subpath, body_sha256)
        if cached_resp is not None:
            # Retorno imediato do cache anti-DoW sem invocar LLM
            self._update_session(
                session["id"],
                tier=cached_resp.get("tier", "tier1_static"),
                turn_count=session["turn_count"] + 1,
                tokens_used=session["tokens_used"],
                history=json.loads(session["history_json"]),
            )
            return (
                cached_resp["status_code"],
                cached_resp["content_type"],
                {**cached_resp.get("headers", {}), "X-Melliwire-Tier": "Tier-1-Cache"},
                cached_resp["body"].encode("utf-8"),
            )

        # Verifica se é scanner, crawler ou link preview (e-mail/chat)
        is_scanner = bool(SCANNER_REGEX.search(user_agent))
        provided_secret = extract_provided_secret(headers, body_str)
        is_secret_valid = False

        if token and provided_secret:
            expected_secret_hmac = token.get("secret_hmac")
            if expected_secret_hmac:
                computed_hmac = hmac.new(self.hmac_key, provided_secret.encode("utf-8"), hashlib.sha256).hexdigest()
                is_secret_valid = hmac.compare_digest(computed_hmac.lower(), expected_secret_hmac.lower())
            else:
                is_secret_valid = True

        # Tráfego de varredura não autenticado ou link preview (§13.1)
        if is_scanner or not is_secret_valid:
            # Resposta estática barata (204 No Content com no-store ou 401 padrão)
            status_code = 401 if provided_secret else 204
            content_type = "application/json" if status_code == 401 else "text/plain"
            resp_body = '{"error":"unauthorized"}' if status_code == 401 else ""
            resp_dict = {
                "status_code": status_code,
                "content_type": content_type,
                "headers": {"Cache-Control": "no-store"},
                "body": resp_body,
                "tier": "tier1_static",
            }
            # Salva no cache Tier 1 para absorver rajadas subsequentes
            self.tier1_cache.set(token_id, method, subpath, body_sha256, resp_dict)

            # Anota turno na sessão
            history = json.loads(session["history_json"])
            history.append({
                "request": f"{method} {subpath} {user_agent}",
                "response": f"HTTP {status_code} (Tier 1 static anti-DoW)",
                "tokens_used": 0,
            })
            self._update_session(
                session["id"],
                tier="tier1_static",
                turn_count=session["turn_count"] + 1,
                tokens_used=session["tokens_used"],
                history=history,
            )

            return (
                status_code,
                content_type,
                {"Cache-Control": "no-store", "X-Melliwire-Tier": "Tier-1-Static"},
                resp_body.encode("utf-8"),
            )

        # -------------------------------------------------------------
        # Camada 2 — Simulador de API Stateful com LLM (Tier 2) (§13.2)
        # -------------------------------------------------------------
        # Checa teto de orçamento de tokens LLM da zona/sessão
        zone_id = token.get("zone_id") if token else None
        hourly_budget = self.default_token_budget_hourly
        if zone_id:
            with self._lock:
                zone_row = self.conn.execute(
                    "SELECT token_budget_hourly FROM approved_zones WHERE id = ?",
                    (zone_id,),
                ).fetchone()
                if zone_row and zone_row["token_budget_hourly"]:
                    hourly_budget = int(zone_row["token_budget_hourly"])

        spent = self._get_hourly_tokens_spent(session["id"], zone_id)
        if spent >= hourly_budget:
            # Degrada graciosamente para resposta estática sem interromper alarmes (§13)
            fallback = FALLBACK
            history = json.loads(session["history_json"])
            history.append({
                "request": f"{method} {subpath}",
                "response": "Degradado por limite de orçamento de tokens atingido.",
                "tokens_used": 0,
            })
            self._update_session(
                session["id"],
                tier="tier1_fallback",
                turn_count=session["turn_count"] + 1,
                tokens_used=session["tokens_used"],
                history=history,
            )
            return (
                fallback["status_code"],
                fallback["content_type"],
                {**fallback["headers"], "X-Melliwire-Tier": "Tier-1-Budget-Degraded"},
                fallback["body"].encode("utf-8"),
            )

        # Carrega MapDigest do sistema e histórico da sessão
        digest = self._get_system_digest(token.get("system_id") if token else None)
        history = json.loads(session["history_json"])
        req_summary = {
            "method": method,
            "path": subpath,
            "headers": dict(headers),
            "body": body_str[:4096],
        }

        # Invoca responder.py
        extra_client = {"client": self.responder_client} if self.responder_client else {}
        resp_dict = respond(
            digest=digest,
            history=history,
            request=req_summary,
            base_url=self.model_base_url,
            model=self.model_name,
            timeout=10,
            **extra_client,
        )

        # Estima tokens gastos no turno (~tamanho do prompt + resposta)
        tokens_turn = max(50, (len(body_str) + len(resp_dict["body"])) // 4 + 100)
        history.append({
            "request": f"{method} {subpath}\n{body_str[:500]}",
            "response": resp_dict["body"][:500],
            "tokens_used": tokens_turn,
        })

        # Salva no cache Tier 1 para replay idêntico
        cache_entry = {**resp_dict, "tier": "tier2_llm"}
        self.tier1_cache.set(token_id, method, subpath, body_sha256, cache_entry)

        # Atualiza a sessão
        self._update_session(
            session["id"],
            tier="tier2_llm",
            turn_count=session["turn_count"] + 1,
            tokens_used=session["tokens_used"] + tokens_turn,
            history=history,
        )

        return (
            resp_dict["status_code"],
            resp_dict["content_type"],
            {**resp_dict.get("headers", {}), "X-Melliwire-Tier": "Tier-2-LLM"},
            resp_dict["body"].encode("utf-8"),
        )

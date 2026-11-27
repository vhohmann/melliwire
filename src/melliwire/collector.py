"""Coletor e barramento de alarmes do Melliwire (§12 do plan_v3.md)."""

import hashlib
import hmac
import json
import secrets
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from melliwire.db import Database, ensure_schema, get_connection
from melliwire.secrets_store import protect_secret, unprotect_secret

MAX_BODY_SIZE = 262144  # 256 KB (§12.2)
TIMESTAMP_WINDOW_SECONDS = 300  # ±5 min (§12.2)
NONCE_EXPIRY_SECONDS = 600  # 10 min
DEFAULT_HEARTBEAT_THRESHOLD_SECONDS = 90  # 3 heartbeats perdidos (§10.7)

DENYLIST_PROCESSES = {
    "msmpeng.exe",
    "searchindexer.exe",
    "backup.exe",
    "system",
    "svchost.exe",
}


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _iso(moment: datetime | None = None) -> str:
    m = moment or _now_utc()
    return m.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_timestamp(val: str | int | float | None) -> datetime:
    if val is None:
        return _now_utc()
    if isinstance(val, (int, float)):
        return datetime.fromtimestamp(float(val), timezone.utc)
    s = str(val).strip()
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        return datetime.fromisoformat(s)
    except ValueError:
        try:
            return datetime.fromtimestamp(float(s), timezone.utc)
        except ValueError:
            return _now_utc()


def canonical_request(method: str, path: str, timestamp: str, nonce: str, body_sha256: str) -> str:
    """Monta a string canônica para assinatura HMAC-SHA256 (§12.2)."""
    return f"{method.upper()}\n{path}\n{timestamp}\n{nonce}\n{body_sha256}"


def sign_request(
    host_key: str | bytes,
    method: str,
    path: str,
    timestamp: str,
    nonce: str,
    body_bytes: bytes,
) -> tuple[str, str]:
    """Calcula body_sha256 e a assinatura HMAC-SHA256 da canonical_request."""
    body_sha256 = hashlib.sha256(body_bytes).hexdigest()
    cr = canonical_request(method, path, timestamp, nonce, body_sha256)
    key = host_key.encode("utf-8") if isinstance(host_key, str) else host_key
    sig = hmac.new(key, cr.encode("utf-8"), hashlib.sha256).hexdigest()
    return body_sha256, sig


class NonceCache:
    """Cache de nonces por host para proteção anti-replay (§12.2)."""

    def __init__(self, expiry_seconds: int = NONCE_EXPIRY_SECONDS):
        self.expiry_seconds = expiry_seconds
        self._cache: dict[tuple[str, str], float] = {}
        self._lock = threading.Lock()

    def check_and_record(self, host_id: str, nonce: str, now_epoch: float | None = None) -> bool:
        """Retorna True se o nonce é novo e o registra; False se for replay."""
        now = now_epoch if now_epoch is not None else time.time()
        with self._lock:
            # Prune expirados
            cutoff = now - self.expiry_seconds
            expired = [k for k, t in self._cache.items() if t < cutoff]
            for k in expired:
                del self._cache[k]

            key = (host_id, nonce)
            if key in self._cache:
                return False  # Replay!
            self._cache[key] = now
            return True


class DedupeCache:
    """Controle de deduplicação temporal de alarmes (§12.3)."""

    def __init__(self):
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()

    def is_duplicate(self, dedupe_key: str, window_seconds: float, now_epoch: float | None = None) -> bool:
        """Verifica se dedupe_key já ocorreu dentro da janela especificada."""
        now = now_epoch if now_epoch is not None else time.time()
        with self._lock:
            # Prune antigos (> 600s)
            cutoff = now - 600
            expired = [k for k, t in self._seen.items() if t < cutoff]
            for k in expired:
                del self._seen[k]

            last = self._seen.get(dedupe_key)
            if last is not None and (now - last) < window_seconds:
                return True
            self._seen[dedupe_key] = now
            return False


class WebhookDispatcher:
    """Dispara eventos para webhook externo assinado com retry (§12.3)."""

    def __init__(
        self,
        url: str | None = None,
        secret: str | None = None,
        max_retries: int = 3,
        timeout: float = 3.0,
    ):
        self.url = url
        self.secret = secret
        self.max_retries = max_retries
        self.timeout = timeout

    def send(self, payload: dict, skip_recon: bool = True) -> bool:
        if not self.url:
            return False
        if payload.get("origin") == "selftest":
            return False
        if skip_recon and payload.get("kind") == "recon_burst":
            return False

        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": "Melliwire-Webhook/1.0",
        }
        if self.secret:
            sig = hmac.new(self.secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
            headers["X-Melliwire-Signature"] = sig

        for attempt in range(self.max_retries):
            req = urllib.request.Request(self.url, data=body, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    if 200 <= resp.status < 300:
                        return True
            except (urllib.error.URLError, TimeoutError, OSError):
                if attempt < self.max_retries - 1:
                    time.sleep(0.05 * (2**attempt))
        return False


class Collector:
    """Núcleo do coletor de telemetria e barramento de alarmes (§12)."""

    def __init__(
        self,
        conn=None,
        db_path: str | Path | None = None,
        webhook_url: str | None = None,
        webhook_secret: str | None = None,
        adaptive_engine=None,
        db: Database | None = None,
    ):
        self.db = db
        if conn is not None:
            self.conn = conn
        elif db is not None and db._shared_conn is not None:
            self.conn = db._shared_conn
        elif db is not None and db.db_path is not None:
            self.conn = get_connection(db.db_path)
        else:
            self.conn = get_connection(db_path)
        ensure_schema(self.conn)
        self.adaptive_engine = adaptive_engine
        self.nonce_cache = NonceCache()
        self.dedupe_cache = DedupeCache()
        self.webhook = WebhookDispatcher(url=webhook_url, secret=webhook_secret)
        self._db_lock = threading.RLock()

    def _run_write(self, fn, *, description: str = "collector_write"):
        if self.db is not None:
            return self.db.write(fn, description=description)
        with self._db_lock:
            result = fn(self.conn)
            self.conn.commit()
            return result

    def create_enroll_code(self, code: str | None = None, host_id: str | None = None, expires_in_seconds: int = 3600) -> str:
        """Gera código de uso único para enrolamento de agente (§12.2)."""
        code = code or secrets.token_hex(8)
        now = _now_utc()
        expires_at = _iso(datetime.fromtimestamp(now.timestamp() + expires_in_seconds, timezone.utc))
        with self._db_lock:
            self.conn.execute(
                "INSERT INTO enroll_codes (code, host_id, created_at, expires_at, used_at) VALUES (?, ?, ?, ?, NULL)",
                (code, host_id, _iso(now), expires_at),
            )
            self.conn.commit()
        return code

    def enroll(
        self,
        code: str,
        hostname: str,
        os_name: str = "windows",
        agent_version: str = "1.0.0",
        host_id: str | None = None,
    ) -> dict:
        """Processa /v1/enroll: troca código de uso único por chave de host (§12.2)."""
        now = _now_utc()
        now_str = _iso(now)
        with self._db_lock:
            row = self.conn.execute("SELECT * FROM enroll_codes WHERE code = ?", (code,)).fetchone()
            if not row:
                raise ValueError("Codigo de enrolamento invalido.")
            if row["used_at"] is not None:
                raise ValueError("Codigo de enrolamento ja utilizado.")
            if _parse_timestamp(row["expires_at"]) < now:
                raise ValueError("Codigo de enrolamento expirado.")

            target_host_id = host_id or row["host_id"] or f"host-{secrets.token_hex(6)}"
            host_key = secrets.token_hex(32)
            fingerprint = hashlib.sha256(host_key.encode("utf-8")).hexdigest()

            # Registra ou atualiza host
            self.conn.execute(
                """INSERT INTO hosts (id, hostname, os, agent_version, key_fingerprint, enrolled_at, last_seen_at, audit_state, state)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'enrolled')
                   ON CONFLICT(id) DO UPDATE SET
                     hostname = excluded.hostname,
                     os = excluded.os,
                     agent_version = excluded.agent_version,
                     key_fingerprint = excluded.key_fingerprint,
                     last_seen_at = excluded.last_seen_at,
                     state = 'enrolled'""",
                (target_host_id, hostname, os_name, agent_version, fingerprint, now_str, now_str, "{}"),
            )
            # Salva chave do host protegida em repouso (DPAPI/ACL) (§5, §16)
            protected_key = protect_secret(host_key)
            self.conn.execute(
                """INSERT INTO host_keys (host_id, key_secret, created_at)
                   VALUES (?, ?, ?)
                   ON CONFLICT(host_id) DO UPDATE SET key_secret = excluded.key_secret""",
                (target_host_id, protected_key, now_str),
            )
            # Marca código como usado
            self.conn.execute(
                "UPDATE enroll_codes SET used_at = ?, host_id = ? WHERE code = ?",
                (now_str, target_host_id, code),
            )
            self.conn.commit()

        return {
            "status": "ok",
            "host_id": target_host_id,
            "host_key": host_key,
        }

    def get_host_key(self, host_id: str) -> str | None:
        """Recupera a chave secreta do host para validação HMAC."""
        with self._db_lock:
            row = self.conn.execute("SELECT key_secret FROM host_keys WHERE host_id = ?", (host_id,)).fetchone()
            return unprotect_secret(row["key_secret"]) if row else None

    def verify_request_auth(
        self,
        method: str,
        path: str,
        headers: dict,
        body_bytes: bytes,
        now_dt: datetime | None = None,
    ) -> tuple[bool, int, str, str | None]:
        """Valida integridade, HMAC-SHA256, timestamp window e anti-replay (§12.2).
        Retorna (sucesso, status_code, mensagem_erro, host_id).
        """
        if len(body_bytes) > MAX_BODY_SIZE:
            return False, 413, "Payload excede limite de 256 KB.", None

        # Normaliza headers para minúsculas
        norm_headers = {k.lower(): v for k, v in headers.items()}
        host_id = norm_headers.get("x-host-id") or norm_headers.get("x-melliwire-host-id")
        timestamp_str = norm_headers.get("x-timestamp") or norm_headers.get("x-melliwire-timestamp")
        nonce = norm_headers.get("x-nonce") or norm_headers.get("x-melliwire-nonce")
        body_sha256 = norm_headers.get("x-body-sha256") or norm_headers.get("x-melliwire-body-sha256")
        signature = norm_headers.get("x-signature") or norm_headers.get("x-melliwire-signature")

        if not all([host_id, timestamp_str, nonce, body_sha256, signature]):
            return False, 401, "Cabecalhos de autenticacao ausentes.", None

        # 1. Valida integridade do corpo
        computed_body_sha256 = hashlib.sha256(body_bytes).hexdigest()
        if not hmac.compare_digest(computed_body_sha256.lower(), body_sha256.lower()):
            return False, 400, "Hash do corpo divergente.", host_id

        # 2. Valida chave do host
        host_key = self.get_host_key(host_id)
        if not host_key:
            return False, 401, "Host desconhecido ou nao enrolado.", host_id

        # 3. Valida janela de timestamp (±5 min)
        req_dt = _parse_timestamp(timestamp_str)
        curr_dt = now_dt or _now_utc()
        skew = abs((req_dt - curr_dt).total_seconds())
        if skew > TIMESTAMP_WINDOW_SECONDS:
            return False, 401, f"Timestamp fora da janela permitida ({skew:.1f}s > {TIMESTAMP_WINDOW_SECONDS}s).", host_id

        # 4. Anti-replay de nonce
        if not self.nonce_cache.check_and_record(host_id, nonce, curr_dt.timestamp()):
            return False, 409, "Replay detectado: nonce ja utilizado.", host_id

        # 5. Valida assinatura HMAC-SHA256
        cr = canonical_request(method, path, timestamp_str, nonce, body_sha256)
        expected_sig = hmac.new(host_key.encode("utf-8"), cr.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_sig.lower(), signature.lower()):
            return False, 401, "Assinatura HMAC invalida.", host_id

        return True, 200, "OK", host_id

    def record_alarm(self, alarm_data: dict) -> tuple[str | None, bool]:
        """Deduplica e persiste alarme no SQLite WAL (§12.3)."""
        dedupe_key = alarm_data["dedupe_key"]
        origin = alarm_data.get("origin", "file")
        window = 300.0 if origin == "recon" else 60.0

        if self.dedupe_cache.is_duplicate(dedupe_key, window):
            return None, True  # Deduplicado!

        alarm_id = alarm_data.get("id") or f"ALM-{secrets.token_hex(6).upper()}"
        now_str = _iso(_now_utc())

        def _insert_alarm(conn):
            conn.execute(
                """INSERT INTO alarms (
                    id, token_id, host_id, session_id, origin, severity, kind,
                    user_sid, user_name, process_name, process_id, access_mask,
                    object_name, event_record, remote_addr, user_agent, dedupe_key,
                    raw_json, occurred_at, received_at, state
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'new')""",
                (
                    alarm_id,
                    alarm_data.get("token_id"),
                    alarm_data.get("host_id"),
                    alarm_data.get("session_id"),
                    origin,
                    alarm_data.get("severity", "medium"),
                    alarm_data.get("kind", "hit"),
                    alarm_data.get("user_sid"),
                    alarm_data.get("user_name"),
                    alarm_data.get("process_name"),
                    alarm_data.get("process_id"),
                    alarm_data.get("access_mask"),
                    alarm_data.get("object_name"),
                    alarm_data.get("event_record"),
                    alarm_data.get("remote_addr"),
                    alarm_data.get("user_agent"),
                    dedupe_key,
                    alarm_data.get("raw_json"),
                    alarm_data.get("occurred_at", now_str),
                    now_str,
                ),
            )
            # Se for adulteração ou exclusão de isca, atualiza estado da isca
            if alarm_data.get("token_id") and alarm_data.get("kind") in ("write", "delete", "tamper"):
                conn.execute(
                    "UPDATE tokens SET state = 'tampered' WHERE id = ?",
                    (alarm_data["token_id"],),
                )

        self._run_write(_insert_alarm, description=f"record_alarm:{origin}")

        # Dispara webhook se configurado
        alarm_data["id"] = alarm_id
        alarm_data["received_at"] = now_str
        self.webhook.send(alarm_data)

        return alarm_id, False

    def _load_host_watch_manifest(self, host_id: str) -> tuple[dict[str, str], list[str]]:
        """Retorna inventário de iscas ativas e raízes enroladas para sincronização no heartbeat."""
        tok_sql = """
            SELECT id, path FROM tokens
            WHERE state IN ('planting', 'planted')
              AND path IS NOT NULL
              AND (
                host_id = ?
                OR (
                  host_id IS NULL
                  AND (
                    system_id IN (SELECT system_id FROM system_hosts WHERE host_id = ?)
                    OR system_id IN (SELECT system_id FROM approved_zones WHERE host_id = ?)
                    OR NOT EXISTS (SELECT 1 FROM system_hosts)
                  )
                )
              )
        """
        root_sql = """
            SELECT DISTINCT root FROM systems
            WHERE root IS NOT NULL AND root != ''
              AND (
                id IN (SELECT system_id FROM system_hosts WHERE host_id = ?)
                OR id IN (SELECT system_id FROM approved_zones WHERE host_id = ?)
                OR id IN (SELECT system_id FROM tokens WHERE host_id = ?)
                OR NOT EXISTS (SELECT 1 FROM system_hosts)
              )
        """
        if self.db is not None:
            tok_rows = self.db.query_all(tok_sql, (host_id, host_id, host_id))
            root_rows = self.db.query_all(root_sql, (host_id, host_id, host_id))
        else:
            with self._db_lock:
                tok_rows = self.conn.execute(tok_sql, (host_id, host_id, host_id)).fetchall()
                root_rows = self.conn.execute(root_sql, (host_id, host_id, host_id)).fetchall()

        inventory = {str(r["id"]): str(r["path"]) for r in tok_rows if r["path"]}
        enrolled_roots = [str(r["root"]) for r in root_rows if r["root"]]
        return inventory, enrolled_roots

    def handle_heartbeat(self, host_id: str, body_bytes: bytes) -> tuple[int, dict]:
        """Processa /v1/heartbeat: atualiza estado e health do host (§10.7, §12.1)."""
        data = json.loads(body_bytes.decode("utf-8") or "{}")
        now = _now_utc()
        now_str = _iso(now)
        state_json = json.dumps(data.get("audit_state") or data, ensure_ascii=False)
        agent_ver = data.get("agent_version")

        def _save_hb(conn):
            conn.execute(
                """INSERT OR REPLACE INTO agent_heartbeats (host_id, sent_at, state_json)
                   VALUES (?, ?, ?)""",
                (host_id, now_str, state_json),
            )
            conn.execute(
                """UPDATE hosts SET
                     last_seen_at = ?,
                     state = 'enrolled',
                     audit_state = ?,
                     agent_version = COALESCE(?, agent_version)
                   WHERE id = ?""",
                (now_str, state_json, agent_ver, host_id),
            )

        self._run_write(_save_hb, description="heartbeat")
        inventory, enrolled_roots = self._load_host_watch_manifest(host_id)

        return 200, {
            "status": "ok",
            "host_id": host_id,
            "timestamp": now_str,
            "inventory": inventory,
            "enrolled_roots": enrolled_roots,
        }
    
    def handle_ingest_file(
        self,
        host_id: str,
        body_bytes: bytes,
        remote_addr: str | None = None,
        user_agent: str | None = None,
    ) -> tuple[int, dict]:
        """Processa /v1/ingest/file: eventos 4663/4660/4719/4907 do agente (§12.1, §12.3)."""
        payload = json.loads(body_bytes.decode("utf-8"))
        events = payload.get("events") if isinstance(payload, dict) and "events" in payload else [payload]
        processed = 0
        deduped = 0
        alarm_ids = []

        for ev in events:
            token_id = ev.get("token_id")
            kind = ev.get("kind", "read")
            raw_origin = ev.get("origin")
            is_selftest = raw_origin == "selftest" or bool(ev.get("selftest"))
            is_blind = raw_origin == "blind" or kind == "blind"
            proc = (ev.get("process_name") or "").lower()
            user = ev.get("user_name") or ""
            proc_id = ev.get("process_id", 0)

            # Origem e severidade conforme §10.9 e §12.3
            if is_blind:
                origin = "blind"
                kind = "blind"
                severity = "high"
                dedupe_key = f"blind:{host_id}:{ev.get('event_record') or ev.get('object_name') or 'audit'}"
            elif is_selftest:
                origin = "selftest"
                severity = "low"
                dedupe_key = f"{token_id}:{host_id}:{proc_id}:{kind}:selftest"
            else:
                origin = "file"
                if (
                    proc in DENYLIST_PROCESSES
                    or user.upper() == "SYSTEM"
                    or bool(ev.get("low_priority"))
                    or bool(ev.get("denylist_match"))
                ):
                    severity = "low"
                elif kind in ("write", "delete", "tamper"):
                    severity = "high"
                elif kind == "read":
                    severity = "medium"
                else:
                    severity = "medium"
                # Chave de deduplicação §12.3: token_id + host_id + process_id + kind + origin
                dedupe_key = f"{token_id}:{host_id}:{proc_id}:{kind}:file"

            alm_data = {
                "token_id": token_id,
                "host_id": host_id,
                "origin": origin,
                "severity": severity,
                "kind": kind,
                "user_sid": ev.get("user_sid"),
                "user_name": user,
                "process_name": ev.get("process_name"),
                "process_id": proc_id,
                "access_mask": ev.get("access_mask"),
                "object_name": ev.get("object_name"),
                "event_record": ev.get("event_record"),
                "remote_addr": remote_addr or ev.get("remote_addr"),
                "user_agent": user_agent or ev.get("user_agent"),
                "dedupe_key": dedupe_key,
                "raw_json": json.dumps(ev, ensure_ascii=False),
                "occurred_at": ev.get("occurred_at") or _iso(),
            }

            aid, was_dupe = self.record_alarm(alm_data)
            if was_dupe:
                deduped += 1
            else:
                processed += 1
                if aid:
                    alarm_ids.append(aid)

            # Aciona AdaptiveEngine para expansão lateral (§12.3), nunca para blind/selftest
            if not was_dupe and origin == "file" and self.adaptive_engine and kind in ("read", "tamper"):
                self.adaptive_engine.on_file_access(
                    host_id=host_id,
                    token_id=token_id,
                    kind=kind,
                )

        return 200, {
            "status": "ok",
            "processed": processed,
            "deduplicated": deduped,
            "alarm_ids": alarm_ids,
        }

    def handle_ingest_recon(
        self,
        host_id: str,
        body_bytes: bytes,
        remote_addr: str | None = None,
        user_agent: str | None = None,
    ) -> tuple[int, dict]:
        """Processa /v1/ingest/recon: sinais de reconhecimento agregados (§12.1, §12.3)."""
        payload = json.loads(body_bytes.decode("utf-8"))
        events = payload.get("events") if isinstance(payload, dict) and "events" in payload else [payload]
        processed = 0
        deduped = 0
        alarm_ids = []

        for ev in events:
            user_sid = ev.get("user_sid") or ev.get("user_name") or "unknown"
            directory = (ev.get("directory") or ev.get("object_name") or "/").replace("\\", "/")

            # Chave de deduplicação §12.3: host_id + user_sid + directory + origin em 300s
            dedupe_key = f"{host_id}:{user_sid}:{directory}:recon"

            alm_data = {
                "token_id": None,
                "host_id": host_id,
                "origin": "recon",
                "severity": "low",
                "kind": "recon_burst",
                "user_sid": user_sid,
                "user_name": ev.get("user_name"),
                "process_name": ev.get("process_name"),
                "process_id": ev.get("process_id"),
                "object_name": directory,
                "remote_addr": remote_addr or ev.get("remote_addr"),
                "user_agent": user_agent or ev.get("user_agent"),
                "dedupe_key": dedupe_key,
                "raw_json": json.dumps(ev, ensure_ascii=False),
                "occurred_at": ev.get("occurred_at") or _iso(),
            }

            aid, was_dupe = self.record_alarm(alm_data)
            if was_dupe:
                deduped += 1
            else:
                processed += 1
                if aid:
                    alarm_ids.append(aid)

            # Aciona AdaptiveEngine preventivo (§12.3)
            if not was_dupe and self.adaptive_engine:
                self.adaptive_engine.on_recon(
                    host_id=host_id,
                    trigger={"directory": directory, "user_sid": user_sid, "reason": "recon"},
                )

        return 200, {
            "status": "ok",
            "processed": processed,
            "deduplicated": deduped,
            "alarm_ids": alarm_ids,
        }

    def handle_ingest_callback(
        self,
        body_bytes: bytes,
        remote_addr: str | None = None,
        user_agent: str | None = None,
    ) -> tuple[int, dict]:
        """Processa /v1/ingest/callback: rota interna de alarme de callback (§12.1)."""
        ev = json.loads(body_bytes.decode("utf-8"))
        token_id = ev.get("token_id")
        method = ev.get("method", "GET")
        client_ip = remote_addr or ev.get("remote_addr") or "unknown"
        dedupe_key = f"{token_id}:{client_ip}:{method}:callback"

        alm_data = {
            "token_id": token_id,
            "host_id": ev.get("host_id"),
            "session_id": ev.get("session_id"),
            "origin": "callback",
            "severity": "high",
            "kind": "hit",
            "object_name": ev.get("path") or f"/t/{token_id}",
            "remote_addr": client_ip,
            "user_agent": user_agent or ev.get("user_agent"),
            "dedupe_key": dedupe_key,
            "raw_json": json.dumps(ev, ensure_ascii=False),
            "occurred_at": ev.get("occurred_at") or _iso(),
        }
        aid, was_dupe = self.record_alarm(alm_data)
        return 200, {"status": "ok", "alarm_id": aid, "deduplicated": was_dupe}

    def check_blind_hosts(
        self,
        threshold_seconds: float = DEFAULT_HEARTBEAT_THRESHOLD_SECONDS,
        now_dt: datetime | None = None,
    ) -> list[str]:
        """Detecta hosts que perderam 3 heartbeats (90s) e emite alarme blind (§10.7, §12.3)."""
        curr_dt = now_dt or _now_utc()
        curr_epoch = curr_dt.timestamp()
        curr_str = _iso(curr_dt)
        blind_hosts = []

        with self._db_lock:
            hosts = self.conn.execute("SELECT id, hostname, last_seen_at, state FROM hosts WHERE state = 'enrolled'").fetchall()
            for h in hosts:
                last_dt = _parse_timestamp(h["last_seen_at"]) if h["last_seen_at"] else None
                elapsed = (curr_epoch - last_dt.timestamp()) if last_dt else float("inf")
                if elapsed > threshold_seconds:
                    host_id = h["id"]
                    self.conn.execute("UPDATE hosts SET state = 'blind' WHERE id = ?", (host_id,))
                    blind_hosts.append(host_id)

                    # Emite alarme de blind host
                    dedupe_key = f"blind:{host_id}"
                    alm_data = {
                        "host_id": host_id,
                        "origin": "blind",
                        "severity": "high",
                        "kind": "blind",
                        "object_name": h["hostname"],
                        "dedupe_key": dedupe_key,
                        "raw_json": json.dumps(
                            {"host_id": host_id, "elapsed_seconds": elapsed, "threshold": threshold_seconds},
                            ensure_ascii=False,
                        ),
                        "occurred_at": curr_str,
                    }
                    self.record_alarm(alm_data)

            self.conn.commit()

        return blind_hosts

    def dispatch_request(
        self,
        method: str,
        path: str,
        headers: dict,
        body_bytes: bytes,
        remote_addr: str | None = None,
    ) -> tuple[int, dict]:
        """Roteia requisições do Collector com autenticação e validações."""
        clean_path = path.split("?")[0].rstrip("/")

        if clean_path == "/v1/enroll" and method == "POST":
            try:
                data = json.loads(body_bytes.decode("utf-8"))
                code = data.get("code")
                hostname = data.get("hostname", "unknown-host")
                os_name = data.get("os", "windows")
                agent_version = data.get("agent_version", "1.0.0")
                host_id = data.get("host_id")
                res = self.enroll(code, hostname, os_name, agent_version, host_id)
                return 200, res
            except ValueError as err:
                return 401, {"error": str(err)}
            except Exception as err:
                return 400, {"error": f"Erro de enrolamento: {err}"}

        # Demais rotas exigem autenticação HMAC
        ok, code, msg, host_id = self.verify_request_auth(method, clean_path, headers, body_bytes)
        if not ok:
            return code, {"error": msg}

        norm_headers = {k.lower(): v for k, v in headers.items()}
        user_agent = norm_headers.get("user-agent")

        try:
            if clean_path == "/v1/heartbeat" and method == "POST":
                return self.handle_heartbeat(host_id, body_bytes)
            elif clean_path == "/v1/ingest/file" and method == "POST":
                return self.handle_ingest_file(host_id, body_bytes, remote_addr, user_agent)
            elif clean_path == "/v1/ingest/recon" and method == "POST":
                return self.handle_ingest_recon(host_id, body_bytes, remote_addr, user_agent)
            elif clean_path == "/v1/ingest/callback" and method == "POST":
                return self.handle_ingest_callback(body_bytes, remote_addr, user_agent)
            else:
                return 404, {"error": f"Rota '{clean_path}' nao encontrada no Collector."}
        except Exception as err:
            return 500, {"error": f"Erro interno no processamento: {err}"}

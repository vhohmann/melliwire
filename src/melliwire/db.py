"""Persistência SQLite WAL, migrações versionadas e fila única de escrita (§5, §12.4)."""

from __future__ import annotations

import collections
import concurrent.futures
import hashlib
import json
import logging
import os
import queue
import re
import secrets
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from melliwire.engine.store import SCHEMA as BASE_SCHEMA
from melliwire.secrets_store import (
    default_config_path,
    default_db_path,
    ensure_outside_repo,
    restrict_db_files,
    restrict_dir_acl,
    restrict_file_acl,
    runtime_os_name,
)

logger = logging.getLogger("melliwire.db")

LATEST_SCHEMA_VERSION = 3

OFFICIAL_TABLES = (
    "systems",
    "hosts",
    "system_hosts",
    "digests",
    "approved_zones",
    "proposals",
    "tokens",
    "callback_sessions",
    "alarms",
    "agent_heartbeats",
    "audit_log",
)

# v1: 6 tabelas base compatíveis com melliwire.engine.store (PRAGMA user_version = 1)
SCHEMA_V1 = """
CREATE TABLE IF NOT EXISTS systems (
  id            TEXT PRIMARY KEY,
  root          TEXT NOT NULL UNIQUE,
  name          TEXT NOT NULL,
  state         TEXT NOT NULL,
  created_at    TEXT NOT NULL,
  updated_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hosts (
  id              TEXT PRIMARY KEY,
  hostname        TEXT NOT NULL,
  os              TEXT NOT NULL,
  agent_version   TEXT,
  key_fingerprint TEXT NOT NULL,
  enrolled_at     TEXT NOT NULL,
  last_seen_at    TEXT,
  audit_state     TEXT,
  state           TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS digests (
  id           TEXT PRIMARY KEY,
  system_id    TEXT NOT NULL REFERENCES systems(id),
  content_hash TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  created_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS approved_zones (
  id                  TEXT PRIMARY KEY,
  system_id           TEXT NOT NULL REFERENCES systems(id),
  host_id             TEXT NOT NULL REFERENCES hosts(id),
  path_prefix         TEXT NOT NULL,
  max_tokens          INTEGER NOT NULL,
  ttl_seconds         INTEGER NOT NULL,
  cooldown_seconds    INTEGER NOT NULL,
  token_budget_hourly INTEGER NOT NULL,
  state               TEXT NOT NULL,
  approved_by         TEXT NOT NULL,
  approved_at         TEXT NOT NULL,
  UNIQUE (system_id, host_id, path_prefix)
);

CREATE TABLE IF NOT EXISTS proposals (
  id             TEXT PRIMARY KEY,
  system_id      TEXT NOT NULL REFERENCES systems(id),
  digest_id      TEXT REFERENCES digests(id),
  zone_id        TEXT REFERENCES approved_zones(id),
  source         TEXT NOT NULL,
  trigger_reason TEXT,
  model_name     TEXT,
  prompt_version TEXT NOT NULL,
  payload_json   TEXT NOT NULL,
  raw_response   TEXT,
  state          TEXT NOT NULL,
  decided_by     TEXT,
  decided_at     TEXT,
  created_at     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tokens (
  id            TEXT PRIMARY KEY,
  system_id     TEXT NOT NULL REFERENCES systems(id),
  host_id       TEXT REFERENCES hosts(id),
  zone_id       TEXT REFERENCES approved_zones(id),
  origin        TEXT NOT NULL,
  kind          TEXT NOT NULL,
  path          TEXT NOT NULL,
  sha256        TEXT NOT NULL,
  style         TEXT NOT NULL,
  secret_hmac   TEXT NOT NULL,
  callback_host TEXT,
  state         TEXT NOT NULL,
  planted_at    TEXT NOT NULL,
  expires_at    TEXT,
  verified_at   TEXT,
  removed_at    TEXT,
  UNIQUE (path, host_id)
);
"""

# v2: 5 tabelas oficiais restantes (§5) + índices + tabelas operacionais do Collector
SCHEMA_V2 = """
CREATE TABLE IF NOT EXISTS system_hosts (
  system_id TEXT NOT NULL REFERENCES systems(id),
  host_id   TEXT NOT NULL REFERENCES hosts(id),
  PRIMARY KEY (system_id, host_id)
);

CREATE TABLE IF NOT EXISTS callback_sessions (
  id           TEXT PRIMARY KEY,
  token_id     TEXT NOT NULL REFERENCES tokens(id),
  remote_addr  TEXT NOT NULL,
  tier         TEXT NOT NULL,
  turn_count   INTEGER NOT NULL DEFAULT 0,
  tokens_used  INTEGER NOT NULL DEFAULT 0,
  history_json TEXT NOT NULL,
  created_at   TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  closed_at    TEXT
);

CREATE TABLE IF NOT EXISTS alarms (
  id            TEXT PRIMARY KEY,
  token_id      TEXT REFERENCES tokens(id),
  host_id       TEXT REFERENCES hosts(id),
  session_id    TEXT REFERENCES callback_sessions(id),
  origin        TEXT NOT NULL,
  severity      TEXT NOT NULL,
  kind          TEXT NOT NULL,
  user_sid      TEXT,
  user_name     TEXT,
  process_name  TEXT,
  process_id    INTEGER,
  access_mask   TEXT,
  object_name   TEXT,
  event_record  INTEGER,
  remote_addr   TEXT,
  user_agent    TEXT,
  dedupe_key    TEXT NOT NULL,
  raw_json      TEXT,
  occurred_at   TEXT NOT NULL,
  received_at   TEXT NOT NULL,
  state         TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_heartbeats (
  host_id     TEXT NOT NULL REFERENCES hosts(id),
  sent_at     TEXT NOT NULL,
  state_json  TEXT NOT NULL,
  PRIMARY KEY (host_id, sent_at)
);

CREATE TABLE IF NOT EXISTS audit_log (
  id         TEXT PRIMARY KEY,
  actor      TEXT NOT NULL,
  action     TEXT NOT NULL,
  object     TEXT NOT NULL,
  detail     TEXT,
  at         TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS enroll_codes (
  code        TEXT PRIMARY KEY,
  host_id     TEXT,
  created_at  TEXT NOT NULL,
  expires_at  TEXT NOT NULL,
  used_at     TEXT
);

CREATE TABLE IF NOT EXISTS host_keys (
  host_id     TEXT PRIMARY KEY,
  key_secret  TEXT NOT NULL,
  created_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS sessions_token ON callback_sessions(token_id, remote_addr);
CREATE INDEX IF NOT EXISTS alarms_dedupe ON alarms(dedupe_key, occurred_at);
CREATE INDEX IF NOT EXISTS alarms_token  ON alarms(token_id, occurred_at);
"""

# v3: triggers append-only no audit_log (§5, §16) e índices analíticos auxiliares
SCHEMA_V3 = """
CREATE TRIGGER IF NOT EXISTS audit_log_no_update
BEFORE UPDATE ON audit_log
BEGIN
  SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TRIGGER IF NOT EXISTS audit_log_no_delete
BEFORE DELETE ON audit_log
BEGIN
  SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE INDEX IF NOT EXISTS alarms_occurred ON alarms(occurred_at);
CREATE INDEX IF NOT EXISTS heartbeats_host ON agent_heartbeats(host_id, sent_at);
CREATE INDEX IF NOT EXISTS audit_at ON audit_log(at);
"""

# Alias preservado por retrocompatibilidade com módulos existentes
EXTENSIONS_SCHEMA = SCHEMA_V2 + "\n" + SCHEMA_V3

MIGRATIONS: tuple[tuple[int, str], ...] = (
    (1, SCHEMA_V1),
    (2, SCHEMA_V2),
    (3, SCHEMA_V3),
)

_SCHEMA_LOCK = threading.RLock()
_TTL_PATTERN = re.compile(r"^\s*(\d+)\s*([smhd]?)\s*$", re.IGNORECASE)
_TTL_MULTIPLIERS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}


def utc_now_iso(moment: datetime | None = None) -> str:
    """Retorna timestamp UTC no formato ISO-8601 com sufixo Z."""
    dt = moment or datetime.now(timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_ttl_seconds(value: str | int) -> int:
    """Converte durações como '24h', '30m', '3600s', '7d' ou inteiro para segundos."""
    if isinstance(value, int):
        if value <= 0:
            raise ValueError("TTL deve ser positivo.")
        return value
    m = _TTL_PATTERN.match(str(value))
    if not m:
        raise ValueError(f"Formato de TTL inválido: {value!r} (use ex: 24h, 30m, 3600s).")
    amount = int(m.group(1))
    unit = m.group(2).lower()
    if amount <= 0:
        raise ValueError("TTL deve ser positivo.")
    return amount * _TTL_MULTIPLIERS[unit]


def canonical_root(path: str | Path) -> str:
    """Normaliza raiz de sistema para caminho absoluto canônico sem symlink/.. (§5)."""
    p = Path(path).expanduser()
    resolved = p.resolve()
    text = str(resolved)
    if os.name == "nt":
        text = os.path.normcase(text)
    return text


def canonical_zone_prefix(path_prefix: str) -> str:
    """Normaliza prefixo relativo de zona aprovada, bloqueando fuga de raiz ('..', absoluto)."""
    raw = str(path_prefix).strip().replace("\\", "/")
    if not raw:
        raise ValueError("path_prefix da zona não pode ser vazio.")
    if raw.startswith("/") or re.match(r"^[A-Za-z]:", raw):
        raise ValueError("path_prefix da zona deve ser relativo à raiz enrolada.")
    parts = [part for part in raw.split("/") if part and part != "."]
    if not parts or any(part == ".." for part in parts):
        raise ValueError("path_prefix da zona não pode conter '..' nem escapar da raiz.")
    return "/".join(parts)


def get_schema_version(conn: sqlite3.Connection) -> int:
    """Lê a versão atual do schema em PRAGMA user_version."""
    row = conn.execute("PRAGMA user_version").fetchone()
    return int(row[0]) if row else 0


def migrate(conn: sqlite3.Connection) -> int:
    """Aplica migrações versionadas via PRAGMA user_version de forma idempotente (§5)."""
    with _SCHEMA_LOCK:
        current = get_schema_version(conn)
        for target_version, ddl in MIGRATIONS:
            if current < target_version:
                conn.executescript(ddl)
                conn.execute(f"PRAGMA user_version = {target_version}")
                conn.commit()
                current = target_version
        return current


def ensure_schema(conn: sqlite3.Connection) -> None:
    """Garante que todas as 11 tabelas oficiais, índices e triggers existam."""
    migrate(conn)


def _configure_connection(
    conn: sqlite3.Connection,
    *,
    is_memory: bool,
    enforce_foreign_keys: bool,
) -> None:
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 5000")
    if enforce_foreign_keys:
        conn.execute("PRAGMA foreign_keys = ON")
    if not is_memory:
        try:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")
        except sqlite3.OperationalError:
            pass


def get_connection(
    path: str | Path | None = None,
    *,
    enforce_foreign_keys: bool = False,
) -> sqlite3.Connection:
    """Abre conexão SQLite em modo WAL com migrações aplicadas e ACL restrita."""
    is_memory = path is None or str(path) == ":memory:"
    if is_memory:
        target: str | Path = ":memory:"
    else:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target), timeout=10.0, check_same_thread=False)
    _configure_connection(conn, is_memory=is_memory, enforce_foreign_keys=enforce_foreign_keys)
    migrate(conn)
    if not is_memory:
        restrict_db_files(target)
    return conn


class _WriteJob:
    __slots__ = ("fn", "future", "max_retries", "description")

    def __init__(
        self,
        fn: Callable[[sqlite3.Connection], Any],
        future: concurrent.futures.Future | None,
        max_retries: int,
        description: str,
    ):
        self.fn = fn
        self.future = future
        self.max_retries = max_retries
        self.description = description


class WriteQueue:
    """Fila única serializada de escrita SQLite (WAL) com retry e alarme de saúde (§12.4)."""

    def __init__(
        self,
        db_path: str | Path | None = None,
        *,
        conn: sqlite3.Connection | None = None,
        enforce_foreign_keys: bool = False,
        max_retries: int = 3,
        retry_base_delay: float = 0.02,
        on_persistent_failure: Callable[[dict], None] | None = None,
        shared_lock: threading.RLock | None = None,
    ):
        self.db_path = None if db_path is None or str(db_path) == ":memory:" else Path(db_path)
        self.enforce_foreign_keys = enforce_foreign_keys
        self.max_retries = max(0, int(max_retries))
        self.retry_base_delay = float(retry_base_delay)
        self.on_persistent_failure = on_persistent_failure
        self._external_conn = conn
        self._owns_conn = conn is None
        self._shared_lock = shared_lock or threading.RLock()
        self._queue: queue.Queue[_WriteJob | None] = queue.Queue()
        self._closed = threading.Event()
        self._state_lock = threading.Lock()
        self.writes_succeeded = 0
        self.writes_retried = 0
        self.writes_failed = 0
        self.health_alarms: collections.deque[dict] = collections.deque(maxlen=100)

        if self._external_conn is not None:
            self._conn = self._external_conn
        else:
            self._conn = get_connection(self.db_path, enforce_foreign_keys=enforce_foreign_keys)

        self._worker = threading.Thread(
            target=self._run_loop,
            name="melliwire-db-writer",
            daemon=True,
        )
        self._worker.start()

    def _record_health_alarm(self, description: str, exc: Exception, attempts: int) -> None:
        now_str = utc_now_iso()
        alarm = {
            "id": f"ALM-DB-{secrets.token_hex(4).upper()}",
            "origin": "blind",
            "severity": "high",
            "kind": "blind",
            "object_name": str(self.db_path or ":memory:"),
            "dedupe_key": f"collector:db_write_failure:{description}",
            "detail": f"Falha persistente de escrita SQLite após {attempts} tentativa(s): {exc}",
            "occurred_at": now_str,
        }
        self.health_alarms.append(alarm)
        logger.error(json.dumps({"event": "db_write_failure", **alarm}, ensure_ascii=False))

        # Tenta gravar alarme local de saúde no próprio banco se ainda acessível
        try:
            with self._shared_lock:
                self._conn.execute(
                    """INSERT INTO alarms (
                        id, token_id, host_id, session_id, origin, severity, kind,
                        object_name, dedupe_key, raw_json, occurred_at, received_at, state
                    ) VALUES (?, NULL, NULL, NULL, 'blind', 'high', 'blind', ?, ?, ?, ?, ?, 'new')""",
                    (
                        alarm["id"],
                        alarm["object_name"],
                        alarm["dedupe_key"],
                        json.dumps(alarm, ensure_ascii=False),
                        now_str,
                        now_str,
                    ),
                )
                self._conn.commit()
        except Exception:
            pass

        if self.on_persistent_failure is not None:
            try:
                self.on_persistent_failure(alarm)
            except Exception:
                pass

    def _execute_job(self, job: _WriteJob) -> None:
        last_exc: Exception | None = None
        attempts = 0
        for attempt in range(job.max_retries + 1):
            attempts = attempt + 1
            try:
                with self._shared_lock:
                    result = job.fn(self._conn)
                    self._conn.commit()
                self.writes_succeeded += 1
                if job.future is not None and not job.future.done():
                    job.future.set_result(result)
                return
            except sqlite3.OperationalError as exc:
                last_exc = exc
                try:
                    with self._shared_lock:
                        self._conn.rollback()
                except Exception:
                    pass
                if attempt < job.max_retries:
                    self.writes_retried += 1
                    time.sleep(self.retry_base_delay * (2**attempt))
                    continue
            except Exception as exc:
                last_exc = exc
                try:
                    with self._shared_lock:
                        self._conn.rollback()
                except Exception:
                    pass
                # Erros determinísticos (IntegrityError, ValueError etc.) não fazem retry
                if isinstance(exc, (sqlite3.IntegrityError, ValueError, TypeError)):
                    if job.future is not None and not job.future.done():
                        job.future.set_exception(exc)
                    return
                if attempt < job.max_retries:
                    self.writes_retried += 1
                    time.sleep(self.retry_base_delay * (2**attempt))
                    continue

        self.writes_failed += 1
        assert last_exc is not None
        self._record_health_alarm(job.description, last_exc, attempts)
        if job.future is not None and not job.future.done():
            job.future.set_exception(last_exc)

    def _run_loop(self) -> None:
        while True:
            job = self._queue.get()
            try:
                if job is None:
                    return
                self._execute_job(job)
            finally:
                self._queue.task_done()

    def submit(
        self,
        fn: Callable[[sqlite3.Connection], Any],
        *,
        wait: bool = True,
        retries: int | None = None,
        description: str = "write",
        timeout: float = 30.0,
    ) -> Any:
        """Enfileira uma operação de escrita na thread escritora única."""
        with self._state_lock:
            if self._closed.is_set():
                raise RuntimeError("WriteQueue já encerrada.")
            future = concurrent.futures.Future() if wait else None
            job = _WriteJob(
                fn=fn,
                future=future,
                max_retries=self.max_retries if retries is None else max(0, int(retries)),
                description=description,
            )
            self._queue.put(job)
        if wait and future is not None:
            return future.result(timeout=timeout)
        return None

    def execute(
        self,
        sql: str,
        params: tuple | list | dict = (),
        *,
        wait: bool = True,
        description: str = "sql",
    ) -> int:
        """Executa uma instrução SQL de escrita via fila única e retorna rowcount."""
        def _op(conn: sqlite3.Connection) -> int:
            cur = conn.execute(sql, params)
            return cur.rowcount

        return self.submit(_op, wait=wait, description=description)

    def flush(self) -> None:
        """Aguarda a drenagem completa de todas as escritas enfileiradas."""
        self._queue.join()

    def close(self, timeout: float = 5.0) -> None:
        """Drena a fila pendente e encerra a thread escritora com segurança."""
        with self._state_lock:
            if self._closed.is_set():
                return
            self._closed.set()
            self._queue.put(None)
        self._worker.join(timeout=timeout)
        if self._owns_conn:
            try:
                self._conn.close()
            except Exception:
                pass


class Database:
    """Fachada principal de persistência SQLite WAL com fila única de escrita (§5, §12.4)."""

    def __init__(
        self,
        db_path: str | Path | None = None,
        *,
        conn: sqlite3.Connection | None = None,
        enforce_foreign_keys: bool = True,
        max_retries: int = 3,
        retry_base_delay: float = 0.02,
        on_persistent_failure: Callable[[dict], None] | None = None,
    ):
        self.is_memory = conn is not None or db_path is None or str(db_path) == ":memory:"
        self.db_path: Path | None = None if (db_path is None or str(db_path) == ":memory:") else Path(db_path)
        self.enforce_foreign_keys = enforce_foreign_keys
        self._shared_lock = threading.RLock()
        self._local = threading.local()
        self._read_conns: list[sqlite3.Connection] = []
        self._read_conns_lock = threading.Lock()

        if conn is not None:
            _configure_connection(conn, is_memory=True, enforce_foreign_keys=enforce_foreign_keys)
            migrate(conn)
            self._shared_conn: sqlite3.Connection | None = conn
            self._owns_shared = False
        elif self.is_memory:
            self._shared_conn = get_connection(None, enforce_foreign_keys=enforce_foreign_keys)
            self._owns_shared = True
        else:
            assert self.db_path is not None
            # Inicializa arquivo, WAL, migrações e ACLs antes de abrir writer
            init_conn = get_connection(self.db_path, enforce_foreign_keys=enforce_foreign_keys)
            init_conn.close()
            restrict_db_files(self.db_path)
            self._shared_conn = None
            self._owns_shared = False

        self.writer = WriteQueue(
            db_path=self.db_path,
            conn=self._shared_conn,
            enforce_foreign_keys=enforce_foreign_keys,
            max_retries=max_retries,
            retry_base_delay=retry_base_delay,
            on_persistent_failure=on_persistent_failure,
            shared_lock=self._shared_lock,
        )

    @classmethod
    def from_connection(
        cls,
        conn: sqlite3.Connection,
        *,
        db_path: str | Path | None = None,
        enforce_foreign_keys: bool = False,
    ) -> "Database":
        """Envolve uma conexão sqlite3 existente (compatibilidade com Collector/Server)."""
        inst = cls(db_path=db_path, conn=conn, enforce_foreign_keys=enforce_foreign_keys)
        if db_path is not None and str(db_path) != ":memory:":
            inst.db_path = Path(db_path)
        return inst

    def _get_read_conn(self) -> sqlite3.Connection:
        if self._shared_conn is not None:
            return self._shared_conn
        conn = getattr(self._local, "conn", None)
        if conn is None:
            assert self.db_path is not None
            conn = sqlite3.connect(str(self.db_path), timeout=10.0, check_same_thread=False)
            _configure_connection(conn, is_memory=False, enforce_foreign_keys=self.enforce_foreign_keys)
            self._local.conn = conn
            with self._read_conns_lock:
                self._read_conns.append(conn)
        return conn

    def query_all(self, sql: str, params: tuple | list | dict = ()) -> list[dict[str, Any]]:
        """Executa leitura SQL em modo WAL e devolve lista de dicionários."""
        if self._shared_conn is not None:
            with self._shared_lock:
                rows = self._shared_conn.execute(sql, params).fetchall()
                return [dict(r) for r in rows]
        conn = self._get_read_conn()
        rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    def query_one(self, sql: str, params: tuple | list | dict = ()) -> dict[str, Any] | None:
        """Executa leitura SQL em modo WAL e devolve um dicionário ou None."""
        if self._shared_conn is not None:
            with self._shared_lock:
                row = self._shared_conn.execute(sql, params).fetchone()
                return dict(row) if row is not None else None
        conn = self._get_read_conn()
        row = conn.execute(sql, params).fetchone()
        return dict(row) if row is not None else None

    def write(
        self,
        fn: Callable[[sqlite3.Connection], Any],
        *,
        wait: bool = True,
        retries: int | None = None,
        description: str = "write",
    ) -> Any:
        """Enfileira escrita transacional na fila única."""
        return self.writer.submit(fn, wait=wait, retries=retries, description=description)

    def execute_write(
        self,
        sql: str,
        params: tuple | list | dict = (),
        *,
        wait: bool = True,
        description: str = "sql",
    ) -> int:
        """Executa instrução SQL de escrita via fila única."""
        return self.writer.execute(sql, params, wait=wait, description=description)

    def schema_version(self) -> int:
        row = self.query_one("PRAGMA user_version")
        return int(next(iter(row.values()))) if row else 0

    def list_tables(self) -> set[str]:
        rows = self.query_all("SELECT name FROM sqlite_master WHERE type='table'")
        return {r["name"] for r in rows}

    def backup(self, dest_path: str | Path) -> Path:
        """Realiza backup online consistente do SQLite via API nativa (.backup) (§17)."""
        dest = Path(dest_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        self.writer.flush()

        def _do_backup(conn: sqlite3.Connection) -> None:
            dst_conn = sqlite3.connect(str(dest))
            try:
                conn.backup(dst_conn)
            finally:
                dst_conn.close()

        self.write(_do_backup, description="backup")
        restrict_file_acl(dest)
        return dest

    def append_audit(self, actor: str, action: str, obj: str, detail: str = "") -> str:
        """Insere registro append-only em audit_log (§5, §16)."""
        entry_id = str(uuid.uuid4())
        now = utc_now_iso()

        def _op(conn: sqlite3.Connection) -> str:
            conn.execute(
                "INSERT INTO audit_log (id, actor, action, object, detail, at) VALUES (?, ?, ?, ?, ?, ?)",
                (entry_id, actor, action, obj, detail, now),
            )
            return entry_id

        return self.write(_op, description=f"audit:{action}")

    def enroll_system(
        self,
        root: str | Path,
        *,
        name: str | None = None,
        host_id: str | None = None,
        hostname: str | None = None,
        os_name: str | None = None,
        actor: str = "local\\cli",
    ) -> dict[str, Any]:
        """Enrola raiz de repositório e opcionalmente vincula host em system_hosts (§5, §15)."""
        root_path = Path(root).expanduser().resolve()
        if not root_path.exists() or not root_path.is_dir():
            raise ValueError(f"Raiz do repositório não existe ou não é diretório: {root_path}")
        if self.db_path is not None:
            ensure_outside_repo(self.db_path, root_path)

        canon = canonical_root(root_path)
        sys_name = name or root_path.name or "system"
        now = utc_now_iso()

        def _op(conn: sqlite3.Connection) -> dict[str, Any]:
            existing = conn.execute("SELECT id, name FROM systems WHERE root = ?", (canon,)).fetchone()
            if existing:
                system_id = existing["id"]
                conn.execute(
                    "UPDATE systems SET name = ?, state = 'enrolled', updated_at = ? WHERE id = ?",
                    (sys_name, now, system_id),
                )
            else:
                system_id = str(uuid.uuid4())
                conn.execute(
                    """INSERT INTO systems (id, root, name, state, created_at, updated_at)
                       VALUES (?, ?, ?, 'enrolled', ?, ?)""",
                    (system_id, canon, sys_name, now, now),
                )

            linked_host_id = host_id
            if linked_host_id:
                host_row = conn.execute("SELECT id FROM hosts WHERE id = ?", (linked_host_id,)).fetchone()
                if not host_row:
                    fp = hashlib.sha256(f"pending:{linked_host_id}".encode("utf-8")).hexdigest()
                    conn.execute(
                        """INSERT INTO hosts (
                            id, hostname, os, agent_version, key_fingerprint,
                            enrolled_at, last_seen_at, audit_state, state
                        ) VALUES (?, ?, ?, NULL, ?, ?, NULL, '{}', 'enrolled')""",
                        (
                            linked_host_id,
                            hostname or linked_host_id,
                            os_name or runtime_os_name(),
                            fp,
                            now,
                        ),
                    )
                conn.execute(
                    "INSERT OR IGNORE INTO system_hosts (system_id, host_id) VALUES (?, ?)",
                    (system_id, linked_host_id),
                )

            conn.execute(
                "INSERT INTO audit_log (id, actor, action, object, detail, at) VALUES (?, ?, 'enroll', ?, ?, ?)",
                (
                    str(uuid.uuid4()),
                    actor,
                    system_id,
                    f"root={canon}; host_id={linked_host_id or '-'}",
                    now,
                ),
            )
            return {
                "system_id": system_id,
                "root": canon,
                "name": sys_name,
                "host_id": linked_host_id,
                "state": "enrolled",
            }

        return self.write(_op, description="enroll_system")

    def add_approved_zone(
        self,
        system_id: str,
        host_id: str,
        path_prefix: str,
        *,
        max_tokens: int = 5,
        ttl_seconds: int = 86400,
        cooldown_seconds: int = 60,
        token_budget_hourly: int = 5000,
        approved_by: str = "local\\cli",
    ) -> dict[str, Any]:
        """Pré-autoriza uma zona sandbox para plantio reativo e registra audit_log (§5, §8)."""
        prefix = canonical_zone_prefix(path_prefix)
        if max_tokens <= 0 or ttl_seconds <= 0 or cooldown_seconds < 0 or token_budget_hourly < 0:
            raise ValueError("Parâmetros numéricos da zona inválidos.")
        now = utc_now_iso()

        def _op(conn: sqlite3.Connection) -> dict[str, Any]:
            sys_row = conn.execute("SELECT id, root FROM systems WHERE id = ?", (system_id,)).fetchone()
            if not sys_row:
                raise ValueError(f"Sistema não encontrado: {system_id}")
            host_row = conn.execute("SELECT id FROM hosts WHERE id = ?", (host_id,)).fetchone()
            if not host_row:
                raise ValueError(f"Host não encontrado: {host_id}")

            existing = conn.execute(
                "SELECT id FROM approved_zones WHERE system_id = ? AND host_id = ? AND path_prefix = ?",
                (system_id, host_id, prefix),
            ).fetchone()
            if existing:
                zone_id = existing["id"]
                conn.execute(
                    """UPDATE approved_zones SET
                         max_tokens = ?, ttl_seconds = ?, cooldown_seconds = ?,
                         token_budget_hourly = ?, state = 'active',
                         approved_by = ?, approved_at = ?
                       WHERE id = ?""",
                    (max_tokens, ttl_seconds, cooldown_seconds, token_budget_hourly, approved_by, now, zone_id),
                )
            else:
                zone_id = f"zone-{secrets.token_hex(4)}"
                conn.execute(
                    """INSERT INTO approved_zones (
                        id, system_id, host_id, path_prefix, max_tokens, ttl_seconds,
                        cooldown_seconds, token_budget_hourly, state, approved_by, approved_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)""",
                    (
                        zone_id,
                        system_id,
                        host_id,
                        prefix,
                        max_tokens,
                        ttl_seconds,
                        cooldown_seconds,
                        token_budget_hourly,
                        approved_by,
                        now,
                    ),
                )

            conn.execute(
                "INSERT OR IGNORE INTO system_hosts (system_id, host_id) VALUES (?, ?)",
                (system_id, host_id),
            )
            conn.execute(
                "INSERT INTO audit_log (id, actor, action, object, detail, at) VALUES (?, ?, 'approve_zone', ?, ?, ?)",
                (
                    str(uuid.uuid4()),
                    approved_by,
                    zone_id,
                    json.dumps(
                        {
                            "system_id": system_id,
                            "host_id": host_id,
                            "path_prefix": prefix,
                            "max_tokens": max_tokens,
                            "ttl_seconds": ttl_seconds,
                            "cooldown_seconds": cooldown_seconds,
                            "token_budget_hourly": token_budget_hourly,
                        },
                        ensure_ascii=False,
                    ),
                    now,
                ),
            )
            return {
                "id": zone_id,
                "system_id": system_id,
                "host_id": host_id,
                "path_prefix": prefix,
                "max_tokens": max_tokens,
                "ttl_seconds": ttl_seconds,
                "cooldown_seconds": cooldown_seconds,
                "token_budget_hourly": token_budget_hourly,
                "state": "active",
                "approved_by": approved_by,
                "approved_at": now,
            }

        return self.write(_op, description="add_approved_zone")

    def list_approved_zones(
        self,
        *,
        system_id: str | None = None,
        host_id: str | None = None,
        active_only: bool = False,
    ) -> list[dict[str, Any]]:
        """Lista zonas aprovadas com filtros opcionais."""
        clauses = []
        params: list[Any] = []
        if system_id:
            clauses.append("system_id = ?")
            params.append(system_id)
        if host_id:
            clauses.append("host_id = ?")
            params.append(host_id)
        if active_only:
            clauses.append("state = 'active'")
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        return self.query_all(f"SELECT * FROM approved_zones{where} ORDER BY approved_at DESC", params)

    def purge_retention(
        self,
        retention_days: int = 90,
        *,
        actor: str = "system",
        dry_run: bool = False,
        now: datetime | None = None,
    ) -> dict[str, int | str | bool]:
        """Expurga alarmes e sessões encerradas além da janela de retenção com auditoria (§18)."""
        if retention_days <= 0:
            raise ValueError("retention_days deve ser positivo.")
        curr = now or datetime.now(timezone.utc)
        cutoff = utc_now_iso(curr - timedelta(days=retention_days))

        if dry_run:
            alm_row = self.query_one("SELECT COUNT(*) AS cnt FROM alarms WHERE occurred_at < ?", (cutoff,))
            ses_row = self.query_one(
                "SELECT COUNT(*) AS cnt FROM callback_sessions WHERE last_seen_at < ?",
                (cutoff,),
            )
            return {
                "dry_run": True,
                "cutoff": cutoff,
                "alarms_deleted": int(alm_row["cnt"]) if alm_row else 0,
                "sessions_deleted": int(ses_row["cnt"]) if ses_row else 0,
            }

        def _op(conn: sqlite3.Connection) -> dict[str, int | str | bool]:
            alm_cur = conn.execute("DELETE FROM alarms WHERE occurred_at < ?", (cutoff,))
            ses_cur = conn.execute("DELETE FROM callback_sessions WHERE last_seen_at < ?", (cutoff,))
            alm_del = alm_cur.rowcount
            ses_del = ses_cur.rowcount
            conn.execute(
                "INSERT INTO audit_log (id, actor, action, object, detail, at) VALUES (?, ?, 'purge_retention', 'database', ?, ?)",
                (
                    str(uuid.uuid4()),
                    actor,
                    f"cutoff={cutoff}; alarms={alm_del}; sessions={ses_del}",
                    utc_now_iso(curr),
                ),
            )
            return {
                "dry_run": False,
                "cutoff": cutoff,
                "alarms_deleted": alm_del,
                "sessions_deleted": ses_del,
            }

        return self.write(_op, description="purge_retention")

    def close(self) -> None:
        self.writer.close()
        with self._read_conns_lock:
            for c in self._read_conns:
                try:
                    c.close()
                except Exception:
                    pass
            self._read_conns.clear()
        if self._owns_shared and self._shared_conn is not None:
            try:
                self._shared_conn.close()
            except Exception:
                pass


def init_storage(
    *,
    db_path: str | Path | None = None,
    config_path: str | Path | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Inicializa diretórios, config.toml padrão e banco SQLite WAL com ACLs restritas (§15)."""
    target_db = Path(db_path) if db_path else default_db_path()
    target_cfg = Path(config_path) if config_path else default_config_path()

    result: dict[str, Any] = {
        "ok": True,
        "dry_run": dry_run,
        "db_path": str(target_db),
        "config_path": str(target_cfg),
        "schema_version": LATEST_SCHEMA_VERSION,
        "config_created": False,
    }
    if dry_run:
        return result

    target_db.parent.mkdir(parents=True, exist_ok=True)
    restrict_dir_acl(target_db.parent)

    db = Database(target_db)
    try:
        result["schema_version"] = db.schema_version()
        db.append_audit("local\\cli", "init", str(target_db), f"config={target_cfg}")
    finally:
        db.close()

    restrict_db_files(target_db)

    target_cfg.parent.mkdir(parents=True, exist_ok=True)
    restrict_dir_acl(target_cfg.parent)
    if not target_cfg.exists():
        cfg_body = (
            "# MelliWIRE Configuration\n"
            "[control_plane]\n"
            'host = "127.0.0.1"\n'
            "port = 8787\n"
            f'db_path = "{str(target_db).replace(chr(92), "/")}"\n'
            "retention_days = 90\n\n"
            "[agent]\n"
            "heartbeat_interval_seconds = 30\n"
            "recon_threshold = 3\n"
            "recon_window_seconds = 30\n"
        )
        target_cfg.write_text(cfg_body, encoding="utf-8")
        restrict_file_acl(target_cfg)
        result["config_created"] = True

    return result

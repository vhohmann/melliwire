"""Adaptador e extensão segura do banco SQLite do Melliwire."""

import os
import sqlite3
import threading
from pathlib import Path

from honeywire.store import SCHEMA as BASE_SCHEMA

EXTENSIONS_SCHEMA = """
CREATE TABLE IF NOT EXISTS callback_sessions (
  id           TEXT PRIMARY KEY,
  token_id     TEXT NOT NULL,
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
  token_id      TEXT,
  host_id       TEXT,
  session_id    TEXT,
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
  host_id     TEXT NOT NULL,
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

CREATE TABLE IF NOT EXISTS system_hosts (
  system_id TEXT NOT NULL,
  host_id   TEXT NOT NULL,
  PRIMARY KEY (system_id, host_id)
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

_WRITE_LOCK = threading.RLock()


def ensure_schema(conn: sqlite3.Connection) -> None:
    """Garante que todas as tabelas base e estendidas existam."""
    with _WRITE_LOCK:
        # Cria as tabelas do Honeywire caso não existam
        row = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='systems'").fetchone()
        if not row:
            conn.executescript(BASE_SCHEMA)
        # Cria as tabelas do Melliwire (Collector, Callback, Audit)
        conn.executescript(EXTENSIONS_SCHEMA)
        conn.commit()


def get_connection(path: str | Path | None = None) -> sqlite3.Connection:
    """Abre conexão com SQLite em modo WAL com PRAGMAs seguros."""
    if path is None:
        target = ":memory:"
    else:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(target, timeout=10.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    if str(target) != ":memory:":
        try:
            conn.execute("PRAGMA journal_mode = WAL")
        except sqlite3.OperationalError:
            pass
    conn.execute("PRAGMA busy_timeout = 5000")
    ensure_schema(conn)
    return conn

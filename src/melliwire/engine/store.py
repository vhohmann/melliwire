"""Guarda os dados num arquivo."""

import os
import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE systems (
  id            TEXT PRIMARY KEY,
  root          TEXT NOT NULL UNIQUE,
  name          TEXT NOT NULL,
  state         TEXT NOT NULL,
  created_at    TEXT NOT NULL,
  updated_at    TEXT NOT NULL
);

CREATE TABLE hosts (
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

CREATE TABLE digests (
  id           TEXT PRIMARY KEY,
  system_id    TEXT NOT NULL REFERENCES systems(id),
  content_hash TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  created_at   TEXT NOT NULL
);

CREATE TABLE approved_zones (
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

CREATE TABLE proposals (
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

CREATE TABLE tokens (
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


def _restrict(path: Path) -> None:
    for candidate in (path, Path(str(path) + "-wal"), Path(str(path) + "-shm")):
        if candidate.exists():
            try:
                os.chmod(candidate, 0o600)
            except OSError:
                pass


def connect(path: str | Path) -> sqlite3.Connection:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    if conn.execute("PRAGMA user_version").fetchone()[0] == 0:
        conn.executescript(SCHEMA)
        conn.execute("PRAGMA user_version = 1")
        conn.commit()
    _restrict(path)
    return conn

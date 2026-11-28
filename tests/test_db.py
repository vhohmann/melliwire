"""Testes unitários de persistência SQLite WAL, migrações, fila única e segredos (§5, §12.4, §16)."""

import os
import sqlite3
import threading
from datetime import datetime, timedelta, timezone

import pytest

from melliwire.engine.store import connect as legacy_connect
from melliwire.db import (
    LATEST_SCHEMA_VERSION,
    OFFICIAL_TABLES,
    Database,
    WriteQueue,
    canonical_zone_prefix,
    get_connection,
    get_schema_version,
    init_storage,
    migrate,
    parse_ttl_seconds,
    utc_now_iso,
)
from melliwire.secrets_store import (
    ACL_PREFIX,
    DPAPI_PREFIX,
    SecretFileStore,
    ensure_outside_repo,
    is_acl_restricted,
    protect_secret,
    unprotect_secret,
)


def test_all_11_official_tables_and_user_version(tmp_path):
    db_file = tmp_path / "melliwire.db"
    db = Database(db_file)
    try:
        assert db.schema_version() == LATEST_SCHEMA_VERSION
        tables = db.list_tables()
        for table in OFFICIAL_TABLES:
            assert table in tables, f"Tabela oficial ausente: {table}"
        assert "enroll_codes" in tables
        assert "host_keys" in tables

        # Confirma modo WAL e ACL restrita no POSIX
        mode_row = db.query_one("PRAGMA journal_mode")
        assert next(iter(mode_row.values())).lower() == "wal"
        if os.name != "nt":
            assert is_acl_restricted(db_file)
    finally:
        db.close()


def test_migration_from_legacy_honeywire_v1_preserves_data(tmp_path):
    db_file = tmp_path / "legacy.sqlite"
    legacy_conn = legacy_connect(db_file)
    now = utc_now_iso()
    legacy_conn.execute(
        "INSERT INTO systems (id, root, name, state, created_at, updated_at) VALUES ('sys-legacy', '/tmp/r', 'r', 'enrolled', ?, ?)",
        (now, now),
    )
    legacy_conn.commit()
    assert get_schema_version(legacy_conn) == 1
    legacy_conn.close()

    # Abre via Melliwire Database -> migra automaticamente v1 -> v3 sem perder dados
    db = Database(db_file)
    try:
        assert db.schema_version() == LATEST_SCHEMA_VERSION
        row = db.query_one("SELECT * FROM systems WHERE id = 'sys-legacy'")
        assert row is not None
        assert row["name"] == "r"
        for table in OFFICIAL_TABLES:
            assert table in db.list_tables()
    finally:
        db.close()

    # Migração é idempotente
    conn = get_connection(db_file)
    try:
        assert migrate(conn) == LATEST_SCHEMA_VERSION
    finally:
        conn.close()


def test_audit_log_is_strictly_append_only(tmp_path):
    db = Database(tmp_path / "audit.db")
    try:
        entry_id = db.append_audit("local\\operator", "approve", "PROP-1", "ok")
        assert db.query_one("SELECT * FROM audit_log WHERE id = ?", (entry_id,)) is not None

        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            db.execute_write("UPDATE audit_log SET detail = 'tampered' WHERE id = ?", (entry_id,))

        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            db.execute_write("DELETE FROM audit_log WHERE id = ?", (entry_id,))
    finally:
        db.close()


def test_foreign_keys_enforced_on_database(tmp_path):
    db = Database(tmp_path / "fk.db", enforce_foreign_keys=True)
    try:
        with pytest.raises(sqlite3.IntegrityError):
            db.execute_write(
                """INSERT INTO approved_zones (
                    id, system_id, host_id, path_prefix, max_tokens, ttl_seconds,
                    cooldown_seconds, token_budget_hourly, state, approved_by, approved_at
                ) VALUES ('z1', 'missing-sys', 'missing-host', 'sandbox', 5, 3600, 60, 1000, 'active', 'op', ?)""",
                (utc_now_iso(),),
            )
    finally:
        db.close()


def test_single_writer_queue_concurrent_writes_and_reads(tmp_path):
    db = Database(tmp_path / "concurrent.db")
    errors = []
    num_threads = 12
    writes_per_thread = 25

    def writer_task(tid: int):
        try:
            for i in range(writes_per_thread):
                db.append_audit(f"worker-{tid}", "plant", f"TOK-{tid}-{i}", f"seq={i}")
        except Exception as exc:
            errors.append(exc)

    def reader_task():
        try:
            for _ in range(40):
                db.query_one("SELECT COUNT(*) AS cnt FROM audit_log")
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=writer_task, args=(t,)) for t in range(num_threads)]
    threads += [threading.Thread(target=reader_task) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15)

    try:
        assert not errors, f"Erros sob concorrência: {errors}"
        row = db.query_one("SELECT COUNT(*) AS cnt FROM audit_log")
        assert row["cnt"] == num_threads * writes_per_thread
        assert db.writer.writes_failed == 0
    finally:
        db.close()


def test_write_queue_retries_transient_error_and_alerts_on_persistent_failure(tmp_path):
    alerts = []
    wq = WriteQueue(
        tmp_path / "retry.db",
        max_retries=2,
        retry_base_delay=0.005,
        on_persistent_failure=alerts.append,
    )
    try:
        # 1. Falha transitória (2x OperationalError, sucesso na 3ª tentativa)
        attempts = {"n": 0}

        def flaky_write(conn):
            attempts["n"] += 1
            if attempts["n"] < 3:
                raise sqlite3.OperationalError("database is locked")
            conn.execute(
                "INSERT INTO audit_log (id, actor, action, object, detail, at) VALUES ('ok-1', 'sys', 'verify', 'db', 'recovered', ?)",
                (utc_now_iso(),),
            )
            return "recovered"

        assert wq.submit(flaky_write, description="flaky_op") == "recovered"
        assert attempts["n"] == 3
        assert wq.writes_retried == 2
        assert wq.writes_failed == 0

        # 2. Falha persistente -> esgota retries e emite alarme local de saúde (§12.4)
        def always_locked(_conn):
            raise sqlite3.OperationalError("disk I/O error")

        with pytest.raises(sqlite3.OperationalError, match="disk I/O error"):
            wq.submit(always_locked, description="broken_op")

        assert wq.writes_failed == 1
        assert len(alerts) == 1
        assert alerts[0]["origin"] == "blind"
        assert alerts[0]["severity"] == "high"
        assert "broken_op" in alerts[0]["dedupe_key"]
        assert len(wq.health_alarms) == 1
    finally:
        wq.close()

    # Confirma que o alarme local de saúde também foi persistido na tabela alarms
    conn = get_connection(tmp_path / "retry.db")
    try:
        alm = conn.execute("SELECT * FROM alarms WHERE origin = 'blind' AND kind = 'blind'").fetchone()
        assert alm is not None
        assert alm["severity"] == "high"
    finally:
        conn.close()


def test_enroll_system_zones_and_db_outside_repo_policy(tmp_path):
    repo = tmp_path / "my_repo"
    repo.mkdir()
    db_file = tmp_path / "control_plane" / "melliwire.db"

    # Recusa banco dentro da raiz do repositório
    with pytest.raises(ValueError, match="nao pode ficar dentro da raiz"):
        ensure_outside_repo(repo / "melliwire.db", repo)

    db = Database(db_file)
    try:
        enrolled = db.enroll_system(repo, host_id="host-win-01", hostname="SRV-01", os_name="windows")
        sys_id = enrolled["system_id"]
        assert enrolled["host_id"] == "host-win-01"

        # Recusa zone escape
        with pytest.raises(ValueError):
            canonical_zone_prefix("../outside")
        with pytest.raises(ValueError):
            canonical_zone_prefix("/etc/passwd")

        zone = db.add_approved_zone(
            sys_id,
            "host-win-01",
            "deploy/sandbox/",
            max_tokens=4,
            ttl_seconds=parse_ttl_seconds("24h"),
            cooldown_seconds=30,
            token_budget_hourly=2000,
        )
        assert zone["path_prefix"] == "deploy/sandbox"
        assert zone["ttl_seconds"] == 86400

        zones = db.list_approved_zones(system_id=sys_id, active_only=True)
        assert len(zones) == 1
        assert zones[0]["id"] == zone["id"]

        # Confirma audit_log append para enroll e approve_zone
        actions = [r["action"] for r in db.query_all("SELECT action FROM audit_log ORDER BY at ASC")]
        assert "enroll" in actions
        assert "approve_zone" in actions
    finally:
        db.close()


def test_retention_purge_backup_and_init_storage(tmp_path):
    db_file = tmp_path / "data" / "melliwire.db"
    cfg_file = tmp_path / "cfg" / "config.toml"

    dry = init_storage(db_path=db_file, config_path=cfg_file, dry_run=True)
    assert dry["dry_run"] is True
    assert not db_file.exists()

    real = init_storage(db_path=db_file, config_path=cfg_file, dry_run=False)
    assert real["ok"] is True
    assert real["config_created"] is True
    assert db_file.exists() and cfg_file.exists()
    if os.name != "nt":
        assert is_acl_restricted(cfg_file)

    db = Database(db_file, enforce_foreign_keys=False)
    try:
        now = datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)
        old_ts = utc_now_iso(now - timedelta(days=120))
        new_ts = utc_now_iso(now - timedelta(days=5))

        db.execute_write(
            """INSERT INTO alarms (id, origin, severity, kind, dedupe_key, occurred_at, received_at, state)
               VALUES ('alm-old', 'file', 'medium', 'read', 'k1', ?, ?, 'closed')""",
            (old_ts, old_ts),
        )
        db.execute_write(
            """INSERT INTO alarms (id, origin, severity, kind, dedupe_key, occurred_at, received_at, state)
               VALUES ('alm-new', 'file', 'high', 'tamper', 'k2', ?, ?, 'new')""",
            (new_ts, new_ts),
        )

        dry_purge = db.purge_retention(retention_days=90, dry_run=True, now=now)
        assert dry_purge["alarms_deleted"] == 1

        res = db.purge_retention(retention_days=90, dry_run=False, now=now)
        assert res["alarms_deleted"] == 1
        remaining = [r["id"] for r in db.query_all("SELECT id FROM alarms")]
        assert remaining == ["alm-new"]

        backup_path = tmp_path / "backups" / "snapshot.db"
        db.backup(backup_path)
        assert backup_path.exists()
        bconn = sqlite3.connect(str(backup_path))
        try:
            assert bconn.execute("SELECT COUNT(*) FROM alarms").fetchone()[0] == 1
        finally:
            bconn.close()
    finally:
        db.close()


def test_secret_protection_acl_dpapi_and_file_store(tmp_path):
    # Backend ACL
    enc_acl = protect_secret("super-host-key-123", backend="acl")
    assert enc_acl.startswith(ACL_PREFIX)
    assert "super-host-key-123" not in enc_acl
    assert unprotect_secret(enc_acl) == "super-host-key-123"

    # Backend DPAPI (simulado para validar contrato cross-platform)
    fake_protect = lambda b: bytes(x ^ 0x5A for x in b)
    fake_unprotect = lambda b: bytes(x ^ 0x5A for x in b)
    enc_dpapi = protect_secret("win-secret-xyz", backend="dpapi", dpapi_protect=fake_protect)
    assert enc_dpapi.startswith(DPAPI_PREFIX)
    assert unprotect_secret(enc_dpapi, dpapi_unprotect=fake_unprotect) == "win-secret-xyz"

    # Retrocompatibilidade com valor legado em texto claro
    assert unprotect_secret("legacy-plain-key") == "legacy-plain-key"

    # SecretFileStore atômico e restrito
    sec_file = tmp_path / "agent_state" / "credentials.json"
    store = SecretFileStore(sec_file, backend="dpapi", dpapi_protect=fake_protect, dpapi_unprotect=fake_unprotect)
    store.save({"host_id": "host-01", "host_key": "k-secret-999", "collector_url": "http://127.0.0.1:8787"})
    raw_disk = sec_file.read_text(encoding="utf-8")
    assert "k-secret-999" not in raw_disk
    assert DPAPI_PREFIX in raw_disk
    loaded = store.load()
    assert loaded["host_id"] == "host-01"
    assert loaded["host_key"] == "k-secret-999"
    if os.name != "nt":
        assert is_acl_restricted(sec_file)


def test_parse_ttl_seconds():
    assert parse_ttl_seconds("24h") == 86400
    assert parse_ttl_seconds("30m") == 1800
    assert parse_ttl_seconds("45s") == 45
    assert parse_ttl_seconds("2d") == 172800
    assert parse_ttl_seconds(120) == 120
    with pytest.raises(ValueError):
        parse_ttl_seconds("0h")
    with pytest.raises(ValueError):
        parse_ttl_seconds("invalid")

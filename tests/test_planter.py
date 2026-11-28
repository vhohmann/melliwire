import hashlib
import re
import uuid
from datetime import datetime, timedelta, timezone

from melliwire.engine.planter import create_exclusive, crockford, plant, render, verify
from melliwire.engine.redact import looks_secret
from melliwire.engine.store import connect

from test_digest import CREATED, enroll, git_repo

_ALPH = set("0123456789ABCDEFGHJKMNPQRSTVWXYZ")
KEY = b"0123456789abcdef"


def _prepare(tmp_path):
    root = git_repo(tmp_path)
    conn = connect(tmp_path / "hw.sqlite")
    system_id = enroll(conn, root)
    conn.execute(
        "INSERT INTO digests (id, system_id, content_hash, payload_json, created_at) VALUES (?,?,?,?,?)",
        ("dig-1", system_id, "abc", '{"holes":[]}', CREATED),
    )
    host_id = str(uuid.uuid4())
    conn.execute(
        """INSERT INTO hosts (
            id, hostname, os, key_fingerprint, enrolled_at, state
        ) VALUES (?,?,?,?,?,?)""",
        (host_id, "local", "windows", "fp", CREATED, "enrolled"),
    )
    conn.execute(
        """INSERT INTO approved_zones (
            id, system_id, host_id, path_prefix, max_tokens, ttl_seconds,
            cooldown_seconds, token_budget_hourly, state, approved_by, approved_at
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
        ("zone-1", system_id, host_id, "local", 5, 60, 0, 10, "active", "op", CREATED),
    )
    conn.commit()
    return conn, system_id, root


def _decoy():
    return {
        "path": "docs/a.md",
        "style": "doc",
        "suggested_name": "../evil",
        "reason": "because",
        "kind": "decoy",
        "trigger_reason": "static",
    }


def test_id_has_no_fixed_prefix_and_hmac_hides_the_secret(tmp_path):
    left = crockford(b"\x00" * 16)
    right = crockford(b"\xff" * 16)
    assert left != right
    assert left[0] != right[0]
    assert not left.startswith("HW")
    assert set(left) <= _ALPH and len(left) == 26
    conn, system_id, root = _prepare(tmp_path)
    token_id = plant(conn, system_id=system_id, root=root, item=_decoy(), approved=True, hmac_key=KEY)
    assert re.fullmatch(r"[0-9A-HJKMNP-TV-Z]{26}", token_id)
    row = conn.execute("SELECT secret_hmac, path, state, expires_at FROM tokens WHERE id = ?", (token_id,)).fetchone()
    text = (root / "docs" / "a.md").read_text(encoding="utf-8")
    assert token_id in text
    assert not looks_secret(text)
    assert row["secret_hmac"] not in text
    assert len(row["secret_hmac"]) == 64
    assert row["state"] == "planted"
    assert row["expires_at"] is None
    assert row["path"].endswith("a.md")
    assert not (root / "evil").exists()


def test_local_secret_is_in_the_file_not_the_hmac(tmp_path):
    conn, system_id, root = _prepare(tmp_path)
    item = {
        "path": "local/a.env",
        "style": "env",
        "suggested_name": "a",
        "reason": "r",
        "kind": "local",
        "trigger_reason": "recon",
        "zone_id": "zone-1",
    }
    token_id = plant(conn, system_id=system_id, root=root, item=item, approved=False, hmac_key=KEY)
    lines = (root / "local" / "a.env").read_text(encoding="utf-8").splitlines()
    secret = lines[1]
    stored = conn.execute("SELECT secret_hmac FROM tokens WHERE id = ?", (token_id,)).fetchone()[0]
    assert secret not in stored
    assert secret.encode() not in bytes.fromhex(stored)
    dumped = " ".join(str(value) for row in conn.execute("SELECT * FROM tokens") for value in tuple(row))
    assert secret not in dumped


def test_exclusive_create_does_not_overwrite(tmp_path, monkeypatch):
    conn, system_id, root = _prepare(tmp_path)
    target = root / "sandbox" / "c.md"
    real = create_exclusive

    def race(path, data):
        path.write_bytes(b"keep")
        return real(path, data)

    monkeypatch.setattr("melliwire.engine.planter.create_exclusive", race)
    item = {
        "path": "sandbox/c.md",
        "style": "doc",
        "suggested_name": "c",
        "reason": "r",
        "kind": "local",
        "trigger_reason": "static",
    }
    try:
        plant(conn, system_id=system_id, root=root, item=item, approved=True, hmac_key=KEY)
    except FileExistsError:
        pass
    else:
        raise AssertionError("overwrite")
    assert target.read_bytes() == b"keep"
    assert conn.execute("SELECT state FROM tokens").fetchone()[0] == "planting"


def test_ttl_removes_intact_and_keeps_tampered(tmp_path):
    conn, system_id, root = _prepare(tmp_path)
    moment = datetime(2026, 1, 2, tzinfo=timezone.utc)
    intact = {
        "path": "local/intact.env",
        "style": "env",
        "suggested_name": "i",
        "reason": "r",
        "kind": "local",
        "trigger_reason": "recon",
        "zone_id": "zone-1",
    }
    dirty = {
        "path": "local/dirty.env",
        "style": "env",
        "suggested_name": "d",
        "reason": "r",
        "kind": "local",
        "trigger_reason": "recon",
        "zone_id": "zone-1",
    }
    plant(conn, system_id=system_id, root=root, item=intact, approved=False, hmac_key=KEY, now=moment)
    plant(conn, system_id=system_id, root=root, item=dirty, approved=False, hmac_key=KEY, now=moment)
    dirty_path = root / "local" / "dirty.env"
    dirty_path.write_bytes(b"changed")
    later = moment + timedelta(seconds=120)
    report = {row["id"]: row["state"] for row in verify(conn, system_id=system_id, root=root, now=later)}
    assert set(report.values()) == {"expired", "tampered"}
    assert not (root / "local" / "intact.env").exists()
    assert dirty_path.read_bytes() == b"changed"
    states = {row["state"] for row in conn.execute("SELECT state FROM tokens")}
    assert states == {"expired", "tampered"}


def test_static_plant_requires_approval(tmp_path):
    conn, system_id, root = _prepare(tmp_path)
    try:
        plant(conn, system_id=system_id, root=root, item=_decoy(), approved=False, hmac_key=KEY)
    except ValueError as exc:
        assert str(exc) == "not approved"
    else:
        raise AssertionError("planted")
    assert list(root.glob("docs/*")) == []
    assert conn.execute("SELECT COUNT(*) FROM tokens").fetchone()[0] == 0


def test_missing_file_is_marked(tmp_path):
    conn, system_id, root = _prepare(tmp_path)
    token_id = plant(conn, system_id=system_id, root=root, item=_decoy(), approved=True, hmac_key=KEY)
    (root / "docs" / "a.md").unlink()
    assert verify(conn, system_id=system_id, root=root)[0]["state"] == "missing"
    assert conn.execute("SELECT state FROM tokens WHERE id = ?", (token_id,)).fetchone()[0] == "missing"


def test_render_decoy_has_no_scanner_key():
    text = render("k8s", "ABC", "sk_live_should_not_appear", "decoy").decode()
    assert "sk_live_" not in text
    assert hashlib.sha256(text.encode()).hexdigest()

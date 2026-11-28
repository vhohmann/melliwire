import os
import subprocess
from datetime import datetime, timedelta, timezone

import pytest

from melliwire.engine.validator import validate

from test_digest import git_repo


NOW = datetime(2026, 1, 2, tzinfo=timezone.utc)
ZONE = {
    "id": "zone-1",
    "path_prefix": "local",
    "state": "active",
    "max_tokens": 5,
    "cooldown_seconds": 0,
}


def _item(**kwargs):
    item = {
        "path": "docs/a.md",
        "style": "doc",
        "suggested_name": "a",
        "reason": "because",
        "kind": "decoy",
        "trigger_reason": "static",
    }
    item.update(kwargs)
    return item


def _errors(root, items, **kwargs):
    return [row["error"] for row in validate(items, root=root, holes=kwargs.pop("holes", []), tokens=kwargs.pop("tokens", []), now=NOW, **kwargs)]


def test_rejects_escape_denylist_exists_and_style(tmp_path):
    root = git_repo(tmp_path)
    (root / "docs" / "a.md").write_text("x", encoding="utf-8")
    errors = _errors(root, [
        _item(path="../x.md"),
        _item(path="C:/Windows/note.md"),
        _item(path=".git/hooks/p.md"),
        _item(path="docs/a.md"),
        _item(path="docs/b.exe", style="doc"),
        _item(style="nope"),
    ])
    assert errors == ["path", "path", "denylist", "exists", "denylist", "style"]


def test_limits_holes_and_zone(tmp_path):
    root = git_repo(tmp_path)
    (root / "notes").mkdir(exist_ok=True)
    tokens = [
        {"path": "docs/a.md", "rel": "docs/a.md", "state": "planted", "zone_id": None, "planted_at": None},
        {"path": "local/a.txt", "rel": "local/a.txt", "state": "planted", "zone_id": "zone-1", "planted_at": None},
        {"path": "local/b.txt", "rel": "local/b.txt", "state": "planted", "zone_id": "zone-1", "planted_at": None},
    ]
    many = [
        {"path": f"d{i}/a.txt", "rel": f"d{i}/a.txt", "state": "planted", "zone_id": None, "planted_at": None}
        for i in range(15)
    ]
    assert _errors(root, [_item(path="notes/a.md")], tokens=tokens) == ["basename"]
    assert _errors(root, [_item(path="local/c.txt", style="env", kind="local")], tokens=tokens) == ["directory"]
    assert _errors(root, [_item(path="sandbox/new.txt", style="env", kind="local")], tokens=many) == ["repo"]
    assert _errors(root, [_item(path="src/hole/a.md")], holes=["src/hole"]) == ["uncovered"]
    assert _errors(
        root,
        [_item(path="other/a.md", style="env", kind="local", trigger_reason="recon", zone_id="zone-1")],
        zone=ZONE,
    ) == ["zone escape"]
    assert _errors(
        root,
        [_item(path="local/fresh.txt", style="env", kind="local", trigger_reason="recon", zone_id="zone-1")],
        zone=ZONE,
    ) == [None]
    assert _errors(root, [_item(path="docs/key.md", style="env", kind="decoy")]) == ["decoy style"]
    assert _errors(root, [_item(suggested_name="AKIAIOSFODNN7EXAMPLE")]) == ["secret name"]
    one = [tokens[1]]
    full = {**ZONE, "max_tokens": 1}
    assert _errors(
        root,
        [_item(path="local/fresh.txt", style="env", kind="local", trigger_reason="recon", zone_id="zone-1")],
        tokens=one,
        zone=full,
    ) == ["max_tokens"]
    recent = [{
        "path": "local/old.txt",
        "rel": "local/old.txt",
        "state": "expired",
        "zone_id": "zone-1",
        "planted_at": (NOW - timedelta(seconds=10)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }]
    cooling = {**ZONE, "cooldown_seconds": 3600}
    assert _errors(
        root,
        [_item(path="local/fresh.txt", style="env", kind="local", trigger_reason="recon", zone_id="zone-1")],
        tokens=recent,
        zone=cooling,
    ) == ["cooldown"]


def test_symlink_escape(tmp_path):
    root = git_repo(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    link = root / "local" / "jump"
    try:
        os.symlink(outside, link, target_is_directory=True)
    except OSError:
        made = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(outside)], capture_output=True)
        if made.returncode != 0:
            pytest.skip("symlink")
    assert _errors(
        root,
        [_item(path="local/jump/a.txt", style="env", kind="local")],
    ) == ["symlink"]

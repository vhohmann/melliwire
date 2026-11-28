import json
import subprocess
import uuid
from pathlib import Path

from melliwire.engine.map_adapter import build_digest, save_digest
from melliwire.engine.redact import SecretInDigest
from melliwire.engine.store import connect

CREATED = "2026-01-01T00:00:00Z"


def enroll(conn, root: Path) -> str:
    system_id = str(uuid.uuid4())
    conn.execute(
        "INSERT INTO systems (id, root, name, state, created_at, updated_at) VALUES (?,?,?,?,?,?)",
        (system_id, str(root), "demo", "enrolled", CREATED, CREATED),
    )
    conn.commit()
    return system_id


def git_repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    subprocess.run(["git", "init"], cwd=root, check=True, capture_output=True)
    (root / ".gitignore").write_text("local/\nother/\nsandbox/\n", encoding="utf-8")
    for name in ("docs", "local", "other", "sandbox", "notes"):
        (root / name).mkdir()
    return root


def test_digest_drops_snippets_and_redacts(tmp_path):
    root = tmp_path / "repo"
    (root / "pkg").mkdir(parents=True)
    (root / "node_modules").mkdir()
    (root / "node_modules" / ".env").write_text("AKIAIOSFODNN7EXAMPLE\n", encoding="utf-8")
    (root / ".env").write_text("AKIAIOSFODNN7EXAMPLE\n", encoding="utf-8")
    calls = []

    def runner(tool, **kwargs):
        calls.append(tool)
        if tool == "list_projects":
            return {"projects": [{"name": "demo", "root_path": str(root.resolve())}]}
        if tool == "get_architecture":
            return {
                "languages": ["python"],
                "hotspots": [{
                    "path": str(root.resolve() / "10.1.2.3" / "app.py"),
                    "snippet": "REAL_CODE_MARKER\nAKIAIOSFODNN7EXAMPLE",
                }],
                "routes": [{"path": "/home/alice/notes"}],
            }
        if tool == "search_code":
            return {"results": [{"path": "config/app.yaml", "preview": "AKIAIOSFODNN7EXAMPLE"}]}
        if tool == "trace_path":
            return {"paths": [{"path": "svc/api"}]}
        if tool == "check_index_coverage":
            return {"gaps": ["src/hole"]}
        raise AssertionError(tool)

    payload = build_digest(root, runner=runner)
    raw = json.dumps(payload)
    assert "AKIA" not in raw
    assert "REAL_CODE_MARKER" not in raw
    assert "alice" not in raw
    assert "<repo>" in raw
    assert "<user>" in raw
    assert "<host>" in raw
    assert payload["holes"] == ["src/hole"]
    assert "config/app.yaml" in payload["configs"]
    assert "node_modules" not in payload["tree"][0]["dirs"]
    assert "index_repository" not in calls
    conn = connect(tmp_path / "hw.sqlite")
    names = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert names == {"systems", "hosts", "digests", "approved_zones", "proposals", "tokens"}
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 1
    system_id = enroll(conn, root)
    save_digest(conn, system_id, payload, created_at=CREATED)
    assert conn.execute("SELECT COUNT(*) FROM digests").fetchone()[0] == 1


def test_call_trace_uses_the_qualified_name(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    qualified = "C-Users-demo.pkg.main"
    seen = []

    def runner(tool, **kwargs):
        if tool == "list_projects":
            return {"projects": [{"name": "demo", "root_path": str(root.resolve())}]}
        if tool == "get_architecture":
            return {"entry_points": {"cols": ["qn"], "rows": [[qualified]]}}
        if tool == "trace_path" and kwargs.get("mode") == "calls":
            seen.append(kwargs.get("function_name"))
            if kwargs.get("function_name") != qualified:
                return {"status": "ambiguous", "message": "4 matches", "suggestions": []}
            return {"callees": {"groups": [{"qn_prefix": "C-Users-demo.pkg", "rows": [["load", 1]]}]}}
        return {}

    payload = build_digest(root, runner=runner)
    assert seen == [qualified]
    assert payload["calls"] == ["pkg.main -> pkg.load"]


def test_secret_in_a_kept_path_drops_the_digest(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()

    def runner(tool, **kwargs):
        if tool == "list_projects":
            return {"projects": [{"name": "demo", "root_path": str(root.resolve())}]}
        if tool == "search_code":
            return {"results": [{"path": "AKIAIOSFODNN7EXAMPLE"}]}
        if tool == "check_index_coverage":
            return {"gaps": []}
        return {}

    try:
        build_digest(root, runner=runner)
    except SecretInDigest:
        return
    raise AssertionError("secret kept")

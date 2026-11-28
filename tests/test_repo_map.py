import json
import threading
import time

from melliwire.engine.__main__ import MapError
from melliwire.engine.store import connect
from melliwire.engine.ui import map_view
from melliwire.db import ensure_schema
from melliwire.web.mock_server import ConsoleDataProvider, bait_places

from test_digest import CREATED, enroll, git_repo


def _wait(provider, status):
    for _ in range(50):
        if provider.get_repo_map()["status"] == status:
            return
        time.sleep(0.01)
    raise AssertionError(provider.get_repo_map()["status"])


def test_console_map_follows_the_folder(monkeypatch):
    provider = ConsoleDataProvider(mock=True)
    assert provider.get_repo_map()["status"] == "Choose a folder."
    assert provider.get_repo_map()["empty"] is True
    assert provider.start_repo_map("  ")["status"] == "Choose a folder."

    def missing(_path):
        raise MapError("A pasta não existe.")

    monkeypatch.setattr("melliwire.engine.__main__.map_folder", missing)
    provider.start_repo_map(r"C:\nope")
    _wait(provider, "A pasta não existe.")
    assert provider.get_repo_map()["empty"] is True

    started = threading.Event()
    release = threading.Event()
    calls = []

    def fake(path):
        calls.append(path)
        started.set()
        assert release.wait(2)
        return {
            "languages": ["Python"],
            "configs": ["README.md"],
            "calls": ["main -> run"],
            "tree": [{"path": "src", "dirs": []}],
            "holes": [],
        }

    monkeypatch.setattr("melliwire.engine.__main__.map_folder", fake)
    first = provider.start_repo_map(r"C:\repo")
    assert first["status"] == "Mapping."
    assert first["empty"] is True
    assert started.wait(2)
    second = provider.start_repo_map(r"C:\other")
    assert second["status"] == "Mapping."
    assert calls == [r"C:\repo"]
    release.set()
    _wait(provider, "Map ready.")
    view = provider.get_repo_map()
    assert view["empty"] is False
    assert any(section["lines"] == ["Python"] for section in view["sections"])


def test_bait_spots_keep_configs_and_folders():
    provider = ConsoleDataProvider(mock=True)
    assert provider.get_bait_spots() == {"status": "Choose a folder.", "places": []}
    provider._repo_status = "Map ready."
    provider._repo_view = map_view({
        "configs": ["app/.env.example"],
        "calls": [],
        "routes": ["/health"],
        "hotspots": ["main"],
        "languages": ["Python"],
        "tree": [{"path": "src", "dirs": []}],
    })
    spots = provider.get_bait_spots()
    assert spots == {
        "status": "Map ready.",
        "places": [
            {"score": 9, "kind": "configs", "path": "app/.env.example", "create": False},
            {"score": 9, "kind": "configs", "path": "app/.env.backup", "create": True, "style": "env"},
            {"score": 3, "kind": "folders", "path": "src", "create": False},
            {"score": 3, "kind": "folders", "path": "src/.env.backup", "create": True, "style": "env"},
        ],
    }
    again = bait_places(map_view({
        "configs": ["app/.env.example", "app/.env.backup"],
        "tree": [{"path": "src"}],
    }))
    backup = [item for item in again if item["path"] == "app/.env.backup"]
    assert len(backup) == 1
    assert backup[0]["create"] is False
    nested = bait_places(map_view({
        "configs": ["app/.env.example"],
        "tree": [{"path": "src"}, {"path": "src/api"}],
    }))
    created = [item["path"] for item in nested if item["create"]]
    assert "src/.env.backup" in created
    assert "src/api/.env.backup" in created
    assert "api/.env.backup" not in created
    assert any(item["path"] == "src/api" and item["create"] is False for item in nested)
    assert all(item["path"] != "api" for item in nested)


def test_selection_plants_only_checked_iscas(tmp_path):
    provider = ConsoleDataProvider(mock=True)
    drafts = provider.get_tokens_and_drafts()["drafts"]
    assert len(drafts) == 1
    items = drafts[0]["items"]
    assert len(items) >= 3
    creates = [item for item in items if item["create"]]
    existing = [item for item in items if not item["create"]]
    assert len(creates) >= 2
    assert existing
    prop_id = drafts[0]["id"]
    before = json.loads(provider._mock_store["proposals"][0]["payload_json"])
    assert provider.approve_proposal(prop_id, []) == "empty"
    assert provider.approve_proposal(prop_id, [item["index"] for item in existing]) == "empty"
    assert json.loads(provider._mock_store["proposals"][0]["payload_json"]) == before
    assert provider._mock_store["proposals"][0]["state"] == "draft"
    assert provider.approve_proposal("missing", [creates[0]["index"]]) == "missing"
    picked = [creates[0]["index"], creates[1]["index"]]
    assert provider.approve_proposal(prop_id, picked) == "ok"
    approved = next(row for row in provider._mock_store["proposals"] if row["id"] == prop_id)
    assert approved["state"] == "approved"
    assert [item["path"] for item in json.loads(approved["payload_json"])] == [creates[0]["path"], creates[1]["path"]]
    left = provider.get_tokens_and_drafts()["drafts"]
    assert prop_id not in {row["id"] for row in left}
    kept = {item["path"] for item in items if item["create"] and item["index"] not in picked}
    assert {item["path"] for row in left for item in row["items"]} == kept
    assert all(item["create"] for row in left for item in row["items"])
    planted_tokens = provider.get_tokens_and_drafts()["tokens"]
    for item in (creates[0], creates[1]):
        match = [
            token for token in planted_tokens
            if token["state"] == "planted" and token["path"].replace("\\", "/").endswith(item["path"])
        ]
        assert len(match) == 1

    provider._repo_status = "Map ready."
    provider._repo_view = map_view({
        "configs": ["app/.env.example"],
        "tree": [{"path": "src"}],
    })
    count = len(provider._mock_store["proposals"])
    assert provider.apply_create_places([]) == "empty"
    assert provider.apply_create_places(["app/.env.example"]) == "empty"
    assert len(provider._mock_store["proposals"]) == count
    before_tokens = len(provider._mock_store["tokens"])
    assert provider.apply_create_places(["src/.env.backup"]) == "ok"
    assert "src/.env.backup" not in {
        place["path"] for place in provider.get_bait_spots()["places"] if place["create"]
    }
    assert len(provider._mock_store["tokens"]) == before_tokens + 1
    assert any(
        token["state"] == "planted" and token["path"].replace("\\", "/").endswith("src/.env.backup")
        for token in provider._mock_store["tokens"]
    )
    assert provider.apply_create_places(["src/.env.backup"]) == "empty"
    assert len(provider._mock_store["tokens"]) == before_tokens + 1
    planted = json.loads(provider._mock_store["proposals"][-1]["payload_json"])
    assert provider._mock_store["proposals"][-1]["state"] == "approved"
    assert planted == [{
        "path": "src/.env.backup",
        "style": "env",
        "suggested_name": ".env.backup",
        "reason": "criar arquivo aqui",
        "create": True,
        "kind": "local",
    }]

    db = tmp_path / "hw.sqlite"
    conn = connect(db)
    ensure_schema(conn)
    system_id = enroll(conn, tmp_path / "repo")
    conn.execute(
        """INSERT INTO proposals (
            id, system_id, digest_id, zone_id, source, trigger_reason, model_name,
            prompt_version, payload_json, raw_response, state, created_at
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            "p1",
            system_id,
            None,
            None,
            "model",
            "static",
            None,
            "2",
            json.dumps([
                {"path": "a/.env.backup", "style": "env", "create": True},
                {"path": "README.md", "style": "doc", "create": False},
            ]),
            None,
            "draft",
            CREATED,
        ),
    )
    conn.commit()
    conn.close()
    stored = ConsoleDataProvider(db_path=db, mock=False)
    assert stored.approve_proposal("p1", []) == "empty"
    assert stored.approve_proposal("p1", [0]) == "ok"
    inventory = stored.get_tokens_and_drafts()
    assert inventory["drafts"] == []
    assert any(
        token["state"] == "planted" and token["path"].replace("\\", "/").endswith("a/.env.backup")
        for token in inventory["tokens"]
    )
    stored._repo_status = "Map ready."
    stored._repo_view = map_view({"configs": ["app/.env.example"], "tree": [{"path": "src"}]})
    assert stored.apply_create_places(["app/.env.backup"]) == "ok"
    saved = connect(db).execute(
        "SELECT state, payload_json FROM proposals WHERE source = 'map'"
    ).fetchone()
    assert saved["state"] == "approved"
    assert json.loads(saved["payload_json"])[0]["path"] == "app/.env.backup"
    assert json.loads(saved["payload_json"])[0]["create"] is True
    applied = connect(db).execute("SELECT path, state FROM tokens").fetchall()
    assert any(
        row["state"] == "planted" and row["path"].replace("\\", "/").endswith("app/.env.backup")
        for row in applied
    )
    assert stored.apply_create_places(["app/.env.backup"]) == "empty"

    live_home = tmp_path / "live"
    live_home.mkdir()
    root = git_repo(live_home)
    db_live = tmp_path / "live.sqlite"
    conn = connect(db_live)
    ensure_schema(conn)
    system_id = enroll(conn, root)
    conn.execute(
        "INSERT INTO digests (id, system_id, content_hash, payload_json, created_at) VALUES (?,?,?,?,?)",
        ("dig-live", system_id, "abc", '{"holes":[]}', CREATED),
    )
    conn.execute(
        """INSERT INTO proposals (
            id, system_id, digest_id, zone_id, source, trigger_reason, model_name,
            prompt_version, payload_json, raw_response, state, created_at
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            "p-live",
            system_id,
            None,
            None,
            "model",
            "static",
            None,
            "2",
            json.dumps([
                {"path": "local/.env.backup", "style": "env", "kind": "local", "create": True},
                {"path": "README.md", "style": "doc", "create": False},
            ]),
            None,
            "draft",
            CREATED,
        ),
    )
    conn.commit()
    conn.close()
    live = ConsoleDataProvider(db_path=db_live, mock=False)
    assert live.approve_proposal("p-live", [0]) == "ok"
    assert (root / "local" / ".env.backup").is_file()
    assert live.get_tokens_and_drafts()["drafts"] == []
    planted = connect(db_live).execute("SELECT path, state FROM tokens").fetchall()
    assert len(planted) == 1
    assert planted[0]["state"] == "planted"
    assert planted[0]["path"].replace("\\", "/").endswith("local/.env.backup")
    live._repo_status = "Map ready."
    live._repo_view = map_view({"configs": ["sandbox/.env.example"]})
    assert live.apply_create_places(["sandbox/.env.backup"]) == "ok"
    assert live.apply_create_places(["sandbox/.env.backup"]) == "empty"
    again = connect(db_live).execute("SELECT path, state FROM tokens").fetchall()
    assert len(again) == 2
    assert any(
        row["state"] == "planted" and row["path"].replace("\\", "/").endswith("sandbox/.env.backup")
        for row in again
    )
    stored.close()
    live.close()


def test_repo_map_persists_digest_for_enrolled_system(tmp_path, monkeypatch):
    from melliwire.db import Database

    repo = tmp_path / "enrolled_repo"
    repo.mkdir()
    other = tmp_path / "other_repo"
    other.mkdir()
    db = Database(tmp_path / "melli.db")
    try:
        enrolled = db.enroll_system(repo, name="enrolled_repo")
        provider = ConsoleDataProvider(db=db, mock=False)
        digest = {
            "tree": [{"path": "src", "dirs": []}],
            "languages": ["Python"],
            "hotspots": ["app.main"],
            "routes": ["/health"],
            "configs": ["app/.env.example"],
            "services": [],
            "calls": ["main -> load"],
            "holes": [],
        }
        monkeypatch.setattr("melliwire.engine.__main__.map_folder", lambda _path: digest)

        provider.start_repo_map(str(other))
        _wait(provider, "Map ready.")
        other_rows = db.query_all("SELECT system_id FROM digests")
        assert len(other_rows) == 1
        assert other_rows[0]["system_id"] != enrolled["system_id"]
        assert provider.get_panorama()["pipeline_status"]["mapping"] == "active"

        provider.start_repo_map(str(repo))
        _wait(provider, "Map ready.")
        rows = db.query_all(
            "SELECT system_id, payload_json FROM digests WHERE system_id = ?",
            (enrolled["system_id"],),
        )
        assert len(rows) == 1
        assert rows[0]["system_id"] == enrolled["system_id"]
        assert json.loads(rows[0]["payload_json"])["calls"] == ["main -> load"]
        assert provider.get_panorama()["pipeline_status"]["mapping"] == "active"
        paths = {node["path"] for node in provider.get_heatmap()["tree"]}
        assert "src" in paths
        assert "app/.env.example" in paths
        assert "/health" in paths

        # Real-DB HTTP handler wires bait-spots/apply and checkbox draft approval
        import http.client
        from melliwire.web.mock_server import ReusableThreadingTCPServer, create_handler

        token = "test-session-token"
        handler = create_handler(provider, session_token=token, port=0)
        srv = ReusableThreadingTCPServer(("127.0.0.1", 0), handler)
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            headers = {
                "Cookie": f"melliwire_session={token}",
                "Origin": f"http://127.0.0.1:{port}",
                "Content-Type": "application/json",
            }
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/api/v1/bait-spots", headers=headers)
            resp = conn.getresponse()
            assert resp.status == 200
            spots = json.loads(resp.read().decode())
            assert any(p["path"] == "app/.env.backup" and p["create"] for p in spots["places"])

            conn.request("POST", "/api/v1/bait-spots/apply", body=json.dumps({"paths": ["app/.env.backup"]}), headers=headers)
            resp = conn.getresponse()
            assert resp.status == 200
            assert json.loads(resp.read().decode())["ok"] is True

            db.execute_write(
                """INSERT INTO proposals (
                    id, system_id, digest_id, zone_id, source, trigger_reason, model_name,
                    prompt_version, payload_json, raw_response, state, created_at
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    "prop-chk",
                    enrolled["system_id"],
                    None,
                    None,
                    "model",
                    "static",
                    None,
                    "2",
                    json.dumps([
                        {"path": "cfg/.env.backup", "style": "env", "create": True},
                        {"path": "README.md", "style": "doc", "create": False},
                    ]),
                    None,
                    "draft",
                    CREATED,
                ),
            )
            conn.request("GET", "/api/v1/tokens", headers=headers)
            resp = conn.getresponse()
            assert resp.status == 200
            toks = json.loads(resp.read().decode())
            draft = next(d for d in toks["drafts"] if d["id"] == "prop-chk")
            assert draft["items"][0]["index"] == 0
            assert draft["items"][0]["create"] is True
            assert draft["items"][1]["create"] is False

            conn.request("POST", "/api/v1/drafts/approve/prop-chk", body=json.dumps({"indexes": [0]}), headers=headers)
            resp = conn.getresponse()
            assert resp.status == 200
            assert json.loads(resp.read().decode())["ok"] is True
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()
    finally:
        db.close()

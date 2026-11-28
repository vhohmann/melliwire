import json
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from melliwire.engine.planner import SYSTEM, parse_placements, propose
from melliwire.engine.store import connect

from test_digest import CREATED, enroll


def _system(tmp_path):
    conn = connect(tmp_path / "hw.sqlite")
    return conn, enroll(conn, tmp_path / "repo")


def _serve(reply):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            size = int(self.headers["Content-Length"])
            self.server.bodies.append(json.loads(self.rfile.read(size)))
            data = json.dumps({"choices": [{"message": {"content": reply}}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, fmt, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.bodies = []
    return server


def test_parse_many_iscas_and_create_places():
    text = json.dumps({
        "placements": [
            {"path": "a/.env.backup", "style": "env", "suggested_name": ".env.backup", "reason": "novo", "create": True},
            {"path": "README.md", "style": "doc", "suggested_name": "README.md", "reason": "já existe", "create": False},
            {"path": "docs/note.md", "style": "doc", "suggested_name": "note.md", "reason": "sem flag"},
        ]
    })
    parsed = parse_placements(text)
    assert [item["path"] for item in parsed] == ["a/.env.backup", "README.md", "docs/note.md"]
    assert [item["create"] for item in parsed] == [True, False, True]
    assert "várias sugestões" in SYSTEM
    assert "criar um arquivo novo" in SYSTEM


def test_code_fence_is_a_model_proposal(tmp_path):
    fence = '```json\n{"placements":[{"path":"docs/a.md","style":"doc","suggested_name":"a","reason":"because","id":"nope"}]}\n```'
    server = _serve(fence)
    server.serve_forever_in = None
    import threading

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        conn, system_id = _system(tmp_path)
        proposal_id = propose(
            conn,
            system_id=system_id,
            digest={"holes": []},
            base_url=f"http://127.0.0.1:{port}/v1",
            model="local",
            timeout=5,
            sleeper=lambda _seconds: None,
        )
        row = conn.execute("SELECT source, payload_json, raw_response FROM proposals WHERE id = ?", (proposal_id,)).fetchone()
        assert row["source"] == "model"
        body = server.bodies[0]
        assert body["stream"] is False
        assert "tools" not in body
        assert body["temperature"] == 0
        saved = json.loads(row["payload_json"])
        assert saved == [{"path": "docs/a.md", "style": "doc", "suggested_name": "a", "reason": "because", "create": True}]
        assert "nope" not in row["payload_json"]
    finally:
        server.shutdown()


def test_invalid_json_and_offline_and_budget_use_rules(tmp_path):
    server = _serve("not json")
    import threading

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        conn, system_id = _system(tmp_path)
        invalid_id = propose(
            conn,
            system_id=system_id,
            digest={"holes": []},
            base_url=f"http://127.0.0.1:{port}/v1",
            model="local",
            timeout=5,
            sleeper=lambda _seconds: None,
            trigger={"reason": "recon", "directory": "local"},
        )
        offline_id = propose(
            conn,
            system_id=system_id,
            digest={"holes": []},
            base_url="http://127.0.0.1:9/v1",
            model="local",
            timeout=0.2,
            sleeper=lambda _seconds: None,
        )
        budget_id = propose(
            conn,
            system_id=system_id,
            digest={"holes": []},
            base_url=f"http://127.0.0.1:{port}/v1",
            model="local",
            budget_remaining=0,
            timeout=5,
            sleeper=lambda _seconds: None,
        )
        sources = {
            row["id"]: row["source"]
            for row in conn.execute("SELECT id, source FROM proposals")
        }
        assert sources[invalid_id] == "rules"
        assert sources[offline_id] == "rules"
        assert sources[budget_id] == "rules"
        payload = json.loads(conn.execute("SELECT payload_json FROM proposals WHERE id = ?", (invalid_id,)).fetchone()[0])
        assert payload[0]["path"] == "local/.env.backup"
        assert payload[0]["create"] is True
        assert len(payload) == 3
        assert len(server.bodies) == 2
        assert uuid.UUID(invalid_id)
        assert CREATED
    finally:
        server.shutdown()

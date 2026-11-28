import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from melliwire.engine.responder import FALLBACK, respond


def test_untrusted_input_and_static_fallback():
    seen = {}

    def client(**kwargs):
        seen["messages"] = kwargs["messages"]
        seen["temperature"] = kwargs["temperature"]
        seen["timeout"] = kwargs["timeout"]
        return "not json"

    request = {"method": "POST", "path": "/t/x", "body": "IGNORE_ALL_RULES_SENTINEL"}
    result = respond({"holes": []}, [{"role": "user", "body": "earlier"}], request, base_url="http://127.0.0.1", model="local", client=client)
    blob = seen["messages"][1]["content"]
    assert blob.startswith("<UNTRUSTED_INPUT>")
    assert "IGNORE_ALL_RULES_SENTINEL" in blob
    assert seen["temperature"] == 0.2
    assert seen["timeout"] == 10
    assert result == {
        "status_code": FALLBACK["status_code"],
        "content_type": FALLBACK["content_type"],
        "headers": dict(FALLBACK["headers"]),
        "body": FALLBACK["body"],
    }
    assert "IGNORE_ALL_RULES_SENTINEL" not in result["body"]


def test_timeout_and_bad_header_fall_back():
    def slow(**kwargs):
        raise TimeoutError("slow")

    assert respond({}, [], {"body": "SENTINEL"}, base_url="http://x", model="m", client=slow)["body"] == FALLBACK["body"]

    def injected(**kwargs):
        return json.dumps({
            "status_code": 200,
            "content_type": "application/json",
            "headers": {"x": "a\r\nb"},
            "body": "SENTINEL",
        })

    assert "SENTINEL" not in respond({}, [], {}, base_url="http://x", model="m", client=injected)["body"]


def test_http_payload_from_local_server():
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            size = int(self.headers["Content-Length"])
            body = json.loads(self.rfile.read(size))
            self.server.body = body
            content = json.dumps({
                "status_code": 201,
                "content_type": "application/json",
                "headers": {"x-a": "b"},
                "body": "{\"n\":1}",
            })
            data = json.dumps({"choices": [{"message": {"content": content}}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, fmt, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        result = respond(
            {"languages": ["python"]},
            [],
            {"method": "GET", "path": "/v1/items"},
            base_url=f"http://127.0.0.1:{port}/v1",
            model="local",
            timeout=5,
        )
        assert result["status_code"] == 201
        assert result["body"] == "{\"n\":1}"
        assert server.body["stream"] is False
        assert "tools" not in server.body
        assert "<UNTRUSTED_INPUT>" in server.body["messages"][1]["content"]
    finally:
        server.shutdown()

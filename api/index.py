"""Public mock console for a Vercel demo. No database and no indexer."""

import sys
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from melliwire.engine.ui import map_view
from melliwire.web.mock_server import ConsoleDataProvider, create_handler

DEMO_TOKEN = "demo"
SAMPLE_MAP = {
    "tree": [{"path": "src"}],
    "languages": ["Python"],
    "hotspots": ["app.main"],
    "routes": ["/health"],
    "configs": ["app/.env.example"],
    "calls": ["main -> load"],
    "holes": [],
}


def console_path(raw: str) -> str:
    parsed = urlparse(raw or "/")
    path = parsed.path or "/"
    prefix = "/api/index"
    if path == prefix or path.startswith(prefix + "/"):
        path = path[len(prefix):] or "/"
    if parsed.query:
        return f"{path}?{parsed.query}"
    return path


def demo_origins(host: str, extra: set[str] | None = None) -> set[str]:
    origins = set(extra or ())
    name = (host or "").split(",")[0].strip()
    if name.endswith(":443"):
        name = name[:-4]
    elif name.endswith(":80"):
        name = name[:-3]
    if name:
        origins.add(f"https://{name}")
        origins.add(f"http://{name}")
    return origins


class DemoProvider(ConsoleDataProvider):
    def __init__(self):
        super().__init__(mock=True)
        self._repo_view = map_view(SAMPLE_MAP)
        self._repo_status = "Map ready."

    def start_repo_map(self, path: str) -> dict:
        with self._repo_lock:
            return {"status": self._repo_status, **self._repo_view}


provider = DemoProvider()
_Base = create_handler(provider, DEMO_TOKEN, port=443)


class handler(_Base):
    def _allowed_origins(self) -> set[str]:
        return demo_origins(self.headers.get("Host", ""), super()._allowed_origins())

    def do_GET(self):
        self.path = console_path(self.path)
        parsed = urlparse(self.path)
        if parsed.path == "/" and "token" not in parse_qs(parsed.query) and not self._is_authenticated():
            self.send_response(302)
            self._send_security_headers()
            self.send_header("Location", "/?token=" + DEMO_TOKEN)
            self.end_headers()
            return
        super().do_GET()

    def do_POST(self):
        self.path = console_path(self.path)
        super().do_POST()

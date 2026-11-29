"""Public mock console for a Vercel demo. No database and no indexer."""

import secrets
import sys
import threading
from http.cookies import SimpleCookie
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
        self._sessions: dict[str, dict] = {}
        self._current: str | None = None
        self._lock = threading.RLock()

    def _blank(self) -> dict:
        fresh = ConsoleDataProvider(mock=True)
        for key in ("hosts", "approved_zones", "proposals", "tokens", "alarms", "callback_sessions", "audit_log"):
            fresh._mock_store[key] = []
        return {
            "store": fresh._mock_store,
            "view": fresh._repo_view,
            "status": fresh._repo_status,
            "system": fresh._repo_system_id,
        }

    def open_fresh(self) -> str:
        with self._lock:
            sid = secrets.token_urlsafe(18)
            self._sessions[sid] = self._blank()
            overflow = list(self._sessions)[:-32]
            for old in overflow:
                self._sessions.pop(old, None)
            self.activate(sid)
            #region agent log
            _dbg_log("H3", "api/index.py:open_fresh", "new visit starts unmapped", {"sid_len": len(sid), "status": self._repo_status, "empty": bool(self._repo_view.get("empty")), "sessions": len(self._sessions)})
            _dbg_log("H6", "api/index.py:open_fresh", "new visit has no planted baits", {"tokens": len(self._mock_store["tokens"]), "drafts": len(self._mock_store["proposals"]), "alarms": len(self._mock_store["alarms"])})
            #endregion
            return sid

    def activate(self, sid: str | None) -> None:
        state = self._sessions.get(sid) if sid else None
        if state is None:
            self._current = None
            blank = self._blank()
            self._mock_store = blank["store"]
            self._repo_view = blank["view"]
            self._repo_status = blank["status"]
            self._repo_system_id = blank["system"]
            return
        self._current = sid
        self._mock_store = state["store"]
        self._repo_view = state["view"]
        self._repo_status = state["status"]
        self._repo_system_id = state["system"]

    def save(self) -> None:
        if not self._current or self._current not in self._sessions:
            return
        self._sessions[self._current] = {
            "store": self._mock_store,
            "view": self._repo_view,
            "status": self._repo_status,
            "system": self._repo_system_id,
        }

    def start_repo_map(self, path: str) -> dict:
        path = path.strip() if isinstance(path, str) else ""
        with self._repo_lock:
            if path:
                self._repo_view = map_view(SAMPLE_MAP)
                self._repo_status = "Map ready."
            else:
                self._repo_view = map_view({})
                self._repo_status = "Choose a folder."
            self.save()
            return {"status": self._repo_status, **self._repo_view}


def demo_sid(header: str) -> str | None:
    if not header:
        return None
    jar = SimpleCookie()
    try:
        jar.load(header)
    except Exception:
        return None
    morsel = jar.get("melliwire_demo")
    return morsel.value if morsel else None


provider = DemoProvider()
_Base = create_handler(provider, DEMO_TOKEN, port=443)


#region agent log
import json as _dbg_json, time as _dbg_time
_DBG_LOG_PATH = Path(r"c:\Users\toravi21\Desktop\honeywire\.cursor\debug-313380.log")
def _dbg_log(hid, loc, msg, data):
    try:
        _DBG_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        with _DBG_LOG_PATH.open("a", encoding="utf-8") as _f:
            _f.write(_dbg_json.dumps({"sessionId": "313380", "runId": "run1", "hypothesisId": hid, "location": loc, "message": msg, "data": data, "timestamp": int(_dbg_time.time() * 1000)}) + "\n")
    except OSError:
        pass
def _dbg_store_snap(prov):
    s = getattr(prov, "_mock_store", None) or {}
    return {"provider_id": id(prov), "drafts_draft": sum(1 for p in s.get("proposals", []) if p.get("state") == "draft"), "tokens": len(s.get("tokens", [])), "alarms_acked": sum(1 for a in s.get("alarms", []) if a.get("state") == "acknowledged"), "audit_len": len(s.get("audit_log", []))}
#endregion

class handler(_Base):
    def _allowed_origins(self) -> set[str]:
        return demo_origins(self.headers.get("Host", ""), super()._allowed_origins())

    def _serve_static(self, rel_path: str):
        clean = rel_path.lstrip("/") or "index.html"
        if clean == "index.html":
            self._demo_cookie = provider.open_fresh()
        orig = self.send_header

        def send_header(key, value):
            orig(key, value)
            if key == "Content-Type" and getattr(self, "_demo_cookie", None):
                host = self.headers.get("Host", "")
                secure = "" if "localhost" in host or host.startswith("127.0.0.1") else "; Secure"
                orig("Set-Cookie", f"melliwire_demo={self._demo_cookie}; HttpOnly; SameSite=Lax; Path=/{secure}")
                self._demo_cookie = None

        self.send_header = send_header
        try:
            super()._serve_static(rel_path)
        finally:
            self.send_header = orig

    def do_GET(self):
        self.path = console_path(self.path)
        parsed = urlparse(self.path)
        with provider._lock:
            #region agent log
            _raw_ck = self.headers.get("Cookie", "")
            _ck_names = [part.split("=", 1)[0].strip() for part in _raw_ck.split(";") if "=" in part]
            _auth_err = None
            try:
                _auth_ok = self._is_authenticated()
            except Exception as _exc:
                _auth_ok = False
                _auth_err = f"{type(_exc).__name__}: {_exc}"
            _dbg_log("H1,H2,H3", "api/index.py:do_GET", "GET request state", {"path": parsed.path, "query_keys": sorted(parse_qs(parsed.query).keys()), "cookie_names": _ck_names, "auth_ok": _auth_ok, "auth_err": _auth_err, "host": self.headers.get("Host", ""), "xfh": self.headers.get("X-Forwarded-Host", ""), "sec_fetch_site": self.headers.get("Sec-Fetch-Site", ""), "store": _dbg_store_snap(provider)})
            #endregion
            if parsed.path == "/" and "token" not in parse_qs(parsed.query) and not self._is_authenticated():
                self.send_response(302)
                self._send_security_headers()
                self.send_header("Location", "/?token=" + DEMO_TOKEN)
                self.end_headers()
                return
            provider.activate(demo_sid(self.headers.get("Cookie", "")))
            super().do_GET()
            provider.save()

    def do_POST(self):
        self.path = console_path(self.path)
        with provider._lock:
            provider.activate(demo_sid(self.headers.get("Cookie", "")))
            #region agent log
            _before = _dbg_store_snap(provider)
            _dbg_log("H3,H4", "api/index.py:do_POST", "POST before", {"path": urlparse(self.path).path, "auth_ok": self._is_authenticated(), "csrf_ok": self._check_csrf_origin(), "host": self.headers.get("Host", ""), "origin": self.headers.get("Origin", ""), "referer": self.headers.get("Referer", ""), "allowed": sorted(self._allowed_origins()), "store_before": _before})
            #endregion
            super().do_POST()
            provider.save()
            #region agent log
            _dbg_log("H3,H4", "api/index.py:do_POST", "POST after", {"path": urlparse(self.path).path, "store_after": _dbg_store_snap(provider)})
            #endregion

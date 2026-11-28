import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from api.index import DemoProvider, demo_origins


def test_demo_map_does_not_call_indexer(monkeypatch):
    called = []

    def boom(path):
        called.append(path)
        raise AssertionError("indexer")

    monkeypatch.setattr("melliwire.engine.__main__.map_folder", boom)
    demo = DemoProvider()
    view = demo.start_repo_map(r"C:\private")
    assert called == []
    assert view["status"] == "Map ready."
    assert view["empty"] is False
    assert demo.get_repo_map()["status"] == "Map ready."


def test_demo_origin_allows_https_host():
    origins = demo_origins("melli.vercel.app", {"http://127.0.0.1:443"})
    assert "https://melli.vercel.app" in origins
    assert "http://127.0.0.1:443" in origins
    assert "https://evil.com" not in origins

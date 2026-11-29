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
    assert demo.get_repo_map()["status"] == "Choose a folder."
    assert demo.get_repo_map()["empty"] is True
    view = demo.start_repo_map(r"C:\private")
    assert called == []
    assert view["status"] == "Map ready."
    assert view["empty"] is False
    assert demo.get_repo_map()["status"] == "Map ready."


def test_each_open_starts_unmapped():
    demo = DemoProvider()
    first = demo.open_fresh()
    demo.start_repo_map(r"C:\private")
    demo.save()
    assert demo.get_repo_map()["status"] == "Map ready."
    second = demo.open_fresh()
    assert second != first
    assert demo.get_repo_map()["empty"] is True
    assert demo.get_repo_map()["status"] == "Choose a folder."
    opened = demo.get_tokens_and_drafts()
    assert opened["tokens"] == []
    assert opened["drafts"] == []
    assert demo.get_alarms()["alarms"] == []
    assert demo.get_panorama()["kpis"]["total_iscas"] == 0


def test_demo_origin_allows_https_host():
    origins = demo_origins("melli.vercel.app", {"http://127.0.0.1:443"})
    assert "https://melli.vercel.app" in origins
    assert "http://127.0.0.1:443" in origins
    assert "https://evil.com" not in origins

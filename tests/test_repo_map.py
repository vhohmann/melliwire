import threading
import time

from honeywire.__main__ import MapError
from honeywire.ui import map_view
from melliwire.web.mock_server import ConsoleDataProvider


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

    monkeypatch.setattr("honeywire.__main__.map_folder", missing)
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

    monkeypatch.setattr("honeywire.__main__.map_folder", fake)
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
            {"score": 9, "kind": "configs", "path": "app/.env.example"},
            {"score": 3, "kind": "folders", "path": "src"},
        ],
    }

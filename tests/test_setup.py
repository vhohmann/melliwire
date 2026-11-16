from honeywire.__main__ import route
from honeywire.setup_tools import pick_llama_asset, pick_release_asset


def test_no_argument_opens_the_window_and_one_argument_maps():
    assert route([]) == "window"
    assert route([r"C:\repo"]) == "map"
    assert route(["a", "b"]) == "usage"


def test_release_listing_picks_the_windows_zip():
    assets = [
        {"name": "codebase-memory-mcp-linux-amd64-portable.tar.gz"},
        {"name": "codebase-memory-mcp-windows-amd64.zip"},
        {"name": "checksums.txt"},
    ]
    asset = pick_release_asset(assets, "windows", "amd64")
    assert asset["name"] == "codebase-memory-mcp-windows-amd64.zip"


def test_llama_listing_prefers_the_windows_cpu_zip():
    assets = [
        {"name": "llama-b1-bin-win-cuda-12.4-x64.zip"},
        {"name": "llama-b1-bin-win-cpu-x64.zip"},
        {"name": "llama-b1-bin-ubuntu-x64.tar.gz"},
    ]
    asset = pick_llama_asset(assets, "windows", "amd64")
    assert asset["name"] == "llama-b1-bin-win-cpu-x64.zip"

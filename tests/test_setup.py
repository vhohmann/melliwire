import json

from melliwire.engine.__main__ import route
from melliwire.engine.planner import propose
from melliwire.engine.setup_tools import (
    choice_labels,
    install_model,
    model_spec,
    pick_llama_asset,
    pick_release_asset,
    save_selected,
)
from melliwire.engine.store import connect

from test_digest import enroll


def test_no_argument_opens_the_window_and_one_argument_maps():
    assert route([]) == "window"
    assert route([r"C:\repo"]) == "map"
    assert route(["a", "b"]) == "usage"
    assert route(["install", "9b"]) == "install"
    assert route(["install", "27b", "--dry-run"]) == "install"
    assert route(["install", "--help"]) == "usage"
    assert route(["install", "8b"]) == "usage"


def test_qwen_choices_and_install_do_not_redownload(tmp_path, monkeypatch):
    assert choice_labels() == ["Qwen 2.5 0.5B", "Qwen 3.5 9B", "Qwen 3.5 27B"]
    assert model_spec("9b")["repo"] == "unsloth/Qwen3.5-9B-GGUF"
    assert model_spec("9b")["name"] == "qwen3.5-9b"
    assert model_spec("27b")["repo"] == "unsloth/Qwen3.5-27B-GGUF"
    assert model_spec("27b")["file"] == "Qwen3.5-27B-Q4_K_M.gguf"
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setitem(model_spec("9b"), "min_bytes", 4)
    dest = tmp_path / "melliwire" / "models" / model_spec("9b")["file"]
    dest.parent.mkdir(parents=True)
    dest.write_bytes(b"gguf")
    text = install_model("9b")
    assert "já está instalado" in text
    assert "Qwen 3.5 9B" in text
    assert dest.read_bytes() == b"gguf"
    assert not (tmp_path / "melliwire" / "selected-model.txt").exists()
    preview = install_model("27b", dry_run=True)
    assert "Baixaria" in preview
    assert "unsloth/Qwen3.5-27B-GGUF" in preview
    assert not (tmp_path / "melliwire" / "models" / model_spec("27b")["file"]).exists()


def test_suggestion_uses_the_selected_model(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.delenv("MODEL_NAME", raising=False)
    save_selected("9b")
    seen = {}

    def client(**kwargs):
        seen["model"] = kwargs["model"]
        return json.dumps({
            "placements": [{
                "path": "docs/a.md",
                "style": "doc",
                "suggested_name": "a",
                "reason": "because",
            }]
        })

    conn = connect(tmp_path / "hw.sqlite")
    propose(
        conn,
        system_id=enroll(conn, tmp_path / "repo"),
        digest={"holes": []},
        base_url="http://127.0.0.1/v1",
        client=client,
        sleeper=lambda _seconds: None,
    )
    assert seen["model"] == "qwen3.5-9b"
    row = conn.execute("SELECT source, model_name FROM proposals").fetchone()
    assert row["source"] == "model"
    assert row["model_name"] == "qwen3.5-9b"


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

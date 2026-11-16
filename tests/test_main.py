import json

from honeywire.__main__ import MapError, main, map_folder
from honeywire.map_adapter import call_lines, commit_view, make_runner
from honeywire.ui import call_layout, map_sections


def test_unknown_folder_is_indexed_then_mapped(tmp_path, capsys):
    root = tmp_path / "repo"
    root.mkdir()
    calls = []

    def runner(tool, **kwargs):
        calls.append((tool, kwargs))
        if tool == "list_projects":
            if sum(1 for name, _args in calls if name == "list_projects") == 1:
                return {"projects": []}
            return {"projects": [{"name": "demo", "root_path": str(root.resolve())}]}
        if tool == "index_repository":
            return {"ok": True}
        if tool == "check_index_coverage":
            return {"gaps": []}
        if tool == "get_architecture":
            return {"languages": ["python"], "hotspots": [], "routes": []}
        return {}

    assert main([str(root)], runner=runner) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["languages"] == ["python"]
    assert [name for name, _args in calls].count("index_repository") == 1


def test_missing_folder_does_not_call_the_tool(tmp_path):
    calls = []

    def runner(tool, **kwargs):
        calls.append(tool)
        return {}

    try:
        map_folder(tmp_path / "nao-existe", runner=runner)
    except MapError as exc:
        assert str(exc) == "A pasta não existe."
    else:
        raise AssertionError("aceitou pasta inexistente")
    assert calls == []


def test_format_follows_the_tool_name(monkeypatch):
    seen = []

    def fake_run(cmd, **kwargs):
        seen.append(cmd)

        class Proc:
            returncode = 0
            stdout = "{}"
            stderr = ""

        return Proc()

    monkeypatch.setattr("honeywire.map_adapter.subprocess.run", fake_run)
    make_runner("exe")("list_projects")
    make_runner("exe")("index_repository", repo_path="x")
    assert seen[0] == ["exe", "cli", "--quiet", "list_projects", "--format", "json"]
    make_runner("exe")("get_architecture", aspects=["languages", "hotspots"])
    assert seen[2] == [
        "exe", "cli", "--quiet", "get_architecture", "--format", "json",
        "--aspects", "languages", "--aspects", "hotspots",
    ]
    assert seen[1][:4] == ["exe", "cli", "--quiet", "index_repository"]
    assert "--format" not in seen[1]


def test_map_sections_are_readable():
    slug = "C-Users-toravi21-Desktop-cross-linked-crosslinked-crosslinked.logger.highlight"
    text = map_sections({
        "languages": ["Python"],
        "hotspots": [slug, "builtins.print"],
        "routes": None,
        "configs": ["README.md"],
        "tree": [{"path": ".", "dirs": ["src"]}, {"path": "src", "dirs": []}],
        "holes": ["."],
        "services": [{"mode": "topology", "paths": []}],
    })
    assert "Config files  9" in text
    assert "Languages  1" in text
    assert "Python" in text
    assert "logger.highlight" in text
    assert slug not in text
    assert "{" not in text
    assert "The index did not cover this folder." in text
    assert "topology" not in text


def test_call_lines_show_who_calls_whom():
    slug = "C-Users-toravi21-Desktop-cross-linked-crosslinked-crosslinked"
    lines = call_lines(
        {"callees": {"groups": [{"qn_prefix": slug, "rows": [["Log", 1]]}]}},
        "main",
    )
    assert lines == ["main -> Log"]
    text = map_sections({
        "languages": ["Python"],
        "calls": lines,
        "configs": ["README.md"],
        "hotspots": [],
        "routes": [],
        "tree": [{"path": "src", "dirs": []}],
    })
    assert "Calls  8" in text
    assert "main -> Log" in text
    assert slug not in text


def test_call_layout_places_callers_left():
    columns, edges = call_layout(["main -> Log", "main -> load", "load -> db"])
    assert columns == [["main"], ["Log", "load"], ["db"]]
    assert edges == [("main", "Log"), ("main", "load"), ("load", "db")]


def test_commit_view_lists_missing_source():
    view = commit_view(["backend/app/main.py", "README.md", ".env.example"])
    assert view["languages"] == ["Python"]
    assert "README.md" in view["configs"]
    assert ".env.example" in view["configs"]
    assert any(node["path"] == "backend/app" for node in view["tree"])


def test_editor_folder_is_not_a_code_map():
    text = map_sections({
        "languages": None,
        "hotspots": None,
        "routes": None,
        "configs": [],
        "tree": [{"path": ".", "dirs": [".cursor"]}, {"path": ".cursor", "dirs": ["plans"]}, {"path": ".cursor/plans", "dirs": []}],
        "holes": [],
    })
    assert text == "No code found in this folder."
    assert ".cursor" not in text

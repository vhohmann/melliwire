import json

from honeywire.__main__ import MapError, main, map_folder
from honeywire.map_adapter import make_runner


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
    assert seen[1][:4] == ["exe", "cli", "--quiet", "index_repository"]
    assert "--format" not in seen[1]

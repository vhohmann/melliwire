"""Monta o mapa do repositório."""

import json
import os
import subprocess
from pathlib import Path

from honeywire.redact import SecretInDigest, looks_secret, redact_obj

SKIP_DIRS = {".git", "node_modules", "vendored"}
DROP_PARTS = ("snippet", "content", "source", "preview", "line", "raw", "match")
DROP_KEYS = {"code", "body", "text"}
PATH_KEYS = {"path", "file", "filename", "relative_path", "rel_path"}
SEARCHES = (
    "Dockerfile",
    ".github/workflows",
    "values.yaml",
    "kustomization.yaml",
    ".env",
    "README",
)


class CliError(RuntimeError):
    pass


def _strip(node):
    if isinstance(node, dict):
        kept = {}
        for key, value in node.items():
            lowered = key.lower()
            if key in DROP_KEYS or any(part in lowered for part in DROP_PARTS):
                continue
            kept[key] = _strip(value)
        return kept
    if isinstance(node, list):
        return [_strip(item) for item in node]
    if isinstance(node, str) and "\n" in node:
        return ""
    return node


def _paths(node, found: list[str]) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            if key in PATH_KEYS and isinstance(value, str):
                found.append(value)
            else:
                _paths(value, found)
    elif isinstance(node, list):
        for item in node:
            _paths(item, found)


def _holes(node, found: list[str]) -> None:
    if isinstance(node, dict):
        path = next((node[key] for key in ("path", "file", "scope") if isinstance(node.get(key), str)), None)
        covered = node.get("covered", node.get("fresh", node.get("indexed")))
        if path and (covered is False or node.get("gap") is True or node.get("stale") is True):
            found.append(path)
        for key, value in node.items():
            if key in {"gaps", "missing", "uncovered", "stale", "holes"} and isinstance(value, list):
                for item in value:
                    if isinstance(item, str):
                        found.append(item)
                    else:
                        _holes(item, found)
            else:
                _holes(value, found)
    elif isinstance(node, list):
        for item in node:
            _holes(item, found)


def make_runner(exe="codebase-memory-mcp"):
    # Se o comando for recusado, olhe a ajuda da ferramenta.
    def runner(tool, **kwargs):
        cmd = [exe, "cli", "--quiet", tool]
        if tool != "index_repository":
            cmd.extend(("--format", "json"))
        for key, value in kwargs.items():
            flag = "--" + key.replace("_", "-")
            if isinstance(value, bool):
                if value:
                    cmd.append(flag)
            else:
                cmd.extend((flag, str(value)))
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise CliError(proc.stderr.strip() or tool)
        return json.loads(proc.stdout)

    return runner


def default_runner(tool, **kwargs):
    return make_runner()(tool, **kwargs)


def _project(runner, root: Path) -> str | None:
    data = _strip(runner("list_projects"))
    projects = data.get("projects") or data.get("items") or []
    want = {os.path.normcase(str(root)), os.path.normcase(root.as_posix())}
    for project in projects:
        if not isinstance(project, dict):
            continue
        for key in ("path", "root", "repo_path", "root_path", "repository_path"):
            raw = project.get(key)
            if not isinstance(raw, str):
                continue
            try:
                got = os.path.normcase(str(Path(raw).resolve()))
            except OSError:
                got = os.path.normcase(raw)
            if got in want or os.path.normcase(got.replace("\\", "/")) == os.path.normcase(root.as_posix()):
                return project.get("name")
    return None


def folder_tree(root: Path) -> list[dict]:
    tree = []
    for dirpath, dirnames, _filenames in os.walk(root):
        dirnames[:] = sorted(name for name in dirnames if name not in SKIP_DIRS)
        rel = Path(dirpath).relative_to(root).as_posix()
        tree.append({"path": "." if rel == "." else rel, "dirs": list(dirnames)})
    return tree


def build_digest(root, *, runner=None) -> dict:
    root = Path(root).resolve()
    runner = runner or default_runner
    project = None
    try:
        project = _project(runner, root)
    except (CliError, json.JSONDecodeError, OSError):
        project = None

    languages = hotspots = routes = None
    configs: list[str] = []
    services: list[dict] = []
    holes = ["."]
    if project:
        try:
            arch = _strip(runner("get_architecture", project=project, aspects="languages,hotspots,routes"))
            languages = arch.get("languages")
            hotspots = arch.get("hotspots")
            routes = arch.get("routes")
        except (CliError, json.JSONDecodeError, OSError):
            pass
        for query in SEARCHES:
            try:
                found: list[str] = []
                _paths(_strip(runner("search_code", project=project, query=query)), found)
                configs.extend(found)
            except (CliError, json.JSONDecodeError, OSError):
                pass
        for mode in ("topology", "run"):
            found = []
            try:
                _paths(_strip(runner("trace_path", project=project, mode=mode)), found)
            except (CliError, json.JSONDecodeError, OSError):
                found = []
            services.append({"mode": mode, "paths": found})
        try:
            holes = []
            _holes(_strip(runner("check_index_coverage", project=project, scopes=".")), holes)
        except (CliError, json.JSONDecodeError, OSError):
            holes = ["."]

    payload = redact_obj(
        {
            "tree": folder_tree(root),
            "languages": languages,
            "hotspots": hotspots,
            "routes": routes,
            "configs": sorted(set(configs)),
            "services": services,
            "holes": holes,
        },
        root,
    )
    if looks_secret(json.dumps(payload, ensure_ascii=False)):
        raise SecretInDigest("digest")
    return payload


def save_digest(conn, system_id: str, payload: dict, *, created_at: str) -> str:
    import hashlib
    import uuid

    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    if looks_secret(raw):
        raise SecretInDigest("digest")
    digest_id = str(uuid.uuid4())
    conn.execute(
        "INSERT INTO digests (id, system_id, content_hash, payload_json, created_at) VALUES (?,?,?,?,?)",
        (digest_id, system_id, hashlib.sha256(raw.encode()).hexdigest(), raw, created_at),
    )
    conn.commit()
    return digest_id

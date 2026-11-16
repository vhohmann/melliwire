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


def _dbg(hypothesis, message, data) -> None:
    # #region agent log
    try:
        line = json.dumps({
            "sessionId": "d5c802",
            "runId": "map",
            "hypothesisId": hypothesis,
            "location": "map_adapter.py",
            "message": message,
            "data": data,
            "timestamp": __import__("time").time_ns() // 1_000_000,
        })
        with open(r"c:\Users\toravi21\Desktop\honeywire\.cursor\debug-d5c802.log", "a", encoding="utf-8") as handle:
            handle.write(line + "\n")
    except OSError:
        pass
    # #endregion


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


def _short_name(name: str) -> str:
    head, dot, tail = name.partition(".")
    if dot and "-" in head:
        return tail
    return name


def call_lines(trace, caller) -> list[str]:
    if not isinstance(trace, dict):
        return []
    callees = trace.get("callees")
    groups = callees.get("groups") if isinstance(callees, dict) else None
    if not isinstance(groups, list):
        return []
    caller = _short_name(str(caller))
    lines = []
    for group in groups:
        if not isinstance(group, dict):
            continue
        prefix = group.get("qn_prefix") if isinstance(group.get("qn_prefix"), str) else ""
        prefix = _short_name(prefix)
        for row in group.get("rows") or []:
            if isinstance(row, str):
                name = row
            elif isinstance(row, list) and row and isinstance(row[0], str):
                name = row[0]
            else:
                continue
            callee = _short_name(f"{prefix}.{name}" if prefix else name)
            lines.append(f"{caller} -> {callee}")
    return lines


def _names(table, column):
    if not isinstance(table, dict):
        return table
    cols = table.get("cols")
    rows = table.get("rows")
    if not isinstance(cols, list) or not isinstance(rows, list) or column not in cols:
        return table
    index = cols.index(column)
    return [row[index] for row in rows if isinstance(row, list) and len(row) > index]


def _paths(node, found: list[str]) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            if key in PATH_KEYS and isinstance(value, str):
                found.append(value)
            elif key == "files" and isinstance(value, list):
                found.extend(item for item in value if isinstance(item, str))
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
            elif isinstance(value, (list, tuple)):
                for item in value:
                    cmd.extend((flag, str(item)))
            else:
                cmd.extend((flag, str(value)))
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            # #region agent log
            _dbg("B", "cli failed", {"tool": tool, "stderr": (proc.stderr or "")[:240]})
            # #endregion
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


_LANG = {
    ".py": "Python",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".go": "Go",
    ".rs": "Rust",
    ".java": "Java",
}


def tree_from_paths(paths: list[str]) -> list[dict]:
    children: dict[str, set[str]] = {".": set()}
    for path in paths:
        parts = [part for part in path.split("/") if part and part != "."]
        if len(parts) < 2:
            continue
        acc = []
        for part in parts[:-1]:
            parent = "/".join(acc) if acc else "."
            children.setdefault(parent, set()).add(part)
            acc.append(part)
            children.setdefault("/".join(acc), set())
    order = sorted(children, key=lambda item: (item != ".", item))
    return [{"path": path, "dirs": sorted(children[path])} for path in order]


def commit_view(paths: list[str]) -> dict:
    languages = sorted({_LANG[suffix] for path in paths if (suffix := Path(path).suffix.lower()) in _LANG})
    configs = sorted({path for path in paths if any(piece in path for piece in SEARCHES)})
    return {"tree": tree_from_paths(paths), "languages": languages or None, "configs": configs}


def _disk_has_source(root: Path) -> bool:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [name for name in dirnames if name not in SKIP_DIRS and name != ".cursor"]
        for name in filenames:
            if not name.startswith("."):
                return True
    return False


def _commit_files(root: Path) -> list[str]:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "ls-tree", "-r", "--name-only", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return []
    if proc.returncode != 0:
        return []
    return [line.strip().replace("\\", "/") for line in proc.stdout.splitlines() if line.strip()]


def build_digest(root, *, runner=None) -> dict:
    root = Path(root).resolve()
    runner = runner or default_runner
    project = None
    try:
        project = _project(runner, root)
    except (CliError, json.JSONDecodeError, OSError):
        project = None
    # #region agent log
    _dbg("A", "project match", {"found": bool(project)})
    # #endregion

    languages = hotspots = routes = None
    function = None
    entry = []
    calls: list[str] = []
    configs: list[str] = []
    services: list[dict] = []
    holes = ["."]
    if project:
        try:
            arch = _strip(runner(
                "get_architecture",
                project=project,
                aspects=["languages", "hotspots", "routes", "entry_points"],
            ))
            languages = _names(arch.get("languages"), "language")
            hotspots = _names(arch.get("hotspots"), "qn")
            routes = _names(arch.get("routes"), "path")
            entry = _names(arch.get("entry_points"), "qn")
            function = str(entry[0]).rsplit(".", 1)[-1] if isinstance(entry, list) and entry else None
        except (CliError, json.JSONDecodeError, OSError):
            pass
        for query in SEARCHES:
            try:
                found: list[str] = []
                _paths(_strip(runner("search_code", project=project, pattern=query, mode="files")), found)
                configs.extend(found)
            except (CliError, json.JSONDecodeError, OSError):
                pass
        for mode in ("topology", "run"):
            found = []
            try:
                if function:
                    _paths(_strip(runner("trace_path", project=project, mode=mode, function_name=function)), found)
            except (CliError, json.JSONDecodeError, OSError):
                found = []
            services.append({"mode": mode, "paths": found})
        names = [str(item) for item in entry[:3]] if isinstance(entry, list) else []
        # #region agent log
        entry_info = {"type": type(entry).__name__, "names": len(names)}
        if isinstance(entry, list):
            entry_info["count"] = len(entry)
        elif isinstance(entry, dict):
            entry_info["keys"] = [str(key) for key in list(entry)[:8]]
            cols = entry.get("cols")
            if isinstance(cols, list):
                entry_info["cols"] = [str(col) for col in cols[:8]]
        _dbg("F", "entry points", entry_info)
        trace_notes = []
        # #endregion
        for qualified in names:
            if len(calls) >= 12:
                break
            caller = qualified.rsplit(".", 1)[-1]
            try:
                traced = _strip(runner("trace_path", project=project, mode="calls", function_name=caller))
            except (CliError, json.JSONDecodeError, OSError) as exc:
                # #region agent log
                trace_notes.append({"caller": caller, "error": type(exc).__name__})
                # #endregion
                continue
            produced = call_lines(traced, caller)
            # #region agent log
            callees = traced.get("callees") if isinstance(traced, dict) else None
            groups = callees.get("groups") if isinstance(callees, dict) else None
            trace_notes.append({
                "caller": caller,
                "keys": [str(key) for key in list(traced)[:8]] if isinstance(traced, dict) else type(traced).__name__,
                "groups": len(groups) if isinstance(groups, list) else None,
                "lines": len(produced),
            })
            # #endregion
            for line in produced:
                if line not in calls:
                    calls.append(line)
                if len(calls) >= 12:
                    break
        # #region agent log
        _dbg("G", "call traces", {"notes": trace_notes, "calls": len(calls)})
        # #endregion
        try:
            holes = []
            _holes(_strip(runner("check_index_coverage", project=project, scopes=".")), holes)
        except (CliError, json.JSONDecodeError, OSError):
            holes = ["."]

    tree = folder_tree(root)
    if not languages and not configs and not _disk_has_source(root):
        committed = commit_view(_commit_files(root))
        # #region agent log
        _dbg("F", "commit overlay", {"files": len(committed["configs"]) + len(committed["tree"]), "languages": bool(committed["languages"])})
        # #endregion
        if committed["languages"] or committed["configs"] or len(committed["tree"]) > 1:
            tree = committed["tree"]
            languages = committed["languages"]
            configs = committed["configs"]
            holes = []
    payload = redact_obj(
        {
            "tree": tree,
            "languages": languages,
            "hotspots": hotspots,
            "routes": routes,
            "configs": sorted(set(configs)),
            "services": services,
            "calls": calls,
            "holes": holes,
        },
        root,
    )
    if looks_secret(json.dumps(payload, ensure_ascii=False)):
        raise SecretInDigest("digest")
    # #region agent log
    _dbg("E", "digest summary", {
        "tree": len(payload["tree"]),
        "languages": payload["languages"] is not None,
        "hotspots": payload["hotspots"] is not None,
        "routes": payload["routes"] is not None,
        "configs": len(payload["configs"]),
        "holes": len(payload["holes"]),
    })
    # #endregion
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

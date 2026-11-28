"""Recusa caminho ruim."""

import os
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from melliwire.engine.redact import looks_secret

STYLES = {"env", "config", "doc", "ci", "k8s", "home"}
DECOY_STYLES = {"doc", "ci", "k8s", "config"}
ACTIVE = {"planted", "planting", "tampered", "missing"}
DENY_NAMES = {
    ".env",
    ".gitignore",
    ".npmrc",
    ".pypirc",
    "id_rsa",
    "id_dsa",
    "credentials.json",
    "secrets.json",
}
DENY_PARTS = {".git", "node_modules", "vendored", "secrets", ".ssh"}
LOCK_NAMES = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "cargo.lock",
    "go.sum",
    "composer.lock",
    "gemfile.lock",
    "poetry.lock",
}
BINARY_EXT = {
    ".exe", ".dll", ".so", ".dylib", ".png", ".jpg", ".jpeg", ".gif", ".webp",
    ".zip", ".gz", ".7z", ".pdf", ".woff", ".woff2", ".pyc", ".bin", ".ico", ".pem",
}
_NAME_SECRET = re.compile(r"AKIA[0-9A-Z]|ghp_|github_pat_|sk_live_|sk_test_|xox[baprs]-", re.I)


def git_state(root, rel: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(root), "check-ignore", "-q", "--", rel.replace("\\", "/")],
        capture_output=True,
        text=True,
    )
    if proc.returncode == 0:
        return "ignored"
    if proc.returncode == 1:
        return "not_ignored"
    return "unknown"


def _stamp(value: str) -> datetime:
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    return datetime.fromisoformat(value)


def _relative(raw: str) -> str | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    rel = raw.replace("\\", "/").strip()
    if rel.startswith("/") or re.match(r"^[A-Za-z]:", rel) or Path(rel).is_absolute():
        return None
    parts = Path(rel).parts
    if not parts or any(part in {"", ".", ".."} for part in parts):
        return None
    return Path(*parts).as_posix()


def _hole(hole: str) -> str:
    hole = str(hole).replace("\\", "/").strip()
    if hole.startswith("<repo>/"):
        return hole[len("<repo>/"):]
    if hole in {"<repo>", ".", ""}:
        return "."
    return hole.lstrip("/")


def _inside_hole(rel: str, holes) -> bool:
    for hole in holes or []:
        prefix = _hole(hole)
        if prefix == "." or rel == prefix or rel.startswith(prefix.rstrip("/") + "/"):
            return True
    return False


def _stored_rel(root: Path, stored: str) -> str | None:
    try:
        return Path(stored).resolve().relative_to(root.resolve()).as_posix()
    except (ValueError, OSError):
        return None


def validate(items, *, root, holes, tokens, zone=None, now=None, git_state_fn=git_state) -> list[dict]:
    root = Path(root).resolve()
    now = now or datetime.now(timezone.utc)
    active = []
    for token in tokens:
        if token["state"] not in ACTIVE:
            continue
        rel = token.get("rel") or _stored_rel(root, token["path"])
        if rel:
            active.append({**token, "rel": rel})
    accepted: list[dict] = []
    results = []
    for item in items:
        error = _one(item, root, holes, active, accepted, tokens, zone, now, git_state_fn)
        results.append({"item": item, "error": error})
        if error is None:
            accepted.append(item)
    return results


def _one(item, root, holes, active, accepted, tokens, zone, now, git_state_fn) -> str | None:
    rel = _relative(item.get("path", ""))
    if rel is None:
        return "path"
    if _inside_hole(rel, holes):
        return "uncovered"
    style = item.get("style")
    if style not in STYLES:
        return "style"
    name = Path(rel).name
    if name.lower() in DENY_NAMES or name.lower() in LOCK_NAMES or Path(name).suffix.lower() in BINARY_EXT:
        return "denylist"
    if any(part.lower() in DENY_PARTS for part in Path(rel).parts):
        return "denylist"
    blob = rel + "\n" + str(item.get("suggested_name") or "")
    if looks_secret(blob) or _NAME_SECRET.search(blob):
        return "secret name"
    kind = item.get("kind")
    trigger = item.get("trigger_reason") or "static"
    state = git_state_fn(root, rel)
    if kind in {"local", "runtime_copy"}:
        if state != "ignored":
            return "not ignored"
    elif kind == "decoy":
        if trigger != "static":
            return "decoy trigger"
        if state != "not_ignored":
            return "not versioned"
        if style not in DECOY_STYLES:
            return "decoy style"
    else:
        return "kind"
    current = root
    for part in Path(rel).parts[:-1]:
        current = current / part
        if current.is_symlink() or current.is_junction():
            return "symlink"
        if current.exists() and not current.is_dir():
            return "parent"
    full = current / Path(rel).name
    if full.exists() or full.is_symlink():
        return "exists"
    if not current.exists() or not current.is_dir():
        return "parent"
    try:
        resolved = full.resolve()
    except OSError:
        return "path"
    if resolved != root and root not in resolved.parents:
        return "escape"
    rels = [token["rel"] for token in active] + [_relative(row["path"]) for row in accepted]
    folded = [os.path.normcase(row) for row in rels]
    if os.path.normcase(rel) in folded or os.path.normcase(name) in {os.path.normcase(Path(row).name) for row in rels}:
        return "basename"
    parent = "" if Path(rel).parent.as_posix() == "." else os.path.normcase(Path(rel).parent.as_posix())
    in_dir = 0
    for row in rels:
        row_parent = "" if Path(row).parent.as_posix() == "." else os.path.normcase(Path(row).parent.as_posix())
        if row_parent == parent:
            in_dir += 1
    if in_dir >= 2:
        return "directory"
    if len(rels) >= 15:
        return "repo"
    if trigger != "static":
        if kind not in {"local", "runtime_copy"}:
            return "kind"
        if not zone or zone.get("state") != "active":
            return "zone"
        prefix = str(zone["path_prefix"]).replace("\\", "/").strip("/")
        if rel == prefix or not rel.startswith(prefix + "/"):
            return "zone escape"
        zone_id = zone["id"]
        in_zone = [token for token in active if token.get("zone_id") == zone_id]
        in_zone += [row for row in accepted if row.get("zone_id") == zone_id]
        if len(in_zone) >= int(zone["max_tokens"]):
            return "max_tokens"
        limit = int(zone["cooldown_seconds"])
        for token in tokens:
            if token.get("zone_id") != zone_id or not token.get("planted_at"):
                continue
            if (now - _stamp(token["planted_at"])).total_seconds() < limit:
                return "cooldown"
    return None

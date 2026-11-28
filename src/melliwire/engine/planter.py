"""Cria o arquivo isca e confere depois."""

import hashlib
import hmac
import json
import os
import secrets
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path

from melliwire.engine.validator import validate

_ALPH = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_ORIGIN = {"static": "static", "recon": "recon_triggered", "lateral": "lateral_triggered"}


def crockford(raw: bytes) -> str:
    if len(raw) != 16:
        raise ValueError("128 bits")
    number = int.from_bytes(raw, "big")
    chars = []
    for _ in range(26):
        chars.append(_ALPH[number & 31])
        number >>= 5
    return "".join(reversed(chars))


def new_id() -> str:
    return crockford(secrets.token_bytes(16))


def secret_hmac(secret: str, key: bytes) -> str:
    return hmac.new(key, secret.encode(), hashlib.sha256).hexdigest()


def render(style: str, token_id: str, secret: str, kind: str) -> bytes:
    body = token_id if kind == "decoy" else token_id + "\n" + secret
    if style == "env":
        text = f"APP_ID={body}\n"
    elif style == "config":
        text = json.dumps({"id": body}) + "\n"
    elif style == "ci":
        text = f"name: note\non: workflow_dispatch\njobs:\n  note:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo {token_id}\n"
    elif style == "k8s":
        text = f"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: note\ndata:\n  id: {json.dumps(body)}\n"
    elif style == "home":
        text = f"# {token_id}\n"
    else:
        text = f"# note\n\n{body}\n"
    return text.encode()


def create_exclusive(path: Path, data: bytes) -> None:
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    fd = os.open(path, flags, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)


def _stamp(now: datetime | None = None) -> datetime:
    return now or datetime.now(timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(value: str) -> datetime:
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    return datetime.fromisoformat(value)


def _load_holes(conn, system_id: str) -> list:
    row = conn.execute(
        "SELECT payload_json FROM digests WHERE system_id = ? ORDER BY created_at DESC LIMIT 1",
        (system_id,),
    ).fetchone()
    if row is None:
        return ["."]
    return json.loads(row["payload_json"]).get("holes") or []


def _load_tokens(conn, system_id: str) -> list[dict]:
    rows = conn.execute(
        "SELECT path, state, zone_id, planted_at FROM tokens WHERE system_id = ?",
        (system_id,),
    ).fetchall()
    return [dict(row) for row in rows]


def _load_zone(conn, zone_id: str | None):
    if not zone_id:
        return None
    row = conn.execute("SELECT * FROM approved_zones WHERE id = ?", (zone_id,)).fetchone()
    return dict(row) if row else None


def _target(root: Path, rel: str) -> Path:
    return (root.resolve() / rel).resolve()


def plant(conn, *, system_id: str, root, item: dict, approved: bool, hmac_key: bytes, now: datetime | None = None) -> str:
    root = Path(root).resolve()
    moment = _stamp(now)
    trigger = item.get("trigger_reason") or "static"
    if trigger == "static" and not approved:
        raise ValueError("not approved")
    zone = _load_zone(conn, item.get("zone_id"))
    checked = validate(
        [item],
        root=root,
        holes=_load_holes(conn, system_id),
        tokens=_load_tokens(conn, system_id),
        zone=zone,
        now=moment,
    )
    if checked[0]["error"]:
        raise ValueError(checked[0]["error"])
    rel = item["path"].replace("\\", "/")
    full = _target(root, rel)
    if root not in full.parents:
        raise ValueError("escape")
    token_id = new_id()
    secret = secrets.token_urlsafe(32)
    data = render(item["style"], token_id, secret, item["kind"])
    digest = hashlib.sha256(data).hexdigest()
    origin = _ORIGIN[trigger]
    expires = None
    if origin != "static":
        if zone is None:
            raise ValueError("zone")
        expires = _iso(moment + timedelta(seconds=int(zone["ttl_seconds"])))
    conn.execute(
        """INSERT INTO tokens (
            id, system_id, host_id, zone_id, origin, kind, path, sha256, style,
            secret_hmac, callback_host, state, planted_at, expires_at
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            token_id,
            system_id,
            zone["host_id"] if zone else item.get("host_id"),
            item.get("zone_id"),
            origin,
            item["kind"],
            str(full),
            digest,
            item["style"],
            secret_hmac(secret, hmac_key),
            None,
            "planting",
            _iso(moment),
            expires,
        ),
    )
    conn.commit()
    try:
        create_exclusive(full, data)
    except FileExistsError:
        raise
    conn.execute("UPDATE tokens SET state = 'planted' WHERE id = ?", (token_id,))
    conn.commit()
    return token_id


def verify(conn, *, system_id: str, root, now: datetime | None = None) -> list[dict]:
    root = Path(root).resolve()
    moment = _stamp(now)
    rows = conn.execute(
        "SELECT * FROM tokens WHERE system_id = ? AND state IN ('planting', 'planted')",
        (system_id,),
    ).fetchall()
    report = []
    for row in rows:
        path = Path(row["path"])
        state = row["state"]
        try:
            resolved = path.resolve()
            inside = resolved == root or root in resolved.parents
        except OSError:
            inside = False
            resolved = path
        if not path.exists():
            state = "missing"
        elif not inside or path.is_symlink() or not stat.S_ISREG(path.lstat().st_mode):
            state = "tampered"
        else:
            intact = hashlib.sha256(path.read_bytes()).hexdigest() == row["sha256"]
            due = bool(row["expires_at"]) and moment >= _parse(row["expires_at"])
            if intact and due:
                os.remove(path)
                state = "expired"
            elif intact:
                state = "planted"
            else:
                state = "tampered"
        verified = _iso(moment) if state == "planted" else row["verified_at"]
        removed = _iso(moment) if state == "expired" else row["removed_at"]
        conn.execute(
            "UPDATE tokens SET state = ?, verified_at = ?, removed_at = ? WHERE id = ?",
            (state, verified, removed, row["id"]),
        )
        report.append({"id": row["id"], "state": state})
    conn.commit()
    return report

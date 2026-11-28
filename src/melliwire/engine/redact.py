"""Esconde caminho, usuário e IP."""

import re
from pathlib import Path

_SECRET = re.compile(
    r"AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|sk_live_[A-Za-z0-9]{8,}|sk_test_[A-Za-z0-9]{8,}|xox[baprs]-[A-Za-z0-9-]{10,}"
)
_USER = re.compile(r"(?i)([\\/](?:Users|home)[\\/])[^\\/]+")
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6 = re.compile(r"(?i)(?<![0-9a-z])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![0-9a-z:])")


class SecretInDigest(ValueError):
    pass


def looks_secret(text: str) -> bool:
    return _SECRET.search(text) is not None


def _ipv4(match: re.Match) -> str:
    parts = match.group(0).split(".")
    if all(part.isdigit() and 0 <= int(part) <= 255 for part in parts):
        return "<host>"
    return match.group(0)


def redact_text(text: str, root: Path) -> str:
    forms = sorted({str(root), root.as_posix()}, key=len, reverse=True)
    for form in forms:
        if form:
            text = re.sub(re.escape(form), "<repo>", text, flags=re.IGNORECASE)
    text = _USER.sub(r"\1<user>", text)
    text = _IPV4.sub(_ipv4, text)
    text = _IPV6.sub("<host>", text)
    return text


def redact_obj(node, root: Path):
    if isinstance(node, str):
        return redact_text(node, root)
    if isinstance(node, dict):
        return {key: redact_obj(value, root) for key, value in node.items()}
    if isinstance(node, list):
        return [redact_obj(value, root) for value in node]
    return node

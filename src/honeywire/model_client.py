"""Fala com o modelo local."""

import json
import urllib.error
import urllib.request


LOCAL_BASE = "http://127.0.0.1:11434/v1"


class ModelError(Exception):
    pass


def chat(*, base_url: str, model: str, messages: list[dict], temperature: float, timeout: float) -> str:
    url = base_url.rstrip("/") + "/chat/completions"
    body = {
        "model": model,
        "messages": messages,
        "temperature": temperature,
        "stream": False,
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode(),
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode())
        return payload["choices"][0]["message"]["content"]
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, KeyError, TypeError) as exc:
        raise ModelError(str(exc)) from exc

"""Baixa o indexador e o modelo local na pasta do usuário."""

import hashlib
import json
import os
import platform
import shutil
import socket
import subprocess
import tarfile
import threading
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

# Official Qwen3.5 weights have no GGUF repo. These are the Q4_K_M files of
# Qwen/Qwen3.5-9B (5680522464 bytes) and Qwen/Qwen3.5-27B (16740812704 bytes).
DEFAULT_KEY = "0.5b"
MODEL_CHOICES = ("0.5b", "9b", "27b")
MODELS = {
    "0.5b": {
        "label": "Qwen 2.5 0.5B",
        "name": "qwen2.5-0.5b-instruct",
        "repo": "Qwen/Qwen2.5-0.5B-Instruct-GGUF",
        "file": "qwen2.5-0.5b-instruct-q4_k_m.gguf",
        "min_bytes": 300_000_000,
    },
    "9b": {
        "label": "Qwen 3.5 9B",
        "name": "qwen3.5-9b",
        "repo": "unsloth/Qwen3.5-9B-GGUF",
        "file": "Qwen3.5-9B-Q4_K_M.gguf",
        "min_bytes": 5_000_000_000,
    },
    "27b": {
        "label": "Qwen 3.5 27B",
        "name": "qwen3.5-27b",
        "repo": "unsloth/Qwen3.5-27B-GGUF",
        "file": "Qwen3.5-27B-Q4_K_M.gguf",
        "min_bytes": 15_000_000_000,
    },
}
GGUF_NAME = MODELS[DEFAULT_KEY]["file"]
MODEL_NAME = MODELS[DEFAULT_KEY]["name"]
GGUF_URL = "https://huggingface.co/" + MODELS[DEFAULT_KEY]["repo"] + "/resolve/main/" + GGUF_NAME
MODEL_HOST = "127.0.0.1"
MODEL_PORT = 11434
_INDEX_LOCK = threading.Lock()
_MODEL_LOCK = threading.Lock()


class SetupError(Exception):
    pass


def data_dir() -> Path:
    if os.name == "nt":
        root = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(root) / "honeywire"
    return Path.home() / ".honeywire"


def host_kind():
    system = platform.system().lower()
    machine = platform.machine().lower()
    if system == "darwin":
        os_name = "darwin"
    elif system == "linux":
        os_name = "linux"
    else:
        os_name = "windows"
    arch = "arm64" if machine in {"arm64", "aarch64"} else "amd64"
    return os_name, arch


def indexer_asset_name(os_name, arch) -> str:
    if os_name == "linux":
        return f"codebase-memory-mcp-linux-{arch}-portable.tar.gz"
    ext = "zip" if os_name == "windows" else "tar.gz"
    return f"codebase-memory-mcp-{os_name}-{arch}.{ext}"


def pick_release_asset(assets, os_name, arch):
    want = indexer_asset_name(os_name, arch)
    for asset in assets:
        if asset.get("name") == want:
            return asset
    return None


def _arch_ok(name, arch) -> bool:
    tokens = ("x64", "amd64", "x86_64") if arch == "amd64" else ("arm64", "aarch64")
    return any(token in name for token in tokens)


def pick_llama_asset(assets, os_name, arch):
    matches = []
    for asset in assets:
        name = str(asset.get("name", "")).lower()
        if not (name.endswith(".zip") or name.endswith(".tar.gz")):
            continue
        fits = (
            (os_name == "windows" and "win" in name)
            or (os_name == "darwin" and ("macos" in name or "osx" in name))
            or (os_name == "linux" and ("ubuntu" in name or "linux" in name))
        )
        if fits and _arch_ok(name, arch):
            heavy = any(skip in name for skip in ("cuda", "vulkan", "sycl", "rocm"))
            matches.append((2 if heavy else 0 if ("avx2" in name or "cpu" in name) else 1, asset))
    if not matches:
        return None
    return sorted(matches, key=lambda item: item[0])[0][1]


def _checksum_for(text, filename):
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] and Path(parts[-1]).name == filename:
            if len(parts[0]) == 64:
                return parts[0].lower()
    return None


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _download(url, dest: Path, status=None, label="") -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    partial = dest.with_suffix(dest.suffix + ".part")
    if status and label:
        status(label)
    request = urllib.request.Request(url, headers={"User-Agent": "honeywire"})
    with urllib.request.urlopen(request, timeout=120) as response, partial.open("wb") as handle:
        while True:
            chunk = response.read(1024 * 1024)
            if not chunk:
                break
            handle.write(chunk)
    partial.replace(dest)


def _latest(repo):
    url = f"https://api.github.com/repos/{repo}/releases/latest"
    request = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json", "User-Agent": "honeywire"})
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.loads(response.read().decode())


def _safe_extract(archive: Path, dest: Path, message: str) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    if archive.name.endswith(".zip"):
        with zipfile.ZipFile(archive) as packed:
            for info in packed.infolist():
                if info.filename.startswith("/") or ".." in Path(info.filename).parts:
                    raise SetupError(message)
            packed.extractall(dest)
        return
    with tarfile.open(archive) as packed:
        for member in packed.getmembers():
            if member.name.startswith("/") or ".." in Path(member.name).parts:
                raise SetupError(message)
        packed.extractall(dest)


def _find(root: Path, names: set[str]) -> Path | None:
    for path in root.rglob("*"):
        if path.is_file() and path.name.lower() in names:
            return path
    return None


def _verified_asset(release, asset, dest: Path, status, label) -> Path:
    message = "Não consegui baixar o indexador."
    if not dest.exists() or dest.stat().st_size == 0:
        _download(asset["browser_download_url"], dest, status, label)
    checksums = next((item for item in release["assets"] if item.get("name") == "checksums.txt"), None)
    if checksums is None:
        dest.unlink(missing_ok=True)
        raise SetupError(message)
    check_path = dest.with_name(dest.name + ".sha")
    _download(checksums["browser_download_url"], check_path)
    expected = _checksum_for(check_path.read_text(encoding="utf-8", errors="replace"), dest.name)
    if not expected or _sha256(dest) != expected:
        dest.unlink(missing_ok=True)
        raise SetupError(message)
    return dest


def ensure_indexer(status=None) -> str:
    with _INDEX_LOCK:
        found = shutil.which("codebase-memory-mcp")
        if found:
            return found
        unpacked = data_dir() / "indexer"
        ready = _find(unpacked, {"codebase-memory-mcp", "codebase-memory-mcp.exe"})
        if ready:
            return str(ready)
        os_name, arch = host_kind()
        message = "Não consegui baixar o indexador."
        try:
            release = _latest("DeusData/codebase-memory-mcp")
            asset = pick_release_asset(release.get("assets") or [], os_name, arch)
            if asset is None:
                raise SetupError(message)
            archive = _verified_asset(
                release,
                asset,
                data_dir() / "downloads" / asset["name"],
                status,
                "Downloading the indexer.",
            )
            _safe_extract(archive, unpacked, message)
            ready = _find(unpacked, {"codebase-memory-mcp", "codebase-memory-mcp.exe"})
            if ready is None:
                raise SetupError(message)
            if os.name != "nt":
                ready.chmod(0o755)
        except SetupError:
            raise
        except (OSError, urllib.error.URLError, json.JSONDecodeError, zipfile.BadZipFile, tarfile.TarError):
            raise SetupError(message) from None
        return str(ready)


def _llama_release_asset():
    # releases/latest is only a tag pointer and has no binaries.
    os_name, arch = host_kind()
    url = "https://api.github.com/repos/ggml-org/llama.cpp/releases?per_page=8"
    request = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json", "User-Agent": "honeywire"})
    with urllib.request.urlopen(request, timeout=60) as response:
        releases = json.loads(response.read().decode())
    for release in releases:
        asset = pick_llama_asset(release.get("assets") or [], os_name, arch)
        if asset:
            return asset
    return None


def _llama_binary() -> Path:
    unpacked = data_dir() / "llama"
    ready = _find(unpacked, {"llama-server", "llama-server.exe"})
    if ready:
        return ready
    message = "Não consegui baixar o modelo."
    asset = _llama_release_asset()
    if asset is None:
        raise SetupError(message)
    archive = data_dir() / "downloads" / asset["name"]
    if not archive.exists() or archive.stat().st_size == 0:
        _download(asset["browser_download_url"], archive)
    _safe_extract(archive, unpacked, message)
    ready = _find(unpacked, {"llama-server", "llama-server.exe"})
    if ready is None:
        raise SetupError(message)
    if os.name != "nt":
        ready.chmod(0o755)
    return ready


def _dbg(hypothesis, message, data) -> None:
    # #region agent log
    try:
        line = json.dumps({
            "sessionId": "d5c802",
            "hypothesisId": hypothesis,
            "location": "setup_tools.py:ensure_model",
            "message": message,
            "data": data,
            "timestamp": int(time.time() * 1000),
        })
        with open(r"c:\Users\toravi21\Desktop\honeywire\.cursor\debug-d5c802.log", "a", encoding="utf-8") as handle:
            handle.write(line + "\n")
    except OSError:
        pass
    # #endregion


def _port_open() -> bool:
    with socket.socket() as sock:
        sock.settimeout(0.3)
        return sock.connect_ex((MODEL_HOST, MODEL_PORT)) == 0


def model_spec(key: str) -> dict:
    try:
        return MODELS[key]
    except KeyError:
        raise SetupError("Modelo desconhecido. Use 9b ou 27b.") from None


def model_url(spec: dict) -> str:
    return "https://huggingface.co/" + spec["repo"] + "/resolve/main/" + spec["file"]


def gguf_path(spec: dict) -> Path:
    return data_dir() / "models" / spec["file"]


def gguf_ready(spec: dict) -> bool:
    path = gguf_path(spec)
    return path.is_file() and path.stat().st_size >= spec["min_bytes"]


def choice_labels() -> list[str]:
    return [MODELS[key]["label"] for key in MODEL_CHOICES]


def _selected_path() -> Path:
    return data_dir() / "selected-model.txt"


def selected_key() -> str | None:
    path = _selected_path()
    if not path.is_file():
        return None
    key = path.read_text(encoding="utf-8").strip()
    return key if key in MODELS else None


def save_selected(key: str) -> None:
    model_spec(key)
    root = data_dir()
    root.mkdir(parents=True, exist_ok=True)
    _selected_path().write_text(key + "\n", encoding="utf-8")


def boot_key() -> str:
    key = selected_key() or DEFAULT_KEY
    if key != DEFAULT_KEY and not gguf_ready(MODELS[key]):
        return DEFAULT_KEY
    return key


def active_model_name() -> str:
    chosen = os.environ.get("MODEL_NAME", "")
    if chosen:
        return chosen
    key = selected_key()
    if key is None:
        return ""
    return MODELS[key]["name"]


def _select_step(spec: dict) -> str:
    return f"Na janela, escolha {spec['label']} e pressione Install."


def install_model(key: str, status=None, dry_run: bool = False) -> str:
    spec = model_spec(key)
    path = gguf_path(spec)
    step = _select_step(spec)
    if gguf_ready(spec):
        return f"{spec['label']} já está instalado. {step}"
    if dry_run:
        return f"Baixaria {spec['label']} ({spec['repo']}/{spec['file']}) para {path}. {step}"
    try:
        _download(model_url(spec), path, status, "Downloading the model.")
    except SetupError:
        raise
    except (OSError, urllib.error.URLError):
        raise SetupError("Não consegui baixar o modelo.") from None
    if not gguf_ready(spec):
        path.unlink(missing_ok=True)
        raise SetupError("Não consegui baixar o modelo.")
    return f"{spec['label']} instalado. {step}"


def _served_key() -> str | None:
    path = data_dir() / "llama.model"
    if not path.is_file():
        return None
    key = path.read_text(encoding="utf-8").strip()
    return key if key in MODELS else None


def _serving(key: str) -> bool:
    if not _port_open():
        return False
    running = _served_key()
    if running == key:
        return True
    # shortcut: an open 11434 with no pid file is treated as the default model; upgrade if that port is shared
    return running is None and key == DEFAULT_KEY


def _stop_owned() -> bool:
    # shortcut: the pid file is trusted; upgrade if 11434 is shared with another server
    pid_path = data_dir() / "llama.pid"
    if not pid_path.is_file():
        return False
    try:
        pid = int(pid_path.read_text(encoding="utf-8").strip())
    except ValueError:
        pid_path.unlink(missing_ok=True)
        return False
    if os.name == "nt":
        done = subprocess.run(
            ["taskkill", "/PID", str(pid), "/F"],
            capture_output=True,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        stopped = done.returncode == 0
    else:
        import signal

        try:
            os.kill(pid, signal.SIGTERM)
            stopped = True
        except OSError:
            stopped = False
    if not stopped:
        pid_path.unlink(missing_ok=True)
        return not _port_open()
    for _ in range(25):
        if not _port_open():
            break
        time.sleep(0.2)
    pid_path.unlink(missing_ok=True)
    (data_dir() / "llama.model").unlink(missing_ok=True)
    return not _port_open()


def _mark_ready(status, key: str, select: bool) -> None:
    os.environ["MODEL_NAME"] = MODELS[key]["name"]
    if select:
        save_selected(key)
    if status:
        status("Model ready")


def ensure_model(status=None, key=None, select: bool = False) -> None:
    if key is None:
        key = boot_key()
    spec = model_spec(key)
    if _serving(key):
        _mark_ready(status, key, select)
        return
    proc = None
    log_path = data_dir() / "llama-server.log"
    with _MODEL_LOCK:
        if _serving(key):
            _mark_ready(status, key, select)
            return
        if _port_open() and not _stop_owned():
            raise SetupError("A porta 11434 já está em uso.")
        gguf = gguf_path(spec)
        try:
            if not gguf_ready(spec):
                _download(model_url(spec), gguf, status, "Downloading the model.")
            if status:
                status("Starting the model.")
            binary = _llama_binary()
            # #region agent log
            _dbg("E", "before start", {"gguf_bytes": gguf.stat().st_size, "exe_bytes": binary.stat().st_size, "port_open": _port_open()})
            # #endregion
            flags = {}
            if os.name == "nt":
                flags["creationflags"] = subprocess.CREATE_NO_WINDOW
            else:
                flags["start_new_session"] = True
            log_handle = log_path.open("ab")
            proc = subprocess.Popen(
                [str(binary), "-m", str(gguf), "--host", MODEL_HOST, "--port", str(MODEL_PORT)],
                stdout=log_handle,
                stderr=log_handle,
                **flags,
            )
            log_handle.close()
            (data_dir() / "llama.pid").write_text(str(proc.pid), encoding="utf-8")
            (data_dir() / "llama.model").write_text(key, encoding="utf-8")
            # #region agent log
            _dbg("A", "spawned", {"pid": proc.pid})
            # #endregion
        except SetupError:
            raise
        except (OSError, urllib.error.URLError, json.JSONDecodeError, zipfile.BadZipFile, tarfile.TarError):
            raise SetupError("Não consegui baixar o modelo.") from None
    for tick in range(60):
        if _port_open():
            # #region agent log
            _dbg("C", "port open", {"tick": tick, "exit": proc.poll(), "log_bytes": log_path.stat().st_size})
            # #endregion
            _mark_ready(status, key, select)
            return
        if tick in (2, 20, 59):
            # #region agent log
            _dbg("B", "still waiting", {"tick": tick, "exit": proc.poll(), "log_bytes": log_path.stat().st_size, "port_open": _port_open()})
            # #endregion
        time.sleep(1)
    # #region agent log
    _dbg("A", "gave up", {"exit": proc.poll(), "log_bytes": log_path.stat().st_size, "tail": log_path.read_text(encoding="utf-8", errors="replace")[-400:]})
    # #endregion
    raise SetupError("Não consegui iniciar o modelo.")

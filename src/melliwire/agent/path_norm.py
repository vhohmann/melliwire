"""Normalização segura de caminhos Windows e Linux para telemetria do agente (§10.5, §19.2).

Python 3.12+ standard library only (zero third-party runtime dependencies).
"""

from __future__ import annotations

import ntpath
import os
import posixpath
import re
from collections.abc import Callable, Iterable, Mapping

_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_NT_DEVICE_RE = re.compile(r"^[\\/]Device[\\/]", re.IGNORECASE)
_MUP_PREFIX_RE = re.compile(r"^\\Device\\Mup\\", re.IGNORECASE)
_EXT_UNC_RE = re.compile(r"^(?:\\\\\?\\|\\\?\?\\|\\\\\.\\)UNC\\", re.IGNORECASE)
_EXT_GLOBALROOT_RE = re.compile(r"^(?:\\\\\?\\|\\\?\?\\)GLOBALROOT\\", re.IGNORECASE)
_EXT_PREFIX_RE = re.compile(r"^(?:\\\\\?\\|\\\?\?\\|\\\\\.\\)")


def build_dos_device_map() -> dict[str, str]:
    """Constrói mapa NT device (`\\Device\\HarddiskVolumeN`) -> letra de unidade (`C:`).

    No Windows (`os.name == 'nt'`), consulta `kernel32.QueryDosDeviceW` via `ctypes`.
    Em sistemas não-Windows, retorna `{}` sem erro.
    """
    if os.name != "nt":
        return {}

    import ctypes

    kernel32 = ctypes.windll.kernel32
    query = kernel32.QueryDosDeviceW
    query.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32]
    query.restype = ctypes.c_uint32

    mapping: dict[str, str] = {}
    buf_len = 2048
    buf = ctypes.create_unicode_buffer(buf_len)

    for code in range(ord("A"), ord("Z") + 1):
        drive = f"{chr(code)}:"
        written = query(drive, buf, buf_len)
        if written == 0:
            continue
        raw_target = buf.value.split("\x00", 1)[0].rstrip("\\")
        if raw_target:
            mapping[raw_target] = drive
    return mapping


def resolve_windows_long_path(path: str) -> str:
    """Expande nomes curtos 8.3 no Windows via `kernel32.GetLongPathNameW`.

    Se o arquivo alvo não existir mais (ex.: evento 4660 de deleção), tenta
    resolver o ancestral existente mais profundo e preserva o sufixo restante.
    Em sistemas não-Windows, retorna `path` inalterado.
    """
    if os.name != "nt" or not path:
        return path

    import ctypes

    kernel32 = ctypes.windll.kernel32
    get_long = kernel32.GetLongPathNameW
    get_long.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32]
    get_long.restype = ctypes.c_uint32

    def _call_win32(candidate: str) -> str | None:
        needed = get_long(candidate, None, 0)
        if needed == 0:
            return None
        buf = ctypes.create_unicode_buffer(needed + 1)
        written = get_long(candidate, buf, needed + 1)
        if written == 0 or written > needed:
            return None
        return buf.value

    direct = _call_win32(path)
    if direct:
        return direct

    # Fallback para arquivos removidos (4660): resolve o diretório pai existente
    tail_parts: list[str] = []
    current = path
    while True:
        parent, leaf = ntpath.split(current)
        if not leaf or parent == current:
            return path
        tail_parts.append(leaf)
        resolved_parent = _call_win32(parent)
        if resolved_parent:
            return ntpath.join(resolved_parent, *reversed(tail_parts))
        current = parent


def _detect_platform_mode(raw: str, platform_mode: str) -> str:
    mode = (platform_mode or "auto").strip().lower()
    if mode in ("windows", "win", "nt"):
        return "windows"
    if mode in ("posix", "linux", "unix"):
        return "posix"
    if mode != "auto":
        raise ValueError(f"platform_mode inválido: {platform_mode!r}")

    if os.name == "nt":
        return "windows"

    s = raw.strip()
    if not s:
        return "posix"
    if s.startswith(("\\\\?\\", "\\??\\", "//?/", "/??/", "\\\\.\\", "//./")):
        return "windows"
    if _NT_DEVICE_RE.match(s):
        return "windows"
    if s.startswith("\\\\"):
        return "windows"
    if _DRIVE_RE.match(s):
        return "windows"
    if "\\" in s and not s.startswith("/"):
        return "windows"
    return "posix"


def _strip_extended_prefixes(path: str) -> str:
    """Remove prefixos NT/Win32 (`\\\\?\\`, `\\??\\`, `\\\\?\\UNC\\`, `GLOBALROOT`)."""
    p = path
    if _EXT_UNC_RE.match(p):
        p = "\\\\" + _EXT_UNC_RE.sub("", p, count=1)
    elif _EXT_GLOBALROOT_RE.match(p):
        p = "\\" + _EXT_GLOBALROOT_RE.sub("", p, count=1)
    elif _EXT_PREFIX_RE.match(p):
        rest = _EXT_PREFIX_RE.sub("", p, count=1)
        # Ex.: \??\Device\HarddiskVolume3\... -> \Device\HarddiskVolume3\...
        if rest.lower().startswith("device\\"):
            p = "\\" + rest
        else:
            p = rest
    return p


def _apply_device_map(path: str, device_map: Mapping[str, str] | None) -> str:
    """Substitui prefixo `\\Device\\HarddiskVolumeN` pela letra de unidade correspondente."""
    if not path:
        return path

    effective_map: Mapping[str, str]
    if device_map is not None:
        effective_map = device_map
    elif os.name == "nt" and path.lower().startswith("\\device\\"):
        effective_map = build_dos_device_map()
    else:
        effective_map = {}

    if effective_map:
        path_cf = path.casefold()
        normalized_entries: list[tuple[str, str]] = []
        for dev_prefix, drive_target in effective_map.items():
            clean_dev = dev_prefix.replace("/", "\\").rstrip("\\").casefold()
            clean_drive = drive_target.replace("/", "\\").rstrip("\\")
            if clean_dev and clean_drive:
                normalized_entries.append((clean_dev, clean_drive))

        # Prefixo mais longo primeiro (\Device\HarddiskVolume10 antes de HarddiskVolume1)
        normalized_entries.sort(key=lambda item: len(item[0]), reverse=True)
        for clean_dev, clean_drive in normalized_entries:
            if path_cf == clean_dev:
                return clean_drive + "\\"
            if path_cf.startswith(clean_dev + "\\"):
                suffix = path[len(clean_dev):]
                return clean_drive + suffix

    # \Device\Mup\host\share\... -> \\host\share\...
    if _MUP_PREFIX_RE.match(path):
        return "\\\\" + _MUP_PREFIX_RE.sub("", path, count=1)

    return path


def _strip_windows_ads(path: str) -> str:
    """Remove NTFS Alternate Data Streams (`:stream` / `:stream:$DATA`) preservando `C:`."""
    if not path or ":" not in path:
        return path

    prefix = ""
    rest = path

    if rest.startswith("\\\\"):
        # UNC: \\host\share\...
        body = rest.lstrip("\\")
        parts = [seg for seg in body.split("\\") if seg]
        if len(parts) >= 2:
            host = parts[0]
            share = parts[1]
            tail = [seg.split(":", 1)[0] for seg in parts[2:]]
            tail = [seg for seg in tail if seg]
            if tail:
                return "\\\\" + host + "\\" + share + "\\" + "\\".join(tail)
            return "\\\\" + host + "\\" + share
        return rest

    if _DRIVE_RE.match(rest):
        prefix = rest[:2]
        rest = rest[2:]
        if rest.startswith("\\"):
            prefix += "\\"
            rest = rest.lstrip("\\")
    elif rest.startswith("\\"):
        prefix = "\\"
        rest = rest.lstrip("\\")

    if not rest:
        return prefix

    cleaned_parts: list[str] = []
    for seg in rest.split("\\"):
        if not seg:
            continue
        cleaned = seg.split(":", 1)[0]
        if cleaned:
            cleaned_parts.append(cleaned)

    if not cleaned_parts:
        return prefix
    return prefix + "\\".join(cleaned_parts)


def _collapse_and_norm_windows(path: str) -> str:
    """Colapsa barras duplicadas, preserva `\\\\` em UNC e normaliza `.`/`..` no estilo Windows."""
    p = path.replace("/", "\\")
    is_unc = p.startswith("\\\\")

    if is_unc:
        body = re.sub(r"\\+", r"\\", p.lstrip("\\"))
        p = "\\\\" + body
    else:
        p = re.sub(r"\\+", r"\\", p)

    p = ntpath.normpath(p)

    # Padroniza raiz UNC sem barra final (\\host\share\ -> \\host\share)
    if p.startswith("\\\\"):
        parts = [seg for seg in p.lstrip("\\").split("\\") if seg]
        if len(parts) == 2:
            p = f"\\\\{parts[0]}\\{parts[1]}"

    # Padroniza drive isolado com barra final somente se já era raiz (C:\ permanece C:\)
    return p


def _normalize_windows_path(
    raw: str,
    *,
    device_map: Mapping[str, str] | None = None,
    long_path_resolver: Callable[[str], str] | None = None,
    resolve_symlinks: bool = True,
    symlink_resolver: Callable[[str], str] | None = None,
) -> str:
    p = raw.strip()
    if not p:
        return ""

    p = p.replace("/", "\\")
    p = _strip_extended_prefixes(p)
    p = _apply_device_map(p, device_map)
    p = _strip_windows_ads(p)
    p = _collapse_and_norm_windows(p)

    # Resolução de nomes curtos 8.3 (injetável ou Win32 GetLongPathNameW)
    resolver = long_path_resolver
    if resolver is None and os.name == "nt" and "~" in p:
        resolver = resolve_windows_long_path

    # Rastreia se um resolver personalizado falhou com OSError (arquivo deletado):
    # nesse caso desabilitamos o realpath do Windows na fase de symlinks para evitar
    # que os.path.realpath expanda nomes 8.3 que o resolver rejeitou.
    _custom_resolver_failed = False

    if resolver is not None:
        try:
            resolved = resolver(p)
            if isinstance(resolved, str) and resolved.strip():
                p = resolved.strip().replace("/", "\\")
                p = _strip_extended_prefixes(p)
                p = _apply_device_map(p, device_map)
                p = _strip_windows_ads(p)
                p = _collapse_and_norm_windows(p)
        except OSError:
            # Arquivo deletado (4660) ou inacessível: mantém caminho normalizado atual.
            # Marca flag para suprimir o realpath do Windows abaixo (§10.5).
            if long_path_resolver is not None:
                _custom_resolver_failed = True

    # Resolução de symlink / reparse point (sem falhar se alvo já foi deletado)
    if resolve_symlinks:
        if symlink_resolver is not None:
            try:
                resolved_link = symlink_resolver(p)
                if isinstance(resolved_link, str) and resolved_link.strip():
                    p = resolved_link.strip().replace("/", "\\")
                    p = _strip_extended_prefixes(p)
                    p = _apply_device_map(p, device_map)
                    p = _strip_windows_ads(p)
                    p = _collapse_and_norm_windows(p)
            except OSError:
                pass
        elif os.name == "nt" and not _custom_resolver_failed:
            # Não usa os.path.realpath quando um long_path_resolver personalizado
            # já tentou resolver (e falhou): realpath expandiria 8.3 indesejados.
            try:
                resolved_link = os.path.realpath(p)
                if resolved_link:
                    p = resolved_link.replace("/", "\\")
                    p = _strip_extended_prefixes(p)
                    p = _apply_device_map(p, device_map)
                    p = _strip_windows_ads(p)
                    p = _collapse_and_norm_windows(p)
            except OSError:
                pass

    return p.casefold()


def _normalize_posix_path(
    raw: str,
    *,
    resolve_symlinks: bool = True,
    symlink_resolver: Callable[[str], str] | None = None,
) -> str:
    p = raw.strip()
    if not p:
        return ""

    # Colapsa barras múltiplas antes de resolver symlinks (preservando '..' para o VFS)
    p = re.sub(r"/+", "/", p)

    if resolve_symlinks:
        if symlink_resolver is not None:
            try:
                resolved = symlink_resolver(p)
                if isinstance(resolved, str) and resolved.strip():
                    p = resolved.strip()
            except OSError:
                pass
        elif os.name != "nt":
            try:
                if p.startswith("/"):
                    # os.path.realpath(strict=False) resolve ancestrais symlink e
                    # mantém sufixo inexistente sem falhar (ex.: arquivo deletado).
                    p = os.path.realpath(p)
                else:
                    first_seg = p.split("/", 1)[0]
                    if os.path.lexists(p) or (first_seg and os.path.islink(first_seg)):
                        p = os.path.realpath(p)
            except OSError:
                pass

    p = re.sub(r"/+", "/", p)
    p = posixpath.normpath(p)
    # posixpath.normpath mantém '//' inicial por regra POSIX; colapsa para '/'
    if p.startswith("//"):
        p = "/" + p.lstrip("/")
    return p


def normalize_path(
    raw: str,
    *,
    platform_mode: str = "auto",
    device_map: dict[str, str] | None = None,
    long_path_resolver: Callable[[str], str] | None = None,
    resolve_symlinks: bool = True,
    symlink_resolver: Callable[[str], str] | None = None,
) -> str:
    """Normaliza um caminho de objeto para comparação segura com inventário e raízes (§10.5).

    Suporta:
    - prefixos `\\\\?\\`, `\\??\\`, `\\\\?\\UNC\\` e `GLOBALROOT`;
    - mapeamento `\\Device\\HarddiskVolumeN\\...` -> unidade via `device_map` / `QueryDosDeviceW`;
    - caminhos UNC (`\\\\host\\share\\...`) preservando `\\\\` inicial;
    - remoção de Alternate Data Streams (`:stream`) preservando letra de unidade `C:\\`;
    - expansão 8.3 via `long_path_resolver` / `GetLongPathNameW`;
    - colapso de barras duplicadas, limpeza de `..`, case-folding no modo Windows e
      resolução de symlinks/reparse points sem falhar se o alvo não existir mais.
    """
    if not raw or not isinstance(raw, str):
        return ""

    mode = _detect_platform_mode(raw, platform_mode)
    if mode == "windows":
        return _normalize_windows_path(
            raw,
            device_map=device_map,
            long_path_resolver=long_path_resolver,
            resolve_symlinks=resolve_symlinks,
            symlink_resolver=symlink_resolver,
        )
    return _normalize_posix_path(
        raw,
        resolve_symlinks=resolve_symlinks,
        symlink_resolver=symlink_resolver,
    )


def parent_directory(
    path: str,
    *,
    platform_mode: str = "auto",
    device_map: dict[str, str] | None = None,
    long_path_resolver: Callable[[str], str] | None = None,
    resolve_symlinks: bool = True,
    symlink_resolver: Callable[[str], str] | None = None,
) -> str:
    """Retorna o diretório-pai normalizado de um caminho."""
    if not path or not isinstance(path, str):
        return "/"
    mode = _detect_platform_mode(path, platform_mode)
    norm = normalize_path(
        path,
        platform_mode=mode,
        device_map=device_map,
        long_path_resolver=long_path_resolver,
        resolve_symlinks=resolve_symlinks,
        symlink_resolver=symlink_resolver,
    )
    if not norm:
        return "/"
    if mode == "windows":
        parent = ntpath.dirname(norm)
        return parent or norm
    parent = posixpath.dirname(norm)
    return parent or "/"


def _looks_like_path(value: str) -> bool:
    if not value:
        return False
    return "/" in value or "\\" in value or bool(_DRIVE_RE.match(value))


def match_inventory_path(
    object_name: str,
    inventory: dict[str, str],
    **norm_kwargs,
) -> tuple[str | None, str]:
    """Casa `object_name` normalizado contra um inventário de tokens.

    `inventory` normalmente mapeia `{caminho_do_token: token_id}` (também aceita
    `{token_id: caminho_do_token}` como fallback caso nenhuma chave case).
    Retorna `(token_id_ou_None, normalized_path)`.
    """
    norm_obj = normalize_path(object_name, **norm_kwargs)
    if not norm_obj or not inventory:
        return None, norm_obj

    # 1. Caminho padrão: inventory = {path: token_id}
    if norm_obj in inventory:
        return inventory[norm_obj], norm_obj

    for key, val in inventory.items():
        if normalize_path(key, **norm_kwargs) == norm_obj:
            return val, norm_obj

    # 2. Fallback defensivo: inventory = {token_id: path}
    for key, val in inventory.items():
        if _looks_like_path(val) and normalize_path(val, **norm_kwargs) == norm_obj:
            return key, norm_obj

    return None, norm_obj


def is_under_roots(
    path: str,
    roots: Iterable[str],
    **norm_kwargs,
) -> bool:
    """Verifica se `path` (após normalização completa) está contido em alguma das `roots`.

    Previne fuga de raiz por `..`, symlink, UNC, 8.3, ADS ou confusão de prefixo
    (`C:\\repo_evil` não casa com `C:\\repo`).
    """
    if not path or not roots:
        return False

    platform_mode = norm_kwargs.get("platform_mode", "auto")
    path_mode = _detect_platform_mode(path, platform_mode)
    norm_path = normalize_path(path, **norm_kwargs)
    if not norm_path:
        return False

    for root in roots:
        if not root:
            continue
        root_mode = _detect_platform_mode(root, platform_mode)
        if root_mode != path_mode:
            continue
        norm_root = normalize_path(root, **norm_kwargs)
        if not norm_root:
            continue

        if norm_path == norm_root:
            return True

        sep = "\\" if root_mode == "windows" else "/"
        prefix = norm_root if norm_root.endswith(sep) else norm_root + sep
        if norm_path.startswith(prefix):
            return True

    return False

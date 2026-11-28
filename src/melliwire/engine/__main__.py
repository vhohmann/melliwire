"""Lê a pasta de um repositório e imprime o mapa."""

import json
import sys
from pathlib import Path

from melliwire.engine.map_adapter import CliError, SecretInDigest, _project, build_digest, make_runner


class MapError(Exception):
    pass


USAGE = (
    "Uso: python -m melliwire.engine CAMINHO\n"
    "     python -m melliwire.engine install 9b|27b [--dry-run]\n"
)
_INSTALL_KEYS = ("9b", "27b")


def route(argv) -> str:
    if len(argv) == 0:
        return "window"
    if argv[0] in {"-h", "--help"}:
        return "usage"
    if argv[0] == "install":
        if len(argv) == 1 and Path(argv[0]).is_dir():
            return "map"
        if len(argv) >= 2 and argv[1] in {"-h", "--help"}:
            return "usage"
        if len(argv) == 2 and argv[1] in _INSTALL_KEYS:
            return "install"
        if len(argv) == 3 and argv[1] in _INSTALL_KEYS and argv[2] == "--dry-run":
            return "install"
        return "usage"
    if len(argv) == 1:
        return "map"
    return "usage"


def map_folder(path, runner=None):
    root = Path(path)
    if not root.is_dir():
        raise MapError("A pasta não existe.")
    root = root.resolve()
    if runner is None:
        from melliwire.engine.setup_tools import SetupError, ensure_indexer

        try:
            runner = make_runner(ensure_indexer())
        except SetupError as exc:
            raise MapError(str(exc)) from None
    try:
        name = _project(runner, root)
        if name is None:
            runner("index_repository", repo_path=str(root))
            name = _project(runner, root)
    except FileNotFoundError:
        raise MapError("O programa codebase-memory-mcp não está instalado.") from None
    except (CliError, json.JSONDecodeError, OSError) as exc:
        raise MapError(str(exc) or "Não consegui ler o índice.") from None
    if not name:
        raise MapError("O índice não reconheceu essa pasta.")
    try:
        return build_digest(root, runner=runner)
    except SecretInDigest:
        raise MapError("O mapa tinha um segredo e foi descartado.") from None


def main(argv=None, runner=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    kind = route(argv)
    if kind == "window":
        from melliwire.engine.ui import open_window

        open_window()
        return 0
    if kind == "install":
        from melliwire.engine.setup_tools import SetupError, install_model

        try:
            print(install_model(argv[1], dry_run=len(argv) == 3))
        except SetupError as exc:
            print(exc, file=sys.stderr)
            return 1
        return 0
    if kind != "map":
        print(USAGE, file=sys.stderr)
        return 1
    try:
        payload = map_folder(argv[0], runner=runner)
    except MapError as exc:
        print(exc, file=sys.stderr)
        return 1
    json.dump(payload, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Lê a pasta de um repositório e imprime o mapa."""

import json
import sys
from pathlib import Path

from honeywire.map_adapter import CliError, SecretInDigest, _project, build_digest, make_runner


class MapError(Exception):
    pass


def route(argv) -> str:
    if len(argv) == 0:
        return "window"
    if len(argv) == 1:
        return "map"
    return "usage"


def map_folder(path, runner=None):
    root = Path(path)
    if not root.is_dir():
        raise MapError("A pasta não existe.")
    root = root.resolve()
    if runner is None:
        from honeywire.setup_tools import SetupError, ensure_indexer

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
        from honeywire.ui import open_window

        open_window()
        return 0
    if kind != "map":
        print("Uso: python -m honeywire CAMINHO", file=sys.stderr)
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

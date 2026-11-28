"""Janela para escolher a pasta e ver o mapa."""

import threading

TITLES = ("Languages", "Hot functions", "Config files", "Calls", "Routes", "Folders", "Holes")
HOLE = "The index did not cover this folder."
EMPTY = "None in this repo."
NO_CODE = "No code found in this folder."
SCORES = (
    ("Config files", 9, "configs"),
    ("Calls", 8, "calls"),
    ("Routes", 8, "routes"),
    ("Hot functions", 6, "hot"),
    ("Folders", 3, "folders"),
    ("Languages", 1, "languages"),
)


def _items(value) -> list[str]:
    if isinstance(value, str) and value:
        return [value]
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str) and item]


def _short(name: str) -> str:
    head, dot, tail = name.partition(".")
    if dot and "-" in head:
        return tail
    return name


def _folders(tree) -> list[str]:
    lines = []
    if not isinstance(tree, list):
        return lines
    for node in tree:
        if not isinstance(node, dict):
            continue
        path = node.get("path")
        if not isinstance(path, str) or path in {".", ""}:
            continue
        if path == ".cursor" or path.startswith(".cursor/"):
            continue
        lines.append(("  " * path.count("/")) + path.rsplit("/", 1)[-1])
    return lines


def _section(title: str, score: int, lines: list[str]) -> list[str]:
    return [f"{title}  {score}", *(lines or [EMPTY])]


def call_layout(lines) -> tuple[list[list[str]], list[tuple[str, str]]]:
    edges = []
    seen = []
    for line in lines or []:
        if not isinstance(line, str) or " -> " not in line:
            continue
        caller, _, callee = line.partition(" -> ")
        caller, callee = caller.strip(), callee.strip()
        if not caller or not callee:
            continue
        edge = (caller, callee)
        if edge not in edges:
            edges.append(edge)
        for name in edge:
            if name not in seen:
                seen.append(name)
    incoming = dict.fromkeys(seen, 0)
    for _caller, callee in edges:
        incoming[callee] += 1
    rank = {name: 0 for name in seen if incoming[name] == 0}
    if not rank and seen:
        rank[seen[0]] = 0
    # shortcut: cycles keep the longest rank and can sit right of their caller; upgrade if maps are mostly cycles
    for _step in seen:
        for caller, callee in edges:
            if caller not in rank:
                continue
            rank[callee] = max(rank.get(callee, 0), rank[caller] + 1)
    for name in seen:
        rank.setdefault(name, 0)
    columns = [[] for _ in range(max(rank.values(), default=-1) + 1)]
    for name in seen:
        columns[rank[name]].append(name)
    return columns, edges


def draw_flow(canvas, lines, face="Segoe UI") -> None:
    import tkinter.font as tkfont

    canvas.delete("all")
    columns, edges = call_layout(lines)
    if not columns:
        canvas.create_text(16, 24, text=EMPTY, anchor="w", font=(face, 11))
        canvas.configure(scrollregion=(0, 0, 400, 48))
        return
    font = tkfont.Font(font=(face, 11))
    pad_x, pad_y, gap_x, gap_y = 14, 8, 56, 16
    boxes = {}
    x = 16
    bottom = 16
    for column in columns:
        widths = [font.measure(name) + pad_x * 2 for name in column]
        y = 16
        for name, width in zip(column, widths):
            height = font.metrics("linespace") + pad_y * 2
            boxes[name] = (x, y, x + width, y + height)
            canvas.create_rectangle(x, y, x + width, y + height)
            canvas.create_text(x + width / 2, y + height / 2, text=name, font=(face, 11))
            y += height + gap_y
        bottom = max(bottom, y)
        x += (max(widths) if widths else 0) + gap_x
    for caller, callee in edges:
        x1, y1, x2, y2 = boxes[caller]
        a1, b1, _a2, b2 = boxes[callee]
        canvas.create_line(x2, (y1 + y2) / 2, a1, (b1 + b2) / 2, arrow="last")
    canvas.configure(scrollregion=(0, 0, x, bottom))


def _gathered(payload) -> dict:
    payload = payload if isinstance(payload, dict) else {}
    hot = [_short(name) for name in _items(payload.get("hotspots"))]
    if len(hot) > 12:
        hot = hot[:12] + [f"{len(hot) - 12} more"]
    parts = {
        "configs": _items(payload.get("configs")),
        "calls": _items(payload.get("calls")),
        "routes": _items(payload.get("routes")),
        "hot": hot,
        "folders": _folders(payload.get("tree")),
        "languages": _items(payload.get("languages")),
        "holes": _items(payload.get("holes")),
    }
    return parts


def map_view(payload) -> dict:
    parts = _gathered(payload)
    if not any(parts[key] for _title, _score, key in SCORES):
        return {
            "empty": True,
            "message": NO_CODE,
            "calls": {"columns": [], "edges": []},
            "sections": [],
            "holes": [],
        }
    columns, edges = call_layout(parts["calls"])
    holes = [HOLE] if parts["holes"] == ["."] else parts["holes"]
    return {
        "empty": False,
        "message": None,
        "calls": {"columns": columns, "edges": [list(edge) for edge in edges]},
        "sections": [
            {"title": title, "score": score, "lines": parts[key] or [EMPTY]}
            for title, score, key in SCORES
        ],
        "holes": holes,
    }


def map_sections(payload) -> str:
    view = map_view(payload)
    if view["empty"]:
        return view["message"]
    lines = []
    for section in view["sections"]:
        lines += _section(section["title"], section["score"], section["lines"])
    if view["holes"]:
        lines += ["Holes", *view["holes"]]
    return "\n".join(lines)


def open_window() -> None:
    import tkinter as tk
    from tkinter import filedialog, scrolledtext

    from melliwire.engine.__main__ import MapError, map_folder
    from melliwire.engine.map_adapter import make_runner
    from melliwire.engine.setup_tools import (
        MODELS,
        MODEL_CHOICES,
        SetupError,
        ensure_indexer,
        ensure_model,
        install_model,
        selected_key,
    )

    window = tk.Tk()
    window.title("MelliWIRE")
    window.geometry("760x640")
    face = "Segoe UI"
    window.option_add("*Font", (face, 11))
    status = tk.StringVar(value="Choose a folder.")
    tk.Label(window, textvariable=status, anchor="w").pack(fill="x", padx=16, pady=(12, 8))
    chosen = {"path": "", "mapping": False, "installing": False}
    current = selected_key() if selected_key() in MODEL_CHOICES else "0.5b"
    shown = tk.StringVar(value=MODELS[current]["label"])
    key_for = {MODELS[key]["label"]: key for key in MODEL_CHOICES}
    pick = tk.Frame(window)
    pick.pack(fill="x", padx=16, pady=(0, 8))
    tk.Label(pick, text="Model").pack(side="left")
    tk.OptionMenu(pick, shown, *[MODELS[key]["label"] for key in MODEL_CHOICES]).pack(side="left", padx=8)
    tk.Button(pick, text="Install", command=lambda: threading.Thread(target=install_choice, daemon=True).start()).pack(
        side="left"
    )

    def set_status(message, force=False):
        def apply():
            if chosen["mapping"] and not force:
                return
            status.set(message)

        window.after(0, apply)

    def choose():
        path = filedialog.askdirectory()
        if path:
            chosen["path"] = path
            set_status(path)

    tk.Button(window, text="Choose folder", command=choose).pack(fill="x", padx=16)
    tk.Button(window, text="Map", command=lambda: threading.Thread(target=run_map, daemon=True).start()).pack(
        fill="x", padx=16, pady=6
    )
    flow = tk.Frame(window)
    flow.pack(fill="x", padx=8)
    canvas = tk.Canvas(flow, height=200, highlightthickness=0)
    hbar = tk.Scrollbar(flow, orient="horizontal", command=canvas.xview)
    vbar = tk.Scrollbar(flow, orient="vertical", command=canvas.yview)
    canvas.configure(xscrollcommand=hbar.set, yscrollcommand=vbar.set)
    canvas.grid(row=0, column=0, sticky="ew")
    vbar.grid(row=0, column=1, sticky="ns")
    hbar.grid(row=1, column=0, sticky="ew")
    flow.columnconfigure(0, weight=1)
    box = scrolledtext.ScrolledText(window, wrap="word", borderwidth=0, highlightthickness=0, padx=12, pady=8)
    box.pack(fill="both", expand=True, padx=8, pady=(4, 12))
    box.tag_configure("title", font=(face, 12, "bold"), spacing1=16, spacing3=2)
    box.tag_configure("line", font=(face, 11), spacing3=1)
    box.tag_configure("hole", font=(face, 11, "bold"), spacing3=1)

    def show(payload):
        text = map_sections(payload)
        calls = _items(payload.get("calls")) if isinstance(payload, dict) else []

        def write():
            box.delete("1.0", "end")
            for line in text.split("\n"):
                if line == "Holes" or any(line.startswith(title + "  ") for title in TITLES):
                    box.insert("end", line + "\n", "title")
                elif line == HOLE:
                    box.insert("end", line + "\n", "hole")
                else:
                    box.insert("end", line + "\n", "line")
            box.see("1.0")
            if text == "No code found in this folder.":
                canvas.delete("all")
                canvas.configure(scrollregion=(0, 0, 0, 0))
            else:
                draw_flow(canvas, calls, face)

        window.after(0, write)

    def run_map():
        if not chosen["path"]:
            set_status("Choose a folder.")
            return
        chosen["mapping"] = True
        set_status("Mapping.", force=True)
        try:
            binary = ensure_indexer(set_status)
            payload = map_folder(chosen["path"], runner=make_runner(binary))
        except (MapError, SetupError) as exc:
            set_status(str(exc), force=True)
            return
        show(payload)
        set_status("Map ready.", force=True)

    def install_choice():
        if chosen["installing"]:
            return
        chosen["installing"] = True
        key = key_for[shown.get()]

        def report(message):
            set_status(message, force=True)

        try:
            note = install_model(key, report)
            ensure_model(report, key=key, select=True)
            set_status(note + " Este modelo está em uso.", force=True)
        except SetupError as exc:
            set_status(str(exc), force=True)
        finally:
            chosen["installing"] = False

    def boot():
        try:
            ensure_indexer(set_status)
            ensure_model(set_status)
        except SetupError as exc:
            set_status(str(exc))

    threading.Thread(target=boot, daemon=True).start()
    window.mainloop()

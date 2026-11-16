"""Janela para escolher a pasta e ver o mapa."""

import threading

TITLES = ("Languages", "Hot functions", "Config files", "Calls", "Routes", "Folders", "Holes")
HOLE = "The index did not cover this folder."
EMPTY = "None in this repo."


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


def _dbg(hypothesis, location, message, data) -> None:
    # #region agent log
    try:
        import json
        import time

        with open(r"c:\Users\toravi21\Desktop\honeywire\.cursor\debug-d5c802.log", "a", encoding="utf-8") as handle:
            handle.write(
                json.dumps(
                    {
                        "sessionId": "d5c802",
                        "runId": "pre-fix",
                        "hypothesisId": hypothesis,
                        "location": location,
                        "message": message,
                        "data": data,
                        "timestamp": int(time.time() * 1000),
                    }
                )
                + "\n"
            )
    except OSError:
        pass
    # #endregion


def draw_flow(canvas, lines, face="Segoe UI") -> None:
    import tkinter.font as tkfont

    canvas.delete("all")
    columns, edges = call_layout(lines)
    # #region agent log
    _dbg("B", "ui.py:draw_flow", "layout", {"lines": len(lines or []), "columns": len(columns), "edges": len(edges)})
    # #endregion
    if not columns:
        canvas.create_text(16, 24, text=EMPTY, anchor="w", font=(face, 11))
        canvas.configure(scrollregion=(0, 0, 400, 48))
        # #region agent log
        _dbg("B", "ui.py:draw_flow", "empty canvas", {"items": len(canvas.find_all())})
        # #endregion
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
    # #region agent log
    canvas.update_idletasks()
    _dbg(
        "D",
        "ui.py:draw_flow",
        "drawn",
        {
            "items": len(canvas.find_all()),
            "scroll": canvas.cget("scrollregion"),
            "width": canvas.winfo_width(),
            "height": canvas.winfo_height(),
            "req": canvas.winfo_reqheight(),
            "bg": canvas.cget("background"),
            "mapped": bool(canvas.winfo_ismapped()),
        },
    )
    # #endregion


def map_sections(payload) -> str:
    payload = payload if isinstance(payload, dict) else {}
    hot = [_short(name) for name in _items(payload.get("hotspots"))]
    if len(hot) > 12:
        hot = hot[:12] + [f"{len(hot) - 12} more"]
    configs = _items(payload.get("configs"))
    calls = _items(payload.get("calls"))
    routes = _items(payload.get("routes"))
    folders = _folders(payload.get("tree"))
    languages = _items(payload.get("languages"))
    # #region agent log
    try:
        import json as _json
        import time as _time
        with open(r"c:\Users\toravi21\Desktop\honeywire\.cursor\debug-d5c802.log", "a", encoding="utf-8") as _handle:
            _handle.write(_json.dumps({"sessionId": "d5c802", "runId": "post-fix", "hypothesisId": "C", "location": "ui.py:map_sections", "message": "section counts", "data": {"configs": len(configs), "routes": len(routes), "hot": len(hot), "folders": len(folders), "languages": len(languages)}, "timestamp": int(_time.time() * 1000)}) + "\n")
    except OSError:
        pass
    # #endregion
    if not any((configs, calls, routes, hot, folders, languages)):
        return "No code found in this folder."
    lines = []
    lines += _section("Config files", 9, configs)
    lines += _section("Calls", 8, calls)
    lines += _section("Routes", 8, routes)
    lines += _section("Hot functions", 6, hot)
    lines += _section("Folders", 3, folders)
    lines += _section("Languages", 1, languages)
    holes = _items(payload.get("holes"))
    if holes == ["."]:
        lines += ["Holes", HOLE]
    elif holes:
        lines += ["Holes", *holes]
    return "\n".join(lines)


def open_window() -> None:
    import tkinter as tk
    from tkinter import filedialog, scrolledtext

    from honeywire.__main__ import MapError, map_folder
    from honeywire.map_adapter import make_runner
    from honeywire.setup_tools import SetupError, ensure_indexer, ensure_model

    window = tk.Tk()
    window.title("Honeywire")
    window.geometry("760x640")
    face = "Segoe UI"
    window.option_add("*Font", (face, 11))
    status = tk.StringVar(value="Choose a folder.")
    tk.Label(window, textvariable=status, anchor="w").pack(fill="x", padx=16, pady=(12, 8))
    chosen = {"path": "", "mapping": False}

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
            # #region agent log
            window.update_idletasks()
            _dbg(
                "C",
                "ui.py:show",
                "before draw",
                {
                    "calls": len(calls),
                    "arrows_in_text": text.count(" -> "),
                    "no_code": text == "No code found in this folder.",
                    "canvas_h": canvas.winfo_height(),
                    "canvas_w": canvas.winfo_width(),
                    "flow_h": flow.winfo_height(),
                },
            )
            # #endregion
            try:
                if text == "No code found in this folder.":
                    canvas.delete("all")
                    canvas.configure(scrollregion=(0, 0, 0, 0))
                else:
                    draw_flow(canvas, calls, face)
            except Exception as exc:
                # #region agent log
                _dbg("A", "ui.py:show", "draw failed", {"error": type(exc).__name__, "detail": str(exc)})
                # #endregion
                raise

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

    def boot():
        try:
            ensure_indexer(set_status)
            ensure_model(set_status)
        except SetupError as exc:
            set_status(str(exc))

    threading.Thread(target=boot, daemon=True).start()
    window.mainloop()

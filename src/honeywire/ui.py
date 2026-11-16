"""Janela para escolher a pasta e ver o mapa."""

import json
import threading


def open_window() -> None:
    import tkinter as tk
    from tkinter import filedialog, scrolledtext

    from honeywire.__main__ import MapError, map_folder
    from honeywire.map_adapter import make_runner
    from honeywire.setup_tools import SetupError, ensure_indexer, ensure_model

    window = tk.Tk()
    window.title("Honeywire")
    window.geometry("720x480")
    status = tk.StringVar(value="Choose a folder.")
    tk.Label(window, textvariable=status, anchor="w").pack(fill="x", padx=8, pady=(8, 4))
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

    tk.Button(window, text="Choose folder", command=choose).pack(fill="x", padx=8)
    tk.Button(window, text="Map", command=lambda: threading.Thread(target=run_map, daemon=True).start()).pack(
        fill="x", padx=8, pady=4
    )
    box = scrolledtext.ScrolledText(window, height=20, wrap="none")
    box.pack(fill="both", expand=True, padx=8, pady=(0, 8))

    def show(payload):
        text = json.dumps(payload, ensure_ascii=False, indent=2)

        def write():
            box.delete("1.0", "end")
            box.insert("1.0", text)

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

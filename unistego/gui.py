"""UniStego — from-scratch tkinter Windows GUI for the universal steganography engine.

Tabs: Encode · Decode · Universal Scan. Works on any cover/payload. Optional AES-256-GCM.
Run: `python gui.py`. Packaged as dist\\UniStego.exe via PyInstaller (see build_exe.bat).
"""
from __future__ import annotations

import os
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from unistego import UniversalDecoder, UniversalEncoder  # noqa: E402
from unistego.formats import detect  # noqa: E402
from unistego.methods import all_methods  # noqa: E402
from unistego.scanner import universal_scan  # noqa: E402

APP_NAME = "UniStego — Universal Steganography"
METHODS = ["auto"] + [m.id for m in all_methods() if m.available]


class UniStegoApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(APP_NAME)
        self.geometry("900x640")
        self.dark = tk.BooleanVar(value=False)
        self.font_size = tk.IntVar(value=10)
        self._build_menu()
        self.nb = ttk.Notebook(self)
        self.nb.pack(fill="both", expand=True, padx=8, pady=8)
        self._build_encode_tab()
        self._build_decode_tab()
        self._build_scan_tab()
        self._apply_theme()

    # ---- chrome ----
    def _build_menu(self):
        bar = tk.Menu(self); self.config(menu=bar)
        view = tk.Menu(bar, tearoff=0); bar.add_cascade(label="View", menu=view)
        view.add_checkbutton(label="Dark mode", variable=self.dark, command=self._apply_theme)
        view.add_command(label="Bigger text", command=lambda: self._bump_font(1))
        view.add_command(label="Smaller text", command=lambda: self._bump_font(-1))
        helpm = tk.Menu(bar, tearoff=0); bar.add_cascade(label="Help", menu=helpm)
        helpm.add_command(label="About", command=self._about)

    def _bump_font(self, delta):
        self.font_size.set(max(7, min(24, self.font_size.get() + delta))); self._apply_theme()

    def _apply_theme(self):
        bg = "#1e1e1e" if self.dark.get() else "#f5f5f5"
        fg = "#e6e6e6" if self.dark.get() else "#111111"
        self.configure(bg=bg)
        self.option_add("*Font", ("Segoe UI", self.font_size.get()))
        for w in self.winfo_children():
            try: w.configure(bg=bg, fg=fg)
            except tk.TclError: pass

    def _about(self):
        messagebox.showinfo(APP_NAME, "Universal steganography, from scratch.\n"
                            "Universal encoder + auto-detecting universal decoder.\n"
                            "Any cover format; any payload; optional AES-256-GCM.\n"
                            "Education / CTF / forensics / authorized testing only.")

    def _log(self, box: tk.Text, msg: str):
        box.configure(state="normal"); box.insert("end", msg + "\n"); box.see("end"); box.configure(state="disabled")

    # ---- Encode tab ----
    def _build_encode_tab(self):
        t = ttk.Frame(self.nb); self.nb.add(t, text="Encode")
        self.cover = tk.StringVar(); self.payload = tk.StringVar(); self.out = tk.StringVar()
        self.method = tk.StringVar(value="auto"); self.password = tk.StringVar()
        self.secret_text = tk.StringVar(); self.use_text = tk.BooleanVar(value=False)
        row = 0
        def add(label, var, browse=None):
            nonlocal row
            ttk.Label(t, text=label).grid(row=row, column=0, sticky="w", padx=4, pady=3)
            ttk.Entry(t, textvariable=var, width=64).grid(row=row, column=1, padx=4, pady=3)
            if browse: ttk.Button(t, text="Browse…", command=browse).grid(row=row, column=2, padx=4)
            row += 1
        add("Cover file (any type)", self.cover, lambda: self._pick(self.cover))
        ttk.Checkbutton(t, text="Hide typed text / link instead of a file", variable=self.use_text).grid(row=row, column=1, sticky="w"); row += 1
        add("Secret text / link", self.secret_text)
        add("Payload file (any type)", self.payload, lambda: self._pick(self.payload))
        add("Output stego file", self.out, lambda: self._save(self.out))
        ttk.Label(t, text="Method").grid(row=row, column=0, sticky="w", padx=4, pady=3)
        ttk.Combobox(t, textvariable=self.method, values=METHODS, state="readonly", width=24).grid(row=row, column=1, sticky="w"); row += 1
        add("Password (optional, AES-256-GCM)", self.password)
        ttk.Button(t, text="ENCODE", command=self._do_encode).grid(row=row, column=1, sticky="w", pady=8); row += 1
        self.encode_log = tk.Text(t, height=12, state="disabled"); self.encode_log.grid(row=row, column=0, columnspan=3, sticky="nsew", padx=4, pady=4)

    def _do_encode(self):
        def work():
            try:
                cover_path = self.cover.get()
                cover = open(cover_path, "rb").read()
                if self.use_text.get():
                    secret = self.secret_text.get().encode("utf-8"); name = "message.txt"; otype = "text/plain"
                else:
                    secret = open(self.payload.get(), "rb").read(); name = os.path.basename(self.payload.get()); otype = detect(secret).mime
                enc = UniversalEncoder(cover)
                method = None if self.method.get() == "auto" else self.method.get()
                cap = enc.capacity(method)
                out = enc.encode(secret, method=method, password=self.password.get() or None,
                                 orig_name=name, orig_type=otype)
                open(self.out.get(), "wb").write(out)
                self._log(self.encode_log, f"OK -> {self.out.get()} ({len(out)} bytes; capacity~{cap}; kind={enc.fmt.kind})")
            except Exception as e:
                self._log(self.encode_log, f"ERROR: {e}")
        threading.Thread(target=work, daemon=True).start()

    # ---- Decode tab ----
    def _build_decode_tab(self):
        t = ttk.Frame(self.nb); self.nb.add(t, text="Decode")
        self.stego = tk.StringVar(); self.dpassword = tk.StringVar(); self.dmethod = tk.StringVar(value="append")
        self.outdir = tk.StringVar()
        ttk.Label(t, text="Stego file").grid(row=0, column=0, sticky="w", padx=4, pady=3)
        ttk.Entry(t, textvariable=self.stego, width=64).grid(row=0, column=1, padx=4); ttk.Button(t, text="Browse…", command=lambda: self._pick(self.stego)).grid(row=0, column=2)
        ttk.Label(t, text="Method (known)").grid(row=1, column=0, sticky="w", padx=4, pady=3)
        ttk.Combobox(t, textvariable=self.dmethod, values=METHODS[1:], state="readonly", width=24).grid(row=1, column=1, sticky="w")
        ttk.Label(t, text="Password").grid(row=2, column=0, sticky="w", padx=4, pady=3); ttk.Entry(t, textvariable=self.dpassword, width=40, show="*").grid(row=2, column=1, sticky="w")
        ttk.Label(t, text="Output dir").grid(row=3, column=0, sticky="w", padx=4, pady=3); ttk.Entry(t, textvariable=self.outdir, width=64).grid(row=3, column=1, padx=4); ttk.Button(t, text="Browse…", command=lambda: self._dir(self.outdir)).grid(row=3, column=2)
        ttk.Button(t, text="DECODE", command=self._do_decode).grid(row=4, column=1, sticky="w", pady=8)
        self.decode_log = tk.Text(t, height=14, state="disabled"); self.decode_log.grid(row=5, column=0, columnspan=3, sticky="nsew", padx=4, pady=4)

    def _do_decode(self):
        def work():
            try:
                data = open(self.stego.get(), "rb").read()
                dec = UniversalDecoder(data, password=self.dpassword.get() or None)
                found = dec.decode_with(self.dmethod.get())
                outdir = self.outdir.get()
                if outdir: os.makedirs(outdir, exist_ok=True)
                if not found: self._log(self.decode_log, "no payload found with that method")
                for i, r in enumerate(found):
                    self._log(self.decode_log, f"OK {r.orig_name or 'recovered'} {len(r.payload)}B flags={r.flags}")
                    if outdir:
                        open(os.path.join(outdir, os.path.basename(r.orig_name or f"recovered_{i}.bin")), "wb").write(r.payload)
            except Exception as e:
                self._log(self.decode_log, f"ERROR: {e}")
        threading.Thread(target=work, daemon=True).start()

    # ---- Universal Scan tab ----
    def _build_scan_tab(self):
        t = ttk.Frame(self.nb); self.nb.add(t, text="Universal Scan")
        self.sstego = tk.StringVar(); self.spassword = tk.StringVar(); self.soutdir = tk.StringVar()
        ttk.Label(t, text="File (don't know the method?)").grid(row=0, column=0, sticky="w", padx=4, pady=3)
        ttk.Entry(t, textvariable=self.sstego, width=64).grid(row=0, column=1, padx=4); ttk.Button(t, text="Browse…", command=lambda: self._pick(self.sstego)).grid(row=0, column=2)
        ttk.Label(t, text="Password (if known)").grid(row=1, column=0, sticky="w", padx=4, pady=3); ttk.Entry(t, textvariable=self.spassword, width=40, show="*").grid(row=1, column=1, sticky="w")
        ttk.Label(t, text="Export dir").grid(row=2, column=0, sticky="w", padx=4, pady=3); ttk.Entry(t, textvariable=self.soutdir, width=64).grid(row=2, column=1, padx=4); ttk.Button(t, text="Browse…", command=lambda: self._dir(self.soutdir)).grid(row=2, column=2)
        ttk.Button(t, text="SCAN EVERYTHING", command=self._do_scan).grid(row=3, column=1, sticky="w", pady=8)
        cols = ("conf", "method", "location", "size", "notes", "flags")
        self.tree = ttk.Treeview(t, columns=cols, show="headings", height=12)
        for c, w in zip(cols, (50, 110, 200, 70, 240, 200)):
            self.tree.heading(c, text=c); self.tree.column(c, width=w)
        self.tree.grid(row=4, column=0, columnspan=3, sticky="nsew", padx=4, pady=4)

    def _do_scan(self):
        def work():
            try:
                data = open(self.sstego.get(), "rb").read()
                findings = universal_scan(data, password=self.spassword.get() or None)
                for i in self.tree.get_children(): self.tree.delete(i)
                outdir = self.soutdir.get()
                if outdir: os.makedirs(outdir, exist_ok=True)
                for i, f in enumerate(findings):
                    self.tree.insert("", "end", values=(f"{f.confidence:.2f}", f.method, f.location, len(f.artifact), f.notes, "; ".join(f.flags)))
                    if outdir:
                        name = "".join(c if c.isalnum() or c in "._-" else "_" for c in (f.suggested_output or f.orig_name or f"artifact_{i}.bin"))
                        open(os.path.join(outdir, f"{i:03d}_{name or 'artifact'}"), "wb").write(f.artifact)
            except Exception as e:
                messagebox.showerror(APP_NAME, str(e))
        threading.Thread(target=work, daemon=True).start()

    # ---- helpers ----
    def _pick(self, var):
        p = filedialog.askopenfilename(title="Choose file")
        if p: var.set(p)

    def _save(self, var):
        p = filedialog.asksaveasfilename(title="Save stego file")
        if p: var.set(p)

    def _dir(self, var):
        p = filedialog.askdirectory(title="Choose folder")
        if p: var.set(p)


def main():
    UniStegoApp().mainloop()

if __name__ == "__main__":
    main()

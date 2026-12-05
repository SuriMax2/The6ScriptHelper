#!/usr/bin/env python3
"""
The6ScriptHelper - function explorer for decompiled OpenVI-CE .c scripts.

    python func_explorer.py [scripts_folder] [--lang en|es|...]      (default: ./scripts)

- Left: the folder's .c files and the function list of the open file (with search).
- Right, "Explorer" tab: recursive call tree of the root function ("What it calls" or
  "Who calls it" mode), plus a sub-panel with a summary of the selected function and its code.
- Right, "Raw text" tab: the whole file with syntax highlighting and search (Ctrl+F).
- Right, "Natives" / "Natives V2" tabs: the NATIVES-HTML pages rendered by an embedded
  Microsoft Edge (app mode), served by a local HTTP server.
- Notes panel: per-script notes stored in notes/ (never inside the .c files).
- Tools: natives -> names (natives.json), hashes -> names (data/*.json, joaat 32-bit + MurmurHash3 64-bit),
  import hashes from any pasted JSON / TXT / CSV. Scripts live in scripts/, backups in scripts/bak/.
- Right click in the tree, the function list or the code panel: raw-text line, call sites, copy, notes...

Shortcuts:
  Double click / Enter in the tree -> make that node the root
  Click func_N / native in the code sub-panel -> navigate / show native info
  Ctrl+Click in the raw text -> explore the function under the cursor
  Alt+Left / Alt+Right -> back / forward
  Ctrl+F -> find in raw text,  Ctrl+G -> go to function,  F2 -> line note
  Ctrl+R in the tree -> show the selected node in the raw text
"""
import base64
import bisect
import functools
import http.server
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import tkinter as tk
import urllib.parse
import urllib.request
import webbrowser
from collections import Counter, namedtuple
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

import i18n
import paths
from i18n import APP_NAME, tr

HERE = paths.PROJECT
NATIVES_HTML_DIR = paths.NATIVES_HTML.name
WEB_PAGES = [("normal", "natives.html", "  Natives  "), ("v2", "natives_v2.html", "  Natives V2  ")]

# ----------------------------------------------------------------------------- parsing
HDR_RE = re.compile(r"^// (func_\d+)\s+(.*)$")
HDR_KV_RE = re.compile(r"(pc|arguments|results|locals|instructions|gotos) (\S+)")
SIG_RE = re.compile(r"^(.*?)\s*\b(func_\d+)\((.*)\)\s*$")
SCRIPT_RE = re.compile(r"Script (0x[0-9A-Fa-f]+)")
TOK_RE = re.compile(
    r"(?P<ext>\bModule_[0-9A-Fa-f]+::func_\d+)"
    r"|(?P<virt>\bType_[0-9A-Fa-f]+::vfunc_\d+)"
    r"|(?P<nat>\b[A-Z][A-Z0-9_]*::[A-Za-z_]\w*)(?=\s*\()"
    r"|&(?P<ref>func_\d+)\b"
    r"|(?<![\w:.&])(?P<fn>func_\d+)\b"
)
STR_RE = re.compile(r'"((?:[^"\\\n]|\\.)*)"')
VAR_RE = re.compile(r"\b((?:Global|Shared)_[0-9A-Fa-f]+_\d+|Local_\d+)\b")

class Func:
    __slots__ = ("name", "header", "sig", "ret", "params", "start", "end", "info",
                 "items", "callers", "strings", "vars", "gread", "gwrite")

    def __init__(self, name, header, start):
        self.name = name
        self.header = header
        self.start = start            # 0-based index of the header line
        self.end = start              # exclusive index
        self.sig = ""
        self.ret = ""
        self.params = ""
        self.info = dict(HDR_KV_RE.findall(header))
        self.items = {}               # (kind, name) -> count, in order of appearance
        self.callers = Counter()      # calling func -> count
        self.strings = []
        self.vars = {}
        self.gread = set()
        self.gwrite = set()

    @property
    def instr(self):
        return int(self.info.get("instructions", 0) or 0)

    @property
    def nargs(self):
        return self.info.get("arguments", "?")

    def calls(self, kinds=("fn", "ref")):
        return [(n, c) for (k, n), c in self.items.items() if k in kinds]


class Script:
    def __init__(self, path: Path):
        self.path = path
        self.name = path.name
        self.text = path.read_text(encoding="utf-8", errors="replace")
        self.lines = self.text.split("\n")
        m = SCRIPT_RE.search("\n".join(self.lines[:5]))
        self.hash = m.group(1).upper().replace("0X", "") if m else None
        self.funcs = {}
        self.native_users = {}        # native -> Counter(func)
        self._parse()

    def _parse(self):
        lines = self.lines
        heads = []
        for i, ln in enumerate(lines):
            if ln.startswith("// func_"):
                m = HDR_RE.match(ln)
                if m:
                    heads.append((i, m.group(1), m.group(2)))
        for k, (i, name, hdr) in enumerate(heads):
            f = Func(name, hdr, i)
            end = heads[k + 1][0] if k + 1 < len(heads) else len(lines)
            while end > i + 1 and not lines[end - 1].strip():
                end -= 1
            f.end = end
            if i + 1 < len(lines):
                f.sig = lines[i + 1].strip()
                sm = SIG_RE.match(f.sig)
                if sm:
                    f.ret, f.params = sm.group(1), sm.group(3)
            for ln in lines[i + 2:end]:
                s = ln.lstrip()
                if s.startswith("//"):
                    continue
                for m in TOK_RE.finditer(ln):
                    kind = m.lastgroup
                    key = (kind, m.group(kind))
                    f.items[key] = f.items.get(key, 0) + 1
                if '"' in ln:
                    f.strings.extend(STR_RE.findall(ln))
                for v in VAR_RE.findall(ln):
                    f.vars[v] = f.vars.get(v, 0) + 1
            self.funcs[name] = f
        for f in self.funcs.values():
            for (kind, n), c in f.items.items():
                if kind in ("fn", "ref") and n in self.funcs:
                    self.funcs[n].callers[f.name] += c
                elif kind == "nat":
                    self.native_users.setdefault(n, Counter())[f.name] += c
        self.order = sorted(self.funcs.values(), key=lambda f: f.start)
        self.starts = [f.start for f in self.order]

    def attach_globals(self, gdata):
        for g, d in gdata.items():
            for fn in (d.get("read_by") or {}).get(self.name, []):
                if fn in self.funcs:
                    self.funcs[fn].gread.add(g)
            for fn in (d.get("written_by") or {}).get(self.name, []):
                if fn in self.funcs:
                    self.funcs[fn].gwrite.add(g)

    def func_at(self, line0):
        i = bisect.bisect_right(self.starts, line0) - 1
        if i >= 0:
            f = self.order[i]
            if line0 < max(f.end, f.start + 1):
                return f
        return None

    def body(self, f):
        return "\n".join(self.lines[f.start:f.end])


class NativeDB:
    def __init__(self, path: Path):
        self.by_name, self.by_hash = {}, {}
        if not path.exists():
            return
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return
        for ns, entries in data.items():
            if not isinstance(entries, dict):
                continue
            for h, info in entries.items():
                if not isinstance(info, dict):
                    continue
                info = dict(info)
                info["ns"], info["hash"] = ns, h
                full = f"{ns}::{info.get('name', '')}"
                self.by_name[full] = info
                self.by_hash[h.upper().replace("0X", "").lstrip("_")] = info

    def get(self, name):
        if name in self.by_name:
            return self.by_name[name]
        m = re.search(r"_0x([0-9A-Fa-f]{16})", name)
        return self.by_hash.get(m.group(1).upper()) if m else None


class Workspace:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.scripts = {}
        self.natives = NativeDB(Path("/nonexistent"))
        self._globals = {}
        self.files = paths.iter_scripts(self.root)
        self.hash_to_path = {}
        for p in self.files:
            try:
                with p.open(encoding="utf-8", errors="replace") as fh:
                    head = "".join(fh.readline() for _ in range(5))
                m = SCRIPT_RE.search(head)
                if m:
                    self.hash_to_path[m.group(1).upper().replace("0X", "")] = p
            except OSError:
                pass

    def load(self, path: Path) -> Script:
        path = Path(path)
        if path not in self.scripts:
            s = Script(path)
            gfile = path.parent / "globals.json"
            if gfile.exists():
                if gfile not in self._globals:
                    try:
                        self._globals[gfile] = json.loads(gfile.read_text(encoding="utf-8"))
                    except Exception:
                        self._globals[gfile] = {}
                s.attach_globals(self._globals[gfile])
            self.scripts[path] = s
        return self.scripts[path]

    def module_path(self, mod):
        return self.hash_to_path.get(mod.split("_", 1)[1].upper())


# ----------------------------------------------------------------------------- style
BG, BG2, BG3 = "#1e1f22", "#2b2d30", "#3c3f41"
FG, FG_DIM, SEL = "#d4d4d4", "#8a8a8a", "#264f78"
CODE_FONT = ("Consolas", 10)
UI_FONT = ("Segoe UI", 9)

HL_RULES = [
    ("kw", re.compile(r"\b(if|else|while|for|do|return|break|continue|switch|case|default|goto|new|null|true|false)\b")),
    ("type", re.compile(r"\b(void|var|int|uint|float|bool|object|struct|double|int64|Type_[0-9A-F]+|System\.[\w.]+)\b")),
    ("num", re.compile(r"\b(0x[0-9A-Fa-f]+|\d+(?:\.\d+)?f?)\b")),
    ("var", VAR_RE),
    ("func", re.compile(r"(?<![\w:.])func_\d+\b")),
    ("mod", re.compile(r"\bModule_[0-9A-Fa-f]+::func_\d+\b")),
    ("nat", re.compile(r"\b[A-Z][A-Z0-9_]*::[A-Za-z_]\w*(?=\s*\()")),
    ("str", STR_RE),
    ("comment", re.compile(r"//.*$|/\*.*?\*/")),
]
TAG_STYLE = {
    "kw": dict(foreground="#c586c0"),
    "type": dict(foreground="#4ec9b0"),
    "num": dict(foreground="#b5cea8"),
    "var": dict(foreground="#9cdcfe"),
    "func": dict(foreground="#61afef", underline=True),
    "mod": dict(foreground="#c678dd", underline=True),
    "nat": dict(foreground="#e5a34b", underline=True),
    "str": dict(foreground="#ce9178"),
    "comment": dict(foreground="#6a9955"),
}
LINK_TOKEN = re.compile(
    r"(?P<mod>\bModule_[0-9A-Fa-f]+::func_\d+\b)"
    r"|(?P<nat>\b[A-Z][A-Z0-9_]*::[A-Za-z_]\w*)"
    r"|(?<![\w:.])(?P<func>func_\d+)\b"
)

Node = namedtuple("Node", "kind script name anc parent hl")   # kind: func | nat | ext | ph


def setup_text_tags(t: tk.Text):
    for tag, _ in HL_RULES:
        t.tag_configure(tag, **TAG_STYLE[tag])
    t.tag_configure("lineno", foreground="#5a5d63")
    t.tag_configure("hl", background="#4b3d10")
    t.tag_configure("curfunc", background="#232a33")
    t.tag_configure("noted", background="#1f3d2b")
    t.tag_raise("hl", "noted")
    t.tag_configure("found", background="#6b5a12", foreground="#ffffff")
    t.tag_configure("jump", background="#2d4f7c")
    t.tag_raise("str")
    t.tag_raise("comment")
    t.tag_raise("sel")


def highlight(t: tk.Text, first_line: int, lines, offset=0):
    for i, ln in enumerate(lines):
        if not ln:
            continue
        n = first_line + i
        if ln.lstrip().startswith("//"):
            t.tag_add("comment", f"{n}.{offset}", f"{n}.end")
            continue
        for tag, rx in HL_RULES:
            for m in rx.finditer(ln):
                t.tag_add(tag, f"{n}.{m.start() + offset}", f"{n}.{m.end() + offset}")


def token_at(t: tk.Text, index):
    line, col = map(int, t.index(index).split("."))
    text = t.get(f"{line}.0", f"{line}.end")
    for m in LINK_TOKEN.finditer(text):
        if m.start() <= col < m.end():
            return m.lastgroup, m.group(m.lastgroup)
    return None, None


def make_text(parent, wrap="none"):
    fr = ttk.Frame(parent)
    t = tk.Text(fr, wrap=wrap, bg=BG, fg=FG, insertbackground=FG, selectbackground=SEL,
                font=CODE_FONT, relief="flat", borderwidth=0, padx=6, pady=4, undo=False)
    vs = ttk.Scrollbar(fr, orient="vertical", command=t.yview)
    hs = ttk.Scrollbar(fr, orient="horizontal", command=t.xview)
    t.configure(yscrollcommand=vs.set, xscrollcommand=hs.set)
    t.grid(row=0, column=0, sticky="nsew")
    vs.grid(row=0, column=1, sticky="ns")
    if wrap == "none":
        hs.grid(row=1, column=0, sticky="ew")
    fr.rowconfigure(0, weight=1)
    fr.columnconfigure(0, weight=1)
    setup_text_tags(t)
    t.configure(state="disabled")
    return fr, t, vs


def make_tree(parent, columns, show="tree headings"):
    fr = ttk.Frame(parent)
    tv = ttk.Treeview(fr, columns=columns, show=show, selectmode="browse")
    vs = ttk.Scrollbar(fr, orient="vertical", command=tv.yview)
    hs = ttk.Scrollbar(fr, orient="horizontal", command=tv.xview)
    tv.configure(yscrollcommand=vs.set, xscrollcommand=hs.set)
    tv.grid(row=0, column=0, sticky="nsew")
    vs.grid(row=0, column=1, sticky="ns")
    hs.grid(row=1, column=0, sticky="ew")
    fr.rowconfigure(0, weight=1)
    fr.columnconfigure(0, weight=1)
    return fr, tv


# ----------------------------------------------------------------------------- web (embedded Edge)
class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        super().end_headers()


def start_http_server(directory: Path):
    handler = functools.partial(_QuietHandler, directory=str(directory))
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def find_browser():
    cands = []
    for env in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"):
        base = os.environ.get(env)
        if base:
            cands += [Path(base) / "Microsoft/Edge/Application/msedge.exe",
                      Path(base) / "Google/Chrome/Application/chrome.exe"]
    for c in cands:
        if c.exists():
            return str(c)
    return shutil.which("msedge") or shutil.which("chrome")


def cdp_evaluate(port, expression, timeout=4):
    """Runs JS in the page through the Chrome DevTools Protocol (minimal websocket, no dependencies)."""
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list", timeout=timeout) as r:
        targets = json.load(r)
    pages = [t for t in targets if t.get("type") == "page" and t.get("webSocketDebuggerUrl")]
    if not pages:
        raise RuntimeError("no page")
    u = urllib.parse.urlparse(pages[0]["webSocketDebuggerUrl"])
    s = socket.create_connection((u.hostname, u.port), timeout=timeout)
    try:
        key = base64.b64encode(os.urandom(16)).decode()
        s.sendall((f"GET {u.path} HTTP/1.1\r\nHost: {u.hostname}:{u.port}\r\nUpgrade: websocket\r\n"
                   f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
        resp = b""
        while b"\r\n\r\n" not in resp:
            chunk = s.recv(4096)
            if not chunk:
                break
            resp += chunk
        if b" 101 " not in resp.split(b"\r\n", 1)[0]:
            raise RuntimeError("websocket handshake rejected")
        payload = json.dumps({"id": 1, "method": "Runtime.evaluate",
                              "params": {"expression": expression}}).encode()
        n = len(payload)
        hdr = bytes([0x81]) + (bytes([0x80 | n]) if n < 126 else
                               bytes([0x80 | 126]) + n.to_bytes(2, "big") if n < 65536 else
                               bytes([0x80 | 127]) + n.to_bytes(8, "big"))
        mask = os.urandom(4)
        s.sendall(hdr + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload)))
        try:
            s.recv(4096)
        except OSError:
            pass
    finally:
        s.close()


if os.name == "nt":
    import ctypes
    from ctypes import wintypes as wt
    _u32 = ctypes.windll.user32
    _WNDENUMPROC = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)
    _u32.EnumWindows.argtypes = [_WNDENUMPROC, wt.LPARAM]
    _u32.GetWindowThreadProcessId.argtypes = [wt.HWND, ctypes.POINTER(wt.DWORD)]
    _u32.GetClassNameW.argtypes = [wt.HWND, wt.LPWSTR, ctypes.c_int]
    _u32.GetWindowTextW.argtypes = [wt.HWND, wt.LPWSTR, ctypes.c_int]
    _u32.IsWindowVisible.argtypes = [wt.HWND]
    _u32.IsWindow.argtypes = [wt.HWND]
    _u32.SetParent.argtypes = [wt.HWND, wt.HWND]
    _u32.SetParent.restype = wt.HWND
    _u32.GetWindowLongPtrW.argtypes = [wt.HWND, ctypes.c_int]
    _u32.GetWindowLongPtrW.restype = ctypes.c_ssize_t
    _u32.SetWindowLongPtrW.argtypes = [wt.HWND, ctypes.c_int, ctypes.c_ssize_t]
    _u32.SetWindowLongPtrW.restype = ctypes.c_ssize_t
    _u32.SetWindowPos.argtypes = [wt.HWND, wt.HWND, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, wt.UINT]
    _u32.MoveWindow.argtypes = [wt.HWND, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, wt.BOOL]
    _u32.GetClientRect.argtypes = [wt.HWND, ctypes.POINTER(wt.RECT)]
    _u32.GetWindowRect.argtypes = [wt.HWND, ctypes.POINTER(wt.RECT)]
    _u32.ShowWindow.argtypes = [wt.HWND, ctypes.c_int]
    _u32.PostMessageW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]

    def _browser_windows():
        out = []

        def cb(h, _l):
            if _u32.IsWindowVisible(h):
                buf = ctypes.create_unicode_buffer(64)
                _u32.GetClassNameW(h, buf, 64)
                if buf.value == "Chrome_WidgetWin_1":
                    pid = wt.DWORD()
                    _u32.GetWindowThreadProcessId(h, ctypes.byref(pid))
                    t = ctypes.create_unicode_buffer(512)
                    _u32.GetWindowTextW(h, t, 512)
                    r = wt.RECT()
                    _u32.GetWindowRect(h, ctypes.byref(r))
                    out.append((h, pid.value, t.value, (r.right - r.left) * (r.bottom - r.top)))
            return True
        _u32.EnumWindows(_WNDENUMPROC(cb), 0)
        return out

    def _embed(hwnd, parent):
        GWL_STYLE = -16
        st = _u32.GetWindowLongPtrW(hwnd, GWL_STYLE)
        st &= ~(0x80000000 | 0x00C00000 | 0x00040000 | 0x00080000 | 0x00020000 | 0x00010000)
        st |= 0x40000000  # WS_CHILD
        _u32.SetParent(hwnd, parent)
        _u32.SetWindowLongPtrW(hwnd, GWL_STYLE, st)
        _u32.SetWindowPos(hwnd, 0, 0, 0, 0, 0, 0x0001 | 0x0002 | 0x0004 | 0x0020)  # NOSIZE|NOMOVE|NOZORDER|FRAMECHANGED
        _u32.ShowWindow(hwnd, 5)

    def _fit(hwnd, parent):
        r = wt.RECT()
        _u32.GetClientRect(parent, ctypes.byref(r))
        _u32.MoveWindow(hwnd, 0, 0, r.right - r.left, r.bottom - r.top, True)


class WebTab(ttk.Frame):
    """Tab that renders a NATIVES-HTML page with an embedded Edge."""
    _claimed = set()

    def __init__(self, master, app, key, page):
        super().__init__(master)
        self.app, self.key, self.page = app, key, page
        self.proc = self.hwnd = None
        self.state = "idle"          # idle | starting | ready | failed
        self.pending = None
        self.title_hint = ""
        bar = ttk.Frame(self, padding=(4, 3))
        bar.pack(fill="x")
        self.lbl = ttk.Label(bar, text=page, style="Dim.TLabel")
        self.lbl.pack(side="left")
        ttk.Button(bar, text=tr("Open in browser"), command=self.open_external).pack(side="right", padx=2)
        ttk.Button(bar, text=tr("Reload"), command=self.reload).pack(side="right", padx=2)
        self.host = tk.Frame(self, bg=BG, highlightthickness=0, borderwidth=0)
        self.host.pack(fill="both", expand=True)
        self.msg = ttk.Label(self.host, text="", background=BG, foreground=FG_DIM, justify="center")
        self.msg.place(relx=0.5, rely=0.45, anchor="center")
        self.host.bind("<Configure>", lambda e: self._resize())

    # -- lifecycle
    def url(self, native=None):
        base = self.app.web_base_url()
        return base and (base + urllib.parse.quote(NATIVES_HTML_DIR) + "/" + self.page
                         + ("#" + urllib.parse.quote(native, safe=":") if native else ""))

    def ensure_started(self, native=None):
        if self.state in ("starting", "ready"):
            return
        url = self.url(native)
        if not url:
            self._fail(tr("Folder {dir} with {page} was not found.", dir=NATIVES_HTML_DIR, page=self.page))
            return
        browser = find_browser() if os.name == "nt" else None
        if not browser:
            self._fail(tr("Microsoft Edge/Chrome was not found to embed the page.\nUse \"Open in browser\"."))
            return
        try:
            html = (self.app.web_dir / self.page).read_text(encoding="utf-8", errors="replace")
            m = re.search(r"<title>(.*?)</title>", html, re.S)
            self.title_hint = m.group(1).strip() if m else ""
        except OSError:
            pass
        self.profile = Path(os.environ.get("LOCALAPPDATA", tempfile.gettempdir())) / APP_NAME / f"web-{self.key}"
        self.profile.mkdir(parents=True, exist_ok=True)
        try:
            (self.profile / "DevToolsActivePort").unlink()
        except OSError:
            pass
        self.proc = subprocess.Popen([
            browser, f"--app={url}", f"--user-data-dir={self.profile}", "--no-first-run",
            "--no-default-browser-check", "--disable-background-mode", "--disable-sync", f"--lang={i18n.current()}",
            "--disable-translate", "--disable-features=Translate,TranslateUI,msEdgeTranslate",
            "--remote-debugging-port=0", "--window-position=-32000,-32000", "--window-size=1200,800",
        ])
        self.state = "starting"
        self.t0 = time.time()
        self.msg.config(text=tr("Opening {page} with {browser}…", page=self.page, browser=Path(browser).stem))
        self.after(150, self._find_window)

    def _find_window(self):
        if self.state != "starting":
            return
        wins = [w for w in _browser_windows() if w[0] not in WebTab._claimed]
        mine = [w for w in wins if w[1] == self.proc.pid]
        if not mine and self.title_hint:   # the browser may have delegated to an already running process
            mine = [w for w in wins if self.title_hint in w[2] or self.page in w[2]]
        if mine:
            h = max(mine, key=lambda w: w[3])[0]
            WebTab._claimed.add(h)
            self.hwnd = h
            _embed(h, self.host.winfo_id())
            self._resize()
            self.state = "ready"
            self.msg.place_forget()
            if self.pending:
                n, self.pending = self.pending, None
                self.after(1500, lambda: self.goto_native(n))
            return
        if time.time() - self.t0 > 25:
            self._fail(tr("The browser did not open its window in time."))
            return
        self.after(150, self._find_window)

    def _fail(self, text):
        self.state = "failed"
        self.msg.config(text=text)
        self.msg.place(relx=0.5, rely=0.45, anchor="center")

    def _resize(self):
        if self.hwnd and os.name == "nt":
            _fit(self.hwnd, self.host.winfo_id())

    def _port(self):
        try:
            return int((self.profile / "DevToolsActivePort").read_text().split()[0])
        except Exception:
            return None

    def _eval(self, js):
        port = self._port()
        if not port:
            return False

        def run():
            try:
                cdp_evaluate(port, js)
            except Exception as e:  # noqa
                self.app.after(0, lambda: self.app.status(tr("Could not control the page: {err}", err=e)))
        threading.Thread(target=run, daemon=True).start()
        return True

    # -- actions
    def goto_native(self, name):
        if self.state in ("idle", "failed"):
            self.state = "idle"
            self.ensure_started(native=name)
            return
        if self.state == "starting":
            self.pending = name
            return
        k = json.dumps(name)
        self._eval(f"history.replaceState(null, '', '#' + encodeURIComponent({k}).replace(/%3A/g, ':'));"
                   "if (typeof fromHash === 'function') fromHash();"
                   "if (typeof openFromHash === 'function') openFromHash();")

    def reload(self):
        if self.state == "ready":
            self._eval("location.reload()")
        else:
            self.state = "idle"
            self.ensure_started()

    def open_external(self):
        u = self.url()
        if u:
            webbrowser.open(u)

    def close(self):
        if self.hwnd and os.name == "nt" and _u32.IsWindow(self.hwnd):
            _u32.PostMessageW(self.hwnd, 0x0010, 0, 0)   # WM_CLOSE
        if self.proc and self.proc.poll() is None:
            try:
                self.proc.terminate()
            except OSError:
                pass


# ----------------------------------------------------------------------------- notes
class NotesStore:
    """Per-script notes, stored separately in <folder>/notes/<script>.notes.json (never in the .c)."""

    def __init__(self, root: Path, notes_dir=None):
        self.root = Path(root)
        self.dir = Path(notes_dir) if notes_dir else self.root / "notes"
        self.cache = {}

    def file(self, script):
        try:
            rel = str(script.path.relative_to(self.root))
        except ValueError:
            rel = script.path.name
        return self.dir / (rel.replace("\\", "__").replace("/", "__") + ".notes.json")

    def data(self, script):
        key = script.path
        if key not in self.cache:
            d = {"script": script.name, "general": "", "funcs": {}, "lines": {}}
            p = self.file(script)
            if p.exists():
                try:
                    d.update(json.loads(p.read_text(encoding="utf-8")))
                except Exception:
                    pass
            self.cache[key] = d
        return self.cache[key]

    def get(self, script, kind, key=None):
        d = self.data(script)
        if kind == "general":
            return d.get("general", "")
        return (d[kind].get(str(key)) or {}).get("text", "")

    def set(self, script, kind, key, text, extra=None):
        d = self.data(script)
        text = text.rstrip()
        if kind == "general":
            if d.get("general", "") == text:
                return False
            d["general"] = text
        else:
            bucket, key = d[kind], str(key)
            if (bucket.get(key) or {}).get("text", "") == text:
                return False
            if text:
                bucket[key] = {"text": text, "updated": time.strftime("%Y-%m-%d %H:%M"), **(extra or {})}
            else:
                bucket.pop(key, None)
        self.save(script)
        return True

    def save(self, script):
        p = self.file(script)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data(script), ensure_ascii=False, indent=1), encoding="utf-8")
        os.replace(tmp, p)

    def noted_funcs(self, script):
        return set(self.data(script)["funcs"])

    def noted_lines(self, script):
        return {int(k) for k in self.data(script)["lines"]}


class NotesPanel(ttk.Frame):
    """Side panel: script overview note + note of the current function/line + list of all notes."""

    def __init__(self, master, app):
        super().__init__(master)
        self.app = app
        self.script = None
        self.target = None          # (script, kind, key)
        self._jobs = {}
        self._loading = False

        top = ttk.Frame(self)
        top.pack(fill="x")
        self.title = ttk.Label(top, text=tr("📝 Notes"), style="H.TLabel")
        self.title.pack(side="left")
        ttk.Button(top, text="✕", width=3, command=app.toggle_notes).pack(side="right", padx=4)

        ttk.Label(self, text=tr("Script overview"), style="Dim.TLabel", padding=(6, 2)).pack(fill="x")
        self.gen = self._text(7)

        row = ttk.Frame(self, padding=(4, 8, 4, 2))
        row.pack(fill="x")
        self.tlabel = ttk.Label(row, text=tr("Select a function or line"), style="Dim.TLabel")
        self.tlabel.pack(side="left")
        ttk.Button(row, text=tr("Clear"), command=self.clear_target).pack(side="right", padx=2)
        ttk.Button(row, text=tr("Line note (F2)"), command=app.note_current_line).pack(side="right", padx=2)
        self.ctx = self._text(10)

        ttk.Label(self, text=tr("All notes in this script"), style="Dim.TLabel", padding=(6, 8, 6, 2)).pack(fill="x")
        fr, self.lst = make_tree(self, ("txt",), show="tree headings")
        fr.pack(fill="both", expand=True)
        self.lst.heading("#0", text=tr("Where"), anchor="w")
        self.lst.heading("txt", text=tr("Note"), anchor="w")
        self.lst.column("#0", width=120, stretch=False)
        self.lst.column("txt", width=220, stretch=True)
        self.lst.bind("<<TreeviewSelect>>", self.on_list)

        self.gen.bind("<<Modified>>", lambda e: self._modified("gen"))
        self.ctx.bind("<<Modified>>", lambda e: self._modified("ctx"))
        self.gen.bind("<FocusOut>", lambda e: self.flush())
        self.ctx.bind("<FocusOut>", lambda e: self.flush())

    def _text(self, h):
        fr = ttk.Frame(self, padding=(4, 0))
        fr.pack(fill="x")
        t = tk.Text(fr, height=h, wrap="word", bg=BG, fg=FG, insertbackground=FG, selectbackground=SEL,
                    font=("Segoe UI", 10), relief="flat", padx=8, pady=6, undo=True,
                    highlightthickness=1, highlightbackground=BG3, highlightcolor="#4e8cff")
        vs = ttk.Scrollbar(fr, orient="vertical", command=t.yview)
        t.configure(yscrollcommand=vs.set)
        t.pack(side="left", fill="both", expand=True)
        vs.pack(side="right", fill="y")
        return t

    @staticmethod
    def _set(t, text):
        t.delete("1.0", "end")
        t.insert("1.0", text)
        t.edit_reset()
        t.edit_modified(False)

    # -- autosave
    def _modified(self, which):
        t = self.gen if which == "gen" else self.ctx
        if self._loading or not t.edit_modified():
            return
        t.edit_modified(False)
        if which in self._jobs:
            self.after_cancel(self._jobs[which])
        self._jobs[which] = self.after(500, lambda: self._save(which))

    def _save(self, which):
        self._jobs.pop(which, None)
        store = self.app.notes
        if which == "gen" and self.script:
            changed = store.set(self.script, "general", None, self.gen.get("1.0", "end-1c"))
        elif which == "ctx" and self.target:
            s, kind, key = self.target
            extra = None
            if kind == "lines":
                f = s.func_at(int(key) - 1)
                extra = {"func": f.name if f else "", "snippet": s.lines[int(key) - 1].strip()[:160]}
            changed = store.set(s, kind, key, self.ctx.get("1.0", "end-1c"), extra)
        else:
            return
        if changed:
            self.app.status(tr("Note saved"))
            self.app.notes_changed()

    def flush(self):
        for which in list(self._jobs):
            self.after_cancel(self._jobs.pop(which))
            self._save(which)

    # -- loading
    def load_script(self, script):
        self.flush()
        self.script = script
        self.title.config(text=tr("📝 Notes — {name}", name=script.name))
        self._loading = True
        self._set(self.gen, self.app.notes.get(script, "general"))
        self._loading = False
        self.target = None
        self._set(self.ctx, "")
        self.tlabel.config(text=tr("Select a function or line"))
        self.refresh_list()

    def set_target(self, script, kind, key):
        if self.target == (script, kind, str(key)):
            return
        self.flush()
        self.target = (script, kind, str(key))
        where = tr("Function {name}", name=key) if kind == "funcs" else tr("Line {n}", n=key)
        if kind == "lines":
            f = script.func_at(int(key) - 1)
            where += f"  ({f.name})" if f else ""
        if script is not self.script:
            where = f"{script.name} › {where}"
        self.tlabel.config(text=where)
        self._loading = True
        self._set(self.ctx, self.app.notes.get(script, kind, key))
        self._loading = False

    def clear_target(self):
        if self.target:
            self._set(self.ctx, "")
            self._jobs["ctx"] = self.after(1, lambda: self._save("ctx"))

    def refresh_list(self):
        self.lst.delete(*self.lst.get_children())
        if not self.script:
            return
        d = self.app.notes.data(self.script)
        one = lambda s: s.replace("\n", " ⏎ ")[:200]
        if d.get("general"):
            self.lst.insert("", "end", iid="g", text=tr("General"), values=(one(d["general"]),))
        for k in sorted(d["funcs"], key=lambda n: int(n.split("_")[-1]) if n.split("_")[-1].isdigit() else 0):
            self.lst.insert("", "end", iid=f"f:{k}", text=k, values=(one(d["funcs"][k]["text"]),))
        for k in sorted(d["lines"], key=int):
            e = d["lines"][k]
            self.lst.insert("", "end", iid=f"l:{k}", text=tr("Line {n}", n=k), values=(one(e["text"]),))

    def on_list(self, _e=None):
        sel = self.lst.selection()
        if not sel or not self.script:
            return
        iid = sel[0]
        if iid == "g":
            self.gen.focus_set()
        elif iid.startswith("f:"):
            name = iid[2:]
            if name in self.script.funcs:
                self.app.nb.select(0)
                self.app.set_root(self.script, name)
        elif iid.startswith("l:"):
            self.app.goto_raw_line(int(iid[2:]))


# ----------------------------------------------------------------------------- import hashes
class ImportDialog(tk.Toplevel):
    """Paste or load any JSON / TXT / CSV / XML / enum list and turn it into hash -> name pairs
    saved as data/custom_<category>.json (read by the Hashes → names tool)."""
    MAX_ROWS = 5000

    def __init__(self, app):
        super().__init__(app)
        import hash_import as hi
        self.hi, self.app = hi, app
        self.entries, self.stats = [], {}
        self._job = None
        self.title(tr("Import hashes"))
        self.configure(bg=BG2)
        self.geometry("1150x780")
        self.transient(app)
        ttk.Label(self, text=tr("Import hashes"), style="H.TLabel").pack(fill="x", padx=6, pady=(6, 0))
        ttk.Label(self, wraplength=1100, justify="left", padding=(10, 2), text=tr(
            "Paste anything below or load a file: JSON of any shape, TXT, CSV/TSV, XML, C enums, "
            "\"name = 0x...\" lines or just a list of names. Pairs are detected automatically and every name "
            "is checked against joaat (32-bit) and MurmurHash3 (64-bit). The result is saved as "
            "data/custom_<category>.json, which the Hashes → names tool reads first.")).pack(fill="x")

        bar = ttk.Frame(self, padding=(10, 4))
        bar.pack(fill="x")
        ttk.Button(bar, text=tr("Load file..."), command=self.load_file).pack(side="left", padx=2)
        ttk.Button(bar, text=tr("Paste from clipboard"), command=self.paste).pack(side="left", padx=2)
        ttk.Button(bar, text=tr("Clear"), command=self.clear).pack(side="left", padx=2)
        ttk.Label(bar, text="   " + tr("Category:")).pack(side="left")
        self.cat = ttk.Combobox(bar, width=18, values=self._categories())
        self.cat.set("custom")
        self.cat.pack(side="left", padx=4)
        self.compute = tk.BooleanVar(value=True)
        ttk.Checkbutton(bar, text=tr("Also map the joaat / MurmurHash3 of each name"),
                        variable=self.compute).pack(side="left", padx=8)
        ttk.Button(bar, text=tr("Analyze") + "  ▶", command=self.reparse).pack(side="right", padx=2)

        pw = ttk.PanedWindow(self, orient="vertical")
        pw.pack(fill="both", expand=True, padx=10)
        sf = ttk.Frame(pw)
        pw.add(sf, weight=2)
        self.src = tk.Text(sf, wrap="none", bg=BG, fg=FG, insertbackground=FG, selectbackground=SEL,
                           font=CODE_FONT, relief="flat", undo=True, padx=6, pady=4)
        vs = ttk.Scrollbar(sf, orient="vertical", command=self.src.yview)
        hs = ttk.Scrollbar(sf, orient="horizontal", command=self.src.xview)
        self.src.configure(yscrollcommand=vs.set, xscrollcommand=hs.set)
        self.src.grid(row=0, column=0, sticky="nsew")
        vs.grid(row=0, column=1, sticky="ns")
        hs.grid(row=1, column=0, sticky="ew")
        sf.rowconfigure(0, weight=1)
        sf.columnconfigure(0, weight=1)
        self.src.bind("<<Modified>>", self._modified)

        tf = ttk.Frame(pw)
        pw.add(tf, weight=3)
        fr, self.tv = make_tree(tf, ("given", "joaat", "murmur", "status", "cat"))
        fr.pack(fill="both", expand=True)
        for col, txt, w in (("#0", tr("Name"), 260), ("given", tr("Given hash(es)"), 260),
                            ("joaat", "joaat (32)", 100), ("murmur", "MurmurHash3 (64)", 160),
                            ("status", tr("Status"), 90), ("cat", tr("Category"), 110)):
            self.tv.heading(col, text=txt, anchor="w")
            self.tv.column(col, width=w, stretch=col in ("#0", "given"), anchor="w")
        self.tv.tag_configure("verified", foreground="#98c379")
        self.tv.tag_configure("given", foreground="#e5c07b")
        self.tv.tag_configure("computed", foreground=FG_DIM)

        self.summary = ttk.Label(self, text="", style="Dim.TLabel", padding=(10, 4))
        self.summary.pack(fill="x")
        btns = ttk.Frame(self, padding=(10, 0, 10, 10))
        btns.pack(fill="x")
        ttk.Button(btns, text=tr("Close"), command=self.destroy).pack(side="right", padx=2)
        ttk.Button(btns, text=tr("Save and replace in scripts"), command=lambda: self.save(apply=True)).pack(side="right", padx=2)
        ttk.Button(btns, text=tr("Save to data/"), command=self.save).pack(side="right", padx=2)
        ttk.Button(btns, text=tr("Open data folder"),
                   command=lambda: app.open_in_os(paths.data_dir(app.ws.root))).pack(side="left", padx=2)

    def _data_dir(self):
        return paths.data_dir(self.app.ws.root if self.app.ws else None)

    def _categories(self):
        import replace_hashes as rh
        cats = {rh.category_of(p.stem) for p in self._data_dir().glob("*.json")}
        return ["custom"] + sorted(cats - {"custom"})

    def _modified(self, _e=None):
        if not self.src.edit_modified():
            return
        self.src.edit_modified(False)
        if self._job:
            self.after_cancel(self._job)
        if len(self.src.get("1.0", "end-1c")) < 300_000:
            self._job = self.after(450, self.reparse)
        else:
            self.summary.config(text=tr("Large input: press Analyze"))

    def clear(self):
        self.src.delete("1.0", "end")
        self.reparse()

    def load_file(self):
        p = filedialog.askopenfilename(parent=self, initialdir=str(self._data_dir()), filetypes=[
            (tr("Supported files"), "*.json *.txt *.csv *.tsv *.xml *.meta *.ini *.h *.hpp *.c *.cs *.lua *.md *.log"),
            (tr("All files"), "*.*")])
        if not p:
            return
        self.src.delete("1.0", "end")
        self.src.insert("1.0", self.hi.read_any_file(p))
        if self.cat.get() in ("", "custom"):
            self.cat.set(self.hi.safe_category(Path(p).stem))
        self.reparse()

    def paste(self):
        try:
            text = self.clipboard_get()
        except tk.TclError:
            return
        self.src.insert("end", ("\n" if self.src.get("1.0", "end-1c") else "") + text)
        self.reparse()

    def _cat_for(self, e):
        c = self.cat.get().strip()
        return self.hi.safe_category(c if c and c != "custom" else (e.category or "custom"))

    def reparse(self):
        self._job = None
        text = self.src.get("1.0", "end-1c")
        self.config(cursor="watch")
        self.update_idletasks()
        try:
            self.entries, st = self.hi.parse(text, "", compute=True)
        finally:
            self.config(cursor="")
        self.stats = st
        tv = self.tv
        tv.delete(*tv.get_children())
        for i, e in enumerate(self.entries[:self.MAX_ROWS]):
            given = ", ".join(f"0x{v:0{16 if b == 64 else 8}X}" for v, b in e.given)
            tv.insert("", "end", iid=str(i), text=e.name, tags=(e.status,),
                      values=(given, f"0x{e.joaat:08X}", f"0x{e.murmur:016X}", tr(e.status), self._cat_for(e)))
        more = len(self.entries) - self.MAX_ROWS
        self.summary.config(text=tr("{total} entries ({fmt}): {v} verified, {g} given, {c} computed from the name, "
                                    "{d} duplicates", total=st.get("total", 0), fmt=st.get("format", "?"),
                                    v=st.get("verified", 0), g=st.get("given", 0), c=st.get("computed", 0),
                                    d=st.get("duplicates", 0))
                            + (f"   (+{more})" if more > 0 else ""))

    def save(self, apply=False):
        if self._job:
            self.reparse()
        if not self.entries:
            messagebox.showinfo(tr("Import hashes"), tr("Nothing to save: no name/hash pairs were found."), parent=self)
            return
        groups = {}
        for e in self.entries:
            groups.setdefault(self._cat_for(e), []).append(e)
        msgs = []
        for cat, es in sorted(groups.items()):
            p, added, total = self.hi.save(es, self._data_dir(), cat, compute=self.compute.get())
            msgs.append(tr("{file}: {added} new, {total} in total", file=p.name, added=added, total=total))
        self.app.status("; ".join(msgs))
        self.cat.configure(values=self._categories())
        if apply:
            self.destroy()
            self.app.open_hash_tool(autostart=True)
        else:
            messagebox.showinfo(tr("Import hashes"), "\n".join(msgs), parent=self)


# ----------------------------------------------------------------------------- app
class App(tk.Tk):
    def __init__(self, root_dir: Path):
        super().__init__()
        self.title(APP_NAME)
        self.geometry("1650x980")
        self.configure(bg=BG2)
        self.ws = None
        self.script = None
        self.root_ref = None
        self.history, self.hpos = [], -1
        self.nodes = {}
        self._lk = 0
        self._raw_done = set()
        self._raw_hl_pending = False
        self._search_job = None
        self._style()
        self._build()
        self._bind_keys()
        self.open_dir(root_dir)

    # ------------------------------------------------------------------ UI
    def _style(self):
        st = ttk.Style(self)
        st.theme_use("clam")
        st.configure(".", background=BG2, foreground=FG, fieldbackground=BG, bordercolor=BG3,
                     lightcolor=BG2, darkcolor=BG2, troughcolor=BG, arrowcolor=FG,
                     insertcolor=FG, font=UI_FONT)
        st.configure("Treeview", background=BG, fieldbackground=BG, foreground=FG, rowheight=21,
                     borderwidth=0)
        st.map("Treeview", background=[("selected", SEL)], foreground=[("selected", "#ffffff")])
        st.configure("Treeview.Heading", background=BG2, foreground=FG, relief="flat")
        st.map("Treeview.Heading", background=[("active", BG3)])
        st.configure("TNotebook", background=BG2, borderwidth=0)
        st.configure("TNotebook.Tab", background=BG2, foreground=FG_DIM, padding=(12, 5))
        st.map("TNotebook.Tab", background=[("selected", BG)], foreground=[("selected", "#ffffff")])
        st.configure("TButton", background=BG3, padding=(6, 2))
        st.map("TButton", background=[("active", "#4a4d50")])
        st.configure("TEntry", fieldbackground=BG, foreground=FG)
        st.map("TCombobox", fieldbackground=[("readonly", BG)], foreground=[("readonly", FG)])
        st.configure("TRadiobutton", background=BG2)
        st.configure("TCheckbutton", background=BG2)
        st.map("TRadiobutton", background=[("active", BG2)])
        st.map("TCheckbutton", background=[("active", BG2)])
        st.configure("H.TLabel", font=("Segoe UI Semibold", 10), padding=(6, 4))
        st.configure("Dim.TLabel", foreground=FG_DIM)
        st.configure("Status.TLabel", background=BG, foreground=FG_DIM, padding=(6, 2))
        self.option_add("*TCombobox*Listbox.background", BG)
        self.option_add("*TCombobox*Listbox.foreground", FG)
        self.option_add("*TCombobox*Listbox.selectBackground", SEL)
        self.option_add("*Menu.background", BG2)
        self.option_add("*Menu.foreground", FG)
        self.option_add("*Menu.activeBackground", SEL)

    def _build(self):
        menu = tk.Menu(self)
        fm = tk.Menu(menu, tearoff=0)
        fm.add_command(label=tr("Open folder..."), command=self.choose_dir)
        fm.add_command(label=tr("Reload folder"), command=lambda: self.open_dir(self.ws.root))
        fm.add_separator()
        fm.add_command(label=tr("Exit"), command=self.destroy)
        menu.add_cascade(label=tr("File"), menu=fm)
        hm = tk.Menu(menu, tearoff=0)
        hm.add_command(label=tr("Natives → names (natives.json)..."), command=self.open_natives_tool)
        hm.add_command(label=tr("Hashes → names (data/*.json)..."), command=self.open_hash_tool)
        hm.add_command(label=tr("Import hashes (paste JSON / TXT / CSV)..."), command=self.open_import_tool)
        hm.add_separator()
        hm.add_command(label=tr("Restore scripts from .hashbak"),
                       command=lambda: self.restore_backups(paths.HASHES_BAK))
        hm.add_command(label=tr("Restore original scripts from .bak (before natives)"),
                       command=lambda: self.restore_backups(paths.NATIVES_BAK))
        hm.add_separator()
        hm.add_command(label=tr("Open scripts folder"), command=lambda: self.open_in_os(self.ws.root))
        hm.add_command(label=tr("Open data folder"), command=lambda: self.open_in_os(paths.data_dir(self.ws.root)))
        menu.add_cascade(label=tr("Tools"), menu=hm)
        lm = tk.Menu(menu, tearoff=0)
        self.lang_var = tk.StringVar(value=i18n.current())
        for code, lname in i18n.available().items():
            lm.add_radiobutton(label=f"{lname}  ({code})", value=code, variable=self.lang_var,
                               command=lambda c=code: self.change_language(c))
        menu.add_cascade(label="🌐 " + tr("Language"), menu=lm)
        hlp = tk.Menu(menu, tearoff=0)
        hlp.add_command(label=tr("About {app}", app=APP_NAME), command=self.show_about)
        menu.add_cascade(label=tr("Help"), menu=hlp)
        self.config(menu=menu)

        # toolbar
        tb = ttk.Frame(self, padding=(6, 4))
        tb.pack(fill="x")
        ttk.Button(tb, text="◀", width=3, command=self.go_back).pack(side="left")
        ttk.Button(tb, text="▶", width=3, command=self.go_fwd).pack(side="left", padx=(2, 8))
        ttk.Label(tb, text=tr("Go to:")).pack(side="left")
        self.goto_var = tk.StringVar()
        self.goto_entry = ttk.Entry(tb, textvariable=self.goto_var, width=24)
        self.goto_entry.pack(side="left", padx=4)
        self.goto_entry.bind("<Return>", lambda e: self.do_goto())
        ttk.Label(tb, text="   " + tr("Tree:")).pack(side="left")
        self.mode = tk.StringVar(value="callees")
        ttk.Radiobutton(tb, text=tr("What it calls ↓"), variable=self.mode, value="callees",
                        command=self.rebuild_tree).pack(side="left", padx=2)
        ttk.Radiobutton(tb, text=tr("Who calls it ↑"), variable=self.mode, value="callers",
                        command=self.rebuild_tree).pack(side="left", padx=2)
        self.show_nat = tk.BooleanVar(value=True)
        self.show_ext = tk.BooleanVar(value=True)
        ttk.Checkbutton(tb, text="Natives", variable=self.show_nat,
                        command=self.rebuild_tree).pack(side="left", padx=(12, 2))
        ttk.Checkbutton(tb, text=tr("Other modules / virtual"), variable=self.show_ext,
                        command=self.rebuild_tree).pack(side="left", padx=2)
        ttk.Button(tb, text=tr("Expand 3 levels"), command=lambda: self.expand_levels(3)).pack(side="left", padx=(12, 2))
        ttk.Button(tb, text=tr("Collapse"), command=self.collapse_all).pack(side="left", padx=2)
        ttk.Button(tb, text=tr("📝 Notes"), command=self.toggle_notes).pack(side="left", padx=(12, 2))
        ttk.Button(tb, text=tr("⚙ Natives → names"), command=self.open_natives_tool).pack(side="left", padx=2)
        ttk.Button(tb, text=tr("# Hashes → names"), command=self.open_hash_tool).pack(side="left", padx=2)
        ttk.Button(tb, text=tr("＋ Import hashes"), command=self.open_import_tool).pack(side="left", padx=2)
        self.crumb = ttk.Label(tb, text="", style="Dim.TLabel")
        self.crumb.pack(side="right")

        self.status_var = tk.StringVar(value="")
        ttk.Label(self, textvariable=self.status_var, style="Status.TLabel", anchor="w").pack(side="bottom", fill="x")

        main = self.main = ttk.PanedWindow(self, orient="horizontal")
        main.pack(fill="both", expand=True)

        # ---- left
        left = ttk.PanedWindow(main, orient="vertical")
        main.add(left, weight=1)
        ff = ttk.Frame(left)
        left.add(ff, weight=1)
        ttk.Label(ff, text=tr(".c files"), style="H.TLabel").pack(fill="x")
        fr, self.files_tv = make_tree(ff, (), show="tree")
        fr.pack(fill="both", expand=True)
        self.files_tv.bind("<<TreeviewSelect>>", self.on_file_select)

        fn = ttk.Frame(left)
        left.add(fn, weight=4)
        self.funcs_title = ttk.Label(fn, text=tr("Functions"), style="H.TLabel")
        self.funcs_title.pack(fill="x")
        sr = ttk.Frame(fn, padding=(4, 0, 4, 4))
        sr.pack(fill="x")
        self.search_var = tk.StringVar()
        se = ttk.Entry(sr, textvariable=self.search_var)
        se.pack(side="left", fill="x", expand=True)
        self.search_var.trace_add("write", lambda *a: self.schedule_search())
        self.scope = ttk.Combobox(sr, state="readonly", width=12,
                                  values=[tr("Name"), tr("Native used"), tr("Body text"), tr("Roots")])
        self.scope.current(0)
        self.scope.pack(side="left", padx=(4, 0))
        self.scope.bind("<<ComboboxSelected>>", lambda e: self.fill_func_list())
        fr, self.func_tv = make_tree(fn, ("ret", "args", "instr", "callers", "calls"))
        fr.pack(fill="both", expand=True)
        for col, txt, w in (("#0", "Function", 110), ("ret", "Returns", 70), ("args", "Args", 38),
                            ("instr", "Instr", 50), ("callers", "Callers", 70), ("calls", "Calls", 46)):
            self.func_tv.heading(col, text=tr(txt), command=lambda c=col: self.sort_func_list(c))
            self.func_tv.column(col, width=w, stretch=(col == "#0"),
                                anchor="w" if col in ("#0", "ret") else "e")
        self.func_tv.tag_configure("root", foreground="#e5c07b")
        self.func_tv.bind("<<TreeviewSelect>>", self.on_func_select)
        self.func_tv.bind("<Button-3>", self.on_func_menu)
        self._sort = ("#0", False)

        # ---- right
        self.nb = ttk.Notebook(main)
        main.add(self.nb, weight=5)

        exp = ttk.PanedWindow(self.nb, orient="vertical")
        self.nb.add(exp, text=f"  {tr('Explorer')}  ")
        tf = ttk.Frame(exp)
        exp.add(tf, weight=3)
        fr, self.tree = make_tree(tf, ("tipo", "firma", "veces", "instr", "linea"))
        fr.pack(fill="both", expand=True)
        for col, txt, w, st in (("#0", "Name", 330, True), ("tipo", "Type", 90, False),
                                ("firma", "Signature / Parameters", 420, True), ("veces", "Count", 55, False),
                                ("instr", "Instr", 60, False), ("linea", "Line", 70, False)):
            self.tree.heading(col, text=tr(txt), anchor="w")
            self.tree.column(col, width=w, stretch=st, anchor="w" if col in ("#0", "tipo", "firma") else "e")
        self.tree.tag_configure("root", foreground="#e5c07b", font=("Segoe UI Semibold", 9))
        self.tree.tag_configure("func", foreground="#61afef")
        self.tree.tag_configure("ref", foreground="#56b6c2")
        self.tree.tag_configure("nat", foreground="#e5a34b")
        self.tree.tag_configure("ext", foreground="#c678dd")
        self.tree.tag_configure("cycle", foreground="#7f848e")
        self.tree.tag_configure("missing", foreground="#e06c75")
        self.tree.bind("<<TreeviewOpen>>", self.on_tree_open)
        self.tree.bind("<<TreeviewSelect>>", self.on_tree_select)
        self.tree.bind("<Double-1>", self.on_tree_dive)
        self.tree.bind("<Return>", self.on_tree_dive)
        self.tree.bind("<Button-3>", self.on_tree_menu)
        self.tree.bind("<Control-r>", lambda e: self.tree_to_raw())
        self.ctx_menu = tk.Menu(self, tearoff=0)

        det = ttk.PanedWindow(exp, orient="horizontal")
        exp.add(det, weight=2)
        inf = ttk.Frame(det)
        det.add(inf, weight=2)
        self.info_title = ttk.Label(inf, text=tr("What it does"), style="H.TLabel")
        self.info_title.pack(fill="x")
        fr, self.info, _ = make_text(inf, wrap="word")
        fr.pack(fill="both", expand=True)
        self.info.configure(font=("Segoe UI", 9), padx=10)
        self.info.tag_configure("h", font=("Segoe UI Semibold", 11), foreground="#ffffff")
        self.info.tag_configure("sub", font=("Segoe UI Semibold", 9), foreground="#e5c07b", spacing1=6)
        self.info.tag_configure("dim", foreground=FG_DIM)
        self.info.tag_configure("mono", font=CODE_FONT)
        self.info.tag_configure("link", foreground="#61afef", underline=True)
        self.info.tag_configure("nlink", foreground="#e5a34b", underline=True)
        self.info.tag_configure("bullet", lmargin1=8, lmargin2=20)
        self.info.tag_configure("note", foreground="#98c379", lmargin1=8, lmargin2=8)
        for tg in ("link", "nlink"):
            self.info.tag_bind(tg, "<Enter>", lambda e: self.info.config(cursor="hand2"))
            self.info.tag_bind(tg, "<Leave>", lambda e: self.info.config(cursor=""))

        cf = ttk.Frame(det)
        det.add(cf, weight=3)
        self.code_title = ttk.Label(cf, text=tr("Code"), style="H.TLabel")
        self.code_title.pack(fill="x")
        fr, self.code, _ = make_text(cf)
        fr.pack(fill="both", expand=True)
        for tg in ("func", "mod", "nat"):
            self.code.tag_bind(tg, "<Button-1>", self.on_code_click)
            self.code.tag_bind(tg, "<Enter>", lambda e: self.code.config(cursor="hand2"))
            self.code.tag_bind(tg, "<Leave>", lambda e: self.code.config(cursor=""))
        self.code_script = None
        self.code.bind("<Button-3>", self.on_code_menu)

        rawf = ttk.Frame(self.nb)
        self.nb.add(rawf, text=f"  {tr('Raw text')}  ")
        fb = ttk.Frame(rawf, padding=(4, 4))
        fb.pack(fill="x")
        ttk.Label(fb, text=tr("Find:")).pack(side="left")
        self.find_var = tk.StringVar()
        self.find_entry = ttk.Entry(fb, textvariable=self.find_var, width=40)
        self.find_entry.pack(side="left", padx=4)
        self.find_entry.bind("<Return>", lambda e: self.find_next())
        self.find_entry.bind("<Shift-Return>", lambda e: self.find_next(back=True))
        ttk.Button(fb, text=tr("Next"), command=self.find_next).pack(side="left", padx=2)
        ttk.Button(fb, text=tr("Previous"), command=lambda: self.find_next(back=True)).pack(side="left", padx=2)
        ttk.Button(fb, text=tr("Explore function at cursor"),
                    command=self.explore_raw_cursor).pack(side="left", padx=(12, 2))
        self.raw_pos = ttk.Label(fb, text="", style="Dim.TLabel")
        self.raw_pos.pack(side="right")
        fr, self.raw, rvs = make_text(rawf)
        fr.pack(fill="both", expand=True)

        def yscroll(*a):
            rvs.set(*a)
            self.schedule_raw_hl()
        self.raw.configure(yscrollcommand=yscroll)
        self.raw.bind("<Configure>", lambda e: self.schedule_raw_hl())
        self.raw.bind("<ButtonRelease-1>", self.on_raw_click)
        self.raw.bind("<Control-Button-1>", self.on_raw_ctrl_click)
        self.raw.bind("<Button-3>", self.on_raw_menu)
        self.raw_menu = tk.Menu(self, tearoff=0)

        # web tabs: natives.html and natives_v2.html
        self._http = None
        self.web_tabs = {}
        for key, page, label in WEB_PAGES:
            wt_ = WebTab(self.nb, self, key, page)
            self.nb.add(wt_, text=label)
            self.web_tabs[key] = wt_
        self.nb.bind("<<NotebookTabChanged>>", self.on_tab_changed)

        # notes panel (on the right, visible in Explorer and Raw text)
        self.notes = None
        self.notes_visible = True
        self.notes_panel = NotesPanel(main, self)
        main.add(self.notes_panel, weight=2)

    def _bind_keys(self):
        self.bind("<Alt-Left>", lambda e: self.go_back())
        self.bind("<Alt-Right>", lambda e: self.go_fwd())
        self.bind("<Control-f>", lambda e: (self.nb.select(1), self.find_entry.focus_set(),
                                            self.find_entry.select_range(0, "end")))
        self.bind("<F2>", lambda e: self.note_current_line())
        self.bind("<Control-N>", lambda e: self.toggle_notes())
        self.bind("<Control-g>", lambda e: (self.goto_entry.focus_set(), self.goto_entry.select_range(0, "end")))

    # ------------------------------------------------------------------ web
    @property
    def web_dir(self):
        return paths.NATIVES_HTML if paths.NATIVES_HTML.is_dir() else None

    def web_base_url(self):
        if self._http is None:
            d = self.web_dir
            if not d:
                return None
            self._http = start_http_server(d.parent)      # pages read ../natives.json
        return f"http://127.0.0.1:{self._http.server_address[1]}/"

    def on_tab_changed(self, _e=None):
        w = self.nametowidget(self.nb.select())
        if isinstance(w, WebTab):
            w.ensure_started()
        self.update_notes_visibility()

    # ------------------------------------------------------------------ notes
    def toggle_notes(self):
        self.notes_visible = not self.notes_visible
        self.update_notes_visibility()

    def update_notes_visibility(self):
        try:
            idx = self.nb.index(self.nb.select())
        except tk.TclError:
            idx = 0
        want = self.notes_visible and idx in (0, 1)
        shown = str(self.notes_panel) in [str(p) for p in self.main.panes()]
        if want and not shown:
            self.main.add(self.notes_panel, weight=2)
        elif not want and shown:
            self.notes_panel.flush()
            self.main.forget(self.notes_panel)

    def note_current_line(self):
        """F2: note for the raw-text cursor line (or the highlighted code line)."""
        if not self.script:
            return
        if not self.notes_visible:
            self.toggle_notes()
        if self.nb.index(self.nb.select()) == 1:
            line = int(self.raw.index("insert").split(".")[0])
            self.notes_panel.set_target(self.script, "lines", line)
        else:
            s = self.code_script
            cur = self.code.get("insert linestart", "insert lineend").strip().split(" ", 1)[0]
            if s and cur.isdigit():
                self.notes_panel.set_target(s, "lines", int(cur))
            elif self.root_ref:
                self.notes_panel.set_target(self.root_ref[0], "funcs", self.root_ref[1])
        self.notes_panel.ctx.focus_set()

    def goto_raw_line(self, line):
        self.nb.select(1)
        self.raw.tag_remove("jump", "1.0", "end")
        self.raw.tag_add("jump", f"{line}.0", f"{line}.end+1c")
        self.raw.mark_set("insert", f"{line}.0")
        self.raw.see(f"{line}.0")
        self.raw.yview_scroll(-5, "units")
        self.schedule_raw_hl()
        self.on_raw_click()
        self.notes_panel.set_target(self.script, "lines", line)

    def notes_changed(self):
        self.notes_panel.refresh_list()
        self.mark_noted_raw()
        s = self.script
        if s:
            noted = self.notes.noted_funcs(s)
            for iid in self.func_tv.get_children():
                self.func_tv.item(iid, text=iid + ("  📝" if iid in noted else ""))

    def mark_noted_raw(self):
        self.raw.tag_remove("noted", "1.0", "end")
        if self.script and self.notes:
            for ln in self.notes.noted_lines(self.script):
                self.raw.tag_add("noted", f"{ln}.0", f"{ln}.end+1c")

    def open_native_web(self, key, name):
        tab = self.web_tabs[key]
        self.nb.select(tab)          # triggers ensure_started if not opened yet
        tab.goto_native(name)

    # ------------------------------------------------------------------ hash -> name tool
    def _module(self, name):
        try:
            return __import__(name)
        except ImportError:
            messagebox.showerror(tr("{file} is missing", file=name + ".py"),
                                 tr("{file} was not found next to {app}.", file=name + ".py", app=Path(__file__).name))
            return None

    def reload_scripts(self):
        """Re-reads the .c files from disk (after modifying them) keeping the open function."""
        cur = self.root_ref
        self.ws.scripts.clear()
        self.script = None
        if cur:
            path, name = cur[0].path, cur[1]
            self.open_script(path, then=lambda s: self.set_root(s, name, push=False) if name in s.funcs else None)
        else:
            self.on_file_select()

    def run_tool_dialog(self, title, heading, description, options, runner, autostart=False):
        """Generic tool window: checkboxes, Run, progress bar and log.
        runner(values, log, progress) runs in a worker thread and returns the summary text."""
        dlg = tk.Toplevel(self)
        dlg.title(title)
        dlg.configure(bg=BG2)
        dlg.geometry("780x600")
        dlg.transient(self)
        ttk.Label(dlg, text=heading, style="H.TLabel").pack(fill="x", padx=6, pady=(6, 0))
        ttk.Label(dlg, wraplength=740, justify="left", padding=(10, 4), text=description).pack(fill="x")
        vars_ = []
        of = ttk.Frame(dlg, padding=(10, 2))
        of.pack(fill="x")
        for label, default in options:
            v = tk.BooleanVar(value=default)
            vars_.append(v)
            ttk.Checkbutton(of, text=label, variable=v).pack(anchor="w")
        pb = ttk.Progressbar(dlg, mode="determinate")
        pb.pack(fill="x", padx=10, pady=(8, 2))
        plabel = ttk.Label(dlg, text="", style="Dim.TLabel", padding=(10, 0))
        plabel.pack(fill="x")
        fr, out, _ = make_text(dlg, wrap="none")
        fr.pack(fill="both", expand=True, padx=10, pady=6)
        btns = ttk.Frame(dlg, padding=(10, 0, 10, 10))
        btns.pack(fill="x")
        run_btn = ttk.Button(btns, text=tr("Run"))
        run_btn.pack(side="right", padx=2)
        ttk.Button(btns, text=tr("Close"), command=dlg.destroy).pack(side="right", padx=2)
        ttk.Button(btns, text=tr("Open scripts folder"),
                   command=lambda: self.open_in_os(self.ws.root)).pack(side="left", padx=2)

        def write(text):
            out.configure(state="normal")
            out.insert("end", text + "\n")
            out.see("end")
            out.configure(state="disabled")

        def start():
            run_btn.state(["disabled"])
            self.notes_panel.flush()
            logs, prog, box = [], {"i": 0, "n": 1, "f": ""}, {}

            def progress(i, n, f):
                prog.update(i=i, n=max(n, 1), f=f)

            values = [v.get() for v in vars_]       # Tk variables can only be read on the main thread

            def work():
                try:
                    box["r"] = runner(values, logs.append, progress)
                except Exception as e:  # noqa
                    box["e"] = e
            th = threading.Thread(target=work, daemon=True)
            th.start()
            shown = [0]

            def poll():
                while shown[0] < len(logs):
                    write(logs[shown[0]])
                    shown[0] += 1
                pb.configure(maximum=prog["n"], value=prog["i"])
                plabel.config(text=f"{prog['i']}/{prog['n']}  {prog['f']}")
                if th.is_alive():
                    dlg.after(100, poll)
                    return
                if "e" in box:
                    write(f"\nERROR: {box['e']}")
                    run_btn.state(["!disabled"])
                    return
                write("\n" + box["r"])
                plabel.config(text=tr("Done"))
                self.status(tr("Scripts updated; reloading…"))
                self.reload_scripts()
            poll()
        run_btn.configure(command=start)
        if autostart:
            dlg.after(300, start)
        return dlg

    def open_natives_tool(self):
        rn = self._module("replace_natives")
        if not rn or not self.ws:
            return
        root = self.ws.root
        njson = paths.natives_json(root)
        if not njson.is_file():
            messagebox.showerror(tr("Natives → names"), tr("{path} does not exist", path=njson))
            return
        return self.run_tool_dialog(
            tr("Natives → names"), tr("Replace native hashes with their names"),
            tr("Replaces every NATIVE::_0x<HASH>(...) call in the .c files of {path} with NAMESPACE::NAME "
               "from {json}. Before a script is modified for the first time, a copy is saved in "
               "scripts/bak/<script>.c.bak (Tools → Restore original scripts to undo).", path=root, json=njson.name),
            [(tr("Write NAMESPACE::NAME (otherwise only NAME)"), True)],
            lambda v, log, progress: rn.run(root, njson, v[0], True, log=log, progress=progress))

    def open_hash_tool(self, autostart=False):
        rh = self._module("replace_hashes")
        if not rh or not self.ws:
            return
        root = self.ws.root
        ddir = paths.data_dir(root)
        if not ddir.is_dir():
            messagebox.showerror(tr("No data folder"), tr("{path} does not exist", path=ddir))
            return

        def runner(v, log, progress):
            summary = rh.run(root, v[0], v[1], v[2], log=log, progress=progress, data_dir=ddir)
            return summary + "\n\n" + tr("Report saved to {path}", path=root / "hash_replacements_report.txt")
        return self.run_tool_dialog(
            tr("Hashes → names"), tr("Replace hashes with names"),
            tr("Searches every .c file in the folder for constants (hex or int, signed or unsigned) that match "
               "an entry of data/*.json and replaces them with its name. Entries without a name are written as "
               "<category>_<HASH> (e.g. animation_0x1234ABCD). Files are modified on disk; the first time a "
               ".hashbak copy of each one is saved (Tools → Restore to undo)."),
            [(tr("Keep the original hash as a comment:  brigade /*0x5A9EC131*/"), True),
             (tr("Compute the name hashes: joaat (32-bit) and MurmurHash3 (64-bit)"), True),
             (tr("Include data/unnamed.json (entries without a name → unnamed_<HASH>)"), True)],
            runner, autostart=autostart)

    def open_import_tool(self):
        if self._module("hash_import") and self.ws:
            ImportDialog(self)

    def restore_backups(self, suffix):
        if not self.ws:
            return
        baks = paths.list_backups(self.ws.root, suffix)
        bdir = paths.bak_dir(self.ws.root)
        if not baks:
            messagebox.showinfo(tr("Restore"), tr("There are no {suffix} copies in {path}.", suffix=suffix, path=bdir))
            return
        if not messagebox.askyesno(tr("Restore"),
                                   tr("{n} .c files will be overwritten with their {suffix} copy from {path}. "
                                      "Continue?", n=len(baks), suffix=suffix, path=bdir)):
            return
        self.notes_panel.flush()
        n = paths.restore(self.ws.root, suffix, log=lambda s: None)
        self.status(tr("{n} files restored", n=n))
        self.reload_scripts()

    def open_in_os(self, path):
        try:
            if os.name == "nt":
                os.startfile(str(path))
            else:
                webbrowser.open(Path(path).resolve().as_uri())
        except Exception as e:  # noqa
            messagebox.showerror("Error", str(e))

    # ------------------------------------------------------------------ context menus
    def _menu(self):
        self.ctx_menu.delete(0, "end")
        return self.ctx_menu

    def copy_text(self, text):
        self.clipboard_clear()
        self.clipboard_append(text)
        self.status(tr("Copied to clipboard"))

    def note_func(self, script, name):
        if not self.notes_visible:
            self.toggle_notes()
        self.notes_panel.set_target(script, "funcs", name)
        self.notes_panel.ctx.focus_set()

    def filter_by_native(self, name):
        self.scope.current(1)
        self.search_var.set(name)
        self.fill_func_list()
        self.status(tr("Functions that use {name}", name=name))

    def goto_raw(self, script, line):
        """Shows script:line in the Raw text tab (switching script if needed)."""
        if script is not self.script:
            self.show_script(script)
            self.after(80, lambda: self.goto_raw_line(line))
        else:
            self.goto_raw_line(line)

    def call_sites(self, n):
        """[(script, line)] where the node is called: in its parent (What it calls) or in itself (Who calls it)."""
        if n.kind == "func" and n.hl and n.hl in n.script.funcs:
            s, f, tok = n.script, n.script.funcs.get(n.name), n.hl
        elif n.parent:
            s, pn = n.parent
            f, tok = s.funcs.get(pn), n.name
            if n.kind == "func" and s is not n.script:          # resolved Module_X::func_N
                tok = "::" + n.name
        else:
            return []
        if not f:
            return []
        if tok.startswith("::"):
            rx = re.compile(re.escape(tok) + r"(?![\w])")
        else:
            rx = re.compile(r"(?<![\w:])" + re.escape(tok) + r"(?![\w])")
        out = []
        for i in range(f.start + 1, f.end):
            ln = s.lines[i]
            if rx.search(ln) and not ln.lstrip().startswith("//"):
                out.append((s, i + 1))
        return out

    def _add_call_sites(self, m, n):
        sites = self.call_sites(n)
        if len(sites) == 1:
            s, ln = sites[0]
            m.add_command(label=tr("Show call site in raw text (line {n})", n=ln), command=lambda: self.goto_raw(s, ln))
        elif sites:
            sub = tk.Menu(m, tearoff=0)
            for s, ln in sites[:50]:
                sub.add_command(label=f"{ln:>7}   {s.lines[ln - 1].strip()[:90]}",
                                command=lambda s=s, ln=ln: self.goto_raw(s, ln))
            m.add_cascade(label=tr("Call sites in raw text ({n})", n=len(sites)), menu=sub)

    def tree_to_raw(self):
        sel = self.tree.selection()
        n = self.nodes.get(sel[0]) if sel else None
        if not n or n.kind == "ph":
            return
        sites = self.call_sites(n)
        if n.kind == "func" and not sites:
            self.goto_raw(n.script, n.script.funcs[n.name].start + 1)
        elif sites:
            self.goto_raw(*sites[0])

    def expand_from(self, iid, depth, budget=4000):
        count = 0

        def rec(i, d):
            nonlocal count
            if d == 0 or count > budget:
                return
            self._expand(i)
            self.tree.item(i, open=True)
            for c in self.tree.get_children(i):
                count += 1
                if self.tree.get_children(c):
                    rec(c, d - 1)
        rec(iid, depth)

    def collapse_from(self, iid):
        for c in self.tree.get_children(iid):
            self.tree.item(c, open=False)
            self.collapse_from(c)

    def _func_menu_items(self, m, script, f):
        name = f.name
        m.add_command(label=tr("Make {func} the root", func=name), command=lambda: (self.nb.select(0), self.set_root(script, name)))
        m.add_command(label=tr("Who calls {func}? (callers tree)", func=name),
                      command=lambda: (self.mode.set("callers"), self.nb.select(0), self.set_root(script, name)))
        m.add_command(label=tr("What does {func} call? (callees tree)", func=name),
                      command=lambda: (self.mode.set("callees"), self.nb.select(0), self.set_root(script, name)))
        m.add_separator()
        m.add_command(label=tr("Show definition in raw text (line {n})", n=f.start + 1),
                      command=lambda: self.goto_raw(script, f.start + 1))

    def _func_copy_items(self, m, script, f):
        m.add_command(label=tr("Copy name"), command=lambda: self.copy_text(f.name))
        m.add_command(label=tr("Copy signature"), command=lambda: self.copy_text(f.sig))
        m.add_command(label=tr("Copy function code"), command=lambda: self.copy_text(script.body(f)))
        m.add_separator()
        m.add_command(label=tr("📝 Note on {func}", func=f.name), command=lambda: self.note_func(script, f.name))

    def on_tree_menu(self, e):
        iid = self.tree.identify_row(e.y)
        if not iid:
            return
        self.tree.selection_set(iid)
        self.tree.focus(iid)
        n = self.nodes.get(iid)
        if not n or n.kind == "ph":
            return
        if n.kind == "ext":
            n = self.resolve_ext(iid)
        m = self._menu()
        name = n.name
        if n.kind == "func":
            f = n.script.funcs[name]
            self._func_menu_items(m, n.script, f)
        elif n.kind == "nat":
            if "::_0x" not in name:
                m.add_command(label=tr("Open in Natives"), command=lambda: self.open_native_web("normal", name))
                m.add_command(label=tr("Open in Natives V2"), command=lambda: self.open_native_web("v2", name))
            m.add_command(label=tr("Functions that use {name}", name=name), command=lambda: self.filter_by_native(name))
            m.add_separator()
        elif n.kind == "ext":
            m.add_command(label=tr("Its .c was not found in the folder. Add that module's decompiled "
                                   "script to be able to explore it."), state="disabled")
            m.add_separator()
        self._add_call_sites(m, n)
        m.add_separator()
        m.add_command(label=tr("Expand 3 levels"), command=lambda: self.expand_from(iid, 3))
        m.add_command(label=tr("Collapse"), command=lambda: self.collapse_from(iid))
        m.add_separator()
        if n.kind == "func":
            self._func_copy_items(m, n.script, n.script.funcs[name])
        else:
            m.add_command(label=tr("Copy name"), command=lambda: self.copy_text(name))
        m.tk_popup(e.x_root, e.y_root)

    def on_func_menu(self, e):
        iid = self.func_tv.identify_row(e.y)
        s = self.script
        if not iid or not s or iid not in s.funcs:
            return
        self.func_tv.selection_set(iid)
        f = s.funcs[iid]
        m = self._menu()
        self._func_menu_items(m, s, f)
        m.add_separator()
        self._func_copy_items(m, s, f)
        m.tk_popup(e.x_root, e.y_root)

    def on_code_menu(self, e):
        s = self.code_script
        if not s:
            return
        idx = self.code.index(f"@{e.x},{e.y}")
        cur = self.code.get(f"{idx} linestart", f"{idx} lineend").strip().split(" ", 1)[0]
        ln = int(cur) if cur.isdigit() else None
        kind, tok = token_at(self.code, idx)
        m = self._menu()
        if ln:
            m.add_command(label=tr("Show line {n} in raw text", n=ln), command=lambda: self.goto_raw(s, ln))
        if kind == "func" and tok in s.funcs:
            m.add_separator()
            self._func_menu_items(m, s, s.funcs[tok])
        elif kind == "mod":
            mod, fn = tok.split("::")
            m.add_command(label=tr("Explore {func}", func=tok), command=lambda: self.goto_external(mod, fn))
        elif kind == "nat":
            m.add_separator()
            m.add_command(label=tr("What it does — {name}", name=tok), command=lambda: self.show_native_info(s, tok))
            if "::_0x" not in tok:
                m.add_command(label=tr("Open in Natives"), command=lambda: self.open_native_web("normal", tok))
                m.add_command(label=tr("Open in Natives V2"), command=lambda: self.open_native_web("v2", tok))
            m.add_command(label=tr("Functions that use {name}", name=tok), command=lambda: self.filter_by_native(tok))
        m.add_separator()
        if ln:
            m.add_command(label=tr("📝 Note on line {n}  (F2)", n=ln),
                          command=lambda: (self.notes_visible or self.toggle_notes(),
                                           self.notes_panel.set_target(s, "lines", ln),
                                           self.notes_panel.ctx.focus_set()))
            m.add_command(label=tr("Copy line"), command=lambda: self.copy_text(s.lines[ln - 1].strip()))
        m.add_command(label=tr("Copy"), command=lambda: self.code.event_generate("<<Copy>>"))
        if tok:
            m.add_command(label=tr("Copy name") + f"  ({tok})", command=lambda: self.copy_text(tok))
        m.tk_popup(e.x_root, e.y_root)

    # ------------------------------------------------------------------ language / about
    def change_language(self, code):
        if code == i18n.current():
            return
        i18n.save_settings(language=code)
        old = i18n.current()
        i18n.set_language(code)          # the dialog below already speaks the new language
        restart = messagebox.askyesno(tr("Language"),
                                      tr("The language will be applied after restarting {app}. Restart now?",
                                         app=APP_NAME))
        i18n.set_language(old)
        if restart:
            args = [a for a in sys.argv[1:] if not a.startswith("--lang")]
            if self.ws and not args:
                args = [str(self.ws.root)]
            self.destroy()
            subprocess.Popen([sys.executable, str(Path(__file__).resolve()), *args])

    def show_about(self):
        messagebox.showinfo(tr("About {app}", app=APP_NAME),
                            tr("{app}\n\nFunction explorer, notes and hash → name tools for decompiled "
                               "OpenVI-CE scripts.\n\nLanguage: {lang}\nSettings: {path}",
                               app=APP_NAME, lang=i18n.available().get(i18n.current(), i18n.current()),
                               path=i18n.settings_path()))

    def destroy(self):
        if getattr(self, "notes_panel", None):
            try:
                self.notes_panel.flush()
            except Exception:
                pass
        for t in getattr(self, "web_tabs", {}).values():
            t.close()
        if getattr(self, "_http", None):
            self._http.shutdown()
        super().destroy()

    # ------------------------------------------------------------------ util
    def status(self, msg):
        self.status_var.set(msg)

    def run_bg(self, work, done, msg):
        self.status(msg)
        self.config(cursor="watch")
        box = {}

        def target():
            try:
                box["r"] = work()
            except Exception as e:  # noqa
                box["e"] = e
        th = threading.Thread(target=target, daemon=True)
        th.start()

        def poll():
            if th.is_alive():
                self.after(60, poll)
                return
            self.config(cursor="")
            if "e" in box:
                self.status(f"Error: {box['e']}")
                messagebox.showerror("Error", str(box["e"]))
            else:
                done(box["r"])
        poll()

    # ------------------------------------------------------------------ folder / files
    def choose_dir(self):
        d = filedialog.askdirectory(initialdir=str(self.ws.root if self.ws else HERE))
        if d:
            self.open_dir(Path(d))

    def open_dir(self, root):
        root = Path(root)
        old_nat = self.ws.natives if self.ws else None
        if self.notes:
            self.notes_panel.flush()
        self.ws = Workspace(root)
        std = root.resolve() == paths.SCRIPTS.resolve()
        self.notes = NotesStore(root, paths.NOTES if std else None)
        self.files_tv.delete(*self.files_tv.get_children())
        folders = {}
        for p in self.ws.files:
            rel = p.relative_to(root)
            parent = ""
            for i, part in enumerate(rel.parts[:-1]):
                key = str(root.joinpath(*rel.parts[:i + 1]))
                if key not in folders:
                    folders[key] = self.files_tv.insert(parent, "end", iid=key, text="📁 " + part, open=True)
                parent = key
            kb = p.stat().st_size // 1024
            self.files_tv.insert(parent, "end", iid=str(p), text=f"📄 {p.name}   ({kb:,} KB)")
        self.status(tr("{n} .c files in {path}", n=len(self.ws.files), path=root))
        if old_nat and old_nat.by_name:
            self.ws.natives = old_nat
        else:
            njson = paths.natives_json(root)
            ws = self.ws
            self.run_bg(lambda: NativeDB(njson), lambda db: setattr(ws, "natives", db),
                        tr("Loading natives..."))
        if self.ws.files:
            self.files_tv.selection_set(str(self.ws.files[0]))

    def on_file_select(self, _e=None):
        sel = self.files_tv.selection()
        if not sel or not sel[0].lower().endswith(".c"):
            return
        path = Path(sel[0])
        if self.script and self.script.path == path:
            return
        self.open_script(path)

    def open_script(self, path, then=None):
        def done(script):
            self.show_script(script)
            if then:
                then(script)
            elif script.funcs:
                first = "func_0" if "func_0" in script.funcs else script.order[0].name
                roots = [f for f in script.order if not f.callers]
                self.set_root(script, roots[0].name if roots else first)
        if path in self.ws.scripts:
            done(self.ws.scripts[path])
        else:
            self.run_bg(lambda: self.ws.load(path), done, tr("Analyzing {name}...", name=path.name))

    def show_script(self, script):
        self.script = script
        if self.files_tv.exists(str(script.path)):
            self.files_tv.selection_set(str(script.path))
            self.files_tv.see(str(script.path))
        nfun = len(script.funcs)
        nroots = sum(1 for f in script.funcs.values() if not f.callers)
        self.funcs_title.config(text=tr("Functions of {name}  ({n}, {roots} roots)", name=script.name, n=nfun, roots=nroots))
        self.fill_func_list()
        self.raw.configure(state="normal")
        self.raw.delete("1.0", "end")
        self.raw.insert("1.0", script.text)
        self.raw.configure(state="disabled")
        self._raw_done.clear()
        self.notes_panel.load_script(script)
        self.mark_noted_raw()
        self.schedule_raw_hl()
        self.status(tr("{name}: {n} functions, {nat} distinct natives", name=script.name, n=nfun,
                       nat=len(script.native_users)) + (f", script 0x{script.hash}" if script.hash else ""))

    # ------------------------------------------------------------------ function list
    def schedule_search(self):
        if self._search_job:
            self.after_cancel(self._search_job)
        self._search_job = self.after(250, self.fill_func_list)

    def fill_func_list(self):
        self._search_job = None
        tv = self.func_tv
        tv.delete(*tv.get_children())
        s = self.script
        if not s:
            return
        q = self.search_var.get().strip().lower()
        scope = self.scope.current()   # 0 name, 1 native, 2 body text, 3 roots
        funcs = s.order
        if scope == 3:
            funcs = [f for f in funcs if not f.callers]
        if q:
            if scope == 1:
                funcs = [f for f in funcs if any(k == "nat" and q in n.lower() for (k, n) in f.items)]
            elif scope == 2:
                funcs = [f for f in funcs if q in s.body(f).lower()]
            else:
                funcs = [f for f in funcs if q in f.name.lower() or q in f.sig.lower()]
        col, rev = self._sort
        keyf = {
            "#0": lambda f: f.start, "ret": lambda f: f.ret, "args": lambda f: int(f.nargs) if f.nargs.isdigit() else 0,
            "instr": lambda f: f.instr, "callers": lambda f: len(f.callers),
            "calls": lambda f: len(f.items),
        }[col]
        funcs = sorted(funcs, key=keyf, reverse=rev)
        root_name = self.root_ref[1] if self.root_ref and self.root_ref[0] is s else None
        noted = self.notes.noted_funcs(s) if self.notes else set()
        for f in funcs:
            tv.insert("", "end", iid=f.name, text=f.name + ("  📝" if f.name in noted else ""),
                      values=(f.ret, f.nargs, f.instr, len(f.callers), len(f.items)),
                      tags=("root",) if f.name == root_name else ())
        if root_name and tv.exists(root_name):
            tv.selection_set(root_name)
            tv.see(root_name)

    def sort_func_list(self, col):
        c, rev = self._sort
        self._sort = (col, (not rev) if c == col else col != "#0" and col != "ret")
        self.fill_func_list()

    def on_func_select(self, _e=None):
        sel = self.func_tv.selection()
        if not sel or not self.script:
            return
        if self.root_ref and self.root_ref[0] is self.script and self.root_ref[1] == sel[0]:
            return
        self.set_root(self.script, sel[0])

    # ------------------------------------------------------------------ navigation
    def set_root(self, script, name, push=True):
        if name not in script.funcs:
            self.status(tr("{func} does not exist in {name}", func=name, name=script.name))
            return
        if script is not self.script:
            self.show_script(script)
        self.root_ref = (script, name)
        if push:
            self.history = self.history[:self.hpos + 1]
            if not self.history or self.history[-1] != (script.path, name):
                self.history.append((script.path, name))
            self.hpos = len(self.history) - 1
        old = [i for i in self.func_tv.tag_has("root")]
        for i in old:
            self.func_tv.item(i, tags=())
        if self.func_tv.exists(name):
            self.func_tv.item(name, tags=("root",))
            self.func_tv.selection_set(name)
            self.func_tv.see(name)
        self.rebuild_tree()
        self.mark_raw(script.funcs[name])
        path = " › ".join(n for _, n in self.history[max(0, self.hpos - 5):self.hpos + 1])
        self.crumb.config(text=f"{script.name} :: {path}")

    def go_back(self):
        if self.hpos > 0:
            self.hpos -= 1
            self._go_hist()

    def go_fwd(self):
        if self.hpos < len(self.history) - 1:
            self.hpos += 1
            self._go_hist()

    def _go_hist(self):
        path, name = self.history[self.hpos]
        if path in self.ws.scripts:
            self.set_root(self.ws.scripts[path], name, push=False)
        else:
            self.open_script(path, then=lambda s: self.set_root(s, name, push=False))

    def do_goto(self):
        q = self.goto_var.get().strip()
        if not q or not self.script:
            return
        m = re.fullmatch(r"(Module_[0-9A-Fa-f]+)::(func_\d+)", q)
        if m:
            self.goto_external(m.group(1), m.group(2))
            return
        if q.isdigit():
            q = f"func_{q}"
        if q in self.script.funcs:
            self.nb.select(0)
            self.set_root(self.script, q)
            return
        # not a function: search it as a native / text
        self.scope.current(1 if "::" in q or q.isupper() else 2)
        self.search_var.set(q)
        self.fill_func_list()
        self.status(tr("'{q}' is not a function: filtering the list", q=q))

    def goto_external(self, mod, fn):
        p = self.ws.module_path(mod)
        if not p:
            self.status(tr("There is no .c for {mod} in the folder", mod=mod))
            return
        self.open_script(p, then=lambda s: self.set_root(s, fn))

    # ------------------------------------------------------------------ tree
    def rebuild_tree(self):
        self.tree.delete(*self.tree.get_children())
        self.nodes.clear()
        if not self.root_ref:
            return
        script, name = self.root_ref
        f = script.funcs[name]
        iid = self.tree.insert("", "end", text=f"{name}", open=True, tags=("root",),
                               values=(tr("root"), self._firma(f), "", f.instr, f.start + 1))
        self.nodes[iid] = Node("func", script, name, (), None, None)
        self.populate(iid)
        self.tree.selection_set(iid)
        self.tree.focus(iid)

    @staticmethod
    def _firma(f):
        return f"{f.ret} ({f.params})" if f.ret else f.sig

    def _has_children(self, script, f):
        if self.mode.get() == "callers":
            return bool(f.callers)
        for (k, _n) in f.items:
            if k in ("fn", "ref") or (k == "nat" and self.show_nat.get()) or (k in ("ext", "virt") and self.show_ext.get()):
                return True
        return False

    def _add_func(self, parent, script, name, anc, count, hl=None, kind="fn", parent_ref=None):
        f = script.funcs.get(name)
        cyc = (script.path, name) in anc
        tipo = tr("↻ recursive") if cyc else (tr("callback (&)") if kind == "ref" else tr("function"))
        label = ("↻ " if cyc else "") + (f"&{name}" if kind == "ref" else name)
        if f is None:
            iid = self.tree.insert(parent, "end", text=label, values=(tr("not found"), "", count, "", ""),
                                   tags=("missing",))
            self.nodes[iid] = Node("ext", script, name, anc, parent_ref, hl)
            return iid
        iid = self.tree.insert(parent, "end", text=label,
                               values=(tipo, self._firma(f), count, f.instr, f.start + 1),
                               tags=("cycle" if cyc else ("ref" if kind == "ref" else "func"),))
        self.nodes[iid] = Node("func", script, name, anc, parent_ref, hl)
        if not cyc and self._has_children(script, f):
            ph = self.tree.insert(iid, "end", text="…")
            self.nodes[ph] = Node("ph", None, None, None, None, None)
        return iid

    def populate(self, iid):
        n = self.nodes[iid]
        script, f = n.script, n.script.funcs[n.name]
        anc = n.anc + ((script.path, n.name),)
        me = (script, n.name)
        if self.mode.get() == "callers":
            for caller, cnt in sorted(f.callers.items(), key=lambda kv: script.funcs[kv[0]].start):
                self._add_func(iid, script, caller, anc, cnt, hl=n.name, parent_ref=me)
            return
        nat = self.native_db()
        for (kind, name), cnt in f.items.items():
            if kind in ("fn", "ref"):
                self._add_func(iid, script, name, anc, cnt, hl=None, kind=kind, parent_ref=me)
            elif kind == "nat" and self.show_nat.get():
                info = nat.get(name) if nat else None
                firma = ""
                if info:
                    ps = ", ".join(f"{p.get('type', '')} {p.get('name', '')}" for p in info.get("params", []))
                    firma = f"{info.get('return_type', '')} ({ps})"
                c = self.tree.insert(iid, "end", text=name, values=("native", firma, cnt, "", ""), tags=("nat",))
                self.nodes[c] = Node("nat", script, name, anc, me, name)
            elif kind == "virt" and self.show_ext.get():
                c = self.tree.insert(iid, "end", text=name, tags=("cycle",),
                                     values=(tr("virtual"), tr("method of a type (not resolvable)"), cnt, "", ""))
                self.nodes[c] = Node("virt", script, name, anc, me, name)
            elif kind == "ext" and self.show_ext.get():
                mod, fn = name.split("::")
                p = self.ws.module_path(mod)
                c = self.tree.insert(iid, "end", text=name,
                                     values=(tr("other module") + ("" if p else " " + tr("(no .c)")), "", cnt, "", ""),
                                     tags=("ext",))
                self.nodes[c] = Node("ext", script, name, anc, me, name)
                if p:
                    ph = self.tree.insert(c, "end", text="…")
                    self.nodes[ph] = Node("ph", None, None, None, None, None)

    def resolve_ext(self, iid):
        """Turns a Module_X::func_N node into a function node of the other script (if its .c exists)."""
        n = self.nodes[iid]
        if n.kind != "ext" or "::" not in n.name:
            return n
        mod, fn = n.name.split("::")
        p = self.ws.module_path(mod)
        if not p:
            return n
        self.config(cursor="watch")
        self.status(tr("Loading {name}...", name=p.name))
        self.update_idletasks()
        try:
            other = self.ws.load(p)
        finally:
            self.config(cursor="")
        if fn not in other.funcs:
            return n
        f = other.funcs[fn]
        new = Node("func", other, fn, n.anc, n.parent, None)
        self.nodes[iid] = new
        self.tree.item(iid, text=f"{other.name} › {fn}",
                       values=(tr("other module"), self._firma(f), self.tree.set(iid, "veces"), f.instr, f.start + 1))
        self.status(f"{n.name} → {other.name}")
        return new

    def on_tree_open(self, _e=None):
        iid = self.tree.focus()
        self._expand(iid)

    def _expand(self, iid):
        kids = self.tree.get_children(iid)
        if len(kids) == 1 and self.nodes.get(kids[0], Node("", 0, 0, 0, 0, 0)).kind == "ph":
            self.tree.delete(kids[0])
            self.nodes.pop(kids[0], None)
            n = self.nodes.get(iid)
            if n and n.kind == "ext":
                n = self.resolve_ext(iid)
            if n and n.kind == "func":
                self.populate(iid)

    def expand_levels(self, depth, budget=4000):
        count = 0

        def rec(iid, d):
            nonlocal count
            if d == 0 or count > budget:
                return
            self._expand(iid)
            self.tree.item(iid, open=True)
            for c in self.tree.get_children(iid):
                count += 1
                if self.tree.get_children(c):
                    rec(c, d - 1)
        for r in self.tree.get_children(""):
            rec(r, depth)
        if count > budget:
            self.status(tr("Expansion stopped at {n} nodes", n=budget))

    def collapse_all(self):
        def rec(iid):
            for c in self.tree.get_children(iid):
                self.tree.item(c, open=False)
                rec(c)
        for r in self.tree.get_children(""):
            rec(r)

    def on_tree_select(self, _e=None):
        sel = self.tree.selection()
        if not sel:
            return
        n = self.nodes.get(sel[0])
        if not n or n.kind == "ph":
            return
        if n.kind == "ext":
            n = self.resolve_ext(sel[0])
        self.show_node(n)

    def on_tree_dive(self, _e=None):
        sel = self.tree.selection()
        if not sel:
            return "break"
        n = self.nodes.get(sel[0])
        if n and n.kind == "ext":
            n = self.resolve_ext(sel[0])
        if n and n.kind == "func":
            self.set_root(n.script, n.name)
        elif n and n.kind == "nat" and "::_0x" not in n.name:
            self.open_native_web("normal", n.name)
        return "break"

    # ------------------------------------------------------------------ detail sub-panel
    def native_db(self):
        return self.ws.natives if self.ws else None

    def show_node(self, n):
        if n.kind == "func":
            f = n.script.funcs[n.name]
            self.show_func_info(n.script, f)
            self.show_code(n.script, f, n.hl)
            self.notes_panel.set_target(n.script, "funcs", n.name)
            if n.script is self.script:
                self.mark_raw(f, scroll=True)
        elif n.kind == "nat":
            self.show_native_info(n.script, n.name)
            if n.parent:
                ps, pn = n.parent
                self.show_code(ps, ps.funcs[pn], n.name)
        elif n.kind == "virt":
            self.info_begin(n.name)
            typ, vf = n.name.split("::")
            self.info.insert("end", "\n" + tr("Virtual call: method {vf} of the virtual table of {typ}. "
                                               "The real target depends on the object at run time, so it "
                                               "cannot be resolved to a specific func_N.", vf=vf, typ=typ) + "\n", "bullet")
            self.info_end()
            if n.parent:
                ps, pn = n.parent
                self.show_code(ps, ps.funcs[pn], n.name)
        elif n.kind == "ext":
            self.info_begin(n.name)
            mod = n.name.split("::")[0]
            self.info.insert("end", "\n" + tr("Function of another module (script 0x{h}).", h=mod.split('_')[1]) + "\n", "bullet")
            self.info.insert("end", tr("Its .c was not found in the folder. Add that module's decompiled "
                                       "script to be able to explore it.") + "\n", ("bullet", "dim"))
            self.info_end()
            if n.parent:
                ps, pn = n.parent
                self.show_code(ps, ps.funcs[pn], n.name)

    def info_begin(self, title):
        t = self.info
        t.configure(state="normal")
        for tg in t.tag_names():
            if tg.startswith("lk"):
                t.tag_delete(tg)
        t.delete("1.0", "end")
        t.insert("end", title + "\n", "h")
        self.info_title.config(text=tr("What it does — {name}", name=title))

    def info_end(self):
        self.info.configure(state="disabled")
        self.info.yview_moveto(0)

    def ilink(self, text, cb, style="link"):
        tag = f"lk{self._lk}"
        self._lk += 1
        self.info.insert("end", text, (style, tag))
        self.info.tag_bind(tag, "<Button-1>", lambda e: cb())

    def describe(self, script, f):
        """Heuristic summary of what the function does."""
        out = []
        body = script.lines[f.start + 2:f.end]
        stmts = [l.strip() for l in body if l.strip() not in ("", "{", "}") and not l.strip().startswith("//")]
        calls = f.calls()
        nats = [(n, c) for (k, n), c in f.items.items() if k == "nat"]
        exts = [(n, c) for (k, n), c in f.items.items() if k == "ext"]
        if not stmts:
            out.append(tr("Empty function: does nothing."))
        elif len(stmts) == 1:
            s = stmts[0]
            if len(f.items) == 1:
                (k, n), = f.items.keys()
                out.append(tr("Wrapper: only calls {name}.", name=n))
            elif not f.items and s.startswith("return"):
                out.append(tr("Only returns a value:  {code}", code=s))
            else:
                out.append(tr("A single statement:  {code}", code=s))
        size = tr("Small function") if f.instr < 40 else tr("Medium function") if f.instr < 300 else tr("Large function")
        out.append(size + ": " + tr("{i} instructions, {s} statements, {a} argument(s), returns {r}.",
                                    i=f.instr, s=len(stmts), a=f.nargs, r=f.ret or '?'))
        if nats:
            ns = Counter()
            for n, c in nats:
                ns[n.split("::")[0]] += c
            areas = ", ".join(f"{k} ×{v}" for k, v in ns.most_common(6))
            out.append(tr("Makes {c} calls to {n} distinct natives. Areas: {areas}.", c=sum(c for _, c in nats), n=len(nats), areas=areas))
        if calls or exts:
            out.append(tr("Calls {n} function(s) of this script and {e} of other modules.", n=len(calls), e=len(exts))
                       if exts else tr("Calls {n} function(s) of this script.", n=len(calls)))
        else:
            out.append(tr("It is a leaf: it does not call other functions of the script."))
        virts = [n for (k, n) in f.items if k == "virt"]
        if virts:
            out.append(tr("Makes {n} virtual call(s) to type methods (target resolved at run time).", n=len(virts)))
        refs = [n for (k, n) in f.items if k == "ref"]
        if refs:
            out.append(tr("Registers {n} callback(s)/delegate(s): {names}", n=len(refs), names=', '.join(refs[:6]))
                       + ("…" if len(refs) > 6 else ""))
        if f.callers:
            out.append(tr("Called by {n} function(s) from {s} site(s).", n=len(f.callers), s=sum(f.callers.values())))
        else:
            out.append(tr("Nobody calls it directly in this script: entry point, virtual method "
                          "(vfunc of some Type_) or called from another script."))
        if ("fn", f.name) in f.items:
            out.append(tr("It is recursive (calls itself)."))
        txt = "\n".join(body)
        if "switch" in txt:
            out.append(tr("Contains {n} switch (possible state machine).", n=txt.count('switch (')))
        loops = len(re.findall(r"\b(while|for)\s*\(", txt))
        if loops:
            out.append(tr("Contains {n} loop(s).", n=loops))
        if f.gwrite:
            out.append(tr("Writes {n} global variable(s) of other modules.", n=len(f.gwrite)))
        return out

    def show_func_info(self, script, f):
        t = self.info
        self.info_begin(f.name)
        t.insert("end", f.sig + "\n", "mono")
        t.insert("end", f"{script.name}  ·  {tr('line')} {f.start + 1}  ·  pc {f.info.get('pc', '?')}  ·  "
                        f"locals {f.info.get('locals', '?')}\n", "dim")
        note = self.notes.get(script, "funcs", f.name) if self.notes else ""
        if note:
            t.insert("end", "\n" + tr("📝 Your note") + "\n", "sub")
            t.insert("end", note + "\n", "note")
        t.insert("end", "\n" + tr("Summary") + "\n", "sub")
        for p in self.describe(script, f):
            t.insert("end", "• " + p + "\n", "bullet")

        nats = [(n, c) for (k, n), c in f.items.items() if k == "nat"]
        if nats:
            t.insert("end", "\n" + tr("Natives (in order of appearance)") + "\n", "sub")
            for n, c in nats:
                t.insert("end", "  ")
                self.ilink(n, lambda n=n: self.show_native_info(script, n), "nlink")
                t.insert("end", f"  ×{c}\n" if c > 1 else "\n", "dim")
        calls = f.calls()
        if calls:
            t.insert("end", "\n" + tr("Calls") + "\n", "sub")
            for n, c in calls:
                t.insert("end", "  ")
                self.ilink(n, lambda n=n: self.set_root(script, n))
                g = script.funcs.get(n)
                t.insert("end", (f"  ×{c}" if c > 1 else "") + (f"   {g.ret} ({g.params})" if g else "") + "\n", "dim")
        exts = [(n, c) for (k, n), c in f.items.items() if k == "ext"]
        if exts:
            t.insert("end", "\n" + tr("Other modules") + "\n", "sub")
            for n, c in exts:
                t.insert("end", "  ")
                mod, fn = n.split("::")
                if self.ws.module_path(mod):
                    self.ilink(n, lambda m=mod, fn=fn: self.goto_external(m, fn))
                else:
                    t.insert("end", n, "mono")
                t.insert("end", f"  ×{c}\n" if c > 1 else "\n", "dim")
        t.insert("end", "\n" + tr("Called from ({n})", n=len(f.callers)) + "\n", "sub")
        if not f.callers:
            t.insert("end", "  " + tr("(nobody in this script)") + "\n", "dim")
        for n, c in sorted(f.callers.items(), key=lambda kv: script.funcs[kv[0]].start)[:300]:
            t.insert("end", "  ")
            self.ilink(n, lambda n=n: self.set_root(script, n))
            t.insert("end", f"  ×{c}\n" if c > 1 else "\n", "dim")
        if f.strings:
            t.insert("end", "\n" + tr("Strings") + "\n", "sub")
            for s in list(dict.fromkeys(f.strings))[:40]:
                t.insert("end", f'  "{s}"\n', "mono")
        if f.vars:
            t.insert("end", "\n" + tr("Static / global variables") + "\n", "sub")
            for v, c in list(f.vars.items())[:60]:
                rw = (tr("R") if v in f.gread else "") + (tr("W") if v in f.gwrite else "")
                t.insert("end", f"  {v}", "mono")
                t.insert("end", f"  ×{c}" + (f"  [{rw}]" if rw else "") + "\n", "dim")
        self.info_end()

    def show_native_info(self, script, name):
        t = self.info
        self.info_begin(name)
        db = self.native_db()
        info = db.get(name) if db else None
        if info:
            ps = ", ".join(f"{p.get('type', '')} {p.get('name', '')}" for p in info.get("params", []))
            t.insert("end", f"{info.get('return_type', '')} {info.get('name', '')}({ps})\n", "mono")
            t.insert("end", f"Namespace {info['ns']}  ·  hash {info['hash']}  ·  build {info.get('build', '?')}\n", "dim")
            key = f"{info['ns']}::{info.get('name', '')}"
            t.insert("end", tr("View in:") + "  ", "dim")
            self.ilink("Natives ↗", lambda: self.open_native_web("normal", key))
            t.insert("end", "   ")
            self.ilink("Natives V2 ↗", lambda: self.open_native_web("v2", key))
            t.insert("end", "\n")
            if info.get("comment"):
                t.insert("end", "\n" + tr("Comment") + "\n", "sub")
                t.insert("end", info["comment"] + "\n")
            vi = info.get("vi") or {}
            if vi.get("call_sites") is not None:
                t.insert("end", "\n" + tr("Used at {n} sites in {p} game scripts.", n=vi.get('call_sites'), p=vi.get('programs', '?')) + "\n", "dim")
        elif db is None or not db.by_name:
            t.insert("end", tr("(the natives database is still loading or was not found)") + "\n", "dim")
        else:
            t.insert("end", tr("(native without information in the JSON)") + "\n", "dim")
        users = script.native_users.get(name, {})
        t.insert("end", "\n" + tr("Used in this script by ({n})", n=len(users)) + "\n", "sub")
        for n, c in sorted(users.items(), key=lambda kv: script.funcs[kv[0]].start):
            t.insert("end", "  ")
            self.ilink(n, lambda n=n: self.set_root(script, n))
            t.insert("end", f"  ×{c}\n" if c > 1 else "\n", "dim")
        self.info_end()

    def show_code(self, script, f, hl=None):
        t = self.code
        self.code_script = script
        lines = script.lines[f.start:f.end]
        w = len(str(f.end)) + 2
        t.configure(state="normal")
        t.delete("1.0", "end")
        t.insert("1.0", "\n".join(f"{f.start + 1 + i:>{w - 2}}  {ln}" for i, ln in enumerate(lines)))
        for i in range(len(lines)):
            t.tag_add("lineno", f"{i + 1}.0", f"{i + 1}.{w}")
        highlight(t, 1, lines, offset=w)
        if self.notes:
            for ln in self.notes.noted_lines(script):
                if f.start < ln <= f.end:
                    t.tag_add("noted", f"{ln - f.start}.0", f"{ln - f.start}.end+1c")
        first = None
        if hl:
            idx = "1.0"
            while True:
                idx = t.search(hl, idx, stopindex="end")
                if not idx:
                    break
                end = f"{idx}+{len(hl)}c"
                after = t.get(end)
                if not (after.isalnum() or after == "_"):
                    t.tag_add("hl", f"{idx} linestart", f"{idx} lineend")
                    first = first or idx
                idx = end
        t.configure(state="disabled")
        self.code_title.config(text=tr("Code — {func}  ({name}, lines {a}-{b})", func=f.name, name=script.name,
                                       a=f.start + 1, b=f.end)
                               + ("  ·  " + tr("highlighted: {tok}", tok=hl) if hl else ""))
        if first:
            t.see(first)
            t.yview_scroll(-3, "units")
        else:
            t.yview_moveto(0)

    def on_code_click(self, e):
        kind, tok = token_at(self.code, f"@{e.x},{e.y}")
        s = self.code_script
        if not kind or not s:
            return
        if kind == "func" and tok in s.funcs:
            self.set_root(s, tok)
        elif kind == "mod":
            mod, fn = tok.split("::")
            self.goto_external(mod, fn)
        elif kind == "nat":
            self.show_native_info(s, tok)

    # ------------------------------------------------------------------ raw text
    def schedule_raw_hl(self):
        if not self._raw_hl_pending:
            self._raw_hl_pending = True
            self.after_idle(self.raw_hl)

    def raw_hl(self):
        self._raw_hl_pending = False
        if not self.script:
            return
        t = self.raw
        first = int(t.index("@0,0").split(".")[0])
        last = int(t.index(f"@0,{t.winfo_height()}").split(".")[0])
        CH = 200
        for c in range((first - 1) // CH, (last - 1) // CH + 1):
            if c in self._raw_done:
                continue
            self._raw_done.add(c)
            a = c * CH
            highlight(t, a + 1, self.script.lines[a:a + CH])

    def mark_raw(self, f, scroll=True):
        t = self.raw
        t.tag_remove("curfunc", "1.0", "end")
        t.tag_add("curfunc", f"{f.start + 1}.0", f"{f.end}.end")
        if scroll:
            t.yview(f"{f.start + 1}.0")
            self.schedule_raw_hl()

    def on_raw_click(self, _e=None):
        if not self.script:
            return
        line = int(self.raw.index("insert").split(".")[0])
        f = self.script.func_at(line - 1)
        self.raw_pos.config(text=tr("Line {n}", n=line) + ("  ·  " + tr("inside {func}", func=f.name) if f else ""))
        if line in self.notes.noted_lines(self.script):
            self.notes_panel.set_target(self.script, "lines", line)
        elif f:
            self.notes_panel.set_target(self.script, "funcs", f.name)

    def on_raw_ctrl_click(self, e):
        kind, tok = token_at(self.raw, f"@{e.x},{e.y}")
        if kind == "func" and tok in self.script.funcs:
            self.nb.select(0)
            self.set_root(self.script, tok)
        elif kind == "mod":
            mod, fn = tok.split("::")
            self.nb.select(0)
            self.goto_external(mod, fn)
        elif kind == "nat":
            self.nb.select(0)
            self.show_native_info(self.script, tok)
        return "break"

    def explore_raw_cursor(self):
        if not self.script:
            return
        line = int(self.raw.index("insert").split(".")[0])
        f = self.script.func_at(line - 1)
        if f:
            self.nb.select(0)
            self.set_root(self.script, f.name)

    def on_raw_menu(self, e):
        if not self.script:
            return
        idx = self.raw.index(f"@{e.x},{e.y}")
        self.raw.mark_set("insert", idx)
        kind, tok = token_at(self.raw, idx)
        f = self.script.func_at(int(idx.split(".")[0]) - 1)
        m = self.raw_menu
        m.delete(0, "end")
        if kind == "func" and tok in self.script.funcs:
            m.add_command(label=tr("Explore {func}", func=tok), command=lambda: (self.nb.select(0), self.set_root(self.script, tok)))
            m.add_command(label=tr("Go to the definition of {func}", func=tok),
                          command=lambda: self.mark_raw(self.script.funcs[tok]))
        if f:
            m.add_command(label=tr("Explore the current function ({func})", func=f.name),
                          command=lambda: (self.nb.select(0), self.set_root(self.script, f.name)))
        ln = int(idx.split(".")[0])
        m.add_command(label=tr("📝 Note on line {n}  (F2)", n=ln),
                      command=lambda: (self.notes_visible or self.toggle_notes(),
                                       self.notes_panel.set_target(self.script, "lines", ln),
                                       self.notes_panel.ctx.focus_set()))
        m.add_command(label=tr("Copy"), command=lambda: self.raw.event_generate("<<Copy>>"))
        m.tk_popup(e.x_root, e.y_root)

    def find_next(self, back=False):
        pat = self.find_var.get()
        if not pat:
            return
        t = self.raw
        start = t.index("insert") if back else t.index("insert+1c")
        idx = t.search(pat, start, backwards=back, nocase=True)
        if not idx:
            self.status(tr("'{q}' not found", q=pat))
            return
        end = f"{idx}+{len(pat)}c"
        t.tag_remove("found", "1.0", "end")
        t.tag_add("found", idx, end)
        t.mark_set("insert", idx)
        t.see(idx)
        self.schedule_raw_hl()
        self.on_raw_click()


def main():
    i18n.init_from_env()
    args, skip = [], False
    for a in sys.argv[1:]:
        if skip:
            skip = False
        elif a == "--lang":
            skip = True
        elif not a.startswith("--lang="):
            args.append(a)
    root = Path(args[0]) if args else paths.SCRIPTS
    if not args:
        root.mkdir(parents=True, exist_ok=True)
    if not root.is_dir():
        sys.exit(tr("Not a folder: {path}", path=root))
    App(root).mainloop()


if __name__ == "__main__":
    main()

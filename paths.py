"""
Standard project layout for The6ScriptHelper.

    <project>/
        natives.json            the only natives database (GUI, replace_natives.py, NATIVES-HTML pages)
        data/*.json             name databases used by replace_hashes.py (custom_*.json = your own imports)
        notes/                  per-script notes
        NATIVES-HTML/           natives documentation pages (served from the project root)
        scripts/                your decompiled .c scripts (+ OpenVI-CE globals.json / index.json)
        scripts/bak/            backups: <script>.c.bak (before natives) and <script>.c.hashbak (before hashes)
"""
import shutil
from pathlib import Path

PROJECT = Path(__file__).resolve().parent
SCRIPTS = PROJECT / "scripts"
DATA = PROJECT / "data"
NOTES = PROJECT / "notes"
NATIVES_HTML = PROJECT / "NATIVES-HTML"
NATIVES_JSON = PROJECT / "natives.json"
BAK_NAME = "bak"
NATIVES_BAK = ".bak"        # copy taken before replace_natives.py touches a script
HASHES_BAK = ".hashbak"     # copy taken before replace_hashes.py touches a script


def bak_dir(root) -> Path:
    return Path(root) / BAK_NAME


def iter_scripts(root):
    """Every .c under root, skipping the backup folder."""
    root = Path(root)
    out = []
    for p in root.rglob("*.c"):
        if not p.is_file():
            continue
        rel = p.relative_to(root).parts
        if len(rel) > 1 and rel[0] == BAK_NAME:
            continue
        out.append(p)
    return sorted(out)


def _rel(script, root):
    try:
        return Path(script).resolve().relative_to(Path(root).resolve())
    except ValueError:
        return Path(Path(script).name)


def backup_path(script, root, suffix) -> Path:
    return bak_dir(root) / (str(_rel(script, root)) + suffix)


def make_backup(script, root, suffix):
    """Copies the script to scripts/bak/ once (the first backup is the one that matters)."""
    b = backup_path(script, root, suffix)
    if not b.exists():
        b.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(script, b)
    return b


def list_backups(root, suffix):
    d = bak_dir(root)
    return sorted(d.rglob("*" + suffix)) if d.is_dir() else []


def restore(root, suffix, log=print):
    """Copies every scripts/bak/**/<x>.c<suffix> back over scripts/**/<x>.c. Returns the count."""
    root, d, n = Path(root), bak_dir(root), 0
    for b in list_backups(root, suffix):
        target = root / str(b.relative_to(d))[: -len(suffix)]
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(b, target)
        log(f"  {target.name}")
        n += 1
    return n


def data_dir(root=None) -> Path:
    """data/ next to the scripts folder if there is one there, else the project's data/."""
    if root is not None:
        for c in (Path(root) / "data", Path(root).parent / "data"):
            if c.is_dir():
                return c
    return DATA


def is_natives_db(path) -> bool:
    """True for a natives database: {"NAMESPACE": {"0xHASH": {"name": ...}, ...}, ...}.
    (OpenVI-CE also writes a scripts/natives.json with per-script usage: {"_0xHASH": {"argc": ..}} - not a DB.)"""
    import json
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    if not isinstance(data, dict):
        return False
    for ns, entries in list(data.items())[:20]:
        if isinstance(entries, dict):
            for info in list(entries.values())[:20]:
                if isinstance(info, dict) and "name" in info:
                    return True
    return False


def natives_json(root=None) -> Path:
    """The project's natives.json; another natives.json is only used if it really is a natives database."""
    if NATIVES_JSON.is_file():
        return NATIVES_JSON
    if root is not None:
        for c in (Path(root) / "natives.json", Path(root).parent / "natives.json"):
            if c.is_file() and is_natives_db(c):
                return c
    return NATIVES_JSON

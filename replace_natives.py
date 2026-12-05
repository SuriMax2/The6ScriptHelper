#!/usr/bin/env python3
"""
Replaces native calls by hash in the decompiled .c scripts with their names.

    NATIVE::_0x5192505EB68D5FDD(...)  ->  AICOVERPOINT::TASK_ENTER_COVER(...)

Usage:
    python replace_natives.py                       # every .c in scripts/ (recursive)
    python replace_natives.py folder_or_file.c      # specific paths
Options:
    --json PATH      natives database (default: natives.json of the project)
    --no-namespace   use only the name (TASK_ENTER_COVER) instead of NAMESPACE::NAME
    --no-backup      do not copy the script to scripts/bak/<name>.c.bak before modifying it
    --lang CODE      message language (en, es, ...)
"""
import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

import paths

try:
    import i18n
    from i18n import tr
except ImportError:  # standalone use without i18n.py
    i18n = None

    def tr(text, **kw):
        return text.format(**kw) if kw else text

BACKUP_SUFFIX = paths.NATIVES_BAK
MISSING_FILE = "natives_missing.txt"

# NATIVE::_0xHASH  or a bare _0xHASH
NATIVE_RE = re.compile(r"(NATIVE::)?(?<![\w])_0x([0-9A-Fa-f]{16})\b")


def load_natives(path: Path, with_ns: bool) -> dict:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    table = {}
    if not isinstance(data, dict):
        raise ValueError(tr("{path} is not a natives database", path=path))
    for ns, entries in data.items():
        if not isinstance(entries, dict):
            continue
        for h, info in entries.items():
            name = info.get("name") if isinstance(info, dict) else None
            if not name:
                continue
            key = h.upper().removeprefix("0X").removeprefix("_0X")
            table[key] = f"{ns}::{name}" if with_ns else name
    return table


def process_file(path: Path, table: dict, backup: bool, missing: Counter, root=None) -> int:
    text = path.read_text(encoding="utf-8", errors="surrogateescape")
    count = 0

    def repl(m):
        nonlocal count
        h = m.group(2).upper()
        name = table.get(h)
        if name is None:
            missing[h] += 1
            return m.group(0)
        count += 1
        return name

    new_text = NATIVE_RE.sub(repl, text)
    if count:
        if backup:
            paths.make_backup(path, root or path.parent, BACKUP_SUFFIX)
        path.write_text(new_text, encoding="utf-8", errors="surrogateescape", newline="")
    return count


def run(root=None, json_path=None, with_ns=True, backup=True, files=None, log=print, progress=None):
    """Replaces native hashes in every script under root (scripts/). Returns the summary text."""
    root = Path(root or paths.SCRIPTS)
    json_path = Path(json_path) if json_path else paths.natives_json(root)
    if not json_path.is_file():
        raise FileNotFoundError(tr("No natives JSON found; pass --json PATH"))
    table = load_natives(json_path, with_ns)
    if not table:
        raise ValueError(tr("{path} is not a natives database", path=json_path))
    log(tr("Natives loaded: {n}", n=len(table)) + f"  ({json_path.name})")
    files = files or paths.iter_scripts(root)
    if not files:
        raise FileNotFoundError(tr("No .c files were found"))
    missing, total = Counter(), 0
    for i, f in enumerate(files):
        if progress:
            progress(i, len(files), f.name)
        n = process_file(f, table, backup, missing, root)
        total += n
        log("  " + tr("{file}: {n} replacements", file=f.name, n=n))
    if progress:
        progress(len(files), len(files), "")
    out = ["", tr("Total replaced: {n}", n=total)]
    if missing:
        out.append(tr("Hashes without a name in the JSON: {n} distinct, {u} uses",
                      n=len(missing), u=sum(missing.values())))
        mf = root / MISSING_FILE
        mf.write_text("\n".join(f"_0x{h}\t{c}" for h, c in missing.most_common()), encoding="utf-8")
        out.append(tr("List saved to {path}", path=mf))
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="*", default=[str(paths.SCRIPTS)])
    ap.add_argument("--json", default=None)
    ap.add_argument("--no-namespace", action="store_true")
    ap.add_argument("--no-backup", action="store_true")
    ap.add_argument("--lang", default=None)
    args = ap.parse_args()
    if i18n:
        i18n.init_from_env()
    files, root = [], None
    for p in map(Path, args.paths):
        if p.is_dir():
            root = root or p
            files += paths.iter_scripts(p)
        else:
            files.append(p)
    try:
        print(run(root or paths.SCRIPTS, args.json, not args.no_namespace, not args.no_backup, files))
    except FileNotFoundError as e:
        sys.exit(str(e))


if __name__ == "__main__":
    main()

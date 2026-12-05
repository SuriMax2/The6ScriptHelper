#!/usr/bin/env python3
"""
Replaces native calls by hash in the decompiled .c scripts with their names.

    NATIVE::_0x5192505EB68D5FDD(...)  ->  AICOVERPOINT::TASK_ENTER_COVER(...)

Usage:
    python replace_natives.py                       # every .c in this folder (recursive)
    python replace_natives.py folder_or_file.c      # specific paths
Options:
    --json PATH      natives JSON (default: natives_1794606036.json, else the newest natives*.json)
    --no-namespace   use only the name (TASK_ENTER_COVER) instead of NAMESPACE::NAME
    --no-backup      do not create a .c.bak copy before modifying
    --lang CODE      message language (en, es, ...)
"""
import argparse
import json
import re
import shutil
import sys
from collections import Counter
from pathlib import Path

try:
    import i18n
    from i18n import tr
except ImportError:  # standalone use without i18n.py
    i18n = None

    def tr(text, **kw):
        return text.format(**kw) if kw else text

HERE = Path(__file__).resolve().parent

# NATIVE::_0xHASH  or a bare _0xHASH
NATIVE_RE = re.compile(r"(NATIVE::)?(?<![\w])_0x([0-9A-Fa-f]{16})\b")


def load_natives(path: Path, with_ns: bool) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    table = {}
    for ns, entries in data.items():
        for h, info in entries.items():
            name = (info or {}).get("name")
            if not name:
                continue
            key = h.upper().removeprefix("0X").removeprefix("_0X")
            table[key] = f"{ns}::{name}" if with_ns else name
    return table


def process_file(path: Path, table: dict, backup: bool, missing: Counter) -> int:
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
            bak = path.with_suffix(path.suffix + ".bak")
            if not bak.exists():
                shutil.copy2(path, bak)
        path.write_text(new_text, encoding="utf-8", errors="surrogateescape", newline="")
    return count


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="*", default=[str(HERE)])
    ap.add_argument("--json", default=None)
    ap.add_argument("--no-namespace", action="store_true")
    ap.add_argument("--no-backup", action="store_true")
    ap.add_argument("--lang", default=None)
    args = ap.parse_args()
    if i18n:
        i18n.init_from_env()
    if not args.json:
        default = HERE / "natives_1794606036.json"
        cands = [default] if default.exists() else sorted(HERE.glob("natives*.json"), key=lambda q: q.stat().st_mtime)
        if not cands:
            sys.exit(tr("No natives JSON found; pass --json PATH"))
        args.json = str(cands[-1])

    table = load_natives(Path(args.json), not args.no_namespace)
    print(tr("Natives loaded: {n}", n=len(table)))

    files = []
    for p in map(Path, args.paths):
        files += sorted(p.rglob("*.c")) if p.is_dir() else [p]
    if not files:
        sys.exit(tr("No .c files were found"))

    missing = Counter()
    total = 0
    for f in files:
        n = process_file(f, table, not args.no_backup, missing)
        total += n
        print("  " + tr("{file}: {n} replacements", file=f.name, n=n))

    print("\n" + tr("Total replaced: {n}", n=total))
    if missing:
        print(tr("Hashes without a name in the JSON: {n} distinct, {u} uses", n=len(missing), u=sum(missing.values())))
        out = HERE / "natives_missing.txt"
        out.write_text("\n".join(f"_0x{h}\t{c}" for h, c in missing.most_common()), encoding="utf-8")
        print(tr("List saved to {path}", path=out))


if __name__ == "__main__":
    main()

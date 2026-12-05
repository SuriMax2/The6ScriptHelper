#!/usr/bin/env python3
"""
Replaces, in the decompiled .c scripts, the hashes that match entries of data/*.json with their names.

    uVar0 == 0x8A81EE87          ->  uVar0 == EXP_TAG_GRENADE /*0x8A81EE87*/
    iVar3 = -1625392402;         ->  iVar3 = brigade /*-1625392402*/

How each JSON entry is identified (any object, at any depth):
  - Name: the first valid field among  name, tag, modelName, gameName, displayName
    (unresolved "hash_XXXXXXXX" values do not count as a name).
  - Own hashes: the fields  hash, hash64, hash32, id, nameHash, joaat, joaat_hex, joaat_signed
    in any format: "0x8A81EE87", "11664936046033864085", -1625392402, 2669574894...
    A field may also be an object such as {"32": "0x..", "64": "0x..", "32_int": .., "64_int": ..}.
  - The two hashes of the (lower-cased) name are computed as well:
      joaat(name)                        32-bit (GTA V / RDR2 style)
      MurmurHash3_x64_128(name)[h1]      64-bit (RAGE 9: vehicle, ped, weapon, object models...)
  - An entry with a hash but no name gets a label  <category>_<HASH>,
    e.g.  animation_0x1234ABCD,  blip_0x57EED1A2.
  - data/custom_<category>.json: your own imports (Tools → Import hashes...); they win over the other JSON files.
  - data/hashes_extra.txt (optional): hand-written pairs, one per line, with top priority:
        0x833F7939ECB6A4E3  rhino  vehicle

Constants are recognised in hex (0x...) and decimal (signed or unsigned).
Hex with more than 8 digits or decimals outside 32 bits are looked up as 64-bit hashes; the rest as 32-bit.
Comments, strings and small values (|v| < 65536) are skipped to avoid false positives.

Usage:
    python replace_hashes.py [scripts_folder]    # every .c in scripts/ (backups go to scripts/bak/)
    python replace_hashes.py --no-comment
    python replace_hashes.py --restore           # put the .c files back as saved in .hashbak
    python replace_hashes.py --lang es           # messages in another language
"""
import argparse
import json
import re
import shutil
import sys
from collections import Counter, defaultdict
from pathlib import Path

import paths

try:
    import i18n
    from i18n import tr
except ImportError:  # standalone use without i18n.py
    i18n = None

    def tr(text, **kw):
        return text.format(**kw) if kw else text

HERE = Path(__file__).resolve().parent
M32, M64 = 0xFFFFFFFF, (1 << 64) - 1
BACKUP_SUFFIX = paths.HASHES_BAK

ID_KEYS = ("hash", "hash64", "hash32", "id", "nameHash", "name_hash", "joaat", "joaat_hex", "joaat_signed")
NAME_KEYS = ("name", "tag", "modelName", "gameName", "displayName")
JOAAT_NAME_KEYS = ("name", "tag", "modelName", "gameName")
# priority order when the same hash appears in several JSON files
PRIORITY = ["vehicles", "peds", "weapons", "objects", "items", "scripts", "explosions", "interiors",
            "locations", "map_regions", "blips", "colors", "crimes", "scenarios", "weather", "timecycles",
            "radio", "scanner", "ptfx", "swatches", "animations", "audio_banks", "unnamed"]
SINGULAR = {"animations": "animation", "audio_banks": "audio_bank", "blips": "blip", "colors": "color",
            "crimes": "crime", "decorators": "decorator", "others": "other", "explosions": "explosion", "interiors": "interior", "items": "item",
            "locations": "location", "map_regions": "map_region", "objects": "object", "peds": "ped",
            "scenarios": "scenario", "scripts": "script", "swatches": "swatch", "timecycles": "timecycle",
            "vehicles": "vehicle", "weapons": "weapon"}

HEX_RE = re.compile(r"-?0x[0-9A-Fa-f]{1,16}")
DEC_RE = re.compile(r"-?\d{1,20}")
UNRESOLVED_RE = re.compile(r"hash_[0-9A-Fa-f]+")
IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
NUM_TOKEN = re.compile(r"(?<![\w.])(0x[0-9A-Fa-f]{1,16}|\d+)(?![\w.])")
PROTECTED = re.compile(r'"(?:[^"\\\n]|\\.)*"|/\*.*?\*/|//.*$')
UNARY_BEFORE = set("(,=<>!&|?:+-*/%^~[{")


def joaat(s: str) -> int:
    h = 0
    for c in s.lower().encode("utf-8"):
        h = (h + c) & M32
        h = (h + (h << 10)) & M32
        h ^= h >> 6
    h = (h + (h << 3)) & M32
    h ^= h >> 11
    return (h + (h << 15)) & M32


def _rotl64(x, r):
    return ((x << r) | (x >> (64 - r))) & M64


def _fmix64(k):
    k ^= k >> 33
    k = (k * 0xFF51AFD7ED558CCD) & M64
    k ^= k >> 33
    k = (k * 0xC4CEB9FE1A85EC53) & M64
    return k ^ (k >> 33)


def murmur3_x64_128(data: bytes, seed=0):
    c1, c2 = 0x87C37B91114253D5, 0x4CF5AD432745937F
    h1 = h2 = seed & M64
    n, nb = len(data), len(data) // 16
    for i in range(nb):
        k1 = int.from_bytes(data[i * 16:i * 16 + 8], "little")
        k2 = int.from_bytes(data[i * 16 + 8:i * 16 + 16], "little")
        h1 ^= (_rotl64((k1 * c1) & M64, 31) * c2) & M64
        h1 = ((_rotl64(h1, 27) + h2) * 5 + 0x52DCE729) & M64
        h2 ^= (_rotl64((k2 * c2) & M64, 33) * c1) & M64
        h2 = ((_rotl64(h2, 31) + h1) * 5 + 0x38495AB5) & M64
    tail = data[nb * 16:]
    if len(tail) > 8:
        h2 ^= (_rotl64((int.from_bytes(tail[8:], "little") * c2) & M64, 33) * c1) & M64
    if tail:
        h1 ^= (_rotl64((int.from_bytes(tail[:8], "little") * c1) & M64, 31) * c2) & M64
    h1 ^= n
    h2 ^= n
    h1 = (h1 + h2) & M64
    h2 = (h2 + h1) & M64
    h1, h2 = _fmix64(h1), _fmix64(h2)
    h1 = (h1 + h2) & M64
    return h1, (h2 + h1) & M64


def hash64(s: str) -> int:
    """GTA VI (RAGE 9) 64-bit name hash: MurmurHash3_x64_128, seed 0, h1, lower-cased UTF-8."""
    return murmur3_x64_128(s.lower().encode("utf-8"))[0]


def parse_num(x):
    """Returns (normalised_value, bits) for a hash written as hex, decimal or number; otherwise None."""
    if isinstance(x, bool) or x is None:
        return None
    if isinstance(x, int):
        v, big = x, x > M32 or x < -0x80000000
    elif isinstance(x, str):
        s = x.strip()
        if HEX_RE.fullmatch(s):
            v = int(s, 16)
            big = len(s.lstrip("-")) - 2 > 8
        elif DEC_RE.fullmatch(s):
            v = int(s)
            big = v > M32 or v < -0x80000000
        else:
            return None
    else:
        return None
    return (v & M64, 64) if big else (v & M32, 32)


def ids_of(x):
    """Hashes of an id field: a number/text, or a dict like {"32": "0x..", "64": "0x..", "32_int": .., "64_int": ..}."""
    if isinstance(x, dict):
        out = []
        for k, v in x.items():
            r = parse_num(v)
            if not r:
                continue
            bits = 64 if str(k).startswith("64") else 32 if str(k).startswith("32") else r[1]
            val = r[0] & (M64 if bits == 64 else M32)
            if (val, bits) not in out:
                out.append((val, bits))
        return out
    r = parse_num(x)
    return [r] if r else []


CUSTOM_PREFIX = "custom_"


def category_of(stem):
    if stem.startswith(CUSTOM_PREFIX):
        stem = stem[len(CUSTOM_PREFIX):] or "custom"
    return SINGULAR.get(stem, stem)


def _file_order(p):
    """custom_*.json first (the user's own imports win), then PRIORITY, then alphabetical."""
    if p.stem.startswith(CUSTOM_PREFIX):
        return (0, 0, p.stem)
    return (1, PRIORITY.index(p.stem) if p.stem in PRIORITY else len(PRIORITY), p.stem)


class HashTable:
    def __init__(self):
        self.t = {32: {}, 64: {}}          # value -> (label, category, origin)
        self.collisions = Counter()
        self.per_file = Counter()

    def add(self, bits, v, label, cat, origin):
        if bits == 32 and (v < 0x10000 or v > 0xFFFF0000):
            return
        if bits == 64 and v <= M32:
            return
        cur = self.t[bits].get(v)
        if cur is None:
            self.t[bits][v] = (label, cat, origin)
            self.per_file[cat] += 1
        elif cur[0] != label:
            # prefer a real name over a category_HASH label
            if cur[0].startswith(cur[1] + "_0x") and not label.startswith(cat + "_0x"):
                self.t[bits][v] = (label, cat, origin)
            self.collisions[bits] += 1

    def get(self, bits, v):
        return self.t[bits].get(v)

    def __len__(self):
        return len(self.t[32]) + len(self.t[64])


EXTRA_FILE = "hashes_extra.txt"


def load_extra(data_dir: Path, table, log=print):
    """data/hashes_extra.txt: one line per known hash ->  <hash> <name> [category]
    The hash may be hex (0x833F7939ECB6A4E3) or decimal (signed or unsigned). '#' starts a comment."""
    p = data_dir / EXTRA_FILE
    if not p.exists():
        return
    n = 0
    for i, raw in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        num = parse_num(parts[0]) if parts else None
        if not num or len(parts) < 2:
            log("  ! " + tr("{file} line {n} ignored: {text}", file=EXTRA_FILE, n=i, text=raw.strip()))
            continue
        v, bits = num
        cat = parts[2] if len(parts) > 2 else "extra"
        # manual pairs win: written directly (no size filters)
        table.t[bits][v] = (parts[1], cat, EXTRA_FILE)
        table.per_file[cat] += 1
        n += 1
    log("  " + tr("{file}: {n} manual hashes", file=EXTRA_FILE, n=n))


def build_table(data_dir: Path, use_joaat=True, include_unnamed=True, log=print) -> HashTable:
    table = HashTable()
    load_extra(data_dir, table, log)
    files = sorted(data_dir.glob("*.json"), key=_file_order)
    for p in files:
        if p.stem == "unnamed" and not include_unnamed:
            continue
        cat = category_of(p.stem)
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except Exception as e:  # noqa
            log("  ! " + tr("{file}: could not be read ({err})", file=p.name, err=e))
            continue
        before = len(table)
        stack = [data]
        while stack:
            o = stack.pop()
            if isinstance(o, list):
                stack.extend(o)
                continue
            if not isinstance(o, dict):
                continue
            stack.extend(v for v in o.values() if isinstance(v, (dict, list)))
            name = next((o[k].strip() for k in NAME_KEYS
                         if isinstance(o.get(k), str) and o[k].strip() and not UNRESOLVED_RE.fullmatch(o[k].strip())
                         and len(o[k]) <= 160), None)
            ids = []
            for k in ID_KEYS:
                if k in o:
                    ids.extend(ids_of(o[k]))
            if not name and not ids:
                continue
            if name:
                label = name
            else:
                v, bits = ids[0]
                label = f"{cat}_0x{v:0{16 if bits == 64 else 8}X}"
            for v, bits in ids:
                table.add(bits, v, label, cat, p.name)
            if use_joaat and name:
                for k in JOAAT_NAME_KEYS:
                    s = o.get(k)
                    if isinstance(s, str) and s.strip() and not UNRESOLVED_RE.fullmatch(s.strip()):
                        table.add(32, joaat(s.strip()), name, cat, p.name)
                        table.add(64, hash64(s.strip()), name, cat, p.name)
                        break
        log("  " + tr("{file}: {n} new hashes", file=p.name, n=len(table) - before))
    return table


def render(label, original, with_comment):
    txt = label if IDENT_RE.fullmatch(label) else '"' + label.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return f"{txt} /*{original}*/" if with_comment else txt


def replace_in_line(line, table, with_comment, stats):
    if line.lstrip().startswith("//") or not any(ch.isdigit() for ch in line):
        return line
    out, last = [], 0
    for pm in PROTECTED.finditer(line):
        out.append(_replace_segment(line, last, pm.start(), table, with_comment, stats))
        out.append(pm.group(0))
        last = pm.end()
    out.append(_replace_segment(line, last, len(line), table, with_comment, stats))
    return "".join(out)


def _replace_segment(line, a, b, table, with_comment, stats):
    seg = line[a:b]
    if not any(ch.isdigit() for ch in seg):
        return seg
    res, pos = [], 0
    for m in NUM_TOKEN.finditer(seg):
        tok = m.group(1)
        start = m.start()
        neg = False
        if start > 0 and seg[start - 1] == "-":
            j = a + start - 2
            while j >= 0 and line[j] == " ":
                j -= 1
            if j < 0 or line[j] in UNARY_BEFORE:
                neg = True
        is_hex = tok[:2].lower() == "0x"
        v = int(tok, 16) if is_hex else int(tok)
        if neg:
            v = -v
        if (is_hex and len(tok) - 2 > 8) or (not is_hex and (v > M32 or v < -0x80000000)):
            bits, key = 64, v & M64
        else:
            bits, key = 32, v & M32
        hit = table.get(bits, key)
        if not hit:
            continue
        s0 = start - 1 if neg else start
        original = ("-" if neg else "") + tok
        res.append(seg[pos:s0])
        res.append(render(hit[0], original, with_comment))
        pos = m.end()
        stats["total"] += 1
        stats["cat"][hit[1]] += 1
        stats["names"][(hit[0], hit[1])] += 1
    if not res:
        return seg
    res.append(seg[pos:])
    return "".join(res)


def process_file(path: Path, table, with_comment=True, backup=True, root=None):
    text = path.read_text(encoding="utf-8", errors="surrogateescape")
    stats = {"total": 0, "cat": Counter(), "names": Counter()}
    new = "\n".join(replace_in_line(ln, table, with_comment, stats) for ln in text.split("\n"))
    if stats["total"]:
        if backup:
            paths.make_backup(path, root or path.parent, BACKUP_SUFFIX)
        path.write_text(new, encoding="utf-8", errors="surrogateescape", newline="")
    return stats


def run(root: Path, with_comment=True, use_joaat=True, include_unnamed=True, files=None,
        log=print, progress=None, data_dir=None):
    """Runs the whole process. progress(i, n, name) is called per file. Returns the summary (text)."""
    root = Path(root)
    data_dir = Path(data_dir) if data_dir else paths.data_dir(root)
    if not data_dir.is_dir():
        raise FileNotFoundError(tr("Folder {path} does not exist", path=data_dir))
    log(tr("Reading data/*.json ..."))
    table = build_table(data_dir, use_joaat, include_unnamed, log)
    log(tr("Table: {a} 32-bit hashes, {b} 64-bit hashes ({c} repeated with another name; "
           "the highest-priority JSON wins)", a=f"{len(table.t[32]):,}", b=f"{len(table.t[64]):,}",
           c=f"{sum(table.collisions.values()):,}"))
    files = files or paths.iter_scripts(root)
    total = Counter()
    names = Counter()
    lines = []
    for i, f in enumerate(files):
        if progress:
            progress(i, len(files), f.name)
        st = process_file(f, table, with_comment, root=root)
        total.update(st["cat"])
        names.update(st["names"])
        lines.append("  " + tr("{file}: {n} replacements", file=f.name, n=st['total']))
        log(lines[-1])
    if progress:
        progress(len(files), len(files), "")
    rep = [tr("Replaced {n} hashes in {f} files.", n=f"{sum(total.values()):,}", f=len(files)), "", tr("By category:")]
    rep += [f"  {c:<14} {n:,}" for c, n in total.most_common()]
    rep += ["", tr("By file:")] + lines
    rep += ["", tr("Most frequent names:")]
    rep += [f"  {n:>6}  {c}: {lbl}" for (lbl, c), n in names.most_common(300)]
    report = "\n".join(rep)
    (root / "hash_replacements_report.txt").write_text(report, encoding="utf-8")
    return report


def restore(root: Path, log=print, suffix=BACKUP_SUFFIX):
    return paths.restore(root, suffix, log=lambda s: log("  " + tr("restored {file}", file=s.strip())))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    if i18n:
        i18n.init_from_env()
    ap.add_argument("folder", nargs="?", default=str(paths.SCRIPTS))
    ap.add_argument("--no-comment", "--sin-comentario", dest="no_comment", action="store_true",
                    help=tr("do not keep the original hash as a /*comment*/"))
    ap.add_argument("--no-joaat", "--sin-joaat", dest="no_joaat", action="store_true",
                    help=tr("do not compute joaat/Murmur3 of the names, only use the hashes stored in the JSON files"))
    ap.add_argument("--no-unnamed", "--sin-unnamed", dest="no_unnamed", action="store_true",
                    help=tr("ignore data/unnamed.json"))
    ap.add_argument("--restore", "--restaurar", dest="restore", action="store_true",
                    help=tr("restore the .c files from the .hashbak copies"))
    ap.add_argument("--lang", help="en, es, ... (UI/message language)")
    a = ap.parse_args()
    root = Path(a.folder)
    if a.restore:
        print(tr("{n} files restored", n=restore(root)))
        return
    print(run(root, not a.no_comment, not a.no_joaat, not a.no_unnamed))


if __name__ == "__main__":
    sys.exit(main())

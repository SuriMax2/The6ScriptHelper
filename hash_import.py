"""
Smart importer for hash <-> name pairs. Accepts almost anything pasted or loaded from a file:

  * JSON of any shape: lists/dicts of objects with name/hash fields, {"name": "0x.."} or {"0x..": "name"} maps,
    dicts keyed by name ({"rhino": {"hash": ...}}), lists of names, lists of [hash, name] pairs,
    JSON lines (one object per line), nested {"32": .., "64": ..} hash objects.
  * Text: one entry per line in any order and separator
        0x833F7939ECB6A4E3 rhino            rhino = 0x833F7939ECB6A4E3,        "rhino", -1625392402
        rhino;0x833F...;vehicle (CSV/TSV)   <Item name="rhino" hash="0x833F..."/>   rhino      (name only)
    Hex (0x..) and decimal (signed/unsigned) hashes; '#', '//' and ';' comment lines are skipped.

Every entry is checked against the two name hashes used by the game:
    joaat(lower(name)) 32-bit   and   MurmurHash3_x64_128(lower(name))[h1] 64-bit
  verified  - a given hash equals the hash of the name
  given     - the hash was given but does not come from the name (kept as an alias/label)
  computed  - only the name was given: both hashes are computed from it

Results are saved as data/custom_<category>.json, a format replace_hashes.py reads directly.
"""
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

import replace_hashes as rh

NAME_KEYS = ("name", "tag", "modelName", "gameName", "displayName", "label", "key", "id_name", "string", "text")
HASH_KEYS = ("hash", "hash32", "hash64", "joaat", "joaat_hex", "joaat_signed", "id", "nameHash", "name_hash",
             "value", "hex", "int", "uint", "signed", "unsigned", "32", "64", "32_int", "64_int")
STRONG_HASH_KEYS = {"hash", "hash32", "hash64", "joaat", "joaat_hex", "joaat_signed", "nameHash", "name_hash",
                    "32", "64", "32_int", "64_int"}
KEYWORDS = {"name", "hash", "hash32", "hash64", "joaat", "id", "key", "value", "item", "items", "entry", "type",
            "category", "cat", "true", "false", "null", "none", "const", "static", "enum", "define", "case",
            "int", "uint", "hex", "label", "string", "text", "unsigned", "signed", "return", "item_name"}

TOKEN_RE = re.compile(
    r'"(?P<dq>(?:[^"\\\n]|\\.)*)"'
    r"|'(?P<sq>(?:[^'\\\n]|\\.)*)'"
    r"|(?P<hex>-?0[xX][0-9A-Fa-f]{1,16})(?![\w])"
    r"|(?P<bhex>(?<![\w])(?=[0-9]*[A-Fa-f])[0-9A-Fa-f]{8}(?:[0-9A-Fa-f]{8})?)(?![\w])"
    r"|(?P<dec>-?\d+)(?![\w.])"
    r"|(?P<word>[A-Za-z_@$][\w.\-/@$]*)"
)
HEX_ONLY = re.compile(r"-?0[xX][0-9A-Fa-f]{1,16}")
DEC_ONLY = re.compile(r"-?\d+")
BARE_HEX = re.compile(r"[0-9A-Fa-f]{8}|[0-9A-Fa-f]{16}")


@dataclass
class Entry:
    name: str
    given: list = field(default_factory=list)       # [(value, bits)]
    category: str = ""
    status: str = ""
    joaat: int = 0
    murmur: int = 0

    def key(self):
        return self.name.lower(), tuple(sorted(self.given))


def _num(tok, min_abs=0x10000):
    """(value, bits) for a hex/decimal token that looks like a hash, else None."""
    if isinstance(tok, bool) or tok is None:
        return None
    if isinstance(tok, (int, float)) and not isinstance(tok, bool):
        if isinstance(tok, float):
            if not tok.is_integer():
                return None
            tok = int(tok)
        if abs(tok) < min_abs:
            return None
        return rh.parse_num(tok)
    s = str(tok).strip()
    if HEX_ONLY.fullmatch(s):
        return rh.parse_num(s)
    if DEC_ONLY.fullmatch(s):
        return rh.parse_num(s) if abs(int(s)) >= min_abs else None
    if BARE_HEX.fullmatch(s) and any(c in "abcdefABCDEF" for c in s):
        return rh.parse_num("0x" + s)
    return None


def _good_name(s):
    if not isinstance(s, str):
        return False
    s = s.strip()
    return (1 < len(s) <= 160 and any(c.isalpha() for c in s) and "\n" not in s
            and not HEX_ONLY.fullmatch(s) and not rh.UNRESOLVED_RE.fullmatch(s))


# ------------------------------------------------------------------------------------------------ JSON
def _from_obj(o, out, key_name=None):
    if isinstance(o, list):
        if len(o) in (2, 3) and all(isinstance(x, (str, int, float)) for x in o):
            if _pair(list(o), out):
                return
        for x in o:
            if isinstance(x, str):
                _from_line(x, out)
            else:
                _from_obj(x, out)
        return
    if not isinstance(o, dict):
        return
    name = next((o[k].strip() for k in NAME_KEYS if _good_name(o.get(k))), None)
    given = []
    for k in HASH_KEYS:
        if k in o:
            v = o[k]
            if isinstance(v, dict):
                given += [r for r in rh.ids_of(v) if r]
            else:
                r = _num(v, min_abs=0 if k in STRONG_HASH_KEYS else 0x10000)
                if r:
                    if k.startswith("64"):
                        r = (r[0], 64)
                    given.append(r)
    if not name and key_name and _good_name(key_name) and given:
        name = key_name
    if name:
        cat = o.get("category") if isinstance(o.get("category"), str) else ""
        out.append(Entry(name, list(dict.fromkeys(given)), category=cat))
        for k, v in o.items():
            if isinstance(v, (dict, list)) and k not in ("hash",):
                _from_obj(v, out)
        return
    # a map: {"name": "0x..", ...}, {"0x..": "name", ...} or {"name": {...}, ...}
    for k, v in o.items():
        if isinstance(v, (dict, list)):
            _from_obj(v, out, key_name=k)
            continue
        kn, vn = _num(k, min_abs=0), _num(v, min_abs=0)
        if vn and _good_name(k):
            out.append(Entry(k.strip(), [vn]))
        elif kn and _good_name(v):
            out.append(Entry(str(v).strip(), [kn]))


def _pair(vals, out):
    nums = [r for r in (_num(v, 0) for v in vals) if r]
    names = [v for v in vals if isinstance(v, str) and _good_name(v) and not _num(v, 0)]
    if nums and names:
        out.append(Entry(names[0].strip(), nums, category=names[1].strip() if len(names) > 1 else ""))
        return True
    return False


def _try_json(text):
    t = text.strip()
    if not t or t[0] not in "[{\"":
        return None
    try:
        return [json.loads(t)]
    except ValueError:
        pass
    t2 = re.sub(r",\s*([\]}])", r"\1", t)          # trailing commas
    try:
        return [json.loads(t2)]
    except ValueError:
        pass
    objs = []                                       # JSON lines
    for ln in t.splitlines():
        ln = ln.strip().rstrip(",")
        if not ln:
            continue
        try:
            objs.append(json.loads(ln))
        except ValueError:
            return None
    return objs or None


# ------------------------------------------------------------------------------------------------ text
def _from_line(line, out, header=None):
    s = line.strip()
    if not s or s.startswith(("#", "//", ";", "--")):
        return
    toks, quoted = [], []
    for m in TOKEN_RE.finditer(s):
        g = m.lastgroup
        v = m.group(g)
        if g in ("dq", "sq"):
            quoted.append(v)
            toks.append(("str", v))
        elif g == "bhex":
            toks.append(("num", "0x" + v))
        elif g in ("hex", "dec"):
            toks.append(("num", v))
        else:
            toks.append(("word", v))
    nums = [r for k, v in toks if k == "num" for r in [_num(v)] if r]
    nums += [r for k, v in toks if k == "word" and BARE_HEX.fullmatch(v) for r in [_num(v)] if r]
    names = [v for v in quoted if _good_name(v) and not _num(v, 0)]
    if not names:
        names = [v for k, v in toks if k == "word" and _good_name(v) and v.lower() not in KEYWORDS
                 and not BARE_HEX.fullmatch(v)]
    for v in quoted:                                 # "0x1234ABCD" written as a string
        r = _num(v, 0)
        if r and r not in nums:
            nums.append(r)
    if not names:
        return
    cat = ""
    if header and "category" in header:
        cells = re.split(r"[,\t;|]", s)
        i = header.index("category")
        if i < len(cells):
            cat = cells[i].strip().strip("\"'")
    out.append(Entry(names[0].strip(), list(dict.fromkeys(nums)), category=cat))


def _from_text(text, out):
    header = None
    for i, line in enumerate(text.splitlines()):
        low = line.strip().lower()
        if i < 3 and header is None and re.search(r"\bname\b", low) and re.search(r"\b(hash|joaat|id|value)\b", low) \
                and not re.search(r"0x[0-9a-f]", low):
            header = [c.strip().strip("\"'") for c in re.split(r"[,\t;|]", low)]
            continue
        _from_line(line, out, header)


# ------------------------------------------------------------------------------------------------ API
def parse(text, category="", compute=True):
    """Parses pasted/loaded content. Returns (entries, stats)."""
    out = []
    data = _try_json(text)
    kind = "json" if data is not None else "text"
    if data is not None:
        for d in data:
            _from_obj(d, out)
    else:
        _from_text(text, out)
    seen, res = set(), []
    stats = {"format": kind, "verified": 0, "given": 0, "computed": 0, "duplicates": 0}
    for e in out:
        e.name = e.name.strip()
        if e.key() in seen:
            stats["duplicates"] += 1
            continue
        seen.add(e.key())
        e.joaat, e.murmur = rh.joaat(e.name), rh.hash64(e.name)
        own = {(e.joaat, 32), (e.murmur, 64)}
        if not e.given:
            e.status = "computed"
        elif any(g in own for g in e.given):
            e.status = "verified"
        else:
            e.status = "given"
        e.category = (category or e.category or "custom").strip()
        stats[e.status] += 1
        if e.status == "computed" and not compute:
            continue
        res.append(e)
    stats["total"] = len(res)
    return res, stats


def hashes_of(e, compute=True):
    """All (value, bits) that will be mapped to e.name."""
    hs = list(e.given)
    if compute or e.status == "computed":
        hs += [(e.joaat, 32), (e.murmur, 64)]
    return list(dict.fromkeys(hs))


def _hex(v, bits):
    return f"0x{v:0{16 if bits == 64 else 8}X}"


def to_record(e, compute=True):
    rec = {"name": e.name}
    g32 = [v for v, b in e.given if b == 32]
    g64 = [v for v, b in e.given if b == 64]
    h = {}
    if g32:
        h["32"] = _hex(g32[0], 32)
    if g64:
        h["64"] = _hex(g64[0], 64)
    if h:
        rec["hash"] = h
    if compute or e.status == "computed":
        rec["joaat"] = _hex(e.joaat, 32)
        rec["hash64"] = _hex(e.murmur, 64)
    if len(g32) > 1 or len(g64) > 1:
        rec["hash32"] = [_hex(v, 32) for v in g32[1:]] or None
        rec["also64"] = [_hex(v, 64) for v in g64[1:]] or None
        rec = {k: v for k, v in rec.items() if v is not None}
    rec["status"] = e.status
    return rec


def safe_category(cat):
    c = re.sub(r"[^\w\-]+", "_", (cat or "custom").strip().lower()).strip("_")
    return c or "custom"


def save(entries, data_dir, category, compute=True):
    """Merges the entries into data/custom_<category>.json. Returns (path, added, total)."""
    cat = safe_category(category)
    p = Path(data_dir) / f"{rh.CUSTOM_PREFIX}{cat}.json"
    old = []
    if p.exists():
        try:
            old = json.loads(p.read_text(encoding="utf-8"))
            if not isinstance(old, list):
                old = []
        except ValueError:
            old = []
    seen = {(r.get("name", "").lower(), json.dumps(r.get("hash", {}), sort_keys=True)) for r in old}
    added = 0
    for e in entries:
        rec = to_record(e, compute)
        k = (rec["name"].lower(), json.dumps(rec.get("hash", {}), sort_keys=True))
        if k in seen:
            continue
        seen.add(k)
        old.append(rec)
        added += 1
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(old, ensure_ascii=False, indent=1), encoding="utf-8")
    tmp.replace(p)
    return p, added, len(old)


def read_any_file(path):
    raw = Path(path).read_bytes()
    for enc in ("utf-8-sig", "utf-16", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")

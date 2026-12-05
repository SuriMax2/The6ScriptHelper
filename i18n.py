"""
Tiny i18n layer for The6ScriptHelper.

Source strings are written in English inside the code:  tr("Line {n}", n=12)
Translations live in lang/<code>.json as {"English text": "translated text"}.
A missing key (or a missing language file) falls back to English, so a partial
translation never breaks the UI. To add a language, copy lang/es.json, rename it
to lang/<code>.json, translate the values and set "_language_name".

The chosen language is stored in the user's settings file (see settings_path()).
Override per run with the environment variable THE6_LANG=es or the --lang es flag.
"""
import json
import os
import sys
from pathlib import Path

APP_NAME = "The6ScriptHelper"
HERE = Path(__file__).resolve().parent
LANG_DIR = HERE / "lang"
DEFAULT_LANG = "en"

_lang = DEFAULT_LANG
_table = {}


def settings_path() -> Path:
    base = os.environ.get("APPDATA") or os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / APP_NAME / "settings.json"


def load_settings() -> dict:
    try:
        return json.loads(settings_path().read_text(encoding="utf-8"))
    except Exception:
        return {}


def save_settings(**kw):
    d = load_settings()
    d.update(kw)
    p = settings_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(d, ensure_ascii=False, indent=1), encoding="utf-8")


def available() -> dict:
    """{code: native name} of every language available (English is built in)."""
    out = {"en": "English"}
    if LANG_DIR.is_dir():
        for p in sorted(LANG_DIR.glob("*.json")):
            try:
                out[p.stem] = json.loads(p.read_text(encoding="utf-8")).get("_language_name", p.stem)
            except Exception:
                pass
    return out


def set_language(code: str):
    global _lang, _table
    code = (code or DEFAULT_LANG).strip()
    _table = {}
    if code != "en":
        p = LANG_DIR / f"{code}.json"
        try:
            _table = {k: v for k, v in json.loads(p.read_text(encoding="utf-8")).items()
                      if not k.startswith("_") and isinstance(v, str) and v}
        except Exception:
            code = "en"
    _lang = code


def current() -> str:
    return _lang


def tr(text: str, **kw) -> str:
    s = _table.get(text, text)
    if kw:
        try:
            return s.format(**kw)
        except (KeyError, IndexError, ValueError):
            return text.format(**kw)
    return s


def init_from_env(argv=None):
    """Pick the language: --lang flag > THE6_LANG env var > saved setting > English."""
    argv = sys.argv if argv is None else argv
    code = None
    for i, a in enumerate(argv):
        if a == "--lang" and i + 1 < len(argv):
            code = argv[i + 1]
        elif a.startswith("--lang="):
            code = a.split("=", 1)[1]
    code = code or os.environ.get("THE6_LANG") or load_settings().get("language") or DEFAULT_LANG
    set_language(code)
    return _lang


init_from_env([])  # saved setting / env var by default; scripts call init_from_env() to honour --lang

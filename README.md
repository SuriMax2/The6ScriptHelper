# The6ScriptHelper

A desktop helper for exploring **GTA VI scripts decompiled with OpenVI-CE** (`.c` files).

It shows each script's functions as a call tree you can browse like a file explorer. It also embeds the natives documentation, keeps your own notes per script, and replaces hashes in the scripts with readable names.

> 🌐 **Languages:** English (default), Español, Português, Français, Deutsch. Change it from the **🌐 Language** menu.
> [Leer en español ↓](#español)

> ⚠️ **No scripts are included.** This repository only has the tool and its data. Bring your own decompiled `.c` scripts.

---

## Features

### Function explorer
- **Script browser:** the `.c` files are listed on the left. Click one to load it and see its function list.
  - Search the list by name, by native used, or by text in the body.
  - The **Roots** filter shows only functions that nothing in the script calls.
  - Columns can be sorted: returns, args, instructions, callers, calls.
- **Recursive call tree**, with two modes:
  - **What it calls ↓** or **Who calls it ↑**.
  - The tree shows script functions, `&callbacks`, natives, calls to other modules (`Module_X::func_N`) and virtual calls (`Type_X::vfunc_N`).
  - Recursion is detected and marked.
  - If a call goes to another module and that module's `.c` is in the folder, the tree opens it automatically.
- **"What it does" panel:**
  - A heuristic summary of the function: size, natives grouped by namespace, loops and switches, recursion, callers.
  - Clickable lists of the natives it uses, the functions it calls and the functions that call it.
  - The strings and globals it uses.
- **Code panel:** syntax highlighting, and you can click any `func_N` or native to jump to it.
- **Raw text tab:** the whole file, with highlighting and search (Ctrl+F).
  - Ctrl+Click a function to explore it.
  - Right-click for a context menu.
- **Right-click menus** in the tree, the function list and the code panel:
  - show the definition or **the exact call site in the raw text** (with a list of every call site when there are several),
  - make a node the root, or jump straight to its callers or callees tree,
  - open a native in Natives / Natives V2, or list every function that uses it,
  - expand or collapse a branch, copy the name / signature / function code, add a note.
  - **Ctrl+R** in the tree shows the selected node in the raw text.
- **History:** back/forward with Alt+← and Alt+→. Ctrl+G goes to a function.

### Natives
- The **Natives** and **Natives V2** tabs show `NATIVES-HTML/natives.html` and `natives_v2.html`.
- They are rendered by an embedded Microsoft Edge (Windows) and served from a local HTTP server.
- Clicking a native in the tree opens its page.
- Both pages and the app read the same, single **`natives.json`** in the project root.
- **Tools → Natives → names** (or the **⚙ Natives → names** button) replaces native calls written as a hash (`NATIVE::_0x…`) with `NAMESPACE::NAME`. Before a script is changed for the first time, a copy is saved as `scripts/bak/<script>.c.bak`.

### Notes
- Each script has its own notes:
  - a general note,
  - notes per function,
  - notes per line (F2).
- Notes are stored in `notes/<script>.notes.json` and are **never written into the `.c` file**.
- Lines and functions that have a note are marked in the code views.

### Hashes → names
Menu **Tools → Hashes → names**, or the **# Hashes → names** button.

The tool searches every `.c` in the folder for constants that match an entry in `data/*.json` and replaces them with the entry's name:

```c
iVar3 = -1625392402;          ->  iVar3 = brigade /*-1625392402*/
uVar0 == 0x8A81EE87           ->  uVar0 == EXP_TAG_GRENADE /*0x8A81EE87*/
```

How matching works:
- **Number formats:** hex or decimal, signed or unsigned, 32-bit or 64-bit.
- **Hashes from the JSON:** the fields `hash`, `hash64`, `hash32`, `id`, `nameHash` and `joaat*` are read, plus nested `{"32": …, "64": …}` objects.
- **Hashes computed from each name:**
  - `joaat(name)` for 32-bit hashes.
  - **GTA VI 64-bit name hash** = `MurmurHash3_x64_128(lowercase(name), seed 0)`, taking the first 64 bits (`h1`).
- **Entries without a name** become `<category>_<HASH>`, for example `animation_0x1234ABCD`.
- **Your own pairs** go in `data/custom_<category>.json` (see below). They take priority over the other JSON files. `data/hashes_extra.txt` (`<hash> <name> [category]` per line) is also read.
- **Backups:** the first time a file is modified, a copy is saved as `scripts/bak/<script>.c.hashbak`. **Tools → Restore scripts from .hashbak** undoes everything.
- A report is written to `scripts/hash_replacements_report.txt`.

### Import hashes (paste anything)
Open it with **Tools → Import hashes**, or the **＋ Import hashes** button.

Paste text or load a file in almost any format. The importer detects the hash ↔ name pairs by itself:

| Input | Example |
|---|---|
| JSON of any shape | `[{"name":"adder","hash":"0xB779A091"}]`, `{"adder":"0xB779A091"}`, `{"0x6322B39A":"t20"}`, `{"rhino":{"joaat":…}}`, JSON lines |
| Text / CSV / TSV | `0x833F7939ECB6A4E3 rhino`, `adder;0xB779A091;vehicle`, `"adder", -1216765807` |
| Code | `WEAPON_PISTOL = 0x1B06D571,`, `<Item name="t20" hash="0x6322B39A"/>` |
| Just names | `adder` (both hashes are computed from the name) |

- Every name is checked against **joaat (32-bit)** and **MurmurHash3 (64-bit)**. Each pair is marked:
  - *verified*: the given hash comes from the name,
  - *given*: a hash that does not come from the name (kept as a label),
  - *computed*: only the name was given.
- **Save to data/** merges the pairs into `data/custom_<category>.json`.
- **Save and replace in scripts** saves them and runs Hashes → names straight away.

---

## Requirements

- **Python 3.9+** with Tkinter. The standard Windows installer from python.org includes Tkinter. No other packages are needed.
- **Windows + Microsoft Edge (or Chrome)** to embed the natives pages.
  - On other systems, everything else works; the **Open in browser** button opens the natives pages in your browser instead.

## Getting started

```bash
git clone https://github.com/SuriMax2/The6ScriptHelper.git
cd The6ScriptHelper
```

1. Copy your **decompiled `.c` scripts** into **`scripts/`** (subfolders are fine).
   - If OpenVI-CE also produced `globals.json` and `index.json`, put them in `scripts/` too.
2. Start the app:
   ```bash
   python func_explorer.py              # opens ./scripts
   python func_explorer.py D:\my\scripts --lang es
   ```
   On Windows you can also double-click **`The6ScriptHelper.bat`**.
3. In the app, run **⚙ Natives → names**, then **# Hashes → names**. Everything is undoable from **Tools → Restore…**

The `.gitignore` keeps every `*.c`, `scripts/bak/` and the generated reports out of git. Your scripts stay local.

## Command-line tools

| Command | What it does |
|---|---|
| `python func_explorer.py [scripts_folder] [--lang xx]` | Starts the GUI (default folder: `scripts/`) |
| `python replace_natives.py [paths] [--json natives.json] [--no-namespace] [--no-backup]` | Replaces native hashes with their names |
| `python replace_hashes.py [scripts_folder] [--no-comment] [--no-joaat] [--no-unnamed]` | Replaces hashes with names from `data/*.json` |
| `python replace_hashes.py --restore` | Restores the `.c` files from `scripts/bak/*.c.hashbak` |

The same tools are available from the GUI (**Tools** menu), so the command line is optional.

## Project layout

```
func_explorer.py          GUI (Tkinter)
replace_natives.py        native hashes -> NAMESPACE::NAME
replace_hashes.py         hashes -> names (joaat 32-bit + MurmurHash3 64-bit)
hash_import.py            smart importer used by "Import hashes" (JSON / TXT / CSV / XML / enums)
paths.py                  the standard layout below
i18n.py, lang/*.json      translations (English built in; es, pt, fr, de)
natives.json              THE natives database (GUI, replace_natives.py and NATIVES-HTML pages)
NATIVES-HTML/             natives documentation pages (read ../natives.json)
data/*.json               name databases (vehicles, peds, weapons, objects, items, blips, decorators, others…)
data/custom_*.json        your imported pairs (highest priority)
data/hashes_extra.txt     hand-written hash/name pairs
scripts/                  YOUR decompiled .c scripts (not in git) + globals.json / index.json
scripts/bak/              automatic backups: *.c.bak (before natives), *.c.hashbak (before hashes)
notes/                    notes (one .notes.json per script)
toinvestigate/            research in progress: OpenVI-CE game data export (catalogs, shops) and name/hash lists
```

## Adding a language

1. Copy `lang/es.json` to `lang/<code>.json`, for example `lang/it.json`.
2. Set `"_language_name"` and translate the **values**. Keep the keys and every `{placeholder}`.
3. The new language appears in the **🌐 Language** menu.

Any key you leave out falls back to English.

The chosen language is saved in `%APPDATA%\The6ScriptHelper\settings.json`. You can override it with `--lang xx` or the environment variable `THE6_LANG`.

## Disclaimer

This is an unofficial fan/research tool. It is not affiliated with Rockstar Games or Take-Two Interactive. It ships no game scripts or executables; you are responsible for the files you load into it.

---

## Español

**The6ScriptHelper** es un ayudante de escritorio para explorar los **scripts de GTA VI decompilados con OpenVI-CE** (archivos `.c`).

- **Árbol de funciones recursivo**, en dos modos: **qué llama** y **quién la llama**.
  - Al lado, un panel **"Qué hace"** con el resumen de cada función.
  - Vista de **texto crudo** con búsqueda.
- **Pestañas de natives:** muestran `natives.html` y `natives_v2.html` con Edge incrustado.
- **Notas por script:** una general, por función y por línea (F2). Se guardan aparte en `notes/` y nunca se escriben en el `.c`.
- **Natives → nombres** y **Hashes → nombres** se ejecutan desde la propia UI (menú Herramientas).
  - Hashes → nombres usa joaat de 32 bits y MurmurHash3 de 64 bits.
  - Antes de modificar un script guardan una copia en `scripts/bak/` (`.bak` / `.hashbak`), para poder restaurarlo.
- **Importar hashes:** una ventana donde pegas o cargas cualquier JSON, TXT, CSV, XML o lista de nombres. Detecta los pares solo, los verifica y los guarda en `data/custom_<categoría>.json`.
- **Click derecho** en el árbol, la lista de funciones o el código: ver la definición o la línea exacta de la llamada en el texto crudo, árbol de llamadores o llamadas, copiar, notas… (Ctrl+R en el árbol).
- **Idiomas:** inglés por defecto, español, portugués, francés y alemán, desde el menú **🌐 Language / Idioma**. También se puede elegir con `--lang es`.

**No incluye scripts.** Cada usuario debe copiar sus propios `.c` decompilados en **`scripts/`** y ejecutar:

```bash
python func_explorer.py --lang es
```

Requiere **Python 3.9+** con Tkinter, sin otras dependencias. Para incrustar las páginas de natives hace falta Windows con Edge o Chrome.

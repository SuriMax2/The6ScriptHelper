# scripts/

Put your own decompiled OpenVI-CE `.c` scripts here (subfolders are fine), together with the
`globals.json` / `index.json` the decompiler writes next to them.

- `.c` files are **never committed** (see `.gitignore`): every user brings their own.
- `bak/` holds the automatic backups:
  - `<script>.c.bak`: copy taken before **Natives → names**
  - `<script>.c.hashbak`: copy taken before **Hashes → names**

  Use **Tools → Restore...** in the app to put them back.

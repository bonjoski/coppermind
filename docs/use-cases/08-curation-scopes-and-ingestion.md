# Recipe 08: Curation Queues, Hierarchical Scopes & Trace Ingestion

> **Repository:** [`github.com/bonjoski/coppermind`](https://github.com/bonjoski/coppermind)  
> **Workflow:** Isolating project vaults (`--project`), scoping within a vault (`--scope`), triaging the 4 curation queues, and ingesting Markdown/Obsidian notes and Tinmind traces  
> **Related Guides:** [11. Hierarchical Platform Scopes](11-hierarchical-platform-scopes.md) · [12. Vault Diagnostics & Curation](12-vault-curation-scopes-and-diagnostics.md)

---

## 1. Choosing `--project` Vaults vs. Hierarchical `--scope`

| Mechanism | Boundary | Typical Use | Isolation Guarantee |
| :--- | :--- | :--- | :--- |
| `--project <vault>` | Separate SQLite DB (`~/.coppermind/projects/<vault>/coppermind.db`) | Separate domains (`github`, `personal`, `client-a`) | Physical DB separation; zero cross-vault leakage |
| `--scope <path>` | Indexed `scope` column + `.coppermind.yaml` inside one vault | Org → service layering (`platform` → `platform/api`) | Ancestor inheritance enabled; siblings excluded by default |

Inspect active resolution anytime without mutating the database:

```bash
coppermind scope resolve --json
```

---

## 2. Triaging All 4 Curation Queues (+ Vacuumable Records)

`coppermind status --json` and `coppermind status --brief` surface every pending curation queue in `<25ms` over read-only SQLite WAL:

```bash
coppermind status --json
# Fields: pending_inbox, open_observations, pending_proposals,
#         episodic_awaiting_consolidate, vacuumable_records
```

1. **Pending Lens Inbox (`pending_inbox`):**
   ```bash
   coppermind inbox list
   coppermind inbox prune --older-than 7d --dry-run
   ```
2. **Open Lens Observations (`open_observations`):**
   ```bash
   coppermind observations --status open --min-severity high
   coppermind observations --resolve-scope platform/api --before 7d --dry-run
   ```
3. **Quarantined Memory Proposals (`pending_proposals`):**
   ```bash
   coppermind proposals list
   coppermind proposals approve <id>
   ```
4. **Episodic Memories Awaiting Consolidation (`episodic_awaiting_consolidate`) & TTL Vacuum (`vacuumable_records`):**
   ```bash
   coppermind consolidate prepare --max-nodes 30
   coppermind vacuum --dry-run --json
   ```

---

## 3. Safe Markdown / Obsidian & Tinmind Ingestion (`--dry-run` & `--offline`)

- **Obsidian / Markdown Watcher (`watch --once` for CI):** Uses `os.OpenRoot` (`O_NOFOLLOW`) to hash-index `.md` notes and `[[wikilink]]` edges read-only without syncing cloud storage.
  ```bash
  coppermind watch --once ~/notes/engineering
  ```
- **Seed & Index Previews (`--dry-run`):** Preview eligible files before mutating any SQLite rows:
  ```bash
  coppermind seed --dry-run --json ./docs
  coppermind index --dir . --dry-run --json
  ```
- **Tinmind Trace Ingestion (`ingest-tinmind`):** Enforces symlink refusal (`os.Lstat`), a 64 MiB zstd bomb ceiling, `TAINT_EXTERNAL_USER` tagging, and `--dry-run` preview:
  ```bash
  coppermind ingest-tinmind --dry-run --json latest
  coppermind ingest-tinmind --json latest
  ```
- **Air-Gapped Sessions (`--offline`):** Pass global `--offline` (or `COPPERMIND_OFFLINE=1`) to fail closed (`exit 10`) before any remote `radar sync --enable`, `models pull --url`, or external router dial.

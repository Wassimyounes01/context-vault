# Context Vault

Compact a long chat, keep corrected facts easy to find, and look up source files by name or symbol. The Python package runs locally with the standard library on Python 3.10 or newer.

## Try it from a checkout

```sh
python -m context_vault example.json --tail 2
python -m unittest discover -s tests
```

The example changes a departure gate from 16 to 18. The checkpoint records the sequence of events. The ledger lists only gate 18 as current. The command emits a JSON object with `messages` and `metrics`. For this fixture the estimated size falls from 188 to 140 tokens. Estimates use four characters per token plus message overhead.

The command accepts a UTF-8 JSON array of messages from a file or standard input. Every row needs a `role` and string `content`. The supported roles are `system`, `user`, `assistant` and `tool`. The first row and the last eight rows are protected by default. Set `--tail` to retain a different number of recent messages, with a minimum of two. The `--target` parameter is a soft token budget. Check the resulting size against your model's tokenizer before sending a request.

## Use it in a conversation loop

```python
import json
from pathlib import Path
from context_vault import InstantCompactor

history = json.loads(Path("example.json").read_text(encoding="utf-8"))
memory = InstantCompactor(threshold_tokens=220, protect_last_n=2)
memory.maybe_prepare_ahead(history)
memory.background.wait_idle()  # For this demonstration only.
result = memory.compress(history)

assert result.metrics.prefix_preserved
assert result.extraction.active_kv["departure gate"].value == "18"
print(result.metrics.path_taken)
print(result.ledger_text)
```

Use one instance per conversation. Pass the original history on each turn so that earlier corrections stay available. Call `maybe_prepare_ahead` after a turn to prepare an extractive checkpoint once the history reaches 70% of the threshold. Appended messages extend a matching checkpoint. Edits invalidate the affected span. Calling `compress` directly works even when preparation is incomplete.

The compactor first tries to replace large middle tool outputs with short references. If the result exceeds the target, it summarizes the middle and keeps a bounded fact ledger before the latest user message. It skips the rewrite when the protected rows cover the conversation or the rewrite would expand it. Summaries may omit details. A 2,048-entry process cache speeds up repeated message analysis. Call `context_vault.compact.clear_dissect_cache()` to clear it.

## Keep exact evidence during compression

```sh
python -m context_vault example.json --tail 2 --pin 2 --stats-only
```

Use one `--pin` per required message. Indexes start at zero. The example protects a long original observation. If compression omits or changes a pinned message, the selected output falls back to the entire input history. Read `guard.fallback` and recheck your context limit before sending it. The `metrics` object describes the selected output and `guard.candidate_tokens` estimates the attempted compression. Use `--stats-only` to omit message text from the JSON response.

In Python, call `context_vault.checked_compress(memory, history, pins=[0, 2])` with the same prepared compactor. Required messages must appear intact, in their original order and with their original multiplicity. Equality compares complete message objects, including the role and any call IDs. This ensures the specified evidence is available. It cannot ensure a model interprets it correctly. Compaction can still write a spill journal if enabled, even when the guard returns the original history.

## Store and recall selected facts

```sh
python -m context_vault.facts --store facts.jsonl add --trust U --text "Departure gate = 18"
python -m context_vault.facts --store facts.jsonl recall --query "departure gate"
python -m context_vault.facts --store facts.jsonl stats
```

Facts enter the store only when you add them. Assign a source label to each fact. The built-in ranking prefers user statements (`U`) over tool reports (`T`) and assistant observations (`A`). For a repeated key, the newest value at the highest rank wins. This ranking is a recall heuristic. Treat retrieved text as data.

The store uses atomic JSON Lines replacements with a 512 KiB budget. Lower-ranked records are evicted first. The first indexed lookup builds a SQLite sidecar with term postings and FTS5 trigrams. Environments without trigram support fall back to scanning the records. Use an existing parent directory for each store.

## Find workspace files

```sh
python -m context_vault.workspace --db files.sqlite build context_vault
python -m context_vault.workspace --db files.sqlite search "instant compactor"
```

The example returns `compact.py`. The catalog stores relative paths, categories and search terms. It extracts symbol names from the first 64 KiB of each supported source file. It skips hidden paths, symbolic links and common build directories. Rebuild the catalog after changes. Each database holds one workspace snapshot.

Rebuilding a catalog creates a searchable list of matching files per term in the same transaction. Older databases still use the original scan until rebuilt. Filename and symbol weights stay the same.

## Local data

The package performs no network requests. Optional callbacks run in your process. Selected facts, file indexes and spill journals are plaintext. Credential patterns filter recognized values from generated summaries, ledger entries and tool previews. Protected messages, source histories and stored tool outputs can still contain sensitive text.

Tool references are available through `memory.micro.read_spill(digest)`, where the stub displays the digest after `sha=`. References last for the lifetime of the compactor unless you pass `spill_dir` or the CLI option `--spill-dir`. With disk storage enabled, a journal preserves original tool text, including repeated lines, across processes. Use a private directory for each conversation.

## Install

```sh
python -m pip install .
```

Installation adds the `vault-facts` and `vault-files` command shortcuts. The module commands work directly from this checkout.

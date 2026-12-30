# Context Vault

**Shorten a conversation while keeping the evidence that matters.** Pin exact messages, recall corrected facts and find source files by symbol. Everything runs locally with the Python standard library.

[Quick start](#quick-start) · [Pin evidence](#pin-evidence) · [Python API](#python-api) · [Fact recall](#fact-recall) · [File search](#file-search) · [Privacy](#privacy)

## Which instruction is still current?

A traveler says the flight leaves from gate 16, then corrects it to gate 18. The current fact list should show **18**. The checkpoint preserves the change so another person can see why the earlier instruction no longer applies.

- **Continue a support case** — Pin the customer's exact requirement before trimming older discussion. Bring it back when someone asks what was originally agreed.
- **Resume a coding task** — Look up a function name in a local workspace index. Use the matching file as the starting point instead of rereading the project.

> [!TIP]
> Run `python -m context_vault example.json --tail 2` and compare the checkpoint with the current facts in [the travel example](example.json).

A current fact is selected using the recorded source and recency rules. Confirm important changes with the authoritative source.

## Keep the exact image credit through a long design chat

A handoff summary can say “credit the photographer” while dropping the precise line the studio agreed to include. A later assistant may then invent its own wording.

**Worked example** — In a six-message history, put “Image courtesy of the campus archive” in the third message. Keep the latest two messages and pin index `2` so the entire original credit message must survive. Inspect the returned history. If the proposed rewrite lost the pinned message, the guard should return the original conversation.

**What you gain** — You can compare the exact credit before handing the chat to a designer. Check `guard.fallback` and the selected size before sending.

**When to keep it simple** — Keep a short chat intact. Preserving a critical message may require the full conversation.

[Compare related tools](../../../genesis-suite/blob/codex/initial-release/TOOLS.md) · [Test against your current workflow](../../../genesis-suite/blob/codex/initial-release/WORKFLOWS.md)

## Quick start

Use **Python 3.10+** from the repository root. No model or API key is required.

```sh
python -m context_vault example.json --tail 2
```

In the [travel example](example.json), the departure gate changes from **16 to 18**. The checkpoint records the change. The current fact ledger lists only gate 18.

| Run | Estimated size | What you get |
| --- | ---: | --- |
| Original history | 188 tokens | All six messages |
| Compact history | **140 tokens** | The corrected gate and recent conversation |
| Pin the original observation | 188 tokens | The full history because the shorter version omitted the observation |

The CLI returns JSON with `messages` and `metrics`. Estimates use four characters per token plus message overhead. Check the selected result with your model’s tokenizer before sending it.

**Bring your own history.** Pass a UTF-8 JSON array as a file or on standard input. Each message needs a `role` of `system`, `user`, `assistant` or `tool` and a string `content`.

| Option | Behavior |
| --- | --- |
| `--tail N` | Keep the first message and the latest N messages. The default is 8 recent messages and the minimum is 2. |
| `--target N` | Set a soft token budget. Protected content can exceed it. |
| `--pin N` | Require the complete message at zero-based index N. Repeat for multiple messages. |
| `--stats-only` | Leave message text out of the JSON response. |
| `--spill-dir PATH` | Store original folded tool output on disk for later retrieval. |

## Pin evidence

```sh
python -m context_vault example.json --tail 2 --pin 2 --stats-only
```

This pins the third message, a long observation about the departure board. Look for **`guard.fallback: true`**. The attempted rewrite cost `guard.candidate_tokens`, while `metrics.tokens_after` reports the size of the selected history.

If a pin disappears or changes, Context Vault **returns the original history**. Recheck the context limit before sending it. Pins require matching whole message objects, including roles, call IDs and duplicate occurrences, in the original order. A pin preserves evidence without guaranteeing how a model will use it.

## Python API

Keep **one compactor per conversation** and supply the original history on each turn. This preserves the source of earlier corrections.

```python
import json
from pathlib import Path
from context_vault import InstantCompactor, checked_compress

history = json.loads(Path("example.json").read_text(encoding="utf-8"))
memory = InstantCompactor(threshold_tokens=220, protect_last_n=2)
memory.maybe_prepare_ahead(history)
memory.background.wait_idle()  # Wait only for this demonstration.
result = memory.compress(history)

assert result.metrics.prefix_preserved
assert result.extraction.active_kv["departure gate"].value == "18"
print(result.metrics.path_taken)
print(result.ledger_text)

pinned = checked_compress(memory, history, pins=[0, 2])
assert pinned["guard"]["fallback"]
assert pinned["messages"] == history
```

- **Prepare after a turn.** At 70% of the threshold, `maybe_prepare_ahead` can start building a checkpoint in the background. Appends extend a matching checkpoint. Edits invalidate the affected span. You can call `compress` before preparation finishes.
- **Compact the middle.** The compactor can replace long tool results with short references. When needed, it summarizes the middle and inserts a bounded fact ledger before the latest user message. Summaries may omit details. It avoids expanding the history or rewriting a fully protected conversation.
- **Clear cached analysis.** The process keeps up to 2,048 analysis entries. Call `context_vault.compact.clear_dissect_cache()` to clear them.

## Fact recall

Only facts you explicitly add enter the store. Choose an existing parent directory.

```sh
python -m context_vault.facts --store facts.jsonl add --trust U --text "Departure gate = 18"
python -m context_vault.facts --store facts.jsonl recall --query "departure gate"
python -m context_vault.facts --store facts.jsonl stats
```

**User (`U`) → tool (`T`) → assistant (`A`)** is the trust order. For a repeated key, the newest value at the highest rank wins. Treat recalled text as data. Ranking cannot establish whether a claim is true.

The store replaces JSON Lines files atomically within a 512 KiB budget and evicts lower-ranked records first. The first indexed lookup builds a SQLite sidecar with term postings and FTS5 trigrams. Systems without trigram support fall back to scanning.

## File search

```sh
python -m context_vault.workspace --db files.sqlite build context_vault
python -m context_vault.workspace --db files.sqlite search "instant compactor"
```

The example finds [`compact.py`](context_vault/compact.py) from the class name `InstantCompactor`. The catalog stores relative paths, categories and search terms. It extracts symbols from the first 64 KiB of each supported source file and skips hidden paths, symbolic links and common build directories.

**Rebuild after changes.** Each database holds one workspace snapshot. Rebuilding creates a list of matching files per term in the same transaction. Older catalogs use a scan until rebuilt, with the same filename and symbol weights.

## Privacy

The package makes no network requests. Your optional callbacks run in your process. **Facts, search indexes and spill journals are plaintext.** Recognized credential patterns are filtered from generated summaries, fact ledgers and tool previews. Original histories, protected messages and stored tool output can still contain sensitive text.

Use `memory.micro.read_spill(digest)` to recover tool output using the digest after `sha=` in a reference. In-memory references last for the compactor’s lifetime. With `spill_dir` or `--spill-dir`, a journal stores the original text, including repeated lines, across processes. A journal entry can be written even if a pin triggers fallback. Use a private directory for each conversation.

## Install and test

The module commands work from the checkout. Installation adds `vault-facts` and `vault-files`.

```sh
python -m pip install .
python -m unittest discover -s tests
```

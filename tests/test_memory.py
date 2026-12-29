import json
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from context_vault import InstantCompactor, MicroCompactor, UniqueInfoExtractor
from context_vault import facts, workspace
from context_vault.compact import (
    TokenDissector, clear_dissect_cache, rle_expand_lines, rle_fold_lines,
)


def message(role, text, **attributes):
    return {"role": role, "content": text, **attributes}


def history():
    return [
        message("system", "Answer questions about schedules."),
        message("user", "Departure gate = 16"),
        message("assistant", "Checking schedule. " * 60),
        message("tool", "Departure gate = 32"),
        message("user", "Departure gate = 18"),
        message("assistant", "Updated."),
        message("user", "Which gate?"),
    ]


class CompactionTests(unittest.TestCase):
    def test_short_histories_keep_protected_rows(self):
        engine = InstantCompactor(protect_last_n=6)
        for n in range(8):
            with self.subTest(n=n):
                messages = history()[:n]
                result = engine.compress(messages)
                self.assertEqual(result.messages, messages)
                self.assertEqual(result.metrics.path_taken, "noop_short")

    def test_skip_unhelpful_compaction(self):
        messages = history()
        messages[2]["content"] = "Checking."
        result = InstantCompactor(protect_last_n=2).compress(messages)
        self.assertEqual(result.metrics.path_taken, "noop_no_savings")
        self.assertEqual(result.messages, messages)

    def test_trust_and_corrections(self):
        result = UniqueInfoExtractor().extract(history())
        self.assertEqual(result.active_kv["departure gate"].value, "18")
        self.assertNotIn(" = 16", result.render_ledger())
        self.assertNotIn(" = 32", result.render_ledger())

    def test_keep_prefix_and_recent_messages(self):
        engine = InstantCompactor(protect_last_n=2)
        messages = history()
        result = engine.compress(messages)
        self.assertEqual(messages, history())
        self.assertEqual(result.messages[0], messages[0])
        self.assertEqual(result.messages[-1], messages[-1])
        self.assertIn(messages[-2], result.messages)
        self.assertIn("departure gate = 18", result.ledger_text)
        self.assertEqual(sum(m["role"] == "system" for m in result.messages), 1)

    def test_prepare_and_delta(self):
        engine = InstantCompactor(threshold_tokens=100, protect_last_n=2)
        items = history()
        self.assertFalse(engine.maybe_prepare_ahead(items, current_tokens=50))
        self.assertTrue(engine.maybe_prepare_ahead(items, current_tokens=71))
        self.assertTrue(engine.background.wait_idle())
        self.assertFalse(engine.maybe_prepare_ahead(items, current_tokens=71))
        items.append(message("assistant", "Gate 18"))
        self.assertTrue(engine.maybe_prepare_ahead(items, current_tokens=80))
        self.assertTrue(engine.background.wait_idle())
        self.assertEqual(engine.background.stats["total_delta_turns_summarized"], 5)
        self.assertEqual(engine.compress(items).metrics.path_taken, "prepared_delta_swap")

    def test_changed_long_message_invalidates_summary_and_cache(self):
        engine = InstantCompactor(threshold_tokens=10, protect_last_n=2)
        items = history()
        items[1]["content"] = "x\n" * 1050 + "Ticket = 39\n" + "y\n" * 5000
        self.assertTrue(engine.maybe_prepare_ahead(items))
        self.assertTrue(engine.background.wait_idle())
        engine.extractor.extract(items)
        items[1]["content"] = items[1]["content"].replace("39", "45")
        result = engine.compress(items)
        self.assertEqual(result.metrics.path_taken, "deterministic_structural_fold")
        self.assertIn("ticket = 45", result.ledger_text)

    def test_parallel_and_cached_dissection(self):
        clear_dissect_cache()
        detector = TokenDissector(parallel_min_chars=4)
        self.assertTrue(detector.dissect(history()).parallel_used)
        self.assertEqual(detector.dissect(history()).cache_hits, len(history()))

    def test_long_histories(self):
        rows = [message("system", "Remember schedules.")]
        rows.extend(message("user", f"Route {n} = R{n}\n" + "timetable\n" * 500) for n in range(60))
        rows.extend([message("assistant", "Done."), message("user", "List all routes.")])
        result = InstantCompactor(protect_last_n=2).compress(rows)
        self.assertEqual(len(result.extraction.active_kv), 60)
        for n in range(60):
            self.assertIn(f"route {n} = R{n}", result.ledger_text)
        self.assertLess(result.metrics.tokens_after, result.metrics.tokens_before)

    def test_tool_group_straddling_boundary(self):
        rows = history()[:3]
        rows.append(message("assistant", "", tool_calls=[{"id": "a"}, {"id": "b"}]))
        rows.append(message("tool", "one", tool_call_id="a"))
        rows.append(message("tool", "two", tool_call_id="b"))
        rows.append(message("user", "Continue"))
        result = InstantCompactor(protect_last_n=2).compress(rows)
        for row in rows[-4:]:
            self.assertIn(row, result.messages)

    def test_redaction_and_reversible_journal(self):
        original = "\n".join(["password" + " = " + "synthetic-only", "repeated output\n" * 90])
        messages = [
            message("system", "s"),
            message("assistant", "", tool_calls=[{"id": "sample"}]),
            message("tool", original, tool_call_id="sample"),
        ] + history()[-2:]
        with tempfile.TemporaryDirectory() as root:
            engine = InstantCompactor(protect_last_n=2, spill_dir=Path(root))
            result = engine.compress(messages)
            self.assertEqual(result.metrics.path_taken, "micro_compact_only")
            self.assertNotIn("synthetic-only", json.dumps(result.messages))
            digest = next(iter(engine.micro._memory_spills))
            self.assertEqual(MicroCompactor(spill_dir=root).read_spill(digest), original)

    def test_reversible_line_folding(self):
        for n in (0, 2, 20, 100000):
            text = "ordinary input line\r\n" * n
            folded, changed = rle_fold_lines(text)
            self.assertEqual(rle_expand_lines(folded) if changed else folded, text)


class StorageTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.base = Path(root.name)
        self.store = self.base / "sample #2.jsonl"

    def test_sqlite_and_linear_agree(self):
        facts.add_batch(self.store, [("T", "Trip = bus"), ("U", "Trip = rail"), ("U", "Straße")])
        for term in ("trip", "bus", "rail", "ra", "rass"):
            self.assertEqual(
                facts.recall_indexed(self.store, term, 3),
                facts.recall(facts.read_facts(self.store), term, 3),
            )
        self.assertEqual(facts.recall_indexed(self.store, "trip", 1)[0].text, "Trip = rail")

    def test_snapshot_does_not_override_edits(self):
        facts.add(self.store, "T", "sample = four")
        facts.ensure_index(self.store)
        snapshot = facts.snapshot(self.store)
        snapshot[0] = facts.Fact("T", "sample = five", facts.encode("T", "sample = five"))
        self.assertEqual(facts.recall(snapshot, "sample", 1)[0].text, "sample = five")

    def test_partial_store_rejected(self):
        self.store.write_bytes(b'{"trust":"U","text":"hello"}')
        with self.assertRaises(ValueError):
            facts.add(self.store, "T", "demo")
        self.assertEqual(self.store.read_bytes(), b'{"trust":"U","text":"hello"}')

    def test_parallel_adds(self):
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(lambda n: facts.add(self.store, "T", f"sample {n}"), range(12)))
        self.assertEqual(len(facts.snapshot(self.store)), 12)

    def test_rebuild_corrupt_sidecar(self):
        facts.add(self.store, "T", "sample")
        facts.index_path_for(self.store).write_bytes(b"bad index")
        self.assertEqual(facts.recall_indexed(self.store, "sample", 1)[0].text, "sample")

    def test_file_search_and_rebuild_rollback(self):
        path = self.base / "src"
        path.mkdir()
        db = self.base / "files.sqlite"
        (path / "train.py").write_text("def findPlatform():\n    return 42\n")
        (path / ".hidden.py").write_text("def ignore(): pass")
        self.assertEqual(workspace.build_index(path, db), 1)
        with patch.object(workspace, "_record", side_effect=OSError("unavailable")):
            with self.assertRaises(OSError):
                workspace.build_index(path, db)
        self.assertEqual(workspace.search(db, "find platform")[0]["path"], "train.py")
        self.assertEqual(workspace.search(db, "ignore"), [])


if __name__ == "__main__":
    unittest.main()

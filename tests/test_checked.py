import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from context_vault import InstantCompactor, checked_compress, workspace
from context_vault.checked import _retained

EXAMPLE = Path(__file__).resolve().parents[1] / "example.json"


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.rows = json.loads(EXAMPLE.read_text(encoding="utf-8"))
        self.memory = InstantCompactor(protect_last_n=2, threshold_tokens=20)

    def test_loss_falls_back(self):
        result = checked_compress(self.memory, self.rows, pins=[2])
        self.assertTrue(result["guard"]["fallback"])
        self.assertLess(result["guard"]["candidate_tokens"], result["metrics"]["tokens_before"])
        self.assertEqual(result["metrics"]["tokens_saved"], 0)
        self.assertEqual(result["messages"], self.rows)

    def test_prepared_history(self):
        self.assertTrue(self.memory.maybe_prepare_ahead(self.rows))
        self.assertTrue(self.memory.background.wait_idle())
        result = checked_compress(self.memory, self.rows, pins=[5, 0])
        self.assertFalse(result["guard"]["fallback"])
        self.assertGreater(result["metrics"]["tokens_saved"], 0)

    def test_distinct_in_order(self):
        a = {"role": "user", "content": "8"}
        b = {"role": "assistant", "content": "8"}
        self.assertFalse(_retained([a], [b]))
        self.assertFalse(_retained([a, a], [a]))
        self.assertFalse(_retained([a, b], [b, a]))
        self.assertTrue(_retained([a, a], [a, b, a]))
        self.assertFalse(_retained([dict(a, flag=True)], [dict(a, flag=1)]))
        self.assertFalse(_retained([dict(a, n=1)], [dict(a, n=1.0)]))

    def test_invalid_pins(self):
        for pins in ([-1], [6], [0, 0], [True], ["2"]):
            with self.assertRaises(ValueError):
                checked_compress(self.memory, self.rows, pins=pins)

    def test_cli_no_text(self):
        result = subprocess.run([sys.executable, "-B", "-m", "context_vault", str(EXAMPLE),
                                 "--tail", "2", "--pin", "2", "--stats-only"],
                                check=True, capture_output=True)
        data = json.loads(result.stdout)
        self.assertNotIn("messages", data)
        self.assertNotIn(b"Departure", result.stdout)
        self.assertTrue(data["guard"]["fallback"])


class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.db = self.root / "catalog.db"
        for i in range(60):
            (self.root / f"sample_{i}.py").write_text(f"def lookupCase_{i % 4}(): pass")
        (self.root / "case.md").write_text("Guide")
        workspace.build_index(self.root, self.db)

    def test_matches_original_ranking(self):
        queries = ["lookup case", "case", "sample 21", "lookupCase_1", "1 1", "missing"]
        indexed = [workspace.search(self.db, q, 60) for q in queries]
        self.assertEqual(indexed[1][0]["path"], "case.md")
        with closing(sqlite3.connect(self.db)) as conn, conn:
            conn.execute("DROP TABLE source_postings")
        self.assertEqual(indexed, [workspace.search(self.db, q, 60) for q in queries])

    def test_rebuild_and_failure(self):
        (self.root / "case.md").unlink()
        with patch.object(workspace, "_record", side_effect=OSError):
            with self.assertRaises(OSError):
                workspace.build_index(self.root, self.db)
        self.assertEqual(workspace.search(self.db, "case")[0]["path"], "case.md")
        workspace.build_index(self.root, self.db)
        self.assertNotEqual(workspace.search(self.db, "case")[0]["path"], "case.md")

    def test_legacy_writer_invalidates_postings(self):
        with closing(sqlite3.connect(self.db)) as conn, conn:
            conn.execute("UPDATE source_catalog SET terms='archive' WHERE path='case.md'")
        self.assertEqual(workspace.search(self.db, "archive")[0]["path"], "case.md")
        self.assertNotEqual(workspace.search(self.db, "case")[0]["path"], "case.md")

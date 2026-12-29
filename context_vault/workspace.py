"""Index relative source paths and public symbol names in a local SQLite database."""
from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
from contextlib import closing
from pathlib import Path

SKIP = {"node_modules", "build", "dist", "vendor", "__pycache__", "venv", "target"}
SOURCES = {".py", ".js", ".jsx", ".ts", ".tsx", ".go", ".rs", ".cpp", ".java", ".rb"}
DOCS = {".md", ".rst"}
SYMBOL = re.compile(
    r"^\s*(?:(?:export|public|pub|async)\s+)*"
    r"(?:class|def|function|interface|struct|fn|func)\s+([a-zA-Z][a-zA-Z0-9_]*)",
    re.MULTILINE,
)
WORD = re.compile(r"[^\W_]+")


def _terms(text: str) -> set[str]:
    words = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", text)
    return set(WORD.findall(words.casefold()))


def _record(path: Path, relative: str) -> tuple[str, str, str]:
    category = "documentation" if path.suffix.lower() in DOCS else "source"
    if any(part in {"test", "tests", "spec"} for part in Path(relative).parts):
        category = "tests"
    terms = _terms(relative)
    if category != "documentation":
        with path.open("rb") as stream:
            prefix = stream.read(65536).decode("utf-8", errors="ignore")
        for name in SYMBOL.findall(prefix):
            terms.update(_terms(name))
    return relative, category, " ".join(sorted(terms))


def _source_paths(root: Path):
    def fail(error):
        raise error

    for directory, subdirs, names in os.walk(root, onerror=fail):
        parent = Path(directory)
        subdirs[:] = sorted(
            name for name in subdirs
            if name.casefold() not in SKIP and not name.startswith(".")
            and not (parent / name).is_symlink()
            and (parent / name).resolve().is_relative_to(root)
        )
        for name in sorted(names):
            path = parent / name
            if name.startswith(".") or path.suffix.lower() not in SOURCES | DOCS:
                continue
            if path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(root):
                yield path


def build_index(root: Path, database: Path) -> int:
    """Replace a source catalog in one transaction, preserving prior rows on failure."""
    root = Path(root).resolve(strict=True)
    if not root.is_dir():
        raise NotADirectoryError(root)
    with closing(sqlite3.connect(database)) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        connection.execute(
            "CREATE TABLE IF NOT EXISTS source_catalog ("
            "path TEXT PRIMARY KEY, category TEXT, terms TEXT)"
        )
        connection.execute("DELETE FROM source_catalog")
        catalog = (_record(p, p.relative_to(root).as_posix()) for p in _source_paths(root))
        connection.executemany("INSERT INTO source_catalog VALUES (?, ?, ?)", catalog)
        connection.execute(
            "CREATE TABLE IF NOT EXISTS source_postings ("
            "term TEXT, path TEXT, weight INTEGER, PRIMARY KEY (term, path)) WITHOUT ROWID"
        )
        connection.execute("DELETE FROM source_postings")
        # A legacy build can replace source_catalog without updating the index.
        # Invalidate it on writes and mark it ready only at the end of this transaction.
        connection.execute("CREATE TABLE IF NOT EXISTS source_index_state (ready INTEGER)")
        connection.execute("DELETE FROM source_index_state")
        for event in ("insert", "delete", "update"):
            connection.execute(
                f"CREATE TRIGGER IF NOT EXISTS source_changed_{event} AFTER {event} "
                "ON source_catalog BEGIN DELETE FROM source_index_state; END"
            )
        rows = connection.execute("SELECT path, terms FROM source_catalog")

        def postings():
            for path, words in rows:
                stem = _terms(Path(path).stem)
                for word in words.split():
                    yield word, path, 3 + int(word in stem)

        connection.executemany("INSERT INTO source_postings VALUES (?, ?, ?)", postings())
        connection.execute("INSERT INTO source_index_state VALUES (1)")
        return connection.execute("SELECT count(*) FROM source_catalog").fetchone()[0]


def search(database: Path, query: str, limit: int = 5) -> list[dict]:
    """Rank by matching path and symbol words, breaking ties by path."""
    terms = _terms(query)
    if not terms or type(limit) is not int or limit <= 0:
        raise ValueError("supply search words and a positive limit")
    uri = Path(database).resolve().as_uri() + "?mode=ro"
    results = []
    with closing(sqlite3.connect(uri, uri=True)) as connection:
        connection.execute("BEGIN")
        indexed = connection.execute(
            "SELECT count(*) FROM sqlite_master WHERE type='table' "
            "AND name IN ('source_postings', 'source_index_state')"
        ).fetchone()[0] == 2
        if indexed and len(terms) <= 500 and connection.execute(
                "SELECT 1 FROM source_index_state WHERE ready = 1").fetchone():
            params = ",".join("?" for _ in terms)
            rows = connection.execute(
                "SELECT p.path, c.category, SUM(p.weight) AS score "
                "FROM source_postings AS p JOIN source_catalog AS c ON c.path = p.path "
                f"WHERE p.term IN ({params}) GROUP BY p.path "
                "ORDER BY score DESC, p.path LIMIT ?",
                [*terms, min(limit, 2**63 - 1)],
            )
            return [{"path": path, "category": category, "score": score}
                    for path, category, score in rows]
        # Support catalogs built by the original release and large query lists.
        for path, category, words in connection.execute("SELECT * FROM source_catalog"):
            hits = len(terms.intersection(words.split()))
            if hits:
                score = 3 * hits + len(terms.intersection(_terms(Path(path).stem)))
                results.append({"path": path, "category": category, "score": score})
    return sorted(results, key=lambda row: (-row["score"], row["path"]))[:limit]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, required=True)
    action = parser.add_subparsers(dest="command", required=True)
    action.add_parser("build").add_argument("root", type=Path)
    find = action.add_parser("search")
    find.add_argument("query")
    find.add_argument("--limit", type=int, default=5)
    args = parser.parse_args()
    try:
        if args.command == "build":
            result = {"indexed": build_index(args.root, args.db)}
        else:
            result = search(args.db, args.query, args.limit)
        print(json.dumps(result))
    except (OSError, sqlite3.Error, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()

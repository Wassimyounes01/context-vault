"""A byte-bounded JSONL fact store with a SQLite inverted-token sidecar."""

import argparse
import hashlib
import io
import json
import os
import re
import sqlite3
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import NamedTuple

BYTE_LIMIT = 512 * 1024
RANK = {"A": 0, "T": 1, "U": 2}
INDEX_SCHEMA = "context-v1"

# Matches single-line `key = value` or `Entity field = value` facts (1..6 words on LHS).
_KV_EQ_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9_.\-/ ]{0,62}?)\s*=\s*(.+?)\s*$")
_WORD_RE = re.compile(r"\w+")

# Bounded registry mapping live snapshot list ids to their backing store metadata.
_SNAPSHOT_META = {}
_SNAPSHOT_META_LOCK = threading.Lock()
_SNAPSHOT_META_MAX = 32


class Fact(NamedTuple):
    trust: str
    text: str
    line: bytes


def index_path_for(path):
    p = Path(path)
    if p.name.endswith(".jsonl"):
        return p.with_name(p.name[:-6] + ".idx.sqlite")
    return p.with_name(p.name + ".idx.sqlite")


def encode(trust, text):
    data = json.dumps({"trust": trust, "text": text}, ensure_ascii=False, separators=(",", ":"))
    return data.encode("utf-8") + b"\n"


@contextmanager
def store_lock(path):
    """Serialize cooperating CLI readers and writers across atomic replacements."""
    lock = path.with_name(path.name + ".lock")
    auto_remove = getattr(os, "O_TEMPORARY", 0)  # Windows deletes on last close.
    deadline = time.monotonic() + 5
    while True:
        try:
            fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_RDWR | auto_remove, 0o600)
            break
        except (FileExistsError, PermissionError):
            if time.monotonic() >= deadline:
                raise TimeoutError(f"store busy: {lock}") from None
            time.sleep(0.01)
    try:
        yield
    finally:
        os.close(fd)
        if not auto_remove:
            lock.unlink()


def _stat_pair(path):
    try:
        st = Path(path).stat()
        return (int(st.st_mtime_ns), int(st.st_size))
    except OSError:
        return None


def _facts_digest(facts):
    """Order-sensitive content digest over (trust, text) to detect in-place mutation or id() reuse."""
    try:
        h = hashlib.blake2b(digest_size=16)
        h.update(len(facts).to_bytes(4, "little", signed=False))
        for f in facts:
            h.update(f.trust.encode("utf-8", errors="surrogatepass"))
            h.update(b"\x00")
            h.update(f.text.encode("utf-8", errors="surrogatepass"))
            h.update(b"\x01")
        return h.digest()
    except (AttributeError, TypeError, ValueError, OverflowError):
        return None


def _register_snapshot(facts, path, stat_pair):
    if stat_pair is None or not isinstance(path, (str, Path)):
        return
    digest = _facts_digest(facts)
    if digest is None:
        return
    with _SNAPSHOT_META_LOCK:
        if len(_SNAPSHOT_META) >= _SNAPSHOT_META_MAX:
            _SNAPSHOT_META.clear()
        _SNAPSHOT_META[id(facts)] = (Path(path), stat_pair[0], stat_pair[1], len(facts), digest)


def _index_is_fresh(idx_path, stat_pair):
    if stat_pair is None or not idx_path.is_file():
        return False
    conn = None
    try:
        conn = sqlite3.connect(idx_path.resolve().as_uri() + "?mode=ro", uri=True, timeout=1.0)
        rows = dict(conn.execute("SELECT key, val FROM meta").fetchall())
        return (
            rows.get("schema") == INDEX_SCHEMA
            and rows.get("mtime_ns") == str(stat_pair[0])
            and rows.get("size") == str(stat_pair[1])
        )
    except sqlite3.Error:
        return False
    finally:
        if conn is not None:
            conn.close()


def _rebuild_index_atomic(path, facts, stat_pair):
    """Build SQLite inverted-token + FTS5 trigram sidecar atomically via temp file + os.replace."""
    p = Path(path)
    if stat_pair is None:
        return None
    idx_path = index_path_for(p)
    best_by_key = {}
    fact_keys = []
    for i, fact in enumerate(facts):
        kv_key = _extract_entity_field(fact.text)
        fact_keys.append(kv_key)
        if kv_key is not None:
            rk = (RANK[fact.trust], i)
            prev = best_by_key.get(kv_key)
            if prev is None or rk > prev:
                best_by_key[kv_key] = rk

    fd, tmp_name = tempfile.mkstemp(prefix=idx_path.name + ".", suffix=".tmp", dir=str(p.parent))
    os.close(fd)
    tmp_path = Path(tmp_name)
    conn = None
    try:
        conn = sqlite3.connect(str(tmp_path), timeout=5.0)
        conn.execute("PRAGMA journal_mode=OFF")
        conn.execute("PRAGMA synchronous=OFF")
        conn.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, val TEXT)")
        conn.execute(
            "CREATE TABLE facts ("
            "idx INTEGER PRIMARY KEY, trust TEXT NOT NULL, rank INTEGER NOT NULL, "
            "kv_key TEXT, is_superseded INTEGER NOT NULL, text TEXT NOT NULL, line BLOB NOT NULL)"
        )
        conn.execute("CREATE TABLE token_postings (token TEXT NOT NULL, idx INTEGER NOT NULL)")
        conn.execute("CREATE VIRTUAL TABLE facts_trigram USING fts5(text, tokenize='trigram')")

        fact_rows = []
        posting_rows = []
        trigram_rows = []
        for i, fact in enumerate(facts):
            kv_key = fact_keys[i]
            is_sup = 1 if (kv_key is not None and best_by_key[kv_key] != (RANK[fact.trust], i)) else 0
            fact_rows.append((i, fact.trust, RANK[fact.trust], kv_key, is_sup, fact.text, fact.line))
            if not is_sup:
                toks = set(_WORD_RE.findall(fact.text.casefold()))
                for tok in toks:
                    posting_rows.append((tok, i))
                trigram_rows.append((i, fact.text.casefold()))

        conn.executemany("INSERT INTO facts VALUES (?, ?, ?, ?, ?, ?, ?)", fact_rows)
        conn.executemany("INSERT INTO token_postings VALUES (?, ?)", posting_rows)
        conn.executemany("INSERT INTO facts_trigram(rowid, text) VALUES (?, ?)", trigram_rows)
        conn.execute("CREATE INDEX idx_token_postings ON token_postings(token, idx)")
        conn.executemany(
            "INSERT INTO meta VALUES (?, ?)",
            [
                ("schema", INDEX_SCHEMA),
                ("mtime_ns", str(stat_pair[0])),
                ("size", str(stat_pair[1])),
                ("count", str(len(facts))),
            ],
        )
        conn.commit()
        conn.close()
        conn = None
        os.replace(tmp_path, idx_path)
        return idx_path
    except Exception:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        tmp_path.unlink(missing_ok=True)
        return None


def ensure_index(path):
    """Ensure SQLite sidecar matches `path` (rebuilds atomically under store_lock if stale)."""
    p = Path(path)
    idx_path = index_path_for(p)
    st = _stat_pair(p)
    if st is None:
        return None
    if _index_is_fresh(idx_path, st):
        return idx_path
    with store_lock(p):
        st = _stat_pair(p)
        if st is None:
            return None
        if _index_is_fresh(idx_path, st):
            return idx_path
        loaded = read_facts(p)
        return _rebuild_index_atomic(p, loaded, st)


def snapshot(path):
    p = Path(path)
    with store_lock(p):
        facts = read_facts(p)
        st = _stat_pair(p)
        if st is not None and index_path_for(p).is_file():
            idx_path = index_path_for(p)
            if not _index_is_fresh(idx_path, st):
                _rebuild_index_atomic(p, facts, st)
    _register_snapshot(facts, p, st)
    return facts


def validate(trust, text):
    if trust not in ("U", "T", "A") or not isinstance(text, str) or not text.strip():
        raise ValueError("expected trust U, T or A and nonblank text")
    text.encode("utf-8")  # Reject unpaired surrogates, including JSON escapes.


def fields(pairs):
    row = dict(pairs)
    if len(pairs) != 2 or row.keys() != {"trust", "text"}:
        raise ValueError("expected only trust and text")
    validate(row["trust"], row["text"])
    return row


def read_facts(path):
    try:
        with path.open("rb") as stream:
            raw = stream.read(BYTE_LIMIT + 1)
    except FileNotFoundError:
        return []
    if len(raw) > BYTE_LIMIT:
        raise ValueError("existing store exceeds byte budget")
    facts = []
    for number, line in enumerate(io.BytesIO(raw), 1):
        try:
            row = json.loads(line.decode("utf-8"), object_pairs_hook=fields)
            if not isinstance(row, dict) or not line.endswith(b"\n"):
                raise ValueError("expected a complete JSONL record")
        except (ValueError, RecursionError):
            raise ValueError(f"invalid store at line {number}; no changes made") from None
        facts.append(Fact(**row, line=line))
    return facts


def stats(facts):
    return {
        "facts": len(facts),
        "bytes_used": sum(len(f.line) for f in facts),
        "byte_limit": BYTE_LIMIT,
        "by_trust": {ring: sum(f.trust == ring for f in facts) for ring in "UTA"},
    }


def commit(path, payload):
    """Replace only after writing the full snapshot in the same directory."""
    stream = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    tmp_path = Path(stream.name)
    try:
        with stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp_path, path)
    finally:
        tmp_path.unlink(missing_ok=True)


def _maybe_refresh_existing_index(path, facts):
    p = Path(path)
    if index_path_for(p).is_file():
        st = _stat_pair(p)
        if st is not None:
            _rebuild_index_atomic(p, facts, st)


def add(path, trust, text):
    path = Path(path)
    with store_lock(path):
        res, facts = _add_locked(path, trust, text, return_facts=True)
        if res.get("status") == "added":
            _maybe_refresh_existing_index(path, facts)
        return res


def add_batch(path, items):
    """Atomically store multiple (trust, text) facts under a single lock and commit."""
    path = Path(path)
    if not items:
        return {"status": "unchanged", "added": 0, "evicted": 0}
    with store_lock(path):
        facts = read_facts(path)
        added = 0
        total_evicted = 0
        changed = False
        for trust, text in items:
            validate(trust, text)
            line = encode(trust, text)
            if len(line) > BYTE_LIMIT:
                continue
            existing = next((f for f in facts if f.text == text), None)
            if existing is not None and RANK[existing.trust] >= RANK[trust]:
                continue
            keep = [f for f in facts if f.text != text]
            required = sum(len(f.line) for f in keep) + len(line)
            victims = set()
            if required > BYTE_LIMIT:
                cannot_evict = False
                for i, f in sorted(enumerate(keep), key=lambda item: RANK[item[1].trust]):
                    if RANK[f.trust] > RANK[trust]:
                        cannot_evict = True
                        break
                    victims.add(i)
                    required -= len(f.line)
                    if required <= BYTE_LIMIT:
                        break
                if cannot_evict:
                    continue
            facts = [f for i, f in enumerate(keep) if i not in victims] + [Fact(trust, text, line)]
            added += 1
            total_evicted += len(victims)
            changed = True
        if changed:
            payload = b"".join(f.line for f in facts)
            commit(path, payload)
            _maybe_refresh_existing_index(path, facts)
        return {
            "status": "added" if changed else "unchanged",
            "added": added,
            "evicted": total_evicted,
            "bytes_used": sum(len(f.line) for f in facts),
        }


def _add_locked(path, trust, text, return_facts=False):
    validate(trust, text)
    line = encode(trust, text)
    if len(line) > BYTE_LIMIT:
        raise ValueError("fact exceeds the entire byte budget")

    facts = read_facts(path)
    # Only a higher-trust source may promote an identical fact.
    for f in facts:
        if f.text == text and RANK[f.trust] >= RANK[trust]:
            used = sum(len(row.line) for row in facts)
            res = {"status": "unchanged", "trust": f.trust, "bytes_used": used}
            return (res, facts) if return_facts else res
    keep = [f for f in facts if f.text != text]
    required = sum(len(f.line) for f in keep) + len(line)
    victims = set()
    # Stable sort: file order is oldest first, independent of wall-clock changes.
    if required > BYTE_LIMIT:
        for i, f in sorted(enumerate(keep), key=lambda item: RANK[item[1].trust]):
            if RANK[f.trust] > RANK[trust]:
                raise ValueError("insufficient space: higher-trust facts are protected")
            victims.add(i)
            required -= len(f.line)
            if required <= BYTE_LIMIT:
                break

    new_facts = [f for i, f in enumerate(keep) if i not in victims] + [Fact(trust, text, line)]
    payload = b"".join(f.line for f in new_facts)
    commit(path, payload)
    res = {"status": "added", "trust": trust, "evicted": len(victims), "bytes_used": len(payload)}
    return (res, new_facts) if return_facts else res


def _extract_entity_field(text):
    """Return normalized entity+field key for `key=value` / `Entity field = value` facts, else None."""
    if "\n" in text or "\r" in text:
        return None
    m = _KV_EQ_RE.match(text)
    if not m:
        return None
    lhs = " ".join(m.group(1).casefold().split())
    rhs = m.group(2).strip()
    if not lhs or not rhs or len(lhs.split()) > 6:
        return None
    return lhs


def _score_fact_row(idx, trust_rank, kv_key, text, raw_query, norm_query, terms, n_terms):
    low_text = text.casefold()
    phrase = norm_query in low_text or raw_query in low_text
    fact_terms = set(_WORD_RE.findall(low_text)) if terms else set()
    overlap = len(terms.intersection(fact_terms)) if terms else 0
    if not (phrase or overlap):
        return None

    full_coverage = n_terms > 0 and overlap == n_terms
    key_in_query = False
    if kv_key is not None:
        if kv_key == norm_query:
            key_in_query = True
        elif len(_WORD_RE.findall(kv_key)) >= 2:
            key_in_query = bool(
                re.search(r"(?<!\w)" + re.escape(kv_key) + r"(?!\w)", norm_query)
            )
    strong_match = n_terms >= 2 and (phrase or full_coverage or key_in_query)
    return (int(strong_match), int(phrase), overlap, trust_rank, idx)


def _recall_via_sqlite(idx_path, raw_query, norm_query, terms, n_terms, limit):
    # Trigram tokenizer requires >= 3 characters for substring fallback; very short
    # queries without token matches fall back safely to linear scan.
    if len(norm_query) < 3 or raw_query != norm_query:
        return None
    conn = None
    try:
        conn = sqlite3.connect(idx_path.resolve().as_uri() + "?mode=ro", uri=True, timeout=1.0)
        cand_ids = set()
        if terms:
            placeholders = ",".join("?" * len(terms))
            for (fid,) in conn.execute(
                f"SELECT DISTINCT idx FROM token_postings WHERE token IN ({placeholders})",
                tuple(terms),
            ):
                cand_ids.add(fid)
        quoted = '"' + norm_query.replace('"', '""') + '"'
        for (fid,) in conn.execute(
            "SELECT rowid FROM facts_trigram WHERE facts_trigram MATCH ?",
            (quoted,),
        ):
            cand_ids.add(fid)

        if not cand_ids:
            return []

        id_list = sorted(cand_ids)
        hits = []
        # Query in chunks <= 900 to stay under SQLite parameter limits.
        for off in range(0, len(id_list), 900):
            chunk = id_list[off : off + 900]
            ph = ",".join("?" * len(chunk))
            for idx, trust, rank, kv_key, text, line in conn.execute(
                f"SELECT idx, trust, rank, kv_key, text, line "
                f"FROM facts WHERE idx IN ({ph}) AND is_superseded = 0",
                tuple(chunk),
            ):
                score = _score_fact_row(idx, rank, kv_key, text, raw_query, norm_query, terms, n_terms)
                if score is not None:
                    hits.append((score, Fact(trust, text, bytes(line))))
        hits.sort(key=lambda item: item[0], reverse=True)
        return [fact for _, fact in hits[:limit]]
    except sqlite3.Error:
        return None
    finally:
        if conn is not None:
            conn.close()


def recall_indexed(path, query, limit):
    """Query `path` directly via its SQLite sidecar (building atomically if needed)."""
    raw_query = query.strip().casefold()
    if not raw_query or limit < 1:
        raise ValueError("supply a nonempty query and a positive limit")
    norm_query = " ".join(raw_query.split())
    terms = set(_WORD_RE.findall(norm_query))
    n_terms = len(terms)
    p = Path(path)
    idx_path = ensure_index(p)
    if idx_path is not None:
        res = _recall_via_sqlite(idx_path, raw_query, norm_query, terms, n_terms, limit)
        if res is not None:
            return res
    return recall(snapshot(p), query, limit)


def recall(facts, query, limit):
    raw_query = query.strip().casefold()
    if not raw_query or limit < 1:
        raise ValueError("supply a nonempty query and a positive limit")
    norm_query = " ".join(raw_query.split())
    terms = set(_WORD_RE.findall(norm_query))
    n_terms = len(terms)

    # Use SQLite sidecar ONLY when `facts` matches the exact unmodified snapshot digest.
    with _SNAPSHOT_META_LOCK:
        meta = _SNAPSHOT_META.get(id(facts))
    if meta is not None:
        store_path, mtime_ns, size, snap_len, snap_digest = meta
        if len(facts) == snap_len and _facts_digest(facts) == snap_digest:
            idx_path = index_path_for(store_path)
            if _index_is_fresh(idx_path, (mtime_ns, size)):
                res = _recall_via_sqlite(idx_path, raw_query, norm_query, terms, n_terms, limit)
                if res is not None:
                    return res

    # Linear scan fallback (exact parity for synthetic/in-memory lists and short-query substrings).
    best_by_key = {}
    fact_keys = []
    for i, fact in enumerate(facts):
        kv_key = _extract_entity_field(fact.text)
        fact_keys.append(kv_key)
        if kv_key is not None:
            rank_key = (RANK[fact.trust], i)
            prev = best_by_key.get(kv_key)
            if prev is None or rank_key > prev:
                best_by_key[kv_key] = rank_key

    hits = []
    for i, fact in enumerate(facts):
        kv_key = fact_keys[i]
        if kv_key is not None and best_by_key[kv_key] != (RANK[fact.trust], i):
            continue

        score = _score_fact_row(i, RANK[fact.trust], kv_key, fact.text, raw_query, norm_query, terms, n_terms)
        if score is not None:
            hits.append((score, fact))

    hits.sort(key=lambda item: item[0], reverse=True)
    return [fact for _, fact in hits[:limit]]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--store", type=Path, required=True, help="JSONL fact file")
    commands = parser.add_subparsers(dest="command", required=True)
    write = commands.add_parser("add", help="store one fact")
    write.add_argument("--trust", required=True, choices=("U", "T", "A"))
    write.add_argument("--text", required=True)
    find = commands.add_parser("recall", help="return ranked matches as JSON lines")
    find.add_argument("--query", required=True)
    find.add_argument("--limit", type=int, default=14)
    commands.add_parser("stats", help="report physical bytes and counts by trust")
    args = parser.parse_args()
    try:
        if args.command == "add":
            print(json.dumps(add(args.store, args.trust, args.text)))
        elif args.command == "recall":
            for fact in recall_indexed(args.store, args.query, args.limit):
                sys.stdout.buffer.write(fact.line)
        else:
            print(json.dumps(stats(snapshot(args.store))))
    except (OSError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()

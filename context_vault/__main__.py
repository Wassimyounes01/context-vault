"""Compile a JSON array of role/content messages into a compact conversation."""
import argparse
import json
import sys
from pathlib import Path

from .compact import InstantCompactor
from .checked import checked_compress


def positive_int(text: str) -> int:
    value = int(text)
    if value <= 0:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return value


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", nargs="?", type=Path, help="UTF-8 input file, or standard input if omitted")
    parser.add_argument("--target", type=positive_int, default=24000, help="soft token budget")
    parser.add_argument("--tail", type=positive_int, default=8, help="recent rows to protect (minimum two)")
    parser.add_argument("--spill-dir", type=Path, help="persist original folded tool text for retrieval")
    parser.add_argument("--pin", action="append", type=int, default=[],
                        help="require an intact message by zero-based index, repeatable")
    parser.add_argument("--stats-only", action="store_true", help="omit conversation text")
    args = parser.parse_args()
    try:
        raw = args.source.read_text(encoding="utf-8-sig") if args.source else sys.stdin.read()
        rows = json.loads(raw)
        if not isinstance(rows, list) or not all(
            isinstance(row, dict)
            and row.get("role") in ("system", "user", "assistant", "tool")
            and isinstance(row.get("content"), str)
            for row in rows
        ):
            raise ValueError("expected a JSON list of role and text content objects")
        compactor = InstantCompactor(
            target_tokens=args.target,
            protect_last_n=args.tail,
            spill_dir=args.spill_dir,
        )
        report = checked_compress(compactor, rows, pins=args.pin)
        if args.stats_only:
            del report["messages"]
        print(json.dumps(report, indent=2))
    except (ValueError, OSError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()

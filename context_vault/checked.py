"""Check complete evidence rows before returning a smaller message history."""
import json
from dataclasses import asdict


def _retained(required, candidate):
    def encode(row):
        return json.dumps(row, sort_keys=True, allow_nan=False, separators=(",", ":"))

    # JSON booleans and numbers have distinct meanings even when Python equates them.
    remaining = (encode(row) for row in candidate)
    return all(encode(item) in remaining for item in required)


def checked_compress(memory, history, *, pins=()):
    """Return messages and metrics. Fall back if a required row was changed or lost."""
    pins = list(pins)
    if any(type(i) is not int or not 0 <= i < len(history) for i in pins):
        raise ValueError("each pin must be an existing zero-based message index")
    if len(set(pins)) != len(pins):
        raise ValueError("duplicate message pin")
    result = memory.compress(history)
    metrics = asdict(result.metrics)
    output = result.messages
    report = {"messages": output, "metrics": metrics}
    if not pins:
        return report
    preserved = _retained((history[i] for i in sorted(pins)), output)
    report["guard"] = {"required": len(pins), "fallback": not preserved,
                       "candidate_tokens": metrics["tokens_after"],
                       "candidate_path": metrics["path_taken"]}
    if not preserved:
        report["messages"] = list(history)
        metrics.update(path_taken="original_for_pins", tokens_after=metrics["tokens_before"],
                       tokens_saved=0, messages_after=len(history), tool_outputs_folded=0,
                       ledger_chars=0, prefix_preserved=True, rle_lines_collapsed=0,
                       duplicate_reads_folded=0)
    return report

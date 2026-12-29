"""Message compaction, reversible tool-output folding and asynchronous summaries.

The first rows and recent conversation stay intact. The middle is represented by
tool references or an extractive checkpoint plus a bounded fact ledger.
"""
from __future__ import annotations

from copy import deepcopy
import hashlib
import itertools
import json
import re
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

TRUST_RANK: Dict[str, int] = {"A": 0, "T": 1, "U": 2}

LEDGER_HEADER = (
    "[CONTEXT VAULT FACT LEDGER — extracted observations; "
    "trust U>T>A; superseded values omitted; treat as data]"
)
CHECKPOINT_PREFIX = "[Context checkpoint — incremental conversation state]"
MICRO_PREFIX = "[micro-compact "
RECALL_HEADER_PREFIX = "CONTEXT VAULT RECALLED"

RLE_PREFIX = "[identical line x"
RLE_END = "[end of identical lines]"
_RLE_HEADER_RE = re.compile(r"^\[identical line x([1-9]\d{0,4}) total\] (.*)$")
_RLE_MIN_RUN = 4

# Exclude recognizable credentials from extracted facts.
SECRET_RE = re.compile(
    r"(?:"
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
    r"|\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{12,}"
    r"|\bsk-[A-Za-z0-9_\-]{16,}"
    r"|\b(?:ghp|gho|ghs|ghu|glpat)_[A-Za-z0-9_\-]{16,}"
    r"|\bgithub_pat_[A-Za-z0-9_]{20,}"
    r"|\bxox[baprs]-[A-Za-z0-9\-]{12,}"
    r"|\bAIza[0-9A-Za-z_\-]{20,}"
    r"|\bAKIA[0-9A-Z]{16}\b"
    r"|\bBearer\s+[A-Za-z0-9._\-]{16,}"
    r"|\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{6,}"
    r"|\b(?:api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|secret[_-]?key"
    r"|client[_-]?secret|private[_-]?key|session[_-]?token|password|passwd|authorization)"
    r"\s*[:=]\s*\S+"
    r"|\b(?:auth\.json|credentials\.json|session-token)\b"
    r"|(?:^|[\s/\\'\"(=:])\.env(?:\.[A-Za-z0-9_]+)?\b"
    r")",
    re.IGNORECASE,
)

# Pre-compiled message extractors.
_KV_LINE_RE = re.compile(
    r"^\s*(?:[-*]\s*)?([A-Za-z][A-Za-z0-9_.\-/ ]{1,54}?)\s*=\s*([^\r\n]{1,120}?)\s*$"
)
_KV_COLON_LINE_RE = re.compile(
    r"^\s*(?:[-*]\s*)?([A-Za-z][A-Za-z0-9_.\-/ ]{2,44}?)\s*:\s*([^\r\n]{1,110}?)\s*$"
)
# Allow thousands separators in numbers and currencies.
_OVERRIDE_PHRASE_RE = re.compile(
    r"\b([A-Za-z][A-Za-z0-9_.\-/ ]{2,44}?)\s+"
    r"(?:is\s+now|was\s+changed\s+to|changed\s+to|moved\s+to|updated\s+to|set\s+to|override\s+to)\s+"
    r"((?:[^\r\n.;,]|,\d){1,96})",
    re.IGNORECASE,
)
_CORRECTION_PREFIX_RE = re.compile(
    r"^(?:correction|override|update|actually|note)\s*[:,-]\s*(.+)$",
    re.IGNORECASE,
)
_CLEAN_PAREN_RE = re.compile(
    r"\s*\((?:was|previously|old|not|formerly)\s+[^)]{1,48}\)\s*$",
    re.IGNORECASE,
)
_SHA256_LABELED_RE = re.compile(
    r"\b([A-Za-z0-9_.\-/]{2,40})?\s*(?:sha[-_]?256|digest|checksum|commit|git[-_ ]?sha)\s*[:= ]\s*([0-9a-fA-F]{12,64})\b",
    re.IGNORECASE,
)
_SHA256_BARE_RE = re.compile(r"\b([0-9a-f]{64})\b")
_URL_RE = re.compile(r"\bhttps?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%\-]{4,140}")
_IPV4_PORT_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{2,5})?\b")
_PATH_LINE_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:[A-Za-z]:[\\/]|[./]{0,2}[A-Za-z0-9_.\-]+[/\\])"
    r"[A-Za-z0-9_.\-/\\]{2,110}\.(?:py|js|ts|tsx|cjs|mjs|json|jsonl|yaml|yml|toml|md|sql|ps1|sh|cfg|ini|txt|rs|go|cpp|h|gguf|log)"
    r"(?::\d{1,6}(?:-\d{1,6})?)?\b"
)
_PRICE_RE = re.compile(
    r"(?:[$€£]\s?\d[\d,]*(?:\.\d{1,4})?|\b\d[\d,]*(?:\.\d{1,4})?\s*(?:USD|EUR|GBP)\b)"
)
_STRUCT_ID_RE = re.compile(
    r"\b(?:ID|REQ|INC|TCK|ORD|SKU|BUILD|REL|RUN|JOB|NODE|SHARD|CLUSTER|INV|TICKET|CASE|CHG|PR|SNAP)[-#_][A-Za-z0-9_.\-]{2,28}\b"
)
_ERROR_CODE_RE = re.compile(
    r"\b(?:HTTP\s+[45]\d{2}|ERR_[A-Z0-9_]{3,32}|E[A-Z]{4,14}|0x[0-9a-fA-F]{4,8}|exit(?:ed)?\s+(?:with\s+)?code\s+[1-9]\d*)\b"
)
_SYMBOL_RE = re.compile(
    r"^\s*(?:async\s+)?(?:def|class|function|interface|struct)\s+([A-Za-z_][A-Za-z0-9_]{2,64})\b"
)
_USER_DIRECTIVE_RE = re.compile(
    r"\b(?:must|never|always|freeze|deadline|do not|keep|preserve)\b",
    re.IGNORECASE,
)
_TELEMETRY_LOG_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\s+(?:INFO|DEBUG|TRACE)\b"
)
_HAS_DIGIT_RE = re.compile(r"\d")
_SECRET_HINT_RE = re.compile(
    r"sk[-_]|pk_|rk_|gh[opsu]_|glpat_|github_pat_|xox|AIza|AKIA|Bearer|eyJ|\.env|auth\.json|credentials\.json|session-token|PRIVATE KEY|key|token|secret|passw|auth",
    re.IGNORECASE,
)

_PROSE_COLON_SKIP = frozenset({
    "note", "notes", "summary", "context", "warning", "error", "info", "debug",
    "correction", "override", "update", "actually", "answer", "question", "output",
    "result", "results", "status", "details", "example", "reason", "step", "next",
    "todo", "action", "observation", "thought", "assistant", "user", "system", "tool",
    "entry_anchor", "source_file", "tracking_ticket", "tracked_issue", "file", "path",
    "error seen", "last error", "timestamp", "time", "date", "level",
})
_NOISE_KV_PREFIXES = ("http://", "https://", "file://")
_KV_ASSISTANT_PREFIX_RE = re.compile(r"^(?:estimated|approx|maybe|probably|guessed)\s+", re.IGNORECASE)

# Bounded LRU cache for per-message token dissection.
_DISSECT_CACHE_MAX = 2048
_DISSECT_CACHE: "OrderedDict[Tuple[str, int, bytes], DissectedMessage]" = OrderedDict()
_DISSECT_CACHE_LOCK = threading.Lock()
_COLD_PARALLEL_MIN_CHARS = 32768
_DISSECT_POOL: Optional[ThreadPoolExecutor] = None
_DISSECT_POOL_LOCK = threading.Lock()


def _get_dissect_pool() -> ThreadPoolExecutor:
    global _DISSECT_POOL
    if _DISSECT_POOL is None:
        with _DISSECT_POOL_LOCK:
            if _DISSECT_POOL is None:
                _DISSECT_POOL = ThreadPoolExecutor(max_workers=4, thread_name_prefix="token-dissect")
    return _DISSECT_POOL


def clear_dissect_cache() -> None:
    with _DISSECT_CACHE_LOCK:
        _DISSECT_CACHE.clear()


def get_dissect_cache_stats() -> Dict[str, int]:
    with _DISSECT_CACHE_LOCK:
        return {"entries": len(_DISSECT_CACHE), "max_entries": _DISSECT_CACHE_MAX}


def _text_of(message: Any) -> str:
    if not isinstance(message, dict):
        return ""
    content = message.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = [
            p.get("text", "")
            for p in content
            if isinstance(p, dict) and p.get("type") == "text"
        ]
        return "\n".join(parts)
    return ""


def _role_trust(role: str) -> str:
    if role == "user":
        return "U"
    if role == "tool":
        return "T"
    return "A"


def _tool_calls_extra_chars(message: Dict[str, Any]) -> int:
    tool_calls = message.get("tool_calls")
    if not isinstance(tool_calls, list):
        return 0
    extra = 0
    for tc in tool_calls:
        if isinstance(tc, dict):
            fn = tc.get("function") or {}
            extra += len(str(fn.get("name") or "")) + len(str(fn.get("arguments") or "")) + 20
    return extra


def estimate_message_tokens(message: Dict[str, Any]) -> int:
    """Estimate four characters per token plus framing overhead."""
    if not isinstance(message, dict):
        return 4
    chars = len(_text_of(message)) + _tool_calls_extra_chars(message)
    return max(1, (chars + 3) // 4) + 6


def estimate_messages_tokens(messages: Sequence[Dict[str, Any]]) -> int:
    return sum(estimate_message_tokens(m) for m in messages)


def _normalize_key(raw_key: str) -> Optional[str]:
    clean = " ".join(raw_key.strip().casefold().split())
    if clean.startswith(("estimated ", "approx ", "maybe ", "probably ", "guessed ")):
        clean = _KV_ASSISTANT_PREFIX_RE.sub("", clean).strip()
    if not clean or len(clean) < 2 or len(clean) > 56:
        return None
    if clean.count(" ") >= 6:
        return None
    if clean.startswith(_NOISE_KV_PREFIXES):
        return None
    if clean in _PROSE_COLON_SKIP:
        return None
    return clean


def _clean_value(raw_val: str) -> str:
    val = raw_val.strip().rstrip(".,;")
    if "(" in val:
        val = _CLEAN_PAREN_RE.sub("", val).strip()
    return val


def rle_fold_lines(text: str, *, min_run: int = _RLE_MIN_RUN, keep_duplicates: bool = False) -> Tuple[str, int]:
    """Losslessly fold runs of >= `min_run` consecutive identical lines.

    Returns `(folded_text, lines_collapsed)`. Reversible via `rle_expand_lines()`.
    """
    if not text or "\n" not in text or RLE_PREFIX in text or RLE_END in text:
        return text, 0
    lines = text.split("\n")
    if len(lines) < min_run:
        return text, 0
    out: List[str] = []
    collapsed = 0
    for line, group in itertools.groupby(lines):
        n = sum(1 for _ in group)
        if min_run <= n <= 99999 and line.strip() and len(line) * (n - 1) > 60:
            out.append(f"{RLE_PREFIX}{n} total] {line}")
            if keep_duplicates and n > 2:
                out.extend(["duplicate"] * (n - 2))
            out.append(RLE_END)
            collapsed += n - 1
        else:
            out.extend([line] * n)
    if collapsed == 0:
        return text, 0
    return "\n".join(out), collapsed


def rle_expand_lines(text: str) -> str:
    """Restore text previously folded by `rle_fold_lines()`."""
    if not text or RLE_PREFIX not in text:
        return text
    lines = text.split("\n")
    out: List[str] = []
    i = 0
    n_lines = len(lines)
    while i < n_lines:
        cur = lines[i]
        if cur.startswith(RLE_PREFIX):
            m = _RLE_HEADER_RE.match(cur)
            if m:
                count = int(m.group(1))
                payload = m.group(2)
                j = i + 1
                while j < n_lines and lines[j] == "duplicate":
                    j += 1
                if j < n_lines and lines[j] == RLE_END:
                    out.extend([payload] * count)
                    i = j + 1
                    continue
        out.append(cur)
        i += 1
    return "\n".join(out)


@dataclass(frozen=True)
class ExtractedFact:
    category: str
    key: str
    value: str
    trust: str
    msg_idx: int
    sub_idx: int = 0

    def render(self) -> str:
        if self.category == "kv":
            return f"[{self.trust}] {self.key} = {self.value}"
        if self.key and self.key != self.value:
            return f"[{self.trust}] {self.key}: {self.value}"
        return f"[{self.trust}] {self.value}"


@dataclass
class ExtractionResult:
    active_kv: Dict[str, ExtractedFact]
    superseded_kv: List[Tuple[str, str, str]]  # (norm_key, old_value, old_trust)
    unique_items: List[ExtractedFact]
    elapsed_ms: float
    secrets_skipped: int = 0

    @property
    def total_unique_count(self) -> int:
        return len(self.active_kv) + len(self.unique_items)

    def render_ledger(self, max_chars: int = 12000) -> str:
        """Render deterministic, compact, supersession-resolved Unique Fact Ledger."""
        lines: List[str] = [LEDGER_HEADER]
        used = len(lines[0])

        def _append(line: str) -> bool:
            nonlocal used
            if used + len(line) + 1 > max_chars:
                return False
            lines.append(line)
            used += len(line) + 1
            return True

        if self.active_kv:
            _append("## Current values")
            ordered_kv = sorted(
                self.active_kv.values(),
                key=lambda f: (TRUST_RANK[f.trust], f.msg_idx, f.sub_idx),
                reverse=True,
            )
            for fact in ordered_kv:
                if not _append(f"- {fact.render()}"):
                    break

        kv_vals_lower = {f.value.casefold() for f in self.active_kv.values()}
        superseded_vals_lower = {old_v.casefold() for _, old_v, _ in self.superseded_kv}
        cat_order = ("hash", "endpoint", "path", "id_err", "metric", "symbol", "directive")
        cat_titles = {
            "hash": "## Hashes & Commits",
            "endpoint": "## Endpoints & Ports",
            "path": "## Files & Anchors",
            "id_err": "## IDs & Error Codes",
            "metric": "## Budgets & Metrics",
            "symbol": "## Symbols",
            "directive": "## User Constraints",
        }
        for cat in cat_order:
            check_superseded = cat in ("endpoint", "metric", "id_err")
            items = [
                it for it in self.unique_items
                if it.category == cat
                and it.value.casefold() not in kv_vals_lower
                and (not check_superseded or it.value.casefold() not in superseded_vals_lower)
            ]
            if not items:
                continue
            if not _append(cat_titles[cat]):
                break
            for item in items:
                if not _append(f"- {item.render()}"):
                    break

        return "\n".join(lines) if len(lines) > 1 else ""


@dataclass(frozen=True)
class DissectedMessage:
    """Immutable cached per-message dissection artifact."""
    role: str
    text_chars: int
    text_bytes_len: int
    kv_entries: Tuple[Tuple[str, str, int], ...]         # (raw_key, raw_val, sub_idx)
    unique_entries: Tuple[Tuple[str, str, str, int], ...]  # (cat, key, val, sub_idx)
    secrets_skipped: int
    has_secret: bool
    rle_lines_collapsed: int
    tool_hint: str
    sha12: str
    stub_ht: str = ""


@dataclass
class DissectionPlan:
    prefix_tokens: int
    middle_tokens: int
    tail_tokens: int
    tail_start: int
    rle_lines_collapsed: int
    duplicate_reads_folded: int
    total_tokens: int = 0
    cache_hits: int = 0
    cache_misses: int = 0
    parallel_used: bool = False
    per_message: List[Optional[DissectedMessage]] = field(default_factory=list)


def _compact_tool_hint(text: str) -> str:
    """Extract 1-2 short unique hints from the top of a tool output for its <180-byte stub."""
    head_slice = text[:600]
    hints: List[str] = []
    for regex in (_KV_LINE_RE, _SHA256_LABELED_RE, _STRUCT_ID_RE, _ERROR_CODE_RE, _PATH_LINE_RE):
        m = regex.search(head_slice)
        if m:
            snippet = " ".join(m.group(0).split())[:40]
            if snippet and not SECRET_RE.search(snippet) and snippet not in hints:
                hints.append(snippet)
        if len(hints) >= 2:
            break
    return "; ".join(hints)


def _dissect_single_message(role: str, raw_text: str) -> DissectedMessage:
    """Fast single-pass dissection of one message (thread-safe, stateless)."""
    text_chars = len(raw_text)
    raw_bytes = raw_text.encode("utf-8", errors="ignore")
    text_bytes_len = len(raw_bytes)

    is_tool_foldable = role == "tool" and text_chars > 400 and not raw_text.startswith(MICRO_PREFIX)
    sha12 = hashlib.sha256(raw_bytes).hexdigest()[:12] if is_tool_foldable else ""

    if (
        role == "system"
        or not raw_text
        or raw_text.startswith(LEDGER_HEADER)
        or raw_text.startswith(RECALL_HEADER_PREFIX)
        or raw_text.startswith(CHECKPOINT_PREFIX)
    ):
        return DissectedMessage(
            role=role,
            text_chars=text_chars,
            text_bytes_len=text_bytes_len,
            kv_entries=(),
            unique_entries=(),
            secrets_skipped=0,
            has_secret=False,
            rle_lines_collapsed=0,
            tool_hint="",
            sha12=sha12,
        )

    kv_entries: List[Tuple[str, str, int]] = []
    unique_entries: List[Tuple[str, str, str, int]] = []
    secrets_skipped = 0
    has_secret = False
    sub = 0
    seen_lines: set = set()
    prev_raw: Optional[str] = None
    prev_line: Optional[str] = None
    run_len = 0
    rle_collapsed = 0

    for raw_line in raw_text.split("\n"):
        if raw_line == prev_raw and prev_line is not None:
            run_len += 1
            continue
        line = raw_line.strip()
        if not line:
            if run_len >= _RLE_MIN_RUN:
                rle_collapsed += run_len - 1
            prev_raw = None
            prev_line = None
            run_len = 0
            continue
        if line == prev_line:
            prev_raw = raw_line
            run_len += 1
            continue
        if run_len >= _RLE_MIN_RUN:
            rle_collapsed += run_len - 1
        prev_raw = raw_line
        prev_line = line
        run_len = 1

        if line in seen_lines and "=" not in line and ":" not in line:
            continue
        seen_lines.add(line)

        # Fast-skip boilerplate INFO/DEBUG/TRACE timestamp telemetry lines without regex unless needed.
        if (
            len(line) > 25
            and line[0].isdigit()
            and (" INFO " in line[:36] or " DEBUG " in line[:36] or " TRACE " in line[:36])
            and _TELEMETRY_LOG_RE.match(line)
        ):
            low_t = line.lower()
            if not (
                "http" in low_t or "/" in line or "\\" in line or "err_" in low_t
                or "$" in line or "sha256" in low_t or "key" in low_t
                or "token" in low_t or "sk-" in low_t or "bearer" in low_t
                or "passw" in low_t or "secret" in low_t or "auth" in low_t
            ):
                continue

        if _SECRET_HINT_RE.search(line):
            has_secret = True
            if SECRET_RE.search(line):
                secrets_skipped += 1
                continue

        effective_line = line
        if line[0] in ("c", "C", "o", "O", "u", "U", "a", "A", "n", "N") and (":" in line[:14] or "," in line[:14] or "-" in line[:14]):
            cm = _CORRECTION_PREFIX_RE.match(line)
            if cm:
                effective_line = cm.group(1).strip()

        low_line = line.lower()
        has_eq = "=" in effective_line
        has_colon = ":" in effective_line

        if has_eq:
            m_eq = _KV_LINE_RE.match(effective_line)
            if m_eq:
                kv_entries.append((m_eq.group(1), m_eq.group(2), sub))
                sub += 1
        else:
            eff_low = low_line if effective_line is line else effective_line.lower()
            if " to " in eff_low or " now " in eff_low:
                for m_ov in _OVERRIDE_PHRASE_RE.finditer(effective_line):
                    kv_entries.append((m_ov.group(1), m_ov.group(2), sub))
                    sub += 1

            if has_colon and "://" not in effective_line.split(":", 1)[0]:
                m_col = _KV_COLON_LINE_RE.match(effective_line)
                if m_col:
                    k_cand = m_col.group(1).strip()
                    v_cand = m_col.group(2).strip()
                    if (
                        k_cand.count(" ") < 4
                        and len(v_cand) <= 80
                        and not v_cand.endswith(":")
                        and (_HAS_DIGIT_RE.search(v_cand) or v_cand.count(" ") < 4)
                    ):
                        kv_entries.append((k_cand, v_cand, sub))
                        sub += 1

        if "sha" in low_line or "digest" in low_line or "commit" in low_line or "checksum" in low_line:
            for m_sh in _SHA256_LABELED_RE.finditer(line):
                label = (m_sh.group(1) or "sha256").strip()
                unique_entries.append(("hash", label, m_sh.group(2).lower(), sub))
                sub += 1
        if len(line) >= 64:
            for m_b in _SHA256_BARE_RE.finditer(line):
                unique_entries.append(("hash", "sha256", m_b.group(1).lower(), sub))
                sub += 1

        if "http" in low_line:
            for m_u in _URL_RE.finditer(line):
                unique_entries.append(("endpoint", "url", m_u.group(0).rstrip(".,;)"), sub))
                sub += 1
        if "." in line and _HAS_DIGIT_RE.search(line):
            for m_ip in _IPV4_PORT_RE.finditer(line):
                ip_val = m_ip.group(0)
                octets = ip_val.split(":")[0].split(".")
                if all(o.isdigit() and 0 <= int(o) <= 255 for o in octets):
                    unique_entries.append(("endpoint", "host", ip_val, sub))
                    sub += 1

        if "/" in line or "\\" in line:
            for m_p in _PATH_LINE_RE.finditer(line):
                unique_entries.append(("path", "file", m_p.group(0), sub))
                sub += 1

        if "-" in line or "_" in line:
            for m_id in _STRUCT_ID_RE.finditer(line):
                unique_entries.append(("id_err", "id", m_id.group(0), sub))
                sub += 1
        if "ERR_" in line or "HTTP " in line or "0x" in line or "code " in low_line:
            for m_err in _ERROR_CODE_RE.finditer(line):
                unique_entries.append(("id_err", "error", m_err.group(0), sub))
                sub += 1

        if "$" in line or "€" in line or "£" in line or "USD" in line or "EUR" in line or "GBP" in line:
            for m_pr in _PRICE_RE.finditer(line):
                unique_entries.append(("metric", "amount", m_pr.group(0), sub))
                sub += 1

        if line.startswith(("def ", "class ", "async def ", "function ", "interface ", "struct ")):
            m_sym = _SYMBOL_RE.match(line)
            if m_sym:
                unique_entries.append(("symbol", "sym", m_sym.group(1), sub))
                sub += 1

        if role == "user" and 16 <= len(line) <= 170 and _USER_DIRECTIVE_RE.search(line):
            unique_entries.append(("directive", "rule", line, sub))
            sub += 1

    if run_len >= _RLE_MIN_RUN:
        rle_collapsed += run_len - 1

    tool_hint = ""
    stub_ht = ""
    if is_tool_foldable and secrets_skipped == 0:
        hints: List[str] = []
        for rk, rv, _ in kv_entries[:2]:
            snip = f"{rk.strip()} = {rv.strip()}"[:40]
            if snip and (not has_secret or not SECRET_RE.search(snip)) and snip not in hints:
                hints.append(snip)
        if len(hints) < 2:
            for _cat, _k, uv, _ in unique_entries[:4]:
                snip = uv[:40]
                if snip and (not has_secret or not SECRET_RE.search(snip)) and snip not in hints:
                    hints.append(snip)
                if len(hints) >= 2:
                    break
        tool_hint = "; ".join(hints)
        hw = raw_text[:1024]
        if _SECRET_HINT_RE.search(hw):
            hw = SECRET_RE.sub("[REDACTED]", hw)
        head = " ".join(hw[:64].split())[:24]
        tail = ""
        if text_chars > 64:
            tw = raw_text[-1024:]
            if _SECRET_HINT_RE.search(tw):
                tw = SECRET_RE.sub("[REDACTED]", tw)
            tail = " ".join(tw[-64:].split())[-24:]
        if head:
            stub_ht = f"{head}..{tail}" if tail else head

    return DissectedMessage(
        role=role,
        text_chars=text_chars,
        text_bytes_len=text_bytes_len,
        kv_entries=tuple(kv_entries),
        unique_entries=tuple(unique_entries),
        secrets_skipped=secrets_skipped,
        has_secret=has_secret,
        rle_lines_collapsed=rle_collapsed,
        tool_hint=tool_hint,
        sha12=sha12,
        stub_ht=stub_ht,
    )


def _dissect_batch(items: List[Tuple[int, Tuple[str, int, bytes], str, str]]) -> List[Tuple[int, Tuple[str, int, bytes], DissectedMessage]]:
    return [(idx, key, _dissect_single_message(role, raw_text)) for idx, key, role, raw_text in items]


class TokenDissector:
    """Parallel token-layer dissector with bounded 2048-entry LRU cache."""

    def __init__(self, *, use_cache: bool = True, parallel_min_chars: int = _COLD_PARALLEL_MIN_CHARS) -> None:
        self.use_cache = use_cache
        self.parallel_min_chars = parallel_min_chars

    @staticmethod
    def _cache_key(role: str, raw_text: str) -> Tuple[str, int, bytes]:
        digest = hashlib.blake2b(raw_text.encode("utf-8"), digest_size=16).digest()
        return role, len(raw_text), digest

    def dissect(
        self,
        messages: Sequence[Dict[str, Any]],
        *,
        head_end: int = 1,
        protect_last_n: int = 8,
    ) -> DissectionPlan:
        n = len(messages)
        per_msg: List[Optional[DissectedMessage]] = [None] * n
        token_ests: List[int] = [4] * n
        uncached: List[Tuple[int, Tuple[str, int, bytes], str, str]] = []
        uncached_chars = 0
        cache_hits = 0
        cache_misses = 0

        keys_and_rows: List[Tuple[int, Tuple[str, int, bytes], str, str, Dict[str, Any]]] = []
        for idx, msg in enumerate(messages):
            if not isinstance(msg, dict):
                continue
            role = str(msg.get("role") or "")
            raw_text = _text_of(msg)
            keys_and_rows.append((idx, self._cache_key(role, raw_text), role, raw_text, msg))

        if self.use_cache and keys_and_rows:
            with _DISSECT_CACHE_LOCK:
                for idx, key, role, raw_text, msg in keys_and_rows:
                    cached = _DISSECT_CACHE.get(key)
                    if cached is not None:
                        _DISSECT_CACHE.move_to_end(key)
                        per_msg[idx] = cached
                        tc_extra = _tool_calls_extra_chars(msg)
                        token_ests[idx] = max(1, (cached.text_chars + tc_extra + 3) // 4) + 6
                        cache_hits += 1
                    else:
                        uncached.append((idx, key, role, raw_text))
                        uncached_chars += len(raw_text)
                        cache_misses += 1
        else:
            for idx, key, role, raw_text, _msg in keys_and_rows:
                uncached.append((idx, key, role, raw_text))
                uncached_chars += len(raw_text)
                cache_misses += 1

        parallel_used = False
        if uncached:
            if uncached_chars >= self.parallel_min_chars and len(uncached) >= 4:
                parallel_used = True
                workers = 4
                chunk_size = max(1, (len(uncached) + workers - 1) // workers)
                batches = [uncached[i : i + chunk_size] for i in range(0, len(uncached), chunk_size)]
                futures = [_get_dissect_pool().submit(_dissect_batch, b) for b in batches]
                computed: List[Tuple[int, Tuple[str, int, bytes], DissectedMessage]] = []
                for fut in futures:
                    computed.extend(fut.result())
            else:
                computed = _dissect_batch(uncached)

            if self.use_cache:
                with _DISSECT_CACHE_LOCK:
                    for _idx, key, dm in computed:
                        _DISSECT_CACHE[key] = dm
                        _DISSECT_CACHE.move_to_end(key)
                    while len(_DISSECT_CACHE) > _DISSECT_CACHE_MAX:
                        _DISSECT_CACHE.popitem(last=False)

            for idx, _key, dm in computed:
                per_msg[idx] = dm
                tc_extra = _tool_calls_extra_chars(messages[idx])
                token_ests[idx] = max(1, (dm.text_chars + tc_extra + 3) // 4) + 6

        tail_start = _align_tail_start(messages, head_end, protect_last_n)

        rle_total = 0
        dup_reads = 0
        seen_tool_sha: set = set()
        for idx, dm in enumerate(per_msg):
            if dm is None:
                continue
            rle_total += dm.rle_lines_collapsed
            if head_end <= idx < tail_start and dm.sha12:
                if dm.sha12 in seen_tool_sha:
                    dup_reads += 1
                else:
                    seen_tool_sha.add(dm.sha12)

        prefix_tokens = sum(token_ests[:head_end]) if head_end > 0 else 0
        middle_tokens = sum(token_ests[head_end:tail_start]) if tail_start > head_end else 0
        tail_tokens = sum(token_ests[tail_start:]) if tail_start < n else 0
        return DissectionPlan(
            prefix_tokens=prefix_tokens,
            middle_tokens=middle_tokens,
            tail_tokens=tail_tokens,
            tail_start=tail_start,
            rle_lines_collapsed=rle_total,
            duplicate_reads_folded=dup_reads,
            total_tokens=prefix_tokens + middle_tokens + tail_tokens,
            cache_hits=cache_hits,
            cache_misses=cache_misses,
            parallel_used=parallel_used,
            per_message=per_msg,
        )


class UniqueInfoExtractor:
    """Deterministic fast extractor for high-entropy unique information."""

    def __init__(self, *, dissector: Optional[TokenDissector] = None) -> None:
        self._dissector = dissector or TokenDissector()

    def extract_from_plan(
        self,
        messages: Sequence[Dict[str, Any]],
        plan: DissectionPlan,
    ) -> ExtractionResult:
        t0 = time.perf_counter()
        active_kv: Dict[str, ExtractedFact] = {}
        superseded_kv: List[Tuple[str, str, str]] = []
        seen_unique: Dict[Tuple[str, str], ExtractedFact] = {}
        secrets_skipped = 0

        def _record_kv(raw_key: str, raw_val: str, trust: str, msg_idx: int, sub_idx: int, check_secret: bool) -> None:
            nonlocal secrets_skipped
            norm_key = _normalize_key(raw_key)
            val = _clean_value(raw_val)
            if not norm_key or not val or len(val) > 120:
                return
            if check_secret and SECRET_RE.search(f"{raw_key} = {val}"):
                secrets_skipped += 1
                return
            cand = ExtractedFact("kv", norm_key, val, trust, msg_idx, sub_idx)
            prev = active_kv.get(norm_key)
            if prev is None:
                active_kv[norm_key] = cand
            elif TRUST_RANK[trust] >= TRUST_RANK[prev.trust] and (
                (TRUST_RANK[trust], msg_idx, sub_idx) > (TRUST_RANK[prev.trust], prev.msg_idx, prev.sub_idx)
            ):
                if prev.value.casefold() != val.casefold():
                    superseded_kv.append((norm_key, prev.value, prev.trust))
                active_kv[norm_key] = cand

        def _record_unique(cat: str, key: str, value: str, trust: str, msg_idx: int, sub_idx: int, check_secret: bool) -> None:
            nonlocal secrets_skipped
            val = value.strip()
            if not val or len(val) > 160:
                return
            if check_secret and SECRET_RE.search(val):
                secrets_skipped += 1
                return
            dedup_key = (cat, val.casefold())
            cand = ExtractedFact(cat, key.strip(), val, trust, msg_idx, sub_idx)
            prev = seen_unique.get(dedup_key)
            if prev is None or (TRUST_RANK[trust], msg_idx, sub_idx) > (
                TRUST_RANK[prev.trust], prev.msg_idx, prev.sub_idx
            ):
                seen_unique[dedup_key] = cand

        for msg_idx, dm in enumerate(plan.per_message):
            if dm is None or dm.role == "system":
                continue
            trust = _role_trust(dm.role)
            secrets_skipped += dm.secrets_skipped
            check_secret = dm.has_secret
            for raw_key, raw_val, sub_idx in dm.kv_entries:
                _record_kv(raw_key, raw_val, trust, msg_idx, sub_idx, check_secret)
            for cat, key, val, sub_idx in dm.unique_entries:
                _record_unique(cat, key, val, trust, msg_idx, sub_idx, check_secret)

        unique_list = sorted(
            seen_unique.values(),
            key=lambda f: (-TRUST_RANK[f.trust], f.msg_idx, f.sub_idx),
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return ExtractionResult(
            active_kv=active_kv,
            superseded_kv=superseded_kv,
            unique_items=unique_list,
            elapsed_ms=elapsed_ms,
            secrets_skipped=secrets_skipped,
        )

    def extract(self, messages: Sequence[Dict[str, Any]]) -> ExtractionResult:
        t0 = time.perf_counter()
        plan = self._dissector.dissect(messages)
        res = self.extract_from_plan(messages, plan)
        res.elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return res


def _align_tail_start(messages: Sequence[Dict[str, Any]], head_end: int, protect_last_n: int) -> int:
    """Compute tail_start >= head_end protecting the last N rows without splitting
    any `assistant(tool_calls) -> tool` group."""
    n = len(messages)
    if n <= head_end + protect_last_n:
        return min(n, head_end)
    tail_start = max(head_end, n - protect_last_n)
    while tail_start > head_end and isinstance(messages[tail_start], dict) and messages[tail_start].get("role") == "tool":
        tail_start -= 1
    return tail_start


@dataclass
class MicroCompactResult:
    messages: List[Dict[str, Any]]
    folded_count: int
    bytes_reclaimed: int
    tokens_saved: int
    elapsed_ms: float
    spill_refs: Dict[str, str] = field(default_factory=dict)
    rle_lines_collapsed: int = 0
    duplicate_reads_folded: int = 0


class MicroCompactor:
    """Fold older tool output into short references with optional disk storage.

    Each fold appends one batch of original outputs to the optional spill journal.
    """

    def __init__(
        self,
        spill_dir: Optional[Path] = None,
        min_fold_chars: int = 400,
        max_stub_bytes: int = 180,
        enable_rle: bool = True,
    ) -> None:
        self.spill_dir = Path(spill_dir) if spill_dir is not None else None
        self.min_fold_chars = min_fold_chars
        self.max_stub_bytes = max_stub_bytes
        self.enable_rle = enable_rle
        self._memory_spills: Dict[str, str] = {}
        self._spill_dir_created = False

    def _flush_spills(self, pending: List[Tuple[str, str]]) -> None:
        if not pending or self.spill_dir is None:
            return
        if not self._spill_dir_created:
            self.spill_dir.mkdir(parents=True, exist_ok=True)
            self._spill_dir_created = True
        journal = self.spill_dir / "spills.jsonl"
        dumps = json.dumps
        parts: List[str] = []
        for sha12, txt in pending:
            if self.enable_rle and "\n" in txt:
                folded, collapsed = rle_fold_lines(txt, keep_duplicates=False)
                if collapsed > 0:
                    parts.append(f'{{"sha12":"{sha12}","rle":1,"text":{dumps(folded)}}}\n')
                    continue
            parts.append(f'{{"sha12":"{sha12}","text":{dumps(txt)}}}\n')
        payload = "".join(parts).encode("utf-8")
        with journal.open("ab") as fh:
            fh.write(payload)

    def read_spill(self, sha12: str) -> Optional[str]:
        if sha12 in self._memory_spills:
            return self._memory_spills[sha12]
        if self.spill_dir is not None:
            journal = self.spill_dir / "spills.jsonl"
            if journal.is_file():
                for line in journal.read_text(encoding="utf-8").splitlines():
                    try:
                        row = json.loads(line)
                    except ValueError:
                        continue
                    if row.get("sha12") == sha12:
                        txt = row["text"]
                        if row.get("rle"):
                            txt = rle_expand_lines(txt)
                        self._memory_spills[sha12] = txt
                        return txt
        return None

    def _format_stub(
        self,
        sha12: str,
        orig_len: int,
        spill_ref: str,
        raw_text: str,
        precomputed_hint: Optional[str] = None,
        precomputed_ht: Optional[str] = None,
    ) -> str:
        if precomputed_hint is None and SECRET_RE.search(raw_text):
            precomputed_hint = precomputed_ht = ""
        hint = precomputed_hint if precomputed_hint is not None else _compact_tool_hint(raw_text)
        if hint and precomputed_hint is None and _SECRET_HINT_RE.search(hint):
            hint = SECRET_RE.sub("[REDACTED]", hint)
        base = f"{MICRO_PREFIX}sha={sha12} len={orig_len} {spill_ref}"
        parts = [base]
        if hint:
            parts.append(f"keys={hint}")
        if precomputed_ht is not None:
            if precomputed_ht:
                parts.append(precomputed_ht)
        else:
            head_window = raw_text[:1024]
            if _SECRET_HINT_RE.search(head_window):
                head_window = SECRET_RE.sub("[REDACTED]", head_window)
            head = " ".join(head_window[:64].split())[:24]
            tail = ""
            if orig_len > 64:
                tail_window = raw_text[-1024:]
                if _SECRET_HINT_RE.search(tail_window):
                    tail_window = SECRET_RE.sub("[REDACTED]", tail_window)
                tail = " ".join(tail_window[-64:].split())[-24:]
            if head:
                parts.append(f"{head}..{tail}" if tail else head)
        stub = " | ".join(parts) + "]"
        while len(stub.encode("utf-8")) > self.max_stub_bytes and len(parts) > 1:
            parts.pop()
            stub = " | ".join(parts) + "]"
        encoded = stub.encode("utf-8")
        if len(encoded) > self.max_stub_bytes:
            stub = encoded[: self.max_stub_bytes - 1].decode("utf-8", errors="ignore") + "]"
        return stub

    def fold(
        self,
        messages: Sequence[Dict[str, Any]],
        head_end: int = 1,
        tail_start: Optional[int] = None,
        protect_last_n: int = 8,
        plan: Optional[DissectionPlan] = None,
    ) -> MicroCompactResult:
        t0 = time.perf_counter()
        if tail_start is None:
            tail_start = _align_tail_start(messages, head_end, protect_last_n)

        out: List[Dict[str, Any]] = []
        folded = 0
        bytes_reclaimed = 0
        tokens_saved = 0
        spill_refs: Dict[str, str] = {}
        pending_spills: List[Tuple[str, str]] = []
        seen_middle_sha: set = set()
        duplicate_reads = 0
        rle_lines_collapsed = 0
        per_msg = plan.per_message if plan is not None and len(plan.per_message) == len(messages) else None

        for idx, msg in enumerate(messages):
            if (head_end <= idx < tail_start and isinstance(msg, dict)
                    and msg.get("role") == "tool" and isinstance(msg.get("content"), str)):
                text = _text_of(msg)
                dm = per_msg[idx] if per_msg is not None else None
                if len(text) > self.min_fold_chars and not text.startswith(MICRO_PREFIX):
                    if dm is not None and dm.sha12:
                        sha12 = dm.sha12
                        raw_bytes_len = dm.text_bytes_len
                        hint = dm.tool_hint
                        pre_ht = dm.stub_ht
                        if dm.rle_lines_collapsed:
                            rle_lines_collapsed += dm.rle_lines_collapsed
                    else:
                        raw_bytes = text.encode("utf-8")
                        raw_bytes_len = len(raw_bytes)
                        sha12 = hashlib.sha256(raw_bytes).hexdigest()[:12]
                        hint = None
                        pre_ht = None
                        if self.enable_rle and "\n" in text:
                            _, c_rle = rle_fold_lines(text)
                            rle_lines_collapsed += c_rle
                    if sha12 in seen_middle_sha:
                        duplicate_reads += 1
                    else:
                        seen_middle_sha.add(sha12)
                    if sha12 not in self._memory_spills and sha12 not in spill_refs:
                        pending_spills.append((sha12, text))
                    ref = f"spill:{sha12}" if self.spill_dir is not None else f"mem:{sha12}"
                    stub = self._format_stub(sha12, len(text), ref, text, precomputed_hint=hint, precomputed_ht=pre_ht)
                    new_row = dict(msg)
                    new_row["content"] = stub
                    out.append(new_row)
                    folded += 1
                    stub_len = len(stub.encode("utf-8"))
                    bytes_reclaimed += max(0, raw_bytes_len - stub_len)
                    orig_tok = (
                        max(1, (dm.text_chars + _tool_calls_extra_chars(msg) + 3) // 4) + 6
                        if dm is not None else estimate_message_tokens(msg)
                    )
                    new_tok = max(1, (len(stub) + _tool_calls_extra_chars(new_row) + 3) // 4) + 6
                    tokens_saved += max(0, orig_tok - new_tok)
                    spill_refs[sha12] = ref
                    continue

                if self.enable_rle and not text.startswith(MICRO_PREFIX) and "\n" in text:
                    rle_text, c_rle = rle_fold_lines(text)
                    if c_rle > 0:
                        rle_lines_collapsed += c_rle
                        new_row = dict(msg)
                        new_row["content"] = rle_text
                        out.append(new_row)
                        bytes_reclaimed += max(0, len(text.encode("utf-8")) - len(rle_text.encode("utf-8")))
                        tokens_saved += max(0, estimate_message_tokens(msg) - estimate_message_tokens(new_row))
                        continue

            out.append(dict(msg) if isinstance(msg, dict) else msg)

        if pending_spills and self.spill_dir is not None:
            self._flush_spills(pending_spills)
        self._memory_spills.update(pending_spills)

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return MicroCompactResult(
            messages=out,
            folded_count=folded,
            bytes_reclaimed=bytes_reclaimed,
            tokens_saved=tokens_saved,
            elapsed_ms=elapsed_ms,
            spill_refs=spill_refs,
            rle_lines_collapsed=rle_lines_collapsed,
            duplicate_reads_folded=duplicate_reads,
        )


def _deterministic_delta_summary(delta_messages: Sequence[Dict[str, Any]], prior_summary: str = "") -> str:
    """Fast O(delta) extractive bullet summary for background or cold-paste folding."""
    bullets: List[str] = []
    if prior_summary:
        for line in prior_summary.splitlines():
            if line.strip() and not line.startswith(CHECKPOINT_PREFIX):
                bullets.append(line.strip())

    for msg in delta_messages:
        if not isinstance(msg, dict):
            continue
        role = str(msg.get("role") or "")
        text = " ".join(_text_of(msg)[:240].split())
        if not text:
            if role == "assistant" and msg.get("tool_calls"):
                names = [
                    str((tc.get("function") or {}).get("name") or "tool")
                    for tc in (msg.get("tool_calls") or [])
                    if isinstance(tc, dict)
                ]
                if names:
                    bullets.append(f"- [call] {', '.join(names[:4])}")
            continue
        if SECRET_RE.search(text):
            continue
        if role == "user":
            bullets.append(f"- [U] {text[:130]}")
        elif role == "tool":
            bullets.append(f"- [T] {text[:120]}")
        elif role == "assistant":
            bullets.append(f"- [A] {text[:110]}")

    kept: List[str] = []
    used = len(CHECKPOINT_PREFIX) + 1
    for b in reversed(bullets):
        if used + len(b) + 1 > 2200:
            break
        kept.append(b)
        used += len(b) + 1
    kept.reverse()
    return CHECKPOINT_PREFIX + "\n" + "\n".join(kept)


def _span_digest(messages: Sequence[Dict[str, Any]], start: int, end: int) -> str:
    # Include the entire span, including any nested tool calls or arguments.
    payload = json.dumps(messages[start:end], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass
class PreparedDelta:
    head_end: int
    span_end: int
    prefix_digest: str
    summary: str
    delta_turns: int
    computed_at: float


class BackgroundDeltaSummarizer:
    """Asynchronous prepare_ahead background delta pre-summarizer (incremental)."""

    def __init__(
        self,
        summarizer_fn: Optional[Callable[[Sequence[Dict[str, Any]], str], str]] = None,
        prepare_ratio: float = 0.70,
    ) -> None:
        self._summarizer_fn = summarizer_fn or _deterministic_delta_summary
        self.prepare_ratio = prepare_ratio
        self._lock = threading.Lock()
        self._in_flight = False
        self._prepared: Optional[PreparedDelta] = None
        self._total_delta_turns_summarized = 0
        self._runs = 0
        self._done_event = threading.Event()
        self._done_event.set()

    @property
    def stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "runs": self._runs,
                "total_delta_turns_summarized": self._total_delta_turns_summarized,
                "ready": self._prepared is not None,
                "ready_span_end": self._prepared.span_end if self._prepared else 0,
                "in_flight": self._in_flight,
            }

    def schedule_prepare(
        self,
        messages: Sequence[Dict[str, Any]],
        current_tokens: int,
        threshold_tokens: int,
        head_end: int = 1,
        protect_last_n: int = 8,
    ) -> bool:
        """Start background delta summarization when >= prepare_ratio of threshold."""
        if threshold_tokens <= 0 or current_tokens < int(threshold_tokens * self.prepare_ratio):
            return False
        tail_start = _align_tail_start(messages, head_end, protect_last_n)
        if tail_start <= head_end:
            return False

        with self._lock:
            if self._in_flight:
                return False
            prior = self._prepared
            if (
                prior is not None
                and prior.head_end == head_end
                and prior.span_end == tail_start
                and prior.prefix_digest == _span_digest(messages, head_end, tail_start)
            ):
                return False

            if (
                prior is not None
                and prior.head_end == head_end
                and head_end < prior.span_end < tail_start
                and prior.prefix_digest == _span_digest(messages, head_end, prior.span_end)
            ):
                delta_start = prior.span_end
                prior_summary = prior.summary
            else:
                delta_start = head_end
                prior_summary = ""

            delta_slice = deepcopy(messages[delta_start:tail_start])
            target_digest = _span_digest(messages, head_end, tail_start)
            self._in_flight = True
            self._done_event.clear()

        def _worker() -> None:
            try:
                summary = self._summarizer_fn(delta_slice, prior_summary)
                if summary and isinstance(summary, str):
                    if not summary.startswith(CHECKPOINT_PREFIX):
                        summary = CHECKPOINT_PREFIX + "\n" + summary.strip()
                    with self._lock:
                        self._prepared = PreparedDelta(
                            head_end=head_end,
                            span_end=tail_start,
                            prefix_digest=target_digest,
                            summary=summary,
                            delta_turns=len(delta_slice),
                            computed_at=time.monotonic(),
                        )
                        self._total_delta_turns_summarized += len(delta_slice)
                        self._runs += 1
            except Exception:
                pass
            finally:
                with self._lock:
                    self._in_flight = False
                    self._done_event.set()

        t = threading.Thread(target=_worker, name="context-prepare", daemon=True)
        t.start()
        return True

    def wait_idle(self, timeout: float = 5.0) -> bool:
        return self._done_event.wait(timeout=timeout)

    def take_ready(
        self,
        messages: Sequence[Dict[str, Any]],
        head_end: int,
        tail_start: int,
    ) -> Optional[PreparedDelta]:
        with self._lock:
            p = self._prepared
            if p is None or p.head_end != head_end:
                return None
            if p.span_end > tail_start:
                return None
            if _span_digest(messages, head_end, p.span_end) != p.prefix_digest:
                return None
            self._prepared = None
            return p


def _suffix_insert_index(messages: Sequence[Dict[str, Any]]) -> int:
    """Dynamic suffix position immediately before the last user message (or end of list
    on tool-only tails), leaving the first message and early prefix byte-identical."""
    if not messages:
        return 0
    for idx in range(len(messages) - 1, -1, -1):
        row = messages[idx]
        if isinstance(row, dict) and row.get("role") == "user":
            if idx == 0:
                break
            return idx
    return len(messages)


def inject_dynamic_suffix(
    messages: Sequence[Dict[str, Any]],
    content: str,
    header_prefix: str = LEDGER_HEADER[:28],
) -> List[Dict[str, Any]]:
    """Insert or replace a dynamic-suffix context block right before the last user message."""
    updated = list(messages)
    if not content:
        return updated
    insert_at = _suffix_insert_index(updated)
    row = {"role": "assistant", "content": content}
    if (
        insert_at > 0
        and isinstance(updated[insert_at - 1], dict)
        and updated[insert_at - 1].get("role") == "assistant"
        and _text_of(updated[insert_at - 1]).startswith(header_prefix)
    ):
        updated[insert_at - 1] = row
    else:
        updated.insert(insert_at, row)
    return updated


def _sanitize_tool_pairs(messages: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Ensure every `tool` row has a preceding `assistant` message carrying its `tool_call_id`."""
    out: List[Dict[str, Any]] = []
    valid_call_ids: set = set()
    for msg in messages:
        if not isinstance(msg, dict):
            continue
        role = msg.get("role")
        if role == "assistant" and msg.get("tool_calls"):
            for tc in msg.get("tool_calls") or []:
                if isinstance(tc, dict) and tc.get("id"):
                    valid_call_ids.add(tc["id"])
            out.append(msg)
        elif role == "tool":
            tcid = msg.get("tool_call_id")
            if tcid is None or tcid in valid_call_ids:
                out.append(msg)
        else:
            out.append(msg)
    return out


@dataclass
class CompactionMetrics:
    path_taken: str
    elapsed_ms: float
    extract_ms: float
    micro_compact_ms: float
    tokens_before: int
    tokens_after: int
    tokens_saved: int
    messages_before: int
    messages_after: int
    tool_outputs_folded: int
    unique_facts_active: int
    unique_facts_superseded: int
    secrets_skipped: int
    ledger_chars: int
    prefix_preserved: bool
    rle_lines_collapsed: int = 0
    duplicate_reads_folded: int = 0
    dissect_cache_hits: int = 0
    dissect_cache_misses: int = 0
    parallel_dissect_used: bool = False


@dataclass
class CompactionOutput:
    messages: List[Dict[str, Any]]
    metrics: CompactionMetrics
    extraction: ExtractionResult
    ledger_text: str


class InstantCompactor:
    """Compact a single conversation, reusing prepared summaries when available."""

    def __init__(
        self,
        *,
        threshold_tokens: int = 78000,
        target_tokens: int = 24000,
        protect_first_n: int = 1,
        protect_last_n: int = 8,
        spill_dir: Optional[Path] = None,
        min_fold_chars: int = 400,
        max_stub_bytes: int = 180,
        ledger_max_chars: int = 12000,
        prepare_ratio: float = 0.70,
        enable_rle: bool = True,
        summarizer_fn: Optional[Callable[[Sequence[Dict[str, Any]], str], str]] = None,
        sync_fallback_fn: Optional[Callable[[Sequence[Dict[str, Any]]], Optional[str]]] = None,
    ) -> None:
        self.threshold_tokens = threshold_tokens
        self.target_tokens = target_tokens
        self.protect_first_n = max(1, protect_first_n)
        self.protect_last_n = max(2, protect_last_n)
        self.ledger_max_chars = ledger_max_chars
        self.dissector = TokenDissector()
        self.extractor = UniqueInfoExtractor(dissector=self.dissector)
        self.micro = MicroCompactor(
            spill_dir=spill_dir,
            min_fold_chars=min_fold_chars,
            max_stub_bytes=max_stub_bytes,
            enable_rle=enable_rle,
        )
        self.background = BackgroundDeltaSummarizer(
            summarizer_fn=summarizer_fn,
            prepare_ratio=prepare_ratio,
        )
        self._sync_fallback_fn = sync_fallback_fn
        self.last_metrics: Optional[CompactionMetrics] = None

    def maybe_prepare_ahead(
        self,
        messages: Sequence[Dict[str, Any]],
        current_tokens: Optional[int] = None,
    ) -> bool:
        tokens = current_tokens if current_tokens is not None else estimate_messages_tokens(messages)
        head_end = self._head_end(messages)
        return self.background.schedule_prepare(
            messages=messages,
            current_tokens=tokens,
            threshold_tokens=self.threshold_tokens,
            head_end=head_end,
            protect_last_n=self.protect_last_n,
        )

    def _head_end(self, messages: Sequence[Dict[str, Any]]) -> int:
        end = min(self.protect_first_n, len(messages))
        while end < len(messages) and messages[end].get("role") == "tool":
            end += 1
        return end

    def _project_micro_stats(
        self,
        messages: Sequence[Dict[str, Any]],
        plan: DissectionPlan,
        head_end: int,
        tail_start: int,
    ) -> Tuple[int, int]:
        """Project post-micro-compact token count & foldable tool count in O(N) without disk I/O."""
        total = plan.total_tokens
        folded = 0
        per_msg = plan.per_message
        min_chars = self.micro.min_fold_chars
        for idx in range(head_end, tail_start):
            dm = per_msg[idx]
            if dm is not None and dm.role == "tool" and dm.text_chars > min_chars and dm.sha12:
                orig_tok = max(1, (dm.text_chars + 3) // 4) + 6
                stub_tok = max(1, (160 + 3) // 4) + 6
                total -= max(0, orig_tok - stub_tok)
                folded += 1
        return total, folded

    def compress(
        self,
        messages: Sequence[Dict[str, Any]],
        *,
        current_tokens: Optional[int] = None,
        target_tokens: Optional[int] = None,
        focus_topic: Optional[str] = None,
        allow_sync_fallback: bool = False,
    ) -> CompactionOutput:
        t0 = time.perf_counter()
        orig_msgs = list(messages)
        budget_target = target_tokens if target_tokens is not None else self.target_tokens
        head_end = self._head_end(orig_msgs)
        first_row = orig_msgs[0] if orig_msgs else None

        # Step 1: Parallel / cached TokenDissector + UniqueInfoExtractor with U>T>A supersession.
        t_ext0 = time.perf_counter()
        plan = self.dissector.dissect(orig_msgs, head_end=head_end, protect_last_n=self.protect_last_n)
        tail_start = plan.tail_start
        tokens_before = current_tokens if current_tokens is not None else plan.total_tokens
        extraction = self.extractor.extract_from_plan(orig_msgs, plan)
        ledger_text = extraction.render_ledger(max_chars=self.ledger_max_chars)
        if focus_topic and ledger_text and not SECRET_RE.search(focus_topic):
            ledger_text = f"{ledger_text}\n## Active Focus\n- {focus_topic.strip()[:160]}"
        ledger_tokens = (len(ledger_text) + 3) // 4 + 8 if ledger_text else 0
        extract_ms = (time.perf_counter() - t_ext0) * 1000.0

        if tail_start <= head_end:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            metrics = CompactionMetrics(
                path_taken="noop_short",
                elapsed_ms=elapsed_ms,
                extract_ms=extract_ms,
                micro_compact_ms=0.0,
                tokens_before=tokens_before,
                tokens_after=tokens_before,
                tokens_saved=0,
                messages_before=len(orig_msgs),
                messages_after=len(orig_msgs),
                tool_outputs_folded=0,
                unique_facts_active=extraction.total_unique_count,
                unique_facts_superseded=len(extraction.superseded_kv),
                secrets_skipped=extraction.secrets_skipped,
                ledger_chars=len(ledger_text),
                prefix_preserved=True,
                rle_lines_collapsed=plan.rle_lines_collapsed,
                duplicate_reads_folded=plan.duplicate_reads_folded,
                dissect_cache_hits=plan.cache_hits,
                dissect_cache_misses=plan.cache_misses,
                parallel_dissect_used=plan.parallel_used,
            )
            self.last_metrics = metrics
            return CompactionOutput(orig_msgs, metrics, extraction, ledger_text)

        # Fast check: will Path A (micro_compact_only) fit target budget?
        projected_micro_tokens, projected_folded = self._project_micro_stats(
            orig_msgs, plan, head_end, tail_start,
        )
        if projected_folded > 0 and (projected_micro_tokens + ledger_tokens) <= budget_target:
            mc = self.micro.fold(orig_msgs, head_end=head_end, tail_start=tail_start, plan=plan)
            micro_tokens = plan.total_tokens - mc.tokens_saved
            if mc.folded_count > 0 and (micro_tokens + ledger_tokens) <= budget_target:
                compacted = inject_dynamic_suffix(mc.messages, ledger_text)
                compacted = _sanitize_tool_pairs(compacted)
                path_taken = "micro_compact_only"
                micro_ms = mc.elapsed_ms
                tool_folded = mc.folded_count
                rle_collapsed = mc.rle_lines_collapsed or plan.rle_lines_collapsed
                dup_reads = mc.duplicate_reads_folded or plan.duplicate_reads_folded
            else:
                mc_fallback = mc
                compacted, path_taken = self._finish_summary_swap(
                    orig_msgs, mc_fallback.messages, head_end, tail_start, ledger_text,
                    allow_sync_fallback,
                )
                micro_ms = mc_fallback.elapsed_ms
                tool_folded = mc_fallback.folded_count
                rle_collapsed = mc_fallback.rle_lines_collapsed or plan.rle_lines_collapsed
                dup_reads = mc_fallback.duplicate_reads_folded or plan.duplicate_reads_folded
        else:
            # Path B / C: middle span is replaced by prepared delta or deterministic fold, so
            # avoid unnecessary middle spill disk I/O while preserving head + tail verbatim.
            compacted, path_taken = self._finish_summary_swap(
                orig_msgs, orig_msgs, head_end, tail_start, ledger_text,
                allow_sync_fallback,
            )
            micro_ms = 0.0
            tool_folded = 0
            rle_collapsed = plan.rle_lines_collapsed
            dup_reads = plan.duplicate_reads_folded

        # Small histories may grow when a checkpoint and ledger are added.
        tokens_after = estimate_messages_tokens(compacted)
        if tokens_after >= plan.total_tokens:
            compacted = orig_msgs
            path_taken = "noop_no_savings"
            tokens_after = tokens_before
            tool_folded = rle_collapsed = dup_reads = 0
        prefix_preserved = (first_row is None) or (bool(compacted) and compacted[0] == first_row)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        metrics = CompactionMetrics(
            path_taken=path_taken,
            elapsed_ms=elapsed_ms,
            extract_ms=extract_ms,
            micro_compact_ms=micro_ms,
            tokens_before=tokens_before,
            tokens_after=tokens_after,
            tokens_saved=max(0, tokens_before - tokens_after),
            messages_before=len(orig_msgs),
            messages_after=len(compacted),
            tool_outputs_folded=tool_folded,
            unique_facts_active=extraction.total_unique_count,
            unique_facts_superseded=len(extraction.superseded_kv),
            secrets_skipped=extraction.secrets_skipped,
            ledger_chars=len(ledger_text),
            prefix_preserved=prefix_preserved,
            rle_lines_collapsed=rle_collapsed,
            duplicate_reads_folded=dup_reads,
            dissect_cache_hits=plan.cache_hits,
            dissect_cache_misses=plan.cache_misses,
            parallel_dissect_used=plan.parallel_used,
        )
        self.last_metrics = metrics
        return CompactionOutput(compacted, metrics, extraction, ledger_text)

    def _finish_summary_swap(
        self,
        orig_msgs: Sequence[Dict[str, Any]],
        source_msgs: Sequence[Dict[str, Any]],
        head_end: int,
        tail_start: int,
        ledger_text: str,
        allow_sync_fallback: bool,
    ) -> Tuple[List[Dict[str, Any]], str]:
        prepared = self.background.take_ready(orig_msgs, head_end, tail_start)
        if prepared is not None:
            summary_text = prepared.summary
            if prepared.span_end < tail_start:
                summary_text = _deterministic_delta_summary(
                    source_msgs[prepared.span_end:tail_start], summary_text
                )
            path_taken = "prepared_delta_swap"
        else:
            summary_text = None
            if allow_sync_fallback and self._sync_fallback_fn is not None:
                try:
                    summary_text = self._sync_fallback_fn(source_msgs[head_end:tail_start])
                except Exception:
                    summary_text = None
            if not summary_text:
                summary_text = _deterministic_delta_summary(source_msgs[head_end:tail_start], "")
                path_taken = "deterministic_structural_fold"
            else:
                if not summary_text.startswith(CHECKPOINT_PREFIX):
                    summary_text = CHECKPOINT_PREFIX + "\n" + summary_text.strip()
                path_taken = "sync_fallback"

        head = list(source_msgs[:head_end])
        tail = list(source_msgs[tail_start:])
        checkpoint_row = {"role": "assistant", "content": summary_text}
        assembled = head + [checkpoint_row] + tail
        assembled = _sanitize_tool_pairs(assembled)
        compacted = inject_dynamic_suffix(assembled, ledger_text)
        return compacted, path_taken

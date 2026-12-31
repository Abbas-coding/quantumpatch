"""Limits that keep one hostile file from stalling a scan.

Scanned code is untrusted. A regular expression that backtracks, or a constant that refers to itself through
others, can take hours on a small crafted file, so every pass works on bounded lines and a bounded budget.
"""

from __future__ import annotations

import re
import tomllib
from collections import defaultdict
from functools import wraps
from typing import Any

MAX_LINE = 2000                # longer lines are minified code or data
MAX_FINDINGS_PER_FILE = 2_000  # the most certain detectors come first; the scan says when a file has more
_MAX_KEY_DOTS = 1_000
MAX_EVAL_STEPS = 300_000       # syntax nodes evaluated for constants, per file
MAX_CONST_LENGTH = 10_000      # characters of a constant put together with `+`
_MAX_INDEX_ENTRIES = 1_000_000

_LONG_LINE = re.compile(r"[^\n\r\v\f\x1c-\x1e\x85\u2028\u2029]{%d,}" % (MAX_LINE + 1))


def bound_lines(text: str) -> str:
    """`text` with every line over MAX_LINE replaced by as many NUL characters: no pattern matches there, and
    line numbers and offsets stay the same."""
    return _LONG_LINE.sub(lambda m: "\0" * len(m.group(0)), text)


def load_toml(text: str) -> dict[str, Any]:
    """tomllib.loads, but a line with thousands of dots is refused: time and memory grow with the square of a dotted key."""
    if any(line.count(".") > _MAX_KEY_DOTS for line in text.splitlines()):
        raise tomllib.TOMLDecodeError("a line has too many dots")
    return tomllib.loads(text)


def bounded_eval(unknown: Any):
    """Decorator for the analyzers' recursive `value(self, node, depth)`: at most MAX_EVAL_STEPS nodes per
    file, and no constant that grows without limit. Past a limit the value is `unknown`."""
    def wrap(fn):
        @wraps(fn)
        def value(self, node, depth=0):
            steps = getattr(self, "_eval_steps", 0) + 1
            self._eval_steps = steps
            if steps > MAX_EVAL_STEPS:
                return unknown
            v = fn(self, node, depth)
            if depth and isinstance(v, str) and len(v) > MAX_CONST_LENGTH:
                return unknown
            if isinstance(v, int) and not isinstance(v, bool) and v.bit_length() > 4096:
                return unknown
            return v
        return value
    return wrap


class QuietLookup:
    """Mixin for the analyses: which quiet range (start, end, algorithms or None, why) holds a position.
    The first range added wins. Indexed by block, so many ranges and many matches stay fast."""

    quiet: list
    line_starts: list[int]

    def quiet_reason(self, line: int, col: int, line_text: str, algorithm: str) -> str | None:
        """Why a regex match at (line, col) is only a mention, if it is (1-based line, character column)."""
        if not self.quiet or not 0 < line <= len(self.line_starts):
            return None
        index = self.__dict__.get("_quiet_index")
        if index is None or index[0] != len(self.quiet):
            index = (len(self.quiet), self._build_quiet_index())
            self.__dict__["_quiet_index"] = index
        pos = self.line_starts[line - 1] + len(line_text[:col].encode("utf-8", "replace"))
        for start, end, algos, why in index[1].get(pos >> 8, ()):
            if start <= pos < end and (algos is None or algorithm in algos):
                return why
        return None

    def _build_quiet_index(self) -> dict[int, list]:
        blocks: defaultdict[int, list] = defaultdict(list)
        entries = 0
        for r in self.quiet:
            entries += (r[1] >> 8) - (r[0] >> 8) + 1
            if entries > _MAX_INDEX_ENTRIES:
                break  # the rest is reported instead of quieted: never hides a finding
            for b in range(r[0] >> 8, (r[1] >> 8) + 1):
                blocks[b].append(r)
        return blocks


__all__ = ["MAX_FINDINGS_PER_FILE", "load_toml", "MAX_CONST_LENGTH", "MAX_EVAL_STEPS", "MAX_LINE", "QuietLookup", "bound_lines", "bounded_eval"]

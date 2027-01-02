"""Where the comments are in a source file, so hits inside them can be flagged.

A small lexer per language family that knows about line comments, block comments
(including ones spanning many lines) and string literals (so `"http://x"` is not a
comment). Python uses the standard tokenizer, and also counts docstrings and other bare
string statements as comments. Rust has its own lexer: block comments nest, strings span
lines, and `'` also starts a lifetime. Config formats keep the simple rule: a line starting with
`#` or `;`.

It is a heuristic, not a parser: unusual syntax can confuse it, but the damage is
limited to one line for strings, and block comments must be opened outside a string.
"""

from __future__ import annotations

import ast
import io
import re
import sys
import tokenize
from bisect import bisect_right
from dataclasses import dataclass

Span = tuple[int, int]  # [start, end) column range on one line


@dataclass(frozen=True)
class _Syntax:
    line: tuple[str, ...] = ()
    block: tuple[tuple[str, str], ...] = ()
    quotes: str = ""
    multiline_quotes: str = ""  # quotes whose strings may span lines
    regex_literals: bool = False  # JS/TS: `/.../` is a regex, not a comment start


_C_LIKE = _Syntax(line=("//",), block=(("/*", "*/"),), quotes="'\"")
SYNTAX: dict[str, _Syntax] = {
    "javascript": _Syntax(line=("//",), block=(("/*", "*/"),), quotes="'\"`", multiline_quotes="`",
                          regex_literals=True),
    "typescript": _Syntax(line=("//",), block=(("/*", "*/"),), quotes="'\"`", multiline_quotes="`",
                          regex_literals=True),
    "java": _C_LIKE,
    "kotlin": _C_LIKE,
    "csharp": _C_LIKE,
    "c": _C_LIKE,
    "cpp": _C_LIKE,
    "go": _Syntax(line=("//",), block=(("/*", "*/"),), quotes="'\"`", multiline_quotes="`"),
    "php": _Syntax(line=("//", "#"), block=(("/*", "*/"),), quotes="'\"", multiline_quotes="'\""),
    "ruby": _Syntax(line=("#",), quotes="'\""),
    "xml": _Syntax(block=(("<!--", "-->"),)),
    "terraform": _Syntax(line=("//", "#"), block=(("/*", "*/"),), quotes='"'),
}
LINE_START_COMMENT = {"yaml", "ini", "toml", "env", "nginx", "config", "properties", "dockerfile"}

# A `/` after one of these (or at the start of a line) begins a regex literal, not a division.
_REGEX_PRECEDERS = set("(,=:[!&|?{};+-*%<>~^")
_REGEX_KEYWORDS = {"return", "typeof", "case", "in", "of", "delete", "void", "throw", "yield", "await"}


class CommentMap:
    """Answers "is column `col` of line `lineno` (1-based) inside a comment?"."""

    def __init__(self, text: str, language: str) -> None:
        lines = text.splitlines()
        if language == "python":
            self._spans = _python_spans(text, lines)
        elif language == "rust":
            self._spans = _rust_spans(lines)
        elif language in SYNTAX:
            self._spans = _lex(lines, SYNTAX[language], ruby=language == "ruby")
        elif language in LINE_START_COMMENT:
            self._spans = {i: [(0, len(s))] for i, s in enumerate(lines, start=1)
                           if s.lstrip().startswith(("#", ";"))}
        else:
            self._spans = {}
        if lines and lines[0].startswith("#!"):  # shebang
            self._spans[1] = [(0, len(lines[0]))]

    def spans(self, lineno: int) -> list[Span]:
        return self._spans.get(lineno, [])

    def in_comment(self, lineno: int, col: int) -> bool:
        spans = self._spans.get(lineno, ())
        if len(spans) > 50:   # they are in order: look only at those starting nearest before `col`
            at = bisect_right(spans, (col, sys.maxsize))
            spans = spans[max(0, at - 2):at]
        return any(start <= col < end for start, end in spans)


def _python_spans(text: str, lines: list[str]) -> dict[int, list[Span]]:
    spans: dict[int, list[Span]] = {}
    try:
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type == tokenize.COMMENT:
                spans.setdefault(tok.start[0], []).append((tok.start[1], tok.end[1]))
    except (tokenize.TokenError, SyntaxError, RecursionError, MemoryError):
        # Can't tokenize: fall back to whole-line `#` comments.
        return {i: [(0, len(s))] for i, s in enumerate(lines, start=1) if s.lstrip().startswith("#")}
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return spans
    for node in ast.walk(tree):
        # Docstrings and other bare string statements are documentation, not code.
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            last = node.end_lineno or node.lineno
            for lineno in range(node.lineno, last + 1):
                if 0 < lineno <= len(lines):   # only the string itself: `"""x"""; md5(y)` still runs md5
                    line = lines[lineno - 1]
                    start = _column(line, node.col_offset) if lineno == node.lineno else 0
                    end = _column(line, node.end_col_offset or 0) if lineno == last else len(line)
                    spans.setdefault(lineno, []).append((start, end))
    return spans


# What a Rust file has to be read past to find its comments, in the order to try them
_RUST_TOKEN = re.compile(
    r"""(?P<line>//[^\n]*)|(?P<block>/\*)|(?<![A-Za-z0-9_])(?:[bc]?r(?P<hashes>\#{0,255})")|(?P<string>")"""
    r"""|'(?:\\(?:u\{[^}'\n]{0,10}\}|x..|.)|[^\\'\n])'""")   # a character, not the lifetime in `&'a str`
_RUST_STRING_REST = re.compile(r'(?:[^"\\]|\\.)*+"', re.DOTALL)
_RUST_BLOCK_EDGE = re.compile(r"/\*|\*/")


def _rust_spans(lines: list[str]) -> dict[int, list[Span]]:
    text = "\n".join(lines)
    starts = [0]
    for line in lines:
        starts.append(starts[-1] + len(line) + 1)
    spans: dict[int, list[Span]] = {}
    pos = 0
    while m := _RUST_TOKEN.search(text, pos):
        pos = end = m.end()
        if m.group("string"):
            closed = _RUST_STRING_REST.match(text, pos)
            if closed is None:
                break   # never closed: the file doesn't compile, and nothing after it can be told apart
            pos = closed.end()
            continue
        if m.group("hashes") is not None:
            close = '"' + m.group("hashes")
            at = text.find(close, pos)
            if at < 0:
                break
            pos = at + len(close)
            continue
        if m.group("block"):
            depth = 1
            for edge in _RUST_BLOCK_EDGE.finditer(text, pos):
                depth += 1 if edge.group() == "/*" else -1
                if depth == 0:
                    break
            if depth:
                break
            pos = end = edge.end()
        elif not m.group("line"):
            continue
        lineno = bisect_right(starts, m.start())
        while lineno <= len(lines) and starts[lineno - 1] < end:
            first = starts[lineno - 1]
            spans.setdefault(lineno, []).append((max(0, m.start() - first), min(len(lines[lineno - 1]), end - first)))
            lineno += 1
    return spans


def _column(line: str, utf8_offset: int) -> int:
    """ast counts columns in UTF-8 bytes."""
    return utf8_offset if line.isascii() else len(line.encode("utf-8")[:utf8_offset].decode("utf-8", "ignore"))


def _string_end(line: str, start: int, quote: str) -> int:
    """Index just past the closing quote, or -1 if the string doesn't close on this line."""
    i = start + 1
    while i < len(line):
        if line[i] == "\\":
            i += 2
            continue
        if line[i] == quote:
            return i + 1
        i += 1
    return -1


def _regex_end(line: str, start: int) -> int:
    """Index just past a JS regex literal starting at `start`, -1 if it isn't one (a division), or -2 if it
    never closes on this line."""
    before = line[max(0, start - 64):start].rstrip()
    if before and before[-1] not in _REGEX_PRECEDERS:
        words = before.split()
        if not words or words[-1] not in _REGEX_KEYWORDS:
            return -1
    i, in_class = start + 1, False
    while i < len(line):
        ch = line[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "[":
            in_class = True
        elif ch == "]":
            in_class = False
        elif ch == "/" and not in_class:
            i += 1
            while i < len(line) and line[i].isalpha():  # flags
                i += 1
            return i
        i += 1
    return -2


def _template_end(line: str, start: int) -> tuple[int, bool]:
    """Scan a JS template string from `start` (just inside it). Returns (index, opened_expr):
    the index just past the closing backtick, or of the first char inside a `${`, or -1."""
    i = start
    while i < len(line):
        ch = line[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "`":
            return i + 1, False
        if line.startswith("${", i):
            return i + 2, True
        i += 1
    return -1, False


def _lex(lines: list[str], syn: _Syntax, ruby: bool = False) -> dict[int, list[Span]]:
    spans: dict[int, list[Span]] = {}
    opened_at: tuple[int, int] | None = None   # where the block comment we are in starts
    block_close: str | None = None    # inside a block comment that closes with this
    open_quote: str | None = None     # inside a multi-line string opened with this (not JS templates)
    templates = "`" if syn.regex_literals else ""
    # JS template nesting: one entry per `${` we are inside, holding its count of open `{`.
    # in_template is True while we are in the literal text of the innermost template.
    expr_depths: list[int] = []
    in_template = False

    for lineno, line in enumerate(lines, start=1):
        out: list[Span] = []
        i, n = 0, len(line)
        regex_possible = syn.regex_literals

        if ruby and (block_close is not None or line.startswith("=begin")):  # =begin ... =end
            block_close = None if line.startswith("=end") else "=end"
            spans[lineno] = [(0, n)]
            continue

        if block_close is not None:
            end = line.find(block_close)
            if end < 0:
                spans[lineno] = [(0, n)]
                continue
            i = end + len(block_close)
            out.append((0, i))
            block_close = None
        elif open_quote is not None:
            end = _string_end(line, -1, open_quote)
            if end < 0:
                continue
            i, open_quote = end, None

        while i < n:
            if in_template:
                end, opened_expr = _template_end(line, i)
                if end < 0:
                    break  # the template continues on the next line
                i = end
                in_template = False
                if opened_expr:
                    expr_depths.append(0)
                continue
            ch = line[i]
            if any(line.startswith(tok, i) for tok in syn.line) and not line.startswith("#[", i):
                out.append((i, n))
                break
            opened = next(((o, c) for o, c in syn.block if line.startswith(o, i)), None)
            if opened:
                end = line.find(opened[1], i + len(opened[0]))
                if end < 0:
                    out.append((i, n))
                    block_close, opened_at = opened[1], (lineno, i)
                    break
                out.append((i, end + len(opened[1])))
                i = end + len(opened[1])
                continue
            if ch in templates:
                in_template = True
                i += 1
                continue
            if expr_depths and ch == "{":
                expr_depths[-1] += 1
            elif expr_depths and ch == "}":
                if expr_depths[-1] == 0:  # end of `${ ... }`: back to the template's text
                    expr_depths.pop()
                    in_template = True
                else:
                    expr_depths[-1] -= 1
            elif ch in syn.quotes:
                end = _string_end(line, i, ch)
                if end < 0:
                    if ch in syn.multiline_quotes:
                        open_quote = ch
                    break  # an unclosed ordinary string ends with the line
                i = end
                continue
            elif ch == "/" and regex_possible:
                end = _regex_end(line, i)
                if end > 0:
                    i = end
                    continue
                regex_possible = end != -2   # nothing closes here: don't look again at every slash
            i += 1
        if out:
            spans[lineno] = out
    if block_close is not None and opened_at is not None:
        # Nothing closes it, so it wasn't a comment (the opener was inside a string this lexer doesn't know, such as
        # a heredoc), or the file doesn't compile. Hiding the rest of the file would be the wrong way to be wrong.
        spans = {no: found for no, found in spans.items() if no < opened_at[0]}
    return spans

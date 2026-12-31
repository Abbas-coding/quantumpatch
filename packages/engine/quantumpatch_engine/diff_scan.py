"""Git diff incremental scanner (`quantumpatch scan --diff <ref>`)."""

from __future__ import annotations

import hashlib
import re
import subprocess
import time
from collections import Counter, defaultdict
from pathlib import Path

from quantumpatch_engine.gitcmd import safe_git
from quantumpatch_engine.scanner.engine import (
    MAX_FILE_BYTES,
    SKIP_DIRS,
    SKIP_SUFFIXES,
    Candidate,
    ScanResult,
    _read_text,
    analysis_failures,
    detect_language,
    scan_text,
    skip_reason,
)
from quantumpatch_engine.scanner.layout import (
    TestLayout,
    detect_test_layout,
    is_layout_file,
)

_HUNK_RE = re.compile(r"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
# The output format must not depend on the user's git config: diff.mnemonicPrefix / diff.noprefix change
# the a/ b/ prefixes, color.diff=always adds escape codes, core.quotePath quotes non-ASCII names.
_FORMAT = ["-c", "core.quotePath=false", "-c", "diff.noprefix=false", "-c", "diff.mnemonicPrefix=false",
        "-c", "color.ui=never"]
_C_ESCAPES = {"a": "\a", "b": "\b", "t": "\t", "n": "\n", "v": "\v", "f": "\f", "r": "\r", '"': '"', "\\": "\\"}


def _unquote(path: str) -> str:
    """Undo git's C-style quoting ("a\\tb", "\\303\\251.py") of a path."""
    if len(path) < 2 or not (path.startswith('"') and path.endswith('"')):
        return path
    body, out, i = path[1:-1], bytearray(), 0
    while i < len(body):
        c = body[i]
        if c == "\\" and i + 1 < len(body):
            nxt = body[i + 1]
            octal = body[i + 1:i + 4]
            if len(octal) == 3 and all(ch in "01234567" for ch in octal):
                out.append(int(octal, 8))
                i += 4
                continue
            out.extend(_C_ESCAPES.get(nxt, nxt).encode())
            i += 2
            continue
        out.extend(c.encode())
        i += 1
    return out.decode("utf-8", errors="replace")


def check_diff_ref(diff_ref: str) -> str:
    """The ref or range to compare with. Refuses anything git would read as an option: `--output=<path>`
    would write a file anywhere."""
    ref = diff_ref.strip()
    if ref.startswith("-") or any(c.isspace() or ord(c) < 32 for c in ref):
        raise ValueError(f"Invalid diff ref {diff_ref!r}: expected a branch, tag, commit or range (main...HEAD)")
    return ref


def get_git_diff_changed_lines(repo_root: str | Path, diff_ref: str = "HEAD") -> dict[str, set[int]]:
    """Return {posix path relative to repo_root: set_of_1_based_added_or_modified_lines} for `git diff`."""
    root = Path(repo_root).resolve()
    ref = check_diff_ref(diff_ref)
    # --text and --no-textconv: a .gitattributes in the scanned code must not hide a file as "binary".
    # --relative: paths relative to the scanned folder, which may be a subfolder of the repository.
    cmd = [*safe_git(root), *_FORMAT, "diff", "--unified=0", "--no-color", "--no-ext-diff", "--text", "--no-textconv", "--no-renames",
           "--relative", "--src-prefix=a/", "--dst-prefix=b/"]
    if ref:
        cmd += ["--end-of-options", ref]
    proc = subprocess.run([*cmd, "--"], capture_output=True, timeout=60)
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout).decode("utf-8", "replace").strip()
        raise RuntimeError(f"git diff failed: {err or f'git diff exited with code {proc.returncode}'}")

    changed: dict[str, set[int]] = {}
    current_file: str | None = None
    body = 0   # lines of the current hunk still to come: their text is code, whatever it looks like

    for line in proc.stdout.decode("utf-8", "replace").split("\n"):
        if body > 0:
            if not line.startswith("\\"):   # "\ No newline at end of file" isn't counted
                body -= 1
            continue
        if line.startswith("+++ "):
            target = _unquote(line[4:].rstrip("\t"))
            if target == "/dev/null":
                current_file = None
            else:
                current_file = target.removeprefix("b/")
                changed.setdefault(current_file, set())
            continue
        m = _HUNK_RE.match(line)
        if m:
            old, start, new = int(m.group(1) or 1), int(m.group(2)), int(m.group(3) or 1)
            body = old + new
            if new > 0 and current_file is not None:
                changed[current_file].update(range(start, start + new))

    # Also cover untracked non-ignored files when diffing working tree against HEAD
    if ref in ("", "HEAD"):
        untracked = subprocess.run(
            [*safe_git(root), *_FORMAT, "ls-files", "-z", "--others", "--exclude-standard"],
            capture_output=True,
            timeout=20,
        )
        if untracked.returncode == 0:
            for rel in untracked.stdout.decode("utf-8", "replace").split("\0"):
                if not rel or rel in changed:
                    continue
                fpath = root / rel
                try:
                    if fpath.is_file() and fpath.stat().st_size > MAX_FILE_BYTES:
                        changed[rel] = {1}   # reported as skipped
                    elif fpath.is_file():
                        data = fpath.read_bytes()
                        line_count = data.count(b"\n") + (not data.endswith(b"\n"))
                        changed[rel] = set(range(1, max(1, line_count) + 1))
                except OSError:
                    continue

    return {path: lines for path, lines in changed.items() if lines}


def _scanner_lines(text: str, git_lines: set[int]) -> set[int]:
    """git ends a line at "\\n" only; the scanner also at form feeds and other separators. The scanner's line
    numbers for these git lines, so that a form feed can't move a finding out of the changed lines."""
    parts = text.split("\n")
    if len(text.splitlines()) in (len(parts), len(parts) - 1):
        return git_lines
    out: set[int] = set()
    at = 1
    for no, part in enumerate(parts, start=1):
        count = max(1, len((part + "\n").splitlines()))
        if no in git_lines:
            out.update(range(at, at + count))
        at += count
    return out


def scan_git_diff(
    repo_root: str | Path,
    diff_ref: str = "HEAD",
    max_candidates: int = 10_000,
    per_algorithm_cap: int = 10_000,
) -> ScanResult:
    """Scan only added/modified lines in `git diff <diff_ref>` and return matching Candidates."""
    t0 = time.perf_counter()
    root = Path(repo_root).resolve()
    changed = get_git_diff_changed_lines(root, diff_ref=diff_ref)

    all_cands: list[Candidate] = []
    langs: Counter[str] = Counter()
    files_scanned = 0
    # A change that also edits the project's own test setup can't be trusted to say which folders are tests
    layout = TestLayout() if any(is_layout_file(rel) for rel in changed) else detect_test_layout(root)
    skipped: dict[str, str] = {}
    analysis_failures.set(skipped)

    for rel, changed_lines in sorted(changed.items()):
        parts = rel.split("/")
        if any(part in SKIP_DIRS or part.startswith(".") for part in parts[:-1]):
            continue
        if rel.endswith(SKIP_SUFFIXES):
            continue
        fpath = (root / rel).resolve()
        if fpath != root and root not in fpath.parents:
            continue
        if not fpath.is_file() or fpath.is_symlink():
            continue
        lang = detect_language(fpath)
        if lang is None:
            continue
        reason = skip_reason(fpath)
        text = None if reason else _read_text(fpath)
        if text is None:
            skipped[rel] = reason or "can't be read"
            continue

        files_scanned += 1
        langs[lang] += 1
        changed_lines = _scanner_lines(text, changed_lines)
        for cand in scan_text(rel, text, lang, test_layout=layout):
            span = range(cand.line_start, max(cand.line_start, cand.line_end) + 1)
            if any(ln in changed_lines for ln in span):
                all_cands.append(cand)

    salt = root.as_posix()
    all_cands = [
        c.model_copy(update={"id": hashlib.sha256(f"{salt}:{c.id}".encode()).hexdigest()[:12]})
        for c in all_cands
    ]
    ranked = sorted(all_cands, key=lambda c: (c.likely_noise, -c.rank_score, c.file_path, c.line_start))

    top: list[Candidate] = []
    per_algo: defaultdict[str, int] = defaultdict(int)
    for c in ranked:
        if per_algo[c.algorithm] >= per_algorithm_cap:
            continue
        top.append(c)
        per_algo[c.algorithm] += 1
        if len(top) >= max_candidates:
            break
    if len(top) < max_candidates:
        chosen = {c.id for c in top}
        top.extend([c for c in ranked if c.id not in chosen][: max_candidates - len(top)])

    return ScanResult(
        candidates=top,
        all_candidates=ranked,
        total_candidates=len(all_cands),
        files_scanned=files_scanned,
        skipped_files=skipped,
        test_paths=layout.reasons(),
        languages=dict(langs),
        algorithms=dict(Counter(c.algorithm for c in all_cands)),
        duration_ms=int((time.perf_counter() - t0) * 1000),
    )


__all__ = ["check_diff_ref", "get_git_diff_changed_lines", "scan_git_diff"]

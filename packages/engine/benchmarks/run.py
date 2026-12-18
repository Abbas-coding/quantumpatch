"""Measure the scanner's precision and recall against hand-labelled repositories.

    python packages/engine/benchmarks/run.py                      # all repos in corpus.yaml
    python packages/engine/benchmarks/run.py --repo pygoat        # one repo
    python packages/engine/benchmarks/run.py --write-unlabeled    # add new hits to the label files
    python packages/engine/benchmarks/run.py --update-results     # rewrite RESULTS.md

Precision: of the hits the scanner reports, the share that are real (see README.md for what
"real" means). Recall: of the real uses listed in the labels, the share the scanner found.
Recall@15 does the same for the top 15 hits, which is all the AI analyst sees.

Every hit must be labelled. Hits without a label make the run fail (exit code 1), so a scanner
change that produces new hits can't silently change the numbers: label them first.
Repos are cloned once at their pinned commit into ~/.cache/quantumpatch-bench (or $QP_BENCH_CACHE).
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

import quantumpatch_engine
import yaml
from quantumpatch_engine import Candidate, detect_language, scan_repo_detailed

HERE = Path(__file__).resolve().parent
CACHE = Path(os.environ.get("QP_BENCH_CACHE", Path.home() / ".cache" / "quantumpatch-bench"))
VERDICTS = ("real", "noise")


@dataclass
class RepoResult:
    name: str
    commit: str
    files: int
    seconds: float
    hits: list[Candidate]
    top: list[Candidate]
    labels: dict[tuple[str, int, str], dict]
    unlabeled: list[Candidate] = field(default_factory=list)

    def key(self, c: Candidate) -> tuple[str, int, str]:
        return (c.file_path, c.line_start, c.algorithm)

    @property
    def real_labels(self) -> list[tuple[str, int, str]]:
        return [k for k, v in self.labels.items() if v["verdict"] == "real"]

    def verdict(self, c: Candidate) -> str | None:
        label = self.labels.get(self.key(c))
        return label["verdict"] if label else None


# --------------------------------------------------------------------------- repos and labels


def git(*args: str, cwd: Path) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True, timeout=600)


def checkout(name: str, url: str, commit: str) -> Path:
    """The repo at exactly `commit`, cloned once and reused."""
    dest = CACHE / f"{name}-{commit[:12]}"
    if (dest / ".git").is_dir():
        return dest
    dest.mkdir(parents=True, exist_ok=True)
    git("init", "-q", cwd=dest)
    git("remote", "add", "origin", url, cwd=dest)
    git("fetch", "-q", "--depth", "1", "origin", commit, cwd=dest)
    git("checkout", "-q", "--detach", "FETCH_HEAD", cwd=dest)
    return dest


def load_labels(name: str) -> dict[tuple[str, int, str], dict]:
    path = HERE / "labels" / f"{name}.yaml"
    if not path.exists():
        return {}
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    labels: dict[tuple[str, int, str], dict] = {}
    for entry in data.get("findings") or []:
        key = (entry["file"], int(entry["line"]), entry["algorithm"])
        if entry.get("verdict") not in VERDICTS:
            raise SystemExit(f"labels/{name}.yaml: {key} needs verdict real or noise, not {entry.get('verdict')!r}")
        if key in labels:
            raise SystemExit(f"labels/{name}.yaml: {key} is labelled twice")
        labels[key] = entry
    return labels


def append_unlabeled(name: str, hits: list[Candidate]) -> None:
    """Add stub entries (verdict "?") for a person to fill in."""
    path = HERE / "labels" / f"{name}.yaml"
    if not path.exists():
        path.write_text(f"repo: {name}\nfindings:\n", encoding="utf-8")
    with path.open("a", encoding="utf-8") as f:
        for c in hits:
            f.write(f"  - file: {c.file_path}\n    line: {c.line_start}\n    algorithm: {c.algorithm}\n"
                    f"    verdict: \"?\"  # {c.detector}: {c.matched_text.strip()[:80]!r}\n    why: \"\"\n")


# --------------------------------------------------------------------------- measuring


def measure(repo: dict) -> RepoResult:
    root = checkout(repo["name"], repo["url"], repo["commit"])
    started = time.perf_counter()
    result = scan_repo_detailed(root)
    seconds = time.perf_counter() - started
    run = RepoResult(name=repo["name"], commit=repo["commit"], files=result.files_scanned, seconds=seconds,
                     hits=result.all_candidates, top=result.candidates, labels=load_labels(repo["name"]))
    run.unlabeled = [c for c in run.hits if run.verdict(c) is None]
    return run


def ratio(part: int, whole: int) -> str:
    return f"{100 * part / whole:.0f}%" if whole else "n/a"


def summarise(runs: list[RepoResult]) -> dict[str, dict[str, int]]:
    """Counts per repo, algorithm and language, plus a total."""
    rows: dict[str, dict[str, int]] = defaultdict(Counter)

    def add(group: str, **counts: int) -> None:
        rows[group].update(counts)

    for run in runs:
        found = {run.key(c) for c in run.hits}
        found_shown = {run.key(c) for c in run.hits if not c.likely_noise}
        in_top = {run.key(c) for c in run.top}
        for c in run.hits:
            v = run.verdict(c)
            shown = int(not c.likely_noise)
            for group in (f"repo:{run.name}", f"algo:{c.algorithm}", f"lang:{c.language}", "total"):
                add(group, hits=1, real=int(v == "real"), noise=int(v == "noise"),
                    shown=shown, shown_real=shown * int(v == "real"))
        for key in run.real_labels:
            lang = detect_language(Path(key[0])) or "not scanned"  # a file type the engine skips
            for group in (f"repo:{run.name}", f"algo:{key[2]}", f"lang:{lang}", "total"):
                add(group, real_total=1, found=int(key in found), found_shown=int(key in found_shown),
                    found_top=int(key in in_top))
    return rows


def table(rows: dict[str, dict[str, int]], prefix: str, title: str) -> list[str]:
    out = [(f"| {title} | Hits | Real | Noise | Precision | Shown¹ | Precision shown | Real uses | Found | Recall "
            "| Recall shown | Recall@15 |"),
           "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    names = sorted(k for k in rows if k.startswith(prefix)) + (["total"] if prefix == "repo:" else [])
    for name in names:
        r = rows[name]
        label = "**Total**" if name == "total" else name.split(":", 1)[1]
        out.append(f"| {label} | {r['hits']} | {r['real']} | {r['noise']} | {ratio(r['real'], r['real'] + r['noise'])} "
                   f"| {r['shown']} | {ratio(r['shown_real'], r['shown'])} "
                   f"| {r['real_total']} | {r['found']} | {ratio(r['found'], r['real_total'])} "
                   f"| {ratio(r['found_shown'], r['real_total'])} | {ratio(r['found_top'], r['real_total'])} |")
    return out


def report(runs: list[RepoResult], corpus: list[dict]) -> str:
    rows = summarise(runs)
    about = {r["name"]: r for r in corpus}
    lines = [
        "# Scanner benchmark results",
        "",
        (f"_Generated {date.today().isoformat()} by `packages/engine/benchmarks/run.py`, "
         f"engine {quantumpatch_engine.__version__}, deterministic scanner only (no LLM)._"),
        "",
        ("Precision = real hits / labelled hits. Recall = real uses found / real uses in the labels "
         "(including ones found by manual review). \"Shown\" columns count only hits that aren't marked "
         "likely noise, which is what users see by default. Recall@15 counts only the top 15 hits the AI "
         "analyst sees. What counts as real is defined in [README.md](README.md)."),
        "",
        *table(rows, "repo:", "Repository"),
        "",
        ("¹ Hits not marked `likely_noise`. A hit is likely noise when it is in a comment, in a test file, or "
         "only a mention of an algorithm name; those are hidden by default but kept for the full inventory."),
        "",
        "## By algorithm",
        "",
        *table(rows, "algo:", "Algorithm"),
        "",
        "## By language",
        "",
        *table(rows, "lang:", "Language"),
        "",
        "## Corpus",
        "",
        "| Repository | Commit | Files scanned | Scan time |",
        "|---|---|---:|---:|",
        *[f"| [{r.name}]({about[r.name]['url']}) | `{r.commit[:12]}` | {r.files} | {r.seconds:.1f} s |" for r in runs],
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--repo", action="append", help="only these repos (repeatable)")
    parser.add_argument("--write-unlabeled", action="store_true", help="append new hits to the label files")
    parser.add_argument("--update-results", action="store_true", help="rewrite RESULTS.md")
    args = parser.parse_args(argv)

    corpus = yaml.safe_load((HERE / "corpus.yaml").read_text(encoding="utf-8"))["repos"]
    selected = [r for r in corpus if not args.repo or r["name"] in args.repo]
    if args.repo and len(selected) != len(args.repo):
        raise SystemExit(f"unknown repo; corpus has: {', '.join(r['name'] for r in corpus)}")

    runs = []
    for repo in selected:
        print(f"scanning {repo['name']} @ {repo['commit'][:12]} ...", file=sys.stderr)
        runs.append(measure(repo))

    unlabeled = [(run.name, c) for run in runs for c in run.unlabeled]
    if unlabeled:
        print(f"\n{len(unlabeled)} hit(s) have no label:", file=sys.stderr)
        for name, c in unlabeled:
            print(f"  {name}: {c.file_path}:{c.line_start} {c.algorithm} ({c.detector}) {c.matched_text.strip()[:70]!r}",
                  file=sys.stderr)
        if args.write_unlabeled:
            for run in runs:
                if run.unlabeled:
                    append_unlabeled(run.name, run.unlabeled)
            print("Added them to labels/*.yaml with verdict \"?\": fill in real or noise, then run again.",
                  file=sys.stderr)
        else:
            print("Label them (or run with --write-unlabeled to add stubs), then run again.", file=sys.stderr)
        return 1

    text = report(runs, corpus)
    print(text)
    if args.update_results:
        if args.repo:
            raise SystemExit("--update-results needs the whole corpus (drop --repo)")
        (HERE / "RESULTS.md").write_text(text, encoding="utf-8")
        print("wrote RESULTS.md", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

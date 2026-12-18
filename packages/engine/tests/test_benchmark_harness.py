"""The benchmark harness's arithmetic (benchmarks/run.py), on made-up hits: no network needed."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

from quantumpatch_engine import Candidate

_spec = importlib.util.spec_from_file_location("bench_run", Path(__file__).parents[1] / "benchmarks" / "run.py")
bench = importlib.util.module_from_spec(_spec)
sys.modules["bench_run"] = bench  # dataclasses look their module up while the file loads
_spec.loader.exec_module(bench)


def hit(file: str, line: int, algorithm: str = "MD5", **extra) -> Candidate:
    return Candidate(id=f"{file}:{line}", file_path=file, line_start=line, line_end=line, language="python",
                     algorithm=algorithm, category="hash", rule_id="r", detector=extra.pop("detector", "regex"),
                     confidence=0.9, matched_text="x", code_snippet="x", snippet_start_line=line,
                     fix_tier="tier_1_auto", recommended_target="SHA-256", standard_ref="", severity="high",
                     vulnerability_score=5.0, quantum_threat="none", **extra)


def test_precision_recall_and_top15() -> None:
    real_found, real_not_in_top, noise = hit("a.py", 1), hit("a.py", 2), hit("a.py", 3, in_comment=True)
    labels = {
        ("a.py", 1, "MD5"): {"verdict": "real"},
        ("a.py", 2, "MD5"): {"verdict": "real"},
        ("a.py", 3, "MD5"): {"verdict": "noise"},
        ("b.py", 9, "MD5"): {"verdict": "real", "found_by": "review"},  # missed by the scanner
    }
    run = bench.RepoResult(name="demo", commit="0" * 40, files=2, seconds=0.1,
                           hits=[real_found, real_not_in_top, noise], top=[real_found, noise], labels=labels)
    total = bench.summarise([run])["total"]
    assert (total["hits"], total["real"], total["noise"]) == (3, 2, 1)       # precision 2/3
    assert (total["real_total"], total["found"], total["found_top"]) == (3, 2, 1)  # recall 2/3, @15 1/3
    assert total["flagged"] == 1                                             # the noise hit is in a comment
    assert bench.ratio(2, 3) == "67%" and bench.ratio(0, 0) == "n/a"


def test_unlabelled_hits_are_reported() -> None:
    run = bench.RepoResult(name="demo", commit="0" * 40, files=1, seconds=0.1, hits=[hit("a.py", 5)], top=[],
                           labels={})
    assert run.verdict(run.hits[0]) is None

"""Pre-warm the offline clone cache for the demo forks (run before judging).

    python -m app.scanner.warm                      # the 4 default demo forks
    python -m app.scanner.warm https://github.com/o/r ...
"""

from __future__ import annotations

import sys
import time

from app.scanner.clone import CloneError, _cache_dir, clone_repo_sync, parse_github_url, remove_clone

DEMO_REPOS = [
    "https://github.com/mubeen200/pygoat",
    "https://github.com/mubeen200/NodeGoat",
    "https://github.com/mubeen200/pyjwt-rsa",
    "https://github.com/mubeen200/dvna",
]


def main(urls: list[str]) -> int:
    failed = 0
    for url in urls:
        t0 = time.perf_counter()
        try:
            path = clone_repo_sync(url, "warm")
            remove_clone(path)
            owner, repo = parse_github_url(url)
            ok = (_cache_dir(owner, repo) / ".git").is_dir()
            print(f"{url:45} {clone_repo_sync.last_source:8} {time.perf_counter() - t0:5.1f}s cached={ok}")
        except CloneError as exc:
            failed += 1
            print(f"{url:45} FAILED   {exc.detail}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:] or DEMO_REPOS))

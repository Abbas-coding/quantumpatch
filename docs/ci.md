# In your CI

Check every pull request automatically, so no new weak encryption gets in. The check is rule-based: no AI, no account,
no cost per run.

**Start gently.** Check only what a pull request *changes*. An older project can then begin today, without fixing
everything first.

## GitHub

Create `.github/workflows/quantumpatch.yml`:

```yaml
name: QuantumPatch
on:
  pull_request:
    branches: [ main ]
    types: [ opened, synchronize, reopened, edited ]   # edited: the target branch was changed

permissions:
  contents: read
  security-events: write   # show findings on GitHub's Security tab
  pull-requests: write     # add a summary comment

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
        with:
          fetch-depth: 0   # needed to compare with the main branch
      - uses: Abbas-coding/quantumpatch/integrations/github-action@v0.1.0
        with:
          diff: refs/remotes/origin/${{ github.base_ref }}...HEAD
          fail-on-tier1: "true"
```

It comments on the pull request with what it found, and fails if new, easy-to-fix problems were added.
[All options](../integrations/github-action/README.md).

## GitLab

In `.gitlab-ci.yml`:

```yaml
include:
  - remote: "https://raw.githubusercontent.com/Abbas-coding/quantumpatch/v0.1.0/integrations/gitlab-ci/quantumpatch.gitlab-ci.yml"

quantumpatch_pqc_scan:
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  variables:
    QP_DIFF: "refs/remotes/origin/$CI_MERGE_REQUEST_TARGET_BRANCH_NAME...HEAD"
    QP_FAIL_ON_TIER1: "true"
```

[All options](../integrations/gitlab-ci/README.md).

## Anything else

Any system that can run Python can run the same check. It fails the job by itself (exit code `1`):

```bash
pip install quantumpatch
# Your rules as they are on main, so a change can't loosen them for itself
git show refs/remotes/origin/main:quantumpatch.yaml > /tmp/quantumpatch.yaml 2>/dev/null || echo '{}' > /tmp/quantumpatch.yaml
quantumpatch scan . --diff refs/remotes/origin/main...HEAD --config /tmp/quantumpatch.yaml --fail-on-tier1
```

## Getting stricter over time

1. **Only new problems:** `--diff` with `--fail-on-tier1`, as above.
2. **A minimum for the whole project:** `--min-score 60`, and raise it as you improve.
3. **Nothing serious left:** `--fail-on-severity high`.

Put your rules in [`quantumpatch.yaml`](policy.md) instead of the command, and they apply everywhere.

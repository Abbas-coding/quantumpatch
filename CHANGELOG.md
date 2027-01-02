# Changelog

All notable changes to QuantumPatch: the packages `quantumpatch` (the command line), `quantumpatch-engine` and `quantumpatch-mcp`, and the self-hosted web app images. They all share one version number.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/). While the version starts with 0, minor releases may change commands, output formats and settings.

## [Unreleased]

### Added
- **Private repositories in the web app:** scans clone a private repository with a one-hour GitHub token that can
  only read that repository, from the GitHub App installation connected to the organization (or the server's
  `GITHUB_BOT_TOKEN`). Only on plans that include private repositories. If the clone fails, the scan says what is
  missing.
- **Web app:** **New scan** at the top of every page, **Scan again** on a report and **Try again** on a failed scan, without leaving the workspace.
- **Web app:** a short explanation of waves and tiers next to the findings.
- **Rust:** `.rs` files are scanned, as syntax trees with the parsers installed. Finds quantum-vulnerable and weak cryptography from RustCrypto, the dalek crates, `ring`, `aws-lc-rs`, `openssl`, `hpke`, `jsonwebtoken` and others, also in macro arguments. Inline tests (`#[cfg(test)]`) count as test code. Findings are reported only: there are no automatic fixes for Rust yet.

### Changed
- **Web app:** a new landing page. The scan form is the focus of the first screen, in front of a headline that says what the product does, and the page explains the rest in plain words. Two short scenes explain why it matters, as still pictures for people who turn off motion. The loading screen and WebGL scene are gone.
- **Web app:** plain labels such as "Automatic", "You review" and "Needs a plan" in place of tier numbers, a navy theme with one accent colour, one button style and larger small text.
- **Web app:** a report starts with the score, the counts and the next step. Long lists of findings are grouped by file, and can be grouped by algorithm.
- **Web app:** plainer names, such as **Scan log** (was Agent trace) and **Ask a question** (was PQC Advisor), and a simpler TLS page.
- **Web app:** Repositories shows scanned and tracked repositories in one list, "Highest risk" shows the worst example of each algorithm with its total, and the menu fits on phones.
- **Web app:** trying another standard or data lifetime on a report is now a preview. Nothing is saved until you choose **Apply to report**.
- `benches/` folders and Rust's `tests.rs` / `*_test.rs` files count as test code.

### Fixed
- **Web app:** cloning a repository uses only the access QuantumPatch gives it (the GitHub App token), never the GitHub
  login of the machine the server runs on: git's global and system settings, credential helpers and password prompt
  programs are ignored. This mattered when the server ran directly on a computer signed in to GitHub, not in the
  published images. Settings the clones need can still be given as `GIT_CONFIG_COUNT`/`KEY`/`VALUE` variables.
- **Web app:** the scan log's totals match the report.
- **Web app:** a repository typed on the landing page is kept while you sign in.
- **Web app:** missing pages and unexpected errors have their own page with a way back.
- **Web app:** the report no longer says AI dismissed findings when built-in rules did.
- **Web app:** a failed scan of a private repository shows which setup step is missing.
- **Web app:** readiness scores have their colour again on Overview and Repositories, the readiness trend no longer joins different repositories into one line, and years left to a deadline are counted from the current year.

## [0.1.0] - 2026-12-23

First public release (alpha).

### Added
- **Scanner:** quantum-vulnerable and weak cryptography in Python, JS/TS, Go, Java, Kotlin, C#, C/C++, PHP and Ruby, in nginx, Terraform and Kubernetes settings, in keys and certificates, and in dependencies. Works offline and without AI.
- **Reports:** CycloneDX 1.6 CBOM, SARIF 2.1.0, a readiness score and migration waves.
- **Safe fixes (Tier 1):** rule-based, checked by syntax and a re-scan, and optionally built and tested in a network-less Docker sandbox.
- **Tier 2a (preview):** hybrid post-quantum key exchange (`X25519MLKEM768`) for nginx, Go and OpenSSL settings.
- **Tier 2b (beta):** AI-written migrations of a Go service's own signatures to ML-DSA, off by default and always a separate pull request to review.
- **`quantumpatch`** on the command line, with policy gates for CI, and a live TLS probe.
- **`quantumpatch-mcp`** for Claude Code, Cursor and other agents, local or shared by a team over HTTP.
- **Self-hosted web app** for a team: images for Intel/AMD and ARM, started from one file ([guide](deploy/README.md)). Findings, AI triage with your own provider, fixes and GitHub pull requests.
- GitHub Action, GitLab CI template, and plugins for Claude Code, Codex and Antigravity (from this repository).

### Security
- Packages and images are built by GitHub Actions from this repository and carry signed provenance; no upload tokens exist.
- The MCP server over HTTP needs an API key, checks the request's origin, and limits size and rate; `--allowed-roots` restricts which folders it can read.
- The TLS probe only connects to public addresses it has checked.
- A full security audit was done before this release, and its confirmed findings were fixed. Scanning a repository that was made to cause harm runs with time and memory limits, starts none of the repository's programs, and reports files it had to skip.
- Connecting GitHub to an account asks for its password, a first password needs a recent sign-in, and the owner gets an email when a way to sign in changes. Revoking an API key also ends the keys made with it.
- In CI, the rules come from the target branch, also for a subfolder and for GitLab merge requests from forks. Paths in `quantumpatch.yaml` start at the top of the project, so an exception for one file doesn't cover another with the same ending.
- Resetting a password also cancels the invitations the account sent, and the email about it lists the API keys that still work. When the admin who set up an AI server of their own leaves or is demoted, that server isn't used until another admin has checked and saved it.
- When the person who connected a GitHub organization is no longer an owner there, pull requests wait until a current owner connects it again. That owner can also move the connection to another QuantumPatch organization.
- A scan keeps at most 2,000 findings per file and says when a file has more. One fix run changes at most 500 findings, and each container of the web app has a memory limit (`QP_MEMORY_LIMIT`).
- The GitHub and GitLab CI examples install this release instead of the newest code of the main branch.
- An account made from an invitation link shows its email address as unverified until its owner confirms it, because the admin who invites sees that link too.
- `QP_SETUP_TOKEN` protects the first-run setup page of a server that others can reach.

### Known limits
- The web app scans public GitHub repositories only; use the command line for private code.
- Tier 2b needs Docker next to the API, so it doesn't run inside the published web app images.
- Only tested on Linux so far; reports from macOS and Windows are welcome.

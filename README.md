# QuantumPatch

**Find the encryption in your code that quantum computers will break, and fix the parts that are safe to fix.**

Someone can record your encrypted traffic today, keep it, and read it years from now when quantum computers can break
it. If your data still matters by then, it is already at risk. NIST, whose standards most of the industry follows, says
RSA and elliptic-curve cryptography should be on the way out after 2030, and gone after 2035
([NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final)).

The hard part is knowing where you use it. It hides in login tokens, server settings, old helper functions and
libraries. QuantumPatch finds it, tells you what to worry about first, and shows you what to do about it.

![The findings list: each problem with its risk, where it is, and what can be done about it (sample data)](docs/images/findings.png)

## Try it on your code

One command, about a minute. No account, no AI, and your code never leaves your computer. You need
[uv](https://docs.astral.sh/uv/getting-started/installation/) (or run `pipx install quantumpatch`):

```bash
uvx quantumpatch scan .
```

You get a list, most urgent first, with the file and line. In a small shop project, for example:

| Where | What it found | What you can do |
|---|---|---|
| `src/auth.py`, line 10 | An outdated fingerprint (MD5) | `quantumpatch fix .` replaces it for you |
| `src/session.js`, line 3 | Login tokens that quantum computers could forge (RSA) | Plan the move; it names the replacement |
| `deploy/nginx.conf`, line 4 | A website whose traffic can be recorded now and read later | Change one setting; older visitors still connect |
| `src/auth.py`, line 6 | Passwords stored with a weak method (SHA-1) | Follow the migration plan it gives you |

It won't touch that last one by itself: a quick swap would lock every user out.

## What it can do for you

| You want to… | Use | Guide |
|---|---|---|
| Know if your project is affected | `quantumpatch scan .` | [Command line](docs/cli.md) |
| Fix the easy problems now | `quantumpatch fix .` | [Command line](docs/cli.md#fix-the-easy-ones) |
| Check whether your website is ready | `quantumpatch tls-probe example.com` | [Command line](docs/cli.md#check-a-live-website) |
| Stop new weak encryption in pull requests | GitHub Action, GitLab template, or any CI | [In your CI](docs/ci.md) |
| Hand an auditor a full inventory | `quantumpatch cbom . --out cbom.json` | [Command line](docs/cli.md#make-an-inventory-for-an-audit) |
| Work through it as a team, with pull requests | The web app, on your own server | [Web app](docs/web-app.md) |
| Ask Claude Code, Cursor or another assistant to do it | The MCP server | [AI assistants](packages/mcp/README.md) |

Not sure what a result means? Read [Understanding your results](docs/results.md). It assumes no cryptography knowledge.

## The web app

For a team: one list across your repositories, AI that explains findings and filters out false alarms (with your own AI
provider), and fixes that arrive as pull requests. It runs on your own machine or server. You need Docker with Compose
2.23.1 or newer:

```bash
mkdir quantumpatch && cd quantumpatch
curl -fsSLO https://raw.githubusercontent.com/Abbas-coding/quantumpatch/main/deploy/compose.yml

# Your instance's secrets. Run this once, and keep a copy of .env somewhere safe
(umask 077; printf 'QP_SECRET_KEY=%s\nQP_MASTER_KEY=%s\nPOSTGRES_PASSWORD=%s\n' \
  "$(openssl rand -hex 32)" "$(openssl rand -base64 32)" "$(openssl rand -hex 24)" > .env)

docker compose up -d
```

Open <http://localhost> and create your account, or look around first at <http://localhost/demo>. The web app scans GitHub
repositories: public ones right away, private ones once the [GitHub App](docs/web-app.md#private-repositories) is
installed on them.

## Will it break my code?

That is the question we built it around.

- **It never changes anything unless you ask.** Scanning only reads.
- **Simple fixes are rule-based, not AI.** Each one is checked, and undone if it fails.
- **It says no.** If stored data or another system depends on the old algorithm, it refuses to swap it and gives you a
  migration plan.
- **Bigger changes always arrive as a pull request** for you to review, and are off until you turn them on. AI-written
  ones are in beta: read them as carefully as a colleague's code.

QuantumPatch is **early (0.x)**: commands and output can still change, and no scanner finds everything. A clean result
is a good sign, not a guarantee.

<details>
<summary><b>For the technically curious</b></summary>

- **Finds:** quantum-vulnerable algorithms (RSA, ECDH, ECDSA, Ed25519, DH, DSA) and ones already weak today (MD5, SHA-1,
  DES, 3DES, RC4, AES-ECB, old TLS versions, predictable random numbers).
- **Reads:** Python, JavaScript/TypeScript, Go, Java, Kotlin, C#, C/C++ and Rust as syntax trees; PHP and Ruby by pattern;
  nginx, Terraform and Kubernetes settings; keys and certificates; dependency files.
- **Accuracy:** 97% of known problems found on our [public benchmark](packages/engine/benchmarks/README.md), and 78% of
  what it shows is real.
- **Fix tiers:** 1 is automatic; 2a is hybrid key exchange (`X25519MLKEM768`, preview); 2b is AI-written signature
  migration to ML-DSA for Go (beta); 2c needs a data migration and is never automatic.
  [What the tiers mean](docs/results.md#what-can-be-fixed-automatically).
- **Exports:** CycloneDX 1.6 CBOM and SARIF 2.1.0.
- **Under the hood:** a [Python engine](packages/engine/README.md) shared by the command line, the MCP server, the CI
  integrations and the web app (FastAPI, Next.js, PostgreSQL). Published packages and images carry signed build records.

</details>

## Help and contributing

- **[All guides](docs/README.md)**
- Something wrong or missing? [Open an issue](https://github.com/Abbas-coding/quantumpatch/issues/new/choose). False
  alarms and missed problems are especially useful to hear about.
- Found a security problem in QuantumPatch? [Report it privately](SECURITY.md).
- Want to help? Start with [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md).

**License:** `packages/` and `integrations/` are Apache-2.0; `backend/` and `frontend/` are AGPL-3.0-only. See
[LICENSE](LICENSE).

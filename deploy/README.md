# Self-hosting QuantumPatch

> **The images aren't published yet.** Until the first release, build from source as described in the
> [main README](../README.md#quickstart). This page is how it works once they are.

Run QuantumPatch for **your own team**, from ready-made images: nothing to build, one file to download. It isn't
hardened for hosting strangers' organizations side by side.

You need Docker with Compose 2.23.1 or newer (`docker compose version`), and about 1 GB of disk space.

## Start

```bash
mkdir quantumpatch && cd quantumpatch
curl -fsSLO https://raw.githubusercontent.com/Abbas-coding/quantumpatch/main/deploy/compose.yml

(umask 077; printf 'QP_SECRET_KEY=%s\nQP_MASTER_KEY=%s\nPOSTGRES_PASSWORD=%s\n' \
  "$(openssl rand -hex 32)" "$(openssl rand -base64 32)" "$(openssl rand -hex 24)" > .env)

docker compose up -d
```

Open <http://localhost>: the first page creates the administrator.

Run the `.env` line **once**. Its three values are your instance's secrets: back the file up somewhere safe, and
never regenerate it for an existing instance. A new `POSTGRES_PASSWORD` no longer matches the database, and a new
`QP_MASTER_KEY` makes stored AI provider keys unreadable.

Scanning needs no AI. To use AI triage and fixes, add your own provider under **Settings > AI providers**.

## Settings

Add these to `.env`, then run `docker compose up -d` again:

| Setting | What it does |
|---|---|
| `QP_SITE_ADDRESS`, `QP_PUBLIC_URL` | Your domain, e.g. `qp.example.com` and `https://qp.example.com`. Caddy then gets an HTTPS certificate by itself (ports 80 and 443 must be reachable) |
| `QP_HTTP_PORT` | Another port if 80 is taken, e.g. `8080`. Also set `QP_PUBLIC_URL=http://localhost:8080` |
| `QP_VERSION` | Stay on one version, e.g. `0.1.0`. Default: `latest` |

Email, the GitHub App, "Continue with GitHub" and a server-wide AI key go into an optional `settings.env` in the same
folder. [`backend/.env.example`](../backend/.env.example) lists every option.

**Use HTTPS for anything but `localhost`.** Sign-in cookies are only sent over HTTPS, and browsers make an exception
just for `http://localhost`. Over plain HTTP on another address, or if your browser doesn't make that exception,
sign-in appears to work and then forgets you. On a network you trust, `QP_COOKIE_SECURE=false` in `settings.env`
allows it.

## Update

```bash
docker compose exec -T postgres pg_dump -U quantumpatch quantumpatch > backup.sql     # first, a backup
docker compose pull && docker compose up -d
```

Database changes are applied on start. Going back to an older version isn't supported without restoring a backup.

## Back up and restore

Keep `backup.sql` (above) **and** `.env`: the database holds AI keys encrypted with `QP_MASTER_KEY`. To restore into
a new, empty instance with that same `.env`:

```bash
docker compose up -d --wait postgres
docker compose exec -T postgres psql -U quantumpatch quantumpatch < backup.sql
docker compose up -d
```

## What doesn't work in the images

**The Docker sandbox, and so Tier 2b (AI-written migrations).** The containers have no access to Docker, on purpose:
giving a web app the host's Docker socket gives it the whole machine. Tier 1 and Tier 2a fixes still work, checked by
syntax and a re-scan; Tier 2b says it was skipped, without spending anything on AI. To use Tier 2b, run the API on a
machine with Docker as described in [CONTRIBUTING.md](../CONTRIBUTING.md).

## Check where an image came from

Each image carries a signed record of the commit and workflow that built it:

```bash
gh attestation verify oci://ghcr.io/abbas-coding/quantumpatch-backend:latest --repo Abbas-coding/quantumpatch
```

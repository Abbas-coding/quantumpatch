# QuantumPatch — Web App

Next.js 16.5 · React 19.3 · TypeScript · Tailwind 4 · TanStack Query

Licensed under **AGPL-3.0-only** (see [LICENSE](LICENSE)).

## Run locally

```bash
cd frontend
npm ci
cp .env.example .env.local     # Windows: copy .env.example .env.local
npm run dev                    # http://localhost:3000
```

By default the app runs on **mock data** and needs no backend. To use a real backend, set in `.env.local`:

```
NEXT_PUBLIC_USE_MOCK=false
NEXT_PUBLIC_API_URL=http://localhost:8000
```

Restart `npm run dev` after editing `.env.local` (`NEXT_PUBLIC_*` values are inlined at build time).

Other commands:

```bash
npx tsc --noEmit    # typecheck
npm run lint        # ESLint
npm run build       # production build
```

## Routes

| Route | What |
|---|---|
| `/` | Landing page + scan launcher |
| `/scan/[id]` | Live trace, readiness report, findings, auto-fix, CBOM, PR |
| `/tls` | Live TLS 1.3 / hybrid post-quantum key-exchange probe |
| `/app` | Organization portfolio: repos, API keys, suppressions, TLS endpoints |

## Layout

| Path | What |
|---|---|
| `src/types.ts` | API contracts — mirrors `backend/app/schemas.py`. **Keep in sync.** |
| `src/lib/api.ts` | The only module that talks to the backend; mock/live switch; SSE + polling trace |
| `src/lib/mockData.ts` | Mock scan, trace, fix, CBOM and PR data |
| `src/app/providers.tsx` | TanStack Query + sonner; `toastError()` for `{detail, code}` errors |
| `src/app/globals.css` | Palette tokens: brass, lattice, breach, seaglass, abyss, vellum, mist |
| `src/components/app/` | Application screens and panels |
| `src/components/landing/` | Landing page (Three.js / GSAP) |

See [`backend/API_CONTRACT.md`](../backend/API_CONTRACT.md) for the backend API.

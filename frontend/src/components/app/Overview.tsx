"use client";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useQuery } from "@tanstack/react-query";
import { api, USE_MOCK } from "@/lib/api";
import { getLlmSettings } from "@/lib/llm-providers";
import { fmtRelative, fmtUsd, repoSlug, scoreColor, severityTone, splitPath, STATUS_LABEL } from "@/lib/format";
import { useOrgFindings } from "./useOrgFindings";
import { ReadinessTrend } from "./ReadinessTrend";
import { FirstScan } from "./FirstScan";
import { WorkspacePlan } from "./WorkspacePlan";
import { StatusDot } from "./AppHeader";

const panel = "min-w-0 rounded-lg border border-abyss-3 bg-abyss-2 p-5";
export function Overview() {
  const router = useRouter();
  const portfolio = useQuery({ queryKey: ["portfolio"], queryFn: () => api.getPortfolio(), staleTime: 0 });
  const scans = useQuery({ queryKey: ["scans"], queryFn: api.listScans, staleTime: 0 });
  const ai = useQuery({
    queryKey: ["llm-settings"],
    queryFn: ({ signal }) => getLlmSettings(signal),
    enabled: !USE_MOCK,
  });
  const open = useOrgFindings("status=open&limit=50");
  // One row per algorithm: the riskiest example of each, with how many there are in total.
  const riskiest = [...new Map([...(open.data?.items ?? [])].reverse().map((f) => [f.algorithm, f])).values()]
    .sort((a, b) => b.risk_score - a.risk_score)
    .slice(0, 5);
  const p = portfolio.data;
  const org = useQuery({ queryKey: ["current-org"], queryFn: () => api.getCurrentOrg() });
  const limits = org.data?.limits ?? p?.plan_limits;
  const budget = ai.data ? ai.data.in_use.budget_usd : p?.monthly_llm_budget_usd;
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Overview</h1>
          <p className="mt-2 text-sm text-mist">
            {p?.organization?.name} {p?.organization && "· " + p.organization.plan + " plan"}
            {org.data?.actor && " · " + org.data.actor.role + " (" + org.data.actor.auth_method + ")"}
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <WorkspacePlan />
          <Link className="qp-btn" href="/app/repos">
            Manage repositories
          </Link>
        </div>
      </div>
      {portfolio.isError && <p role="alert">Could not load workspace totals.</p>}
      {scans.data && !scans.data.some((s) => s.status !== "error") && <FirstScan />}
      {portfolio.isPending && (
        <div role="status" className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <span className="sr-only">Loading workspace totals…</span>
          {[0, 1, 2, 3].map((i) => (
            <div key={i} className={panel + " h-32"} />
          ))}
        </div>
      )}
      {p && (
        <>
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <section className={panel}>
              <h2 className="text-sm text-mist">Readiness</h2>
              <p
                className="my-2 text-3xl font-semibold tabular-nums"
                style={{ color: scoreColor(p.scanned_repos ? p.aggregate_readiness_score : null) }}
              >
                {p.scanned_repos ? p.aggregate_readiness_score.toFixed(1) : "—"}
                <small className="text-sm text-mist"> / 100</small>
              </p>
              <p className="text-xs text-mist">
                {p.scanned_repos} {p.scanned_repos === 1 ? "repository" : "repositories"} scanned
              </p>
            </section>
            <Link href="/app/findings" className={panel + " hover:border-mist/50"}>
              <h2 className="text-sm text-mist">Open findings</h2>
              <p className="my-2 text-3xl font-semibold tabular-nums text-brass">{open.data?.total ?? "—"}</p>
              <p className="text-xs text-mist">
                {open.data &&
                  (open.data.facets.severity.critical ?? 0) + " critical, " + (open.data.facets.severity.high ?? 0) + " high"}
              </p>
            </Link>
            <Link className={panel + " hover:border-mist/50"} href="/app/repos">
              <h2 className="text-sm text-mist">Tracked repositories</h2>
              <p className="my-2 text-3xl font-semibold tabular-nums">
                {p.total_repos}
                <small className="text-sm text-mist"> of {limits?.max_repos ?? "—"}</small>
              </p>
              <p className="text-xs text-mist">
                {limits?.private_repos ? "Public and private" : "Public only"} · {p.total_scans}{" "}
                {p.total_scans === 1 ? "scan" : "scans"}
              </p>
            </Link>
            {ai.data?.in_use.source === "none" ? (
              <Link href="/app/findings?status=open&tier=tier_1_auto" className={panel + " hover:border-mist/50"}>
                <h2 className="text-sm text-mist">Can be fixed automatically</h2>
                <p className="my-2 text-3xl font-semibold text-seaglass">{open.data?.facets.tier.tier_1_auto ?? (open.data ? 0 : "—")}</p>
                <p className="text-xs text-mist">No AI needed</p>
              </Link>
            ) : (
            <section className={panel}>
              <h2 className="text-sm text-mist">AI spend this month</h2>
              <p className="my-2 text-3xl font-semibold tabular-nums">
                {fmtUsd(ai.data?.budget.spent_this_month_usd ?? p.monthly_llm_spend_usd)}
              </p>
              <p className="text-xs text-mist">
                {budget ? "Monthly cap · $" + budget : "No monthly cap"}
              </p>
            </section>
            )}
          </div>
          <div className="grid gap-4 xl:grid-cols-[3fr_2fr]">
            <section className={panel}>
              <h2 className="font-semibold">Readiness trend</h2>
              <p className="mb-3 text-sm text-mist">How each repository’s score changes between scans.</p>
              <ReadinessTrend points={p.trend} onSelect={(id) => router.push("/scan/" + encodeURIComponent(id))} />
            </section>
            <section className={panel}>
              <div className="mb-3 flex justify-between">
                <h2 className="font-semibold">Highest risk</h2>
                <Link href="/app/findings" className="text-sm text-lattice">
                  All findings →
                </Link>
              </div>
              {open.isError
                ? "Findings unavailable"
                : open.data?.total === 0
                  ? "No open findings"
                  : riskiest.map((f) => {
                      const n = open.data?.facets.algorithm[f.algorithm] ?? 1;
                      return (
                        <Link
                          key={f.algorithm}
                          href={"/app/findings?status=open&algorithm=" + encodeURIComponent(f.algorithm)}
                          className="flex items-center gap-4 border-t border-abyss-3 py-2.5 text-sm hover:text-lattice"
                        >
                          <span className={"w-8 text-base font-semibold " + severityTone[f.severity]}>
                            {Math.round(f.risk_score)}
                          </span>
                          <span className="min-w-0 flex-1">
                            <span className="block truncate font-medium">{f.algorithm}</span>
                            <span className="block truncate text-xs text-mist" title={f.file_path}>
                              {n > 1 ? "Worst in " : "In "}
                              {splitPath(f.file_path).base}, {repoSlug(f.repo_url).split("/").pop()}
                            </span>
                          </span>
                          <span className="shrink-0 text-mist">
                            {n} {n === 1 ? "finding" : "findings"}
                          </span>
                        </Link>
                      );
                    })}
            </section>
          </div>
          <div className="flex flex-wrap gap-5 text-sm text-lattice">
            <Link href="/app/findings?status=suppressed">{p.active_suppressions} active suppressions</Link>
            <Link href="/tls">{p.monitored_tls_endpoints} monitored TLS endpoints</Link>
          </div>
        </>
      )}
      <section className={panel}>
        <h2 className="mb-3 font-semibold">Recent scans</h2>
        {scans.isError
          ? "Scan history unavailable"
          : scans.data?.length === 0
            ? "No scans yet"
            : scans.data?.slice(0, 5).map((s) => (
                <Link
                  key={s.id}
                  href={"/scan/" + encodeURIComponent(s.id)}
                  className="flex items-center gap-3 border-t border-abyss-3 py-3 text-sm hover:text-lattice"
                >
                  <StatusDot status={s.status} />
                  <span className="truncate">{repoSlug(s.repo_url)}</span>
                  <span className="ml-auto text-xs text-mist">{STATUS_LABEL[s.status]}</span>
                  <time className="shrink-0 text-xs text-mist" dateTime={s.created_at}>
                    {fmtRelative(s.created_at)}
                  </time>
                </Link>
              ))}
      </section>
    </div>
  );
}

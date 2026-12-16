"use client";

import { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Dialog } from "radix-ui";
import {
  Activity,
  ArrowUpRight,
  Building2,
  Check,
  Copy,
  FolderGit2,
  KeyRound,
  Layers,
  Loader2,
  Lock,
  Plus,
  Radio,
  RefreshCw,
  Search,
  ShieldCheck,
  ShieldOff,
  SlidersHorizontal,
  Trash2,
  X,
} from "lucide-react";
import { toast } from "sonner";
import { ApiError, api, getStoredApiKey, setStoredApiKey } from "@/lib/api";
import { fmtRelative, repoSlug, scoreColor } from "@/lib/format";
import { toastError } from "@/app/providers";
import type {
  ComplianceProfile,
  CreateOrgResponse,
  PlanTier,
  PortfolioTrendPoint,
  WorkspaceRole,
} from "@/types";
import { AppHeader } from "./AppHeader";

type TabId = "repos" | "suppressions" | "tls";

function ReadinessTrendChart({
  points,
  onSelect,
}: {
  points: PortfolioTrendPoint[];
  onSelect: (scanId: string) => void;
}) {
  const valid = points.filter((p) => p.score != null);
  const [hovered, setHovered] = useState<PortfolioTrendPoint | null>(null);

  if (valid.length === 0) {
    return (
      <div className="flex h-40 items-center justify-center rounded-md border border-dashed border-abyss-3 text-sm text-mist">
        Run a scan on an onboarded repository to populate the org readiness trendline.
      </div>
    );
  }

  const w = 720;
  const h = 150;
  const padX = 28;
  const padY = 20;
  const innerW = w - padX * 2;
  const innerH = h - padY * 2;

  const coords = valid.map((p, idx) => {
    const x = valid.length === 1 ? w / 2 : padX + (idx / (valid.length - 1)) * innerW;
    const score = Math.max(0, Math.min(100, Number(p.score ?? 0)));
    const y = padY + innerH - (score / 100) * innerH;
    return { ...p, x, y, score };
  });

  const poly = coords.map((c) => `${c.x},${c.y}`).join(" ");
  const area = `${coords[0].x},${padY + innerH} ${poly} ${coords[coords.length - 1].x},${padY + innerH}`;

  return (
    <div className="relative">
      <svg viewBox={`0 0 ${w} ${h}`} className="h-40 w-full overflow-visible" role="img" aria-label="Readiness score trendline">
        <defs>
          <linearGradient id="qpTrendFill" x1="0" x2="0" y1="0" y2="1">
            <stop offset="0%" stopColor="var(--color-seaglass)" stopOpacity="0.28" />
            <stop offset="100%" stopColor="var(--color-seaglass)" stopOpacity="0.0" />
          </linearGradient>
        </defs>
        {[0, 50, 100].map((tick) => {
          const y = padY + innerH - (tick / 100) * innerH;
          return (
            <g key={tick}>
              <line x1={padX} x2={w - padX} y1={y} y2={y} stroke="var(--color-abyss-3)" strokeDasharray="3 4" />
              <text x={4} y={y + 4} fill="var(--color-mist)" fontSize="10" fontFamily="monospace">
                {tick}
              </text>
            </g>
          );
        })}
        {coords.length > 1 && <polygon points={area} fill="url(#qpTrendFill)" />}
        {coords.length > 1 && (
          <polyline
            fill="none"
            stroke="var(--color-seaglass)"
            strokeWidth="2.2"
            strokeLinejoin="round"
            strokeLinecap="round"
            points={poly}
          />
        )}
        {coords.map((c) => (
          <circle
            key={c.scan_id}
            cx={c.x}
            cy={c.y}
            r={hovered?.scan_id === c.scan_id ? 6 : 4.2}
            fill="var(--color-abyss)"
            stroke={c.score >= 75 ? "var(--color-seaglass)" : c.score >= 50 ? "var(--color-brass)" : "var(--color-breach)"}
            strokeWidth="2.2"
            className="cursor-pointer transition-all"
            onClick={() => onSelect(c.scan_id)}
            onMouseEnter={() => setHovered(c)}
            onMouseLeave={() => setHovered(null)}
          />
        ))}
      </svg>
      {hovered && (
        <div className="mt-2 flex flex-wrap items-center justify-between gap-2 rounded border border-abyss-3 bg-abyss-2 px-3 py-1.5 text-xs">
          <span className="font-mono text-vellum">{repoSlug(hovered.repo_url)}</span>
          <span className="font-mono text-seaglass">Readiness {Number(hovered.score ?? 0).toFixed(1)}/100</span>
          <span className="text-mist">{fmtRelative(hovered.created_at)} · click point to inspect</span>
        </div>
      )}
    </div>
  );
}

export function PortfolioView() {
  const router = useRouter();
  const qc = useQueryClient();

  const [tab, setTab] = useState<TabId>("repos");
  const [repoModalOpen, setRepoModalOpen] = useState(false);
  const [workspaceModalOpen, setWorkspaceModalOpen] = useState(false);

  // Onboard Repo form
  const [repoUrl, setRepoUrl] = useState("");
  const [defaultBranch, setDefaultBranch] = useState("main");
  const [isPrivate, setIsPrivate] = useState(false);
  const [profile, setProfile] = useState<ComplianceProfile>("NIST_PQC");
  const [shelfLife, setShelfLife] = useState(10);

  // API Key creation & browser key override
  const [keyName, setKeyName] = useState("");
  const [keyRole, setKeyRole] = useState<WorkspaceRole>("developer");
  const [createdToken, setCreatedToken] = useState<string | null>(null);
  const [browserKeyInput, setBrowserKeyInput] = useState(() => getStoredApiKey());

  // Monitored TLS endpoint form
  const [tlsDomain, setTlsDomain] = useState("");
  const [tlsPort, setTlsPort] = useState(443);
  const [probingEndpointId, setProbingEndpointId] = useState<string | null>(null);

  // Repo filter & new org provisioner
  const [repoSearch, setRepoSearch] = useState("");
  const [newOrgName, setNewOrgName] = useState("");
  const [newOrgSlug, setNewOrgSlug] = useState("");
  const [newOrgPlan, setNewOrgPlan] = useState<PlanTier>("pro");
  const [provisionedOrg, setProvisionedOrg] = useState<CreateOrgResponse | null>(null);

  const portfolioQ = useQuery({
    queryKey: ["portfolio"],
    queryFn: () => api.getPortfolio(),
  });
  const orgQ = useQuery({
    queryKey: ["current-org"],
    queryFn: () => api.getCurrentOrg(),
  });
  const plansQ = useQuery({
    queryKey: ["plans"],
    queryFn: () => api.getPlans(),
  });
  const reposQ = useQuery({
    queryKey: ["repos"],
    queryFn: () => api.listRepos(),
  });
  const suppressionsQ = useQuery({
    queryKey: ["suppressions"],
    queryFn: () => api.listSuppressions(),
  });
  const tlsEndpointsQ = useQuery({
    queryKey: ["tls-endpoints"],
    queryFn: () => api.listTlsEndpoints(),
  });
  const apiKeysQ = useQuery({
    queryKey: ["api-keys"],
    queryFn: () => api.listApiKeys(),
    enabled: workspaceModalOpen,
  });

  const invalidateAll = () => {
    qc.invalidateQueries({ queryKey: ["portfolio"] });
    qc.invalidateQueries({ queryKey: ["current-org"] });
    qc.invalidateQueries({ queryKey: ["repos"] });
    qc.invalidateQueries({ queryKey: ["suppressions"] });
    qc.invalidateQueries({ queryKey: ["tls-endpoints"] });
    qc.invalidateQueries({ queryKey: ["api-keys"] });
    qc.invalidateQueries({ queryKey: ["scans"] });
  };

  const onboardMut = useMutation({
    mutationFn: () =>
      api.onboardRepo({
        repo_url: repoUrl.trim(),
        default_branch: defaultBranch.trim() || "main",
        is_private: isPrivate,
        compliance_profile: profile,
        data_shelf_life_years: shelfLife,
      }),
    onSuccess: (repo) => {
      toast.success(`Onboarded ${repo.full_name}`);
      setRepoUrl("");
      setIsPrivate(false);
      setRepoModalOpen(false);
      invalidateAll();
    },
    onError: toastError,
  });

  const deleteRepoMut = useMutation({
    mutationFn: (id: string) => api.deleteRepo(id),
    onSuccess: () => {
      toast.success("Repository removed from workspace");
      invalidateAll();
    },
    onError: toastError,
  });

  const scanRepoMut = useMutation({
    mutationFn: (body: { repo_url: string; compliance_profile: ComplianceProfile; data_shelf_life_years: number }) =>
      api.createScan(body),
    onSuccess: (res) => {
      toast.success("Scan queued");
      router.push(`/scan/${encodeURIComponent(res.scan_id)}`);
    },
    onError: toastError,
  });

  const upgradePlanMut = useMutation({
    mutationFn: (plan: PlanTier) => api.updateOrgPlan(plan),
    onSuccess: (res) => {
      toast.success(`Workspace switched to ${res.organization.plan.toUpperCase()} plan`);
      invalidateAll();
    },
    onError: toastError,
  });

  const createKeyMut = useMutation({
    mutationFn: () => api.createApiKey({ name: keyName.trim(), role: keyRole }),
    onSuccess: (res) => {
      setCreatedToken(res.token);
      setKeyName("");
      toast.success(`API key "${res.name}" created`);
      qc.invalidateQueries({ queryKey: ["api-keys"] });
    },
    onError: toastError,
  });

  const revokeKeyMut = useMutation({
    mutationFn: (keyId: string) => api.revokeApiKey(keyId),
    onSuccess: () => {
      toast.success("API key revoked");
      qc.invalidateQueries({ queryKey: ["api-keys"] });
    },
    onError: toastError,
  });

  const deleteSuppressionMut = useMutation({
    mutationFn: (id: string) => api.deleteSuppression(id),
    onSuccess: () => {
      toast.success("Suppression deleted");
      invalidateAll();
    },
    onError: toastError,
  });

  const addTlsEndpointMut = useMutation({
    mutationFn: () => api.addTlsEndpoint({ domain: tlsDomain.trim(), port: tlsPort }),
    onSuccess: (ep) => {
      toast.success(`Monitoring ${ep.domain}:${ep.port}`);
      setTlsDomain("");
      invalidateAll();
    },
    onError: toastError,
  });

  const deleteTlsEndpointMut = useMutation({
    mutationFn: (id: string) => api.deleteTlsEndpoint(id),
    onSuccess: () => {
      toast.success("TLS endpoint removed");
      invalidateAll();
    },
    onError: toastError,
  });

  const probeEndpointMut = useMutation({
    mutationFn: async (endpointId: string) => {
      setProbingEndpointId(endpointId);
      try {
        return await api.probeTlsEndpoint(endpointId);
      } finally {
        setProbingEndpointId(null);
      }
    },
    onSuccess: (res) => {
      toast.success(
        res.pqc_hybrid_supported
          ? `${res.domain} verified PQC hybrid (${res.negotiated_group})`
          : `${res.domain} probed (${res.tls_version ?? "TLS"})`,
      );
      invalidateAll();
    },
    onError: toastError,
  });

  const trackQuickRepoMut = useMutation({
    mutationFn: (body: { repo_url: string; compliance_profile: string }) =>
      api.onboardRepo({ repo_url: body.repo_url, compliance_profile: body.compliance_profile }),
    onSuccess: (repo) => {
      toast.success(`Added ${repo.full_name} to portfolio`);
      invalidateAll();
    },
    onError: toastError,
  });

  const createOrgMut = useMutation({
    mutationFn: () =>
      api.createOrg({
        name: newOrgName.trim(),
        slug: newOrgSlug.trim() || newOrgName.trim().toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, ""),
        plan: newOrgPlan,
      }),
    onSuccess: (res) => {
      setProvisionedOrg(res);
      setNewOrgName("");
      setNewOrgSlug("");
      toast.success(`Provisioned organization "${res.organization.name}"`);
    },
    onError: toastError,
  });

  const p = portfolioQ.data;
  const org = orgQ.data?.organization ?? p?.organization;
  const limits = orgQ.data?.limits ?? p?.plan_limits;
  const spendUsd = orgQ.data?.monthly_spend_usd ?? p?.monthly_llm_spend_usd ?? 0;
  const budgetUsd = org?.monthly_llm_budget_usd ?? p?.monthly_llm_budget_usd ?? 5;
  const spendPct = budgetUsd > 0 ? Math.min(100, Math.round((spendUsd / budgetUsd) * 100)) : 0;

  const leaderboardByUrl = new Map((p?.leaderboard ?? []).map((l) => [l.repo_url, l]));
  const onboardedUrlSet = new Set((reposQ.data ?? []).map((r) => r.repo_url));
  const untrackedLeaderboard = (p?.leaderboard ?? []).filter((l) => !onboardedUrlSet.has(l.repo_url));
  const filteredRepos = (reposQ.data ?? []).filter((r) => {
    const q = repoSearch.trim().toLowerCase();
    if (!q) return true;
    return r.full_name.toLowerCase().includes(q) || r.compliance_profile.toLowerCase().includes(q);
  });
  const onboardQuotaBlocked =
    onboardMut.error instanceof ApiError &&
    (onboardMut.error.code === "QUOTA_EXCEEDED" || onboardMut.error.code === "PRIVATE_REPOS_PLAN_REQUIRED");

  return (
    <div className="min-h-dvh bg-abyss text-vellum">
      <AppHeader repoUrl={org?.name ?? "Organization Portfolio"} />

      <main className="mx-auto max-w-[1440px] px-4 py-7 sm:px-6 lg:px-8">
        {/* Top Workspace Header */}
        <section className="mb-7 flex flex-col justify-between gap-4 rounded-xl border border-abyss-3 bg-abyss-2/70 p-5 sm:flex-row sm:items-center">
          <div>
            <div className="flex flex-wrap items-center gap-2.5">
              <h1 className="font-display text-2xl font-semibold tracking-tight text-vellum">
                {org?.name ?? "Default Workspace"}
              </h1>
              <span className="rounded-full border border-lattice/40 bg-lattice/10 px-2.5 py-0.5 font-mono text-xs uppercase tracking-wider text-lattice">
                {org?.plan ?? "free"} plan
              </span>
              {orgQ.data?.actor && (
                <span className="rounded border border-abyss-3 px-2 py-0.5 font-mono text-[11px] text-mist">
                  role: {orgQ.data.actor.role} ({orgQ.data.actor.auth_method})
                </span>
              )}
            </div>
            <p className="mt-1.5 text-sm text-mist">
              Multi-tenant PQC readiness portfolio, repository quotas, risk-acceptance suppressions, and monitored TLS endpoints.
            </p>
            <div className="mt-3 flex max-w-md items-center gap-3">
              <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-abyss-3">
                <div
                  className={`h-full rounded-full transition-all ${spendPct > 85 ? "bg-breach" : "bg-seaglass"}`}
                  style={{ width: `${spendPct}%` }}
                />
              </div>
              <span className="font-mono text-xs tabular-nums text-mist">
                AI Spend ${spendUsd.toFixed(3)} / ${budgetUsd.toFixed(0)} mo
              </span>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              onClick={() => setWorkspaceModalOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-md border border-abyss-3 bg-abyss px-3.5 py-2 text-sm text-vellum/90 transition-colors hover:border-lattice/50"
            >
              <SlidersHorizontal className="size-4 text-lattice" />
              Plan & API Keys
            </button>
            <button
              type="button"
              onClick={() => setRepoModalOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-md border border-seaglass/40 bg-seaglass/15 px-3.5 py-2 text-sm font-medium text-seaglass transition-colors hover:bg-seaglass/25"
            >
              <Plus className="size-4" />
              Onboard Repo
            </button>
            <Link
              href="/#launch"
              className="inline-flex items-center gap-1.5 rounded-md bg-lattice px-3.5 py-2 text-sm font-medium text-abyss transition-opacity hover:opacity-90"
            >
              Quick Scan
              <ArrowUpRight className="size-4" />
            </Link>
          </div>
        </section>

        {/* KPI Grid */}
        <section className="mb-7 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-xl border border-abyss-3 bg-abyss-2/50 p-4">
            <div className="flex items-center justify-between text-xs text-mist">
              <span>Org Readiness Score</span>
              <ShieldCheck className="size-4 text-seaglass" />
            </div>
            <div className={`mt-2 font-mono text-3xl font-semibold tabular-nums ${scoreColor(p?.aggregate_readiness_score ?? 0)}`}>
              {(p?.aggregate_readiness_score ?? 0).toFixed(1)}
              <span className="text-sm font-normal text-mist"> / 100</span>
            </div>
            <div className="mt-1 text-xs text-mist">
              Across {p?.scanned_repos ?? 0} scanned repositories
            </div>
          </div>

          <div className="rounded-xl border border-abyss-3 bg-abyss-2/50 p-4">
            <div className="flex items-center justify-between text-xs text-mist">
              <span>Repository Quota</span>
              <FolderGit2 className="size-4 text-lattice" />
            </div>
            <div className="mt-2 font-mono text-3xl font-semibold tabular-nums text-vellum">
              {p?.total_repos ?? reposQ.data?.length ?? 0}
              <span className="text-sm font-normal text-mist"> / {limits?.max_repos ?? 2}</span>
            </div>
            <div className="mt-1 text-xs text-mist">
              {limits?.private_repos ? "Private & public GitHub repos" : "Public GitHub repos only (upgrade for private)"}
            </div>
          </div>

          <div className="rounded-xl border border-abyss-3 bg-abyss-2/50 p-4">
            <div className="flex items-center justify-between text-xs text-mist">
              <span>Active Migration Waves</span>
              <Layers className="size-4 text-brass" />
            </div>
            <div className="mt-2.5 flex items-center gap-2 font-mono text-sm">
              <span className="rounded border border-breach/40 bg-breach/10 px-2 py-0.5 text-breach">
                W1: {p?.active_waves.wave_1 ?? 0}
              </span>
              <span className="rounded border border-brass/40 bg-brass/10 px-2 py-0.5 text-brass">
                W2: {p?.active_waves.wave_2 ?? 0}
              </span>
              <span className="rounded border border-lattice/40 bg-lattice/10 px-2 py-0.5 text-lattice">
                W3: {p?.active_waves.wave_3 ?? 0}
              </span>
            </div>
            <div className="mt-2 text-xs text-mist">{p?.total_scans ?? 0} total historical scans</div>
          </div>

          <div className="rounded-xl border border-abyss-3 bg-abyss-2/50 p-4">
            <div className="flex items-center justify-between text-xs text-mist">
              <span>Governance & TLS</span>
              <Activity className="size-4 text-seaglass" />
            </div>
            <div className="mt-2 font-mono text-3xl font-semibold tabular-nums text-vellum">
              {p?.active_suppressions ?? suppressionsQ.data?.length ?? 0}
              <span className="text-sm font-normal text-mist"> sup · </span>
              {p?.monitored_tls_endpoints ?? tlsEndpointsQ.data?.length ?? 0}
              <span className="text-sm font-normal text-mist"> tls</span>
            </div>
            <div className="mt-1 text-xs text-mist">Risk acceptances & live TLS watchers</div>
          </div>
        </section>

        {/* Readiness Trendline */}
        <section className="mb-7 rounded-xl border border-abyss-3 bg-abyss-2/40 p-5">
          <div className="mb-3 flex items-center justify-between">
            <div>
              <h2 className="text-sm font-medium text-vellum">Portfolio PQC Readiness Trend</h2>
              <p className="text-xs text-mist">Completed scans ordered chronologically — hover or click any point to inspect.</p>
            </div>
            {portfolioQ.isLoading && <Loader2 className="size-4 animate-spin text-lattice" />}
          </div>
          <ReadinessTrendChart
            points={p?.trend ?? []}
            onSelect={(scanId) => router.push(`/scan/${encodeURIComponent(scanId)}`)}
          />
        </section>

        {/* Tabs */}
        <div className="mb-4 flex flex-wrap items-center gap-2 border-b border-abyss-3 pb-3">
          {(
            [
              ["repos", `Repositories (${reposQ.data?.length ?? 0})`, FolderGit2],
              ["suppressions", `Suppressions (${suppressionsQ.data?.length ?? 0})`, ShieldOff],
              ["tls", `Monitored TLS (${tlsEndpointsQ.data?.length ?? 0})`, Radio],
            ] as const
          ).map(([id, label, Icon]) => (
            <button
              key={id}
              type="button"
              onClick={() => setTab(id)}
              className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-sm transition-colors ${
                tab === id
                  ? "border border-lattice/50 bg-abyss-3 text-vellum"
                  : "border border-transparent text-mist hover:text-vellum"
              }`}
            >
              <Icon className="size-3.5 text-lattice" />
              {label}
            </button>
          ))}
        </div>

        {/* Tab 1: Repositories & Leaderboard */}
        {tab === "repos" && (
          <section className="space-y-4">
            {(reposQ.data?.length ?? 0) > 0 && (
              <div className="relative max-w-sm">
                <Search className="pointer-events-none absolute left-3 top-1/2 size-3.5 -translate-y-1/2 text-mist" />
                <input
                  type="text"
                  value={repoSearch}
                  onChange={(e) => setRepoSearch(e.target.value)}
                  placeholder="Filter repositories or profiles..."
                  className="w-full rounded-md border border-abyss-3 bg-abyss-2/70 py-1.5 pl-8 pr-3 text-sm text-vellum outline-none focus:border-lattice"
                />
              </div>
            )}

            <div className="overflow-x-auto rounded-xl border border-abyss-3 bg-abyss-2/40">
              <table className="w-full min-w-[720px] border-collapse text-left text-sm">
                <thead>
                  <tr className="border-b border-abyss-3 text-xs uppercase tracking-wider text-mist">
                    <th className="px-4 py-3 font-medium">Repository</th>
                    <th className="px-4 py-3 font-medium">Profile</th>
                    <th className="px-4 py-3 font-medium">Readiness</th>
                    <th className="px-4 py-3 font-medium">PR</th>
                    <th className="px-4 py-3 text-right font-medium">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-abyss-3/70">
                  {filteredRepos.map((repo) => {
                    const lb = leaderboardByUrl.get(repo.repo_url);
                    const eff = lb?.effective_score;
                    return (
                      <tr key={repo.id} className="hover:bg-abyss-3/30">
                        <td className="px-4 py-3">
                          <div className="flex items-center gap-2">
                            <span className="font-mono font-medium text-vellum">{repo.full_name}</span>
                            {repo.is_private && (
                              <span className="inline-flex items-center gap-1 rounded border border-brass/40 bg-brass/10 px-1.5 py-0.5 text-[11px] text-brass">
                                <Lock className="size-2.5" /> Private
                              </span>
                            )}
                          </div>
                          <div className="text-xs text-mist">
                            branch {repo.default_branch} · shelf life {repo.data_shelf_life_years}y
                          </div>
                        </td>
                        <td className="px-4 py-3 font-mono text-xs text-vellum/80">{repo.compliance_profile}</td>
                        <td className="px-4 py-3 font-mono tabular-nums">
                          {eff != null ? (
                            <Link href={`/scan/${encodeURIComponent(lb!.latest_scan_id)}`} className={`underline-offset-2 hover:underline ${scoreColor(eff)}`}>
                              {eff.toFixed(1)} / 100
                            </Link>
                          ) : (
                            <span className="text-xs text-mist">Not scanned yet</span>
                          )}
                        </td>
                        <td className="px-4 py-3 text-xs">
                          {lb?.pr_url ? (
                            <a href={lb.pr_url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-seaglass hover:underline">
                              Open PR <ArrowUpRight className="size-3" />
                            </a>
                          ) : (
                            <span className="text-mist">—</span>
                          )}
                        </td>
                        <td className="px-4 py-3 text-right">
                          <div className="inline-flex items-center gap-2">
                            <button
                              type="button"
                              disabled={scanRepoMut.isPending}
                              onClick={() =>
                                scanRepoMut.mutate({
                                  repo_url: repo.repo_url,
                                  compliance_profile: repo.compliance_profile,
                                  data_shelf_life_years: repo.data_shelf_life_years,
                                })
                              }
                              className="rounded border border-lattice/40 bg-lattice/10 px-2.5 py-1 text-xs text-lattice hover:bg-lattice/20"
                            >
                              Run Scan
                            </button>
                            <button
                              type="button"
                              onClick={() => deleteRepoMut.mutate(repo.id)}
                              className="rounded border border-abyss-3 p-1.5 text-mist hover:border-breach/50 hover:text-breach"
                              title="Remove repository"
                            >
                              <Trash2 className="size-3.5" />
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                  {filteredRepos.length === 0 && (
                    <tr>
                      <td colSpan={5} className="px-4 py-8 text-center text-sm text-mist">
                        {(reposQ.data?.length ?? 0) === 0 ? (
                          <>No repositories onboarded yet. Click <strong>Onboard Repo</strong> to add your first repository.</>
                        ) : (
                          "No onboarded repositories match your filter."
                        )}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>

            {untrackedLeaderboard.length > 0 && (
              <div className="rounded-xl border border-abyss-3 bg-abyss-2/30 p-4">
                <div className="mb-2.5 flex items-center justify-between">
                  <h3 className="text-xs font-medium uppercase tracking-wider text-mist">
                    Scanned Repositories Not Yet Tracked ({untrackedLeaderboard.length})
                  </h3>
                </div>
                <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
                  {untrackedLeaderboard.map((lb) => (
                    <div
                      key={lb.repo_url}
                      className="flex items-center justify-between gap-2 rounded-lg border border-abyss-3 bg-abyss px-3 py-2.5 text-xs"
                    >
                      <div className="min-w-0">
                        <Link
                          href={`/scan/${encodeURIComponent(lb.latest_scan_id)}`}
                          className="block truncate font-mono text-vellum hover:text-lattice"
                        >
                          {repoSlug(lb.repo_url)}
                        </Link>
                        <span className={`font-mono ${scoreColor(lb.effective_score ?? 0)}`}>
                          {(lb.effective_score ?? 0).toFixed(1)}/100
                        </span>
                        <span className="ml-2 text-mist">{lb.compliance_profile}</span>
                      </div>
                      <button
                        type="button"
                        disabled={trackQuickRepoMut.isPending}
                        onClick={() =>
                          trackQuickRepoMut.mutate({
                            repo_url: lb.repo_url,
                            compliance_profile: lb.compliance_profile,
                          })
                        }
                        className="shrink-0 rounded border border-seaglass/40 bg-seaglass/10 px-2.5 py-1 text-seaglass hover:bg-seaglass/20"
                      >
                        + Track
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </section>
        )}

        {/* Tab 2: Suppressions & Risk Acceptance */}
        {tab === "suppressions" && (
          <section className="overflow-x-auto rounded-xl border border-abyss-3 bg-abyss-2/40">
            <table className="w-full min-w-[700px] border-collapse text-left text-sm">
              <thead>
                <tr className="border-b border-abyss-3 text-xs uppercase tracking-wider text-mist">
                  <th className="px-4 py-3 font-medium">Location & Algorithm</th>
                  <th className="px-4 py-3 font-medium">Kind</th>
                  <th className="px-4 py-3 font-medium">Justification</th>
                  <th className="px-4 py-3 font-medium">Created</th>
                  <th className="px-4 py-3 text-right font-medium">Remove</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-abyss-3/70">
                {(suppressionsQ.data ?? []).map((s) => (
                  <tr key={s.id} className="hover:bg-abyss-3/30">
                    <td className="px-4 py-3">
                      <div className="font-mono text-vellum">{s.file_path}</div>
                      <div className="font-mono text-xs text-lattice">
                        {s.algorithm} · fp {s.fingerprint.slice(0, 12)}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <span className="rounded border border-brass/40 bg-brass/10 px-2 py-0.5 font-mono text-xs text-brass">
                        {s.kind}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-sm text-vellum/85">{s.reason || "—"}</td>
                    <td className="px-4 py-3 text-xs text-mist">{fmtRelative(s.created_at)}</td>
                    <td className="px-4 py-3 text-right">
                      <button
                        type="button"
                        onClick={() => deleteSuppressionMut.mutate(s.id)}
                        className="rounded border border-abyss-3 p-1.5 text-mist hover:border-breach/50 hover:text-breach"
                        title="Delete suppression"
                      >
                        <Trash2 className="size-3.5" />
                      </button>
                    </td>
                  </tr>
                ))}
                {(suppressionsQ.data?.length ?? 0) === 0 && (
                  <tr>
                    <td colSpan={5} className="px-4 py-8 text-center text-sm text-mist">
                      No suppressions recorded. Open any finding drawer on a scan page to suppress or accept risk.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </section>
        )}

        {/* Tab 3: Monitored TLS Endpoints */}
        {tab === "tls" && (
          <section className="space-y-4">
            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (tlsDomain.trim()) addTlsEndpointMut.mutate();
              }}
              className="flex flex-wrap items-center gap-2.5 rounded-xl border border-abyss-3 bg-abyss-2/40 p-4"
            >
              <input
                type="text"
                value={tlsDomain}
                onChange={(e) => setTlsDomain(e.target.value)}
                placeholder="api.example.com"
                className="min-w-[220px] flex-1 rounded-md border border-abyss-3 bg-abyss px-3 py-2 font-mono text-sm text-vellum outline-none focus:border-lattice"
              />
              <input
                type="number"
                value={tlsPort}
                min={1}
                max={65535}
                onChange={(e) => setTlsPort(Number(e.target.value) || 443)}
                className="w-24 rounded-md border border-abyss-3 bg-abyss px-3 py-2 font-mono text-sm text-vellum outline-none focus:border-lattice"
              />
              <button
                type="submit"
                disabled={addTlsEndpointMut.isPending || !tlsDomain.trim()}
                className="inline-flex items-center gap-1.5 rounded-md bg-lattice px-3.5 py-2 text-sm font-medium text-abyss disabled:opacity-50"
              >
                <Plus className="size-4" />
                Add Endpoint
              </button>
            </form>

            <div className="overflow-x-auto rounded-xl border border-abyss-3 bg-abyss-2/40">
              <table className="w-full min-w-[680px] border-collapse text-left text-sm">
                <thead>
                  <tr className="border-b border-abyss-3 text-xs uppercase tracking-wider text-mist">
                    <th className="px-4 py-3 font-medium">Endpoint</th>
                    <th className="px-4 py-3 font-medium">PQC Status</th>
                    <th className="px-4 py-3 font-medium">Last Checked</th>
                    <th className="px-4 py-3 text-right font-medium">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-abyss-3/70">
                  {(tlsEndpointsQ.data ?? []).map((ep) => {
                    const isProbing = probingEndpointId === ep.id;
                    return (
                      <tr key={ep.id} className="hover:bg-abyss-3/30">
                        <td className="px-4 py-3 font-mono text-vellum">
                          {ep.domain}:{ep.port}
                        </td>
                        <td className="px-4 py-3 text-xs">
                          {ep.last_pqc_hybrid ? (
                            <span className="rounded border border-seaglass/40 bg-seaglass/10 px-2 py-0.5 text-seaglass">
                              PQC Hybrid Verified
                            </span>
                          ) : ep.last_status ? (
                            <span className="rounded border border-brass/40 bg-brass/10 px-2 py-0.5 text-brass">
                              {ep.last_status}
                            </span>
                          ) : (
                            <span className="rounded border border-abyss-3 px-2 py-0.5 text-mist">
                              Ready to probe
                            </span>
                          )}
                        </td>
                        <td className="px-4 py-3 text-xs text-mist">
                          {ep.last_checked_at ? fmtRelative(ep.last_checked_at) : "Never"}
                        </td>
                        <td className="px-4 py-3 text-right">
                          <div className="inline-flex items-center gap-2">
                            <button
                              type="button"
                              disabled={isProbing}
                              onClick={() => probeEndpointMut.mutate(ep.id)}
                              className="inline-flex items-center gap-1 rounded border border-seaglass/40 bg-seaglass/10 px-2.5 py-1 text-xs text-seaglass hover:bg-seaglass/20 disabled:opacity-50"
                            >
                              <RefreshCw className={`size-3 ${isProbing ? "animate-spin" : ""}`} />
                              Run Probe
                            </button>
                            <Link
                              href={`/tls?domain=${encodeURIComponent(ep.domain)}&port=${ep.port}`}
                              className="rounded border border-lattice/40 bg-lattice/10 px-2.5 py-1 text-xs text-lattice hover:bg-lattice/20"
                            >
                              Inspect
                            </Link>
                            <button
                              type="button"
                              onClick={() => deleteTlsEndpointMut.mutate(ep.id)}
                              className="rounded border border-abyss-3 p-1.5 text-mist hover:border-breach/50 hover:text-breach"
                              title="Delete TLS endpoint"
                            >
                              <Trash2 className="size-3.5" />
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                  {(tlsEndpointsQ.data?.length ?? 0) === 0 && (
                    <tr>
                      <td colSpan={4} className="px-4 py-8 text-center text-sm text-mist">
                        No monitored endpoints yet.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>
        )}
      </main>

      {/* Modal 1: Onboard Repository */}
      <Dialog.Root open={repoModalOpen} onOpenChange={setRepoModalOpen}>
        <Dialog.Portal>
          <Dialog.Overlay className="fixed inset-0 z-40 bg-black/65 backdrop-blur-[2px]" />
          <Dialog.Content
            className="fixed left-1/2 top-1/2 z-50 w-[94vw] max-w-lg -translate-x-1/2 -translate-y-1/2 rounded-xl border border-abyss-3 bg-abyss p-6 shadow-2xl outline-none"
            aria-describedby={undefined}
          >
            <div className="flex items-center justify-between border-b border-abyss-3 pb-3">
              <Dialog.Title className="font-display text-lg font-semibold text-vellum">
                Onboard GitHub Repository
              </Dialog.Title>
              <Dialog.Close className="rounded p-1 text-mist hover:bg-abyss-3 hover:text-vellum">
                <X className="size-4" />
              </Dialog.Close>
            </div>
            <form
              className="mt-4 space-y-4"
              onSubmit={(e) => {
                e.preventDefault();
                onboardMut.mutate();
              }}
            >
              <div>
                <label className="mb-1 block text-xs text-mist">GitHub Repository URL</label>
                <input
                  type="url"
                  required
                  value={repoUrl}
                  onChange={(e) => setRepoUrl(e.target.value)}
                  placeholder="https://github.com/OWASP/PyGoat"
                  className="w-full rounded-md border border-abyss-3 bg-abyss-2 px-3 py-2 font-mono text-sm text-vellum outline-none focus:border-lattice"
                />
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs text-mist">Default Branch</label>
                  <input
                    type="text"
                    value={defaultBranch}
                    onChange={(e) => setDefaultBranch(e.target.value)}
                    className="w-full rounded-md border border-abyss-3 bg-abyss-2 px-3 py-2 font-mono text-sm text-vellum outline-none focus:border-lattice"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs text-mist">Compliance Profile</label>
                  <select
                    value={profile}
                    onChange={(e) => setProfile(e.target.value as ComplianceProfile)}
                    className="w-full rounded-md border border-abyss-3 bg-abyss-2 px-3 py-2 text-sm text-vellum outline-none focus:border-lattice"
                  >
                    <option value="NIST_PQC">NIST PQC (2035)</option>
                    <option value="CNSA_2_0">NSA CNSA 2.0 (2030)</option>
                    <option value="EU_PQC">EU PQC Roadmap (2032)</option>
                  </select>
                </div>
              </div>
              <div className="flex items-center justify-between gap-4">
                <label className="flex items-center gap-2 text-sm text-vellum/90">
                  <input
                    type="checkbox"
                    checked={isPrivate}
                    onChange={(e) => setIsPrivate(e.target.checked)}
                    className="accent-lattice"
                  />
                  Private repository (Pro+ plans)
                </label>
                <div className="flex items-center gap-2 text-xs text-mist">
                  <span>Shelf life:</span>
                  <input
                    type="number"
                    min={1}
                    max={50}
                    value={shelfLife}
                    onChange={(e) => setShelfLife(Number(e.target.value) || 10)}
                    className="w-16 rounded border border-abyss-3 bg-abyss-2 px-2 py-1 font-mono text-vellum"
                  />
                  <span>yrs</span>
                </div>
              </div>
              {onboardQuotaBlocked && (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-brass/40 bg-brass/10 px-3 py-2 text-xs text-brass">
                  <span>{onboardMut.error instanceof ApiError ? onboardMut.error.detail : "Plan quota reached"}</span>
                  <button
                    type="button"
                    onClick={() => {
                      onboardMut.reset();
                      setRepoModalOpen(false);
                      setWorkspaceModalOpen(true);
                    }}
                    className="rounded border border-brass/50 px-2.5 py-1 font-medium hover:bg-brass/20"
                  >
                    Upgrade Workspace Plan →
                  </button>
                </div>
              )}
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setRepoModalOpen(false)}
                  className="rounded-md border border-abyss-3 px-3.5 py-2 text-sm text-mist hover:text-vellum"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={onboardMut.isPending}
                  className="inline-flex items-center gap-1.5 rounded-md bg-seaglass px-4 py-2 text-sm font-medium text-abyss disabled:opacity-50"
                >
                  {onboardMut.isPending && <Loader2 className="size-4 animate-spin" />}
                  Onboard Repository
                </button>
              </div>
            </form>
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>

      {/* Modal 2: Workspace Plan & RBAC API Keys */}
      <Dialog.Root open={workspaceModalOpen} onOpenChange={setWorkspaceModalOpen}>
        <Dialog.Portal>
          <Dialog.Overlay className="fixed inset-0 z-40 bg-black/65 backdrop-blur-[2px]" />
          <Dialog.Content
            className="qp-scroll fixed left-1/2 top-1/2 z-50 max-h-[88dvh] w-[95vw] max-w-3xl -translate-x-1/2 -translate-y-1/2 overflow-y-auto rounded-xl border border-abyss-3 bg-abyss p-6 shadow-2xl outline-none"
            aria-describedby={undefined}
          >
            <div className="flex items-center justify-between border-b border-abyss-3 pb-3">
              <Dialog.Title className="font-display text-lg font-semibold text-vellum">
                Workspace Plan & RBAC API Keys
              </Dialog.Title>
              <Dialog.Close className="rounded p-1 text-mist hover:bg-abyss-3 hover:text-vellum">
                <X className="size-4" />
              </Dialog.Close>
            </div>

            {/* Plan Switcher */}
            <div className="mt-5">
              <h3 className="text-sm font-medium text-vellum">Workspace Plan Quota</h3>
              <p className="mt-0.5 text-xs text-mist">
                Switch plan tier immediately to adjust repository caps, private repository access, and monthly AI triage budget.
              </p>
              <div className="mt-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                {(plansQ.data ?? []).map((planDef) => {
                  const active = org?.plan === planDef.id;
                  return (
                    <div
                      key={planDef.id}
                      className={`flex flex-col justify-between rounded-lg border p-3.5 ${
                        active ? "border-seaglass bg-seaglass/[0.06]" : "border-abyss-3 bg-abyss-2/60"
                      }`}
                    >
                      <div>
                        <div className="flex items-center justify-between">
                          <span className="font-display font-semibold text-vellum">{planDef.name}</span>
                          {active && <Check className="size-4 text-seaglass" />}
                        </div>
                        <div className="mt-1 font-mono text-xs text-lattice">
                          {planDef.max_repos >= 10000 ? "Unlimited" : planDef.max_repos} repos · ${planDef.monthly_llm_budget_usd}/mo
                        </div>
                        <ul className="mt-2.5 space-y-1 text-[11px] text-mist">
                          {planDef.features.slice(0, 3).map((feat) => (
                            <li key={feat}>• {feat}</li>
                          ))}
                        </ul>
                      </div>
                      <button
                        type="button"
                        disabled={active || upgradePlanMut.isPending}
                        onClick={() => upgradePlanMut.mutate(planDef.id)}
                        className={`mt-3 w-full rounded py-1.5 text-xs font-medium ${
                          active
                            ? "border border-seaglass/40 text-seaglass"
                            : "border border-abyss-3 bg-abyss text-vellum hover:border-lattice/50"
                        }`}
                      >
                        {active ? "Active Plan" : `Select ${planDef.name}`}
                      </button>
                    </div>
                  );
                })}
              </div>
            </div>

            {/* API Keys */}
            <div className="mt-7 border-t border-abyss-3 pt-5">
              <h3 className="flex items-center gap-1.5 text-sm font-medium text-vellum">
                <KeyRound className="size-4 text-lattice" /> RBAC API Keys
              </h3>
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  if (keyName.trim()) createKeyMut.mutate();
                }}
                className="mt-3 flex flex-wrap items-center gap-2"
              >
                <input
                  type="text"
                  value={keyName}
                  onChange={(e) => setKeyName(e.target.value)}
                  placeholder="Key label (e.g. GitHub Actions CI)"
                  className="min-w-[200px] flex-1 rounded-md border border-abyss-3 bg-abyss-2 px-3 py-1.5 text-sm text-vellum outline-none focus:border-lattice"
                />
                <select
                  value={keyRole}
                  onChange={(e) => setKeyRole(e.target.value as WorkspaceRole)}
                  className="rounded-md border border-abyss-3 bg-abyss-2 px-2.5 py-1.5 text-sm text-vellum outline-none focus:border-lattice"
                >
                  <option value="owner">owner</option>
                  <option value="admin">admin</option>
                  <option value="developer">developer</option>
                  <option value="viewer">viewer</option>
                </select>
                <button
                  type="submit"
                  disabled={createKeyMut.isPending || !keyName.trim()}
                  className="rounded-md bg-lattice px-3.5 py-1.5 text-sm font-medium text-abyss disabled:opacity-50"
                >
                  Mint Key
                </button>
              </form>

              {createdToken && (
                <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-md border border-seaglass/40 bg-seaglass/10 px-3 py-2 text-xs">
                  <span className="font-mono text-seaglass">One-time token: {createdToken}</span>
                  <button
                    type="button"
                    onClick={() => {
                      navigator.clipboard?.writeText(createdToken);
                      toast.success("Copied API token");
                    }}
                    className="inline-flex items-center gap-1 rounded border border-seaglass/40 px-2 py-0.5 text-seaglass hover:bg-seaglass/20"
                  >
                    <Copy className="size-3" /> Copy
                  </button>
                </div>
              )}

              <div className="mt-3 space-y-2">
                {(apiKeysQ.data ?? []).map((k) => (
                  <div
                    key={k.id}
                    className="flex items-center justify-between rounded-md border border-abyss-3 bg-abyss-2/50 px-3 py-2 text-xs"
                  >
                    <div>
                      <span className="font-medium text-vellum">{k.name}</span>
                      <span className="ml-2 font-mono text-mist">{k.key_prefix}…</span>
                      <span className="ml-2 rounded border border-abyss-3 px-1.5 py-0.5 font-mono text-[11px] text-lattice">
                        {k.role}
                      </span>
                      {k.revoked_at && (
                        <span className="ml-2 text-breach">revoked</span>
                      )}
                    </div>
                    {!k.revoked_at && (
                      <button
                        type="button"
                        onClick={() => revokeKeyMut.mutate(k.id)}
                        className="rounded border border-abyss-3 px-2 py-1 text-mist hover:border-breach/40 hover:text-breach"
                      >
                        Revoke
                      </button>
                    )}
                  </div>
                ))}
              </div>

              {/* Active Browser Key Override */}
              <div className="mt-5 rounded-md border border-abyss-3 bg-abyss-2/40 p-3">
                <label className="block text-xs text-mist">
                  Active Browser `X-API-Key` (optional — leave blank for local default workspace)
                </label>
                <div className="mt-1.5 flex items-center gap-2">
                  <input
                    type="password"
                    value={browserKeyInput}
                    onChange={(e) => setBrowserKeyInput(e.target.value)}
                    placeholder="qp_..."
                    className="flex-1 rounded border border-abyss-3 bg-abyss px-2.5 py-1 font-mono text-xs text-vellum outline-none focus:border-lattice"
                  />
                  <button
                    type="button"
                    onClick={() => {
                      setStoredApiKey(browserKeyInput);
                      invalidateAll();
                      toast.success(browserKeyInput.trim() ? "Active API key saved" : "Cleared browser API key");
                    }}
                    className="rounded border border-lattice/40 px-3 py-1 text-xs text-lattice hover:bg-lattice/10"
                  >
                    Apply
                  </button>
                </div>
              </div>
            </div>

            {/* Provision New Tenant Workspace */}
            <div className="mt-7 border-t border-abyss-3 pt-5">
              <h3 className="flex items-center gap-1.5 text-sm font-medium text-vellum">
                <Building2 className="size-4 text-seaglass" /> Provision New Tenant Workspace
              </h3>
              <p className="mt-0.5 text-xs text-mist">
                Create an isolated organization tenant with its own repository inventory, scans, suppressions, and bootstrap owner key.
              </p>
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  if (newOrgName.trim()) createOrgMut.mutate();
                }}
                className="mt-3 flex flex-wrap items-center gap-2"
              >
                <input
                  type="text"
                  value={newOrgName}
                  onChange={(e) => {
                    const val = e.target.value;
                    setNewOrgName(val);
                    setNewOrgSlug(val.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, ""));
                  }}
                  placeholder="Organization name (e.g. Acme Financial)"
                  className="min-w-[190px] flex-1 rounded-md border border-abyss-3 bg-abyss-2 px-3 py-1.5 text-sm text-vellum outline-none focus:border-lattice"
                />
                <input
                  type="text"
                  value={newOrgSlug}
                  onChange={(e) => setNewOrgSlug(e.target.value)}
                  placeholder="slug"
                  className="w-36 rounded-md border border-abyss-3 bg-abyss-2 px-3 py-1.5 font-mono text-xs text-vellum outline-none focus:border-lattice"
                />
                <select
                  value={newOrgPlan}
                  onChange={(e) => setNewOrgPlan(e.target.value as PlanTier)}
                  className="rounded-md border border-abyss-3 bg-abyss-2 px-2.5 py-1.5 text-sm text-vellum outline-none focus:border-lattice"
                >
                  <option value="free">Free</option>
                  <option value="pro">Pro</option>
                  <option value="team">Team</option>
                  <option value="enterprise">Enterprise</option>
                </select>
                <button
                  type="submit"
                  disabled={createOrgMut.isPending || newOrgName.trim().length < 2}
                  className="rounded-md bg-seaglass px-3.5 py-1.5 text-sm font-medium text-abyss disabled:opacity-50"
                >
                  Create Workspace
                </button>
              </form>

              {provisionedOrg && (
                <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-md border border-seaglass/40 bg-seaglass/10 px-3 py-2.5 text-xs">
                  <div>
                    <div className="font-medium text-vellum">
                      {provisionedOrg.organization.name} ({provisionedOrg.organization.slug})
                    </div>
                    <div className="font-mono text-seaglass">
                      Owner Key: {provisionedOrg.api_key.token}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      const tok = provisionedOrg.api_key.token;
                      setBrowserKeyInput(tok);
                      setStoredApiKey(tok);
                      invalidateAll();
                      toast.success(`Switched active workspace to ${provisionedOrg.organization.name}`);
                    }}
                    className="rounded border border-seaglass/50 bg-seaglass/20 px-3 py-1 font-medium text-seaglass hover:bg-seaglass/30"
                  >
                    Switch to Workspace →
                  </button>
                </div>
              )}
            </div>
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>
    </div>
  );
}

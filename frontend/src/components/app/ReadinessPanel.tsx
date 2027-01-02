"use client";

import { useState } from "react";
import type { Finding, ScanDetail } from "@/types";
import { fmtDuration, fmtUsd, isVerified, PROFILE_LABEL } from "@/lib/format";
import { ScoreGauge } from "./ScoreGauge";
import { FindingsTable, type FindingsFilter } from "./FindingsTable";
import { FindingDrawer } from "./FindingDrawer";
import { Tier2Changes } from "./Tier2Changes";
import { useWorkspaceAccess } from "./useWorkspaceAccess";
import { LabelGuide } from "./LabelGuide";
import { FixPanel } from "./FixPanel";
import { PrPanel } from "./PrPanel";
import { ProfileSimulator } from "./ProfileSimulator";

function Count({ label, value, tone = "" }: { label: string; value: number; tone?: string }) {
  return (
    <div className="flex flex-col justify-between">
      <dt className="text-sm text-mist">{label}</dt>
      <dd className={`mt-1 text-2xl font-semibold tabular-nums ${tone}`}>{value}</dd>
    </div>
  );
}

function Waves({
  findings,
  activeFilter,
  onSelectWave,
}: {
  findings: Finding[];
  activeFilter: FindingsFilter;
  onSelectWave: (wave: FindingsFilter) => void;
}) {
  const active = findings.filter((f) => !f.is_false_positive);
  const waves = [
    { w: 1 as const, label: "Wave 1", desc: "Quick fixes", color: "var(--color-seaglass)" },
    { w: 2 as const, label: "Wave 2", desc: "Highest risk", color: "var(--color-breach)" },
    { w: 3 as const, label: "Wave 3", desc: "Scheduled", color: "var(--color-brass)" },
  ].map((x) => ({ ...x, n: active.filter((f) => f.migration_wave === x.w).length }));
  const total = Math.max(1, active.length);

  return (
    <section aria-labelledby="waves-title" className="rounded-lg border border-abyss-3 bg-abyss-2 px-4 py-4 sm:px-5">
      <h2 id="waves-title" className="text-base font-semibold">
        Suggested order
      </h2>
      <p className="mt-1 text-sm text-mist">Select a wave to show only its findings.</p>
      <div className="mt-3 flex h-2 gap-1 overflow-hidden rounded-full" role="img" aria-label="Findings per migration wave">
        {waves.map((x) =>
          x.n ? (
            <div key={x.w} className="h-full rounded-full" style={{ flexGrow: x.n / total, background: x.color, opacity: 0.85 }} />
          ) : null,
        )}
      </div>
      <div className="mt-3 grid gap-1">
        {waves.map((x) => {
          const waveKey = String(x.w) as FindingsFilter;
          const isSelected = activeFilter === waveKey;
          return (
            <button
              key={x.w}
              type="button"
              onClick={() => onSelectWave(isSelected ? "active" : waveKey)}
              aria-pressed={isSelected}
              className={`flex items-center justify-between gap-3 rounded-md border px-2.5 py-2 text-left ${
                isSelected
                  ? "border-lattice/60 bg-abyss-3/70"
                  : "border-transparent hover:border-abyss-3 hover:bg-abyss-3/35"
              }`}
            >
              <div className="flex items-center gap-1.5 text-sm text-vellum/90">
                <span className="size-2 rounded-full" style={{ background: x.color }} />
                {x.label}
              </div>
              <div className="text-sm text-mist">
                {x.desc} <span className="ml-1 text-vellum tabular-nums">{x.n}</span>
              </div>
            </button>
          );
        })}
      </div>
    </section>
  );
}

export function ReadinessPanel({
  scan,
  onOpenFinding,
  openFinding,
}: {
  scan: ScanDetail;
  openFinding?: Finding | null;
  onOpenFinding?: (f: Finding | null) => void;
}) {
  const [internalOpen, setInternalOpen] = useState<Finding | null>(null);
  const open = openFinding !== undefined ? openFinding : internalOpen;
  const setOpen = (f: Finding | null) => {
    setInternalOpen(f);
    onOpenFinding?.(f);
  };
  const [tableFilter, setTableFilter] = useState<FindingsFilter>("active");
  const m = scan.metrics_json;
  const active = scan.findings.filter((f) => !f.is_false_positive);
  const { run } = useWorkspaceAccess();
  const tier1 = active.filter((f) => f.fix_tier === "tier_1_auto").length;
  const tier2 = active.length - tier1;
  const candidates = m.total_candidates ?? scan.findings.length;
  const confirmed = m.confirmed_findings ?? active.length;
  const fps = m.false_positives ?? scan.findings.length - active.length;
  const lift = scan.after_score != null && scan.before_score != null ? scan.after_score - scan.before_score : 0;
  const fixedCount = active.filter(isVerified).length;
  // Tier-1 findings with no verified fix (no safe codemod and no AI, or a reverted patch).
  const tier1Open = active.filter((f) => f.fix_tier === "tier_1_auto" && !isVerified(f)).length;
  const remaining = [
    tier1Open > 0 && `${tier1Open} more ${tier1Open === 1 ? "needs" : "need"} AI or a manual fix.`,
    tier2 > 0 && `${tier2} ${tier2 === 1 ? "needs" : "need"} your review.`,
  ].filter(Boolean).join(" ");

  // Keep the drawer in sync with fresh data after a fix.
  const openFresh = open ? scan.findings.find((f) => f.id === open.id) ?? open : null;

  const profile = PROFILE_LABEL[scan.compliance_profile] ?? scan.compliance_profile;

  return (
    <div className="space-y-5">
      <section
        aria-labelledby="readiness-title"
        className="grid gap-6 rounded-lg border border-abyss-3 bg-abyss-2 p-5 sm:p-6 md:grid-cols-[minmax(0,2fr)_minmax(0,3fr)] md:gap-10"
      >
        <div>
          <h2 id="readiness-title" className="mb-2 text-base font-semibold">
            Quantum readiness
          </h2>
          <ScoreGauge before={scan.before_score} after={lift >= 1 ? scan.after_score : null} />
        </div>
        <div>
          <dl className="grid grid-cols-3 gap-4">
            <Count label="Findings" value={confirmed} />
            <Count label="Can be fixed automatically" value={tier1} tone={tier1 ? "text-seaglass" : ""} />
            <Count label="Need your review" value={tier2} tone={tier2 ? "text-brass" : ""} />
          </dl>
          <p className="mt-4 max-w-[68ch] text-sm text-mist">
            {lift >= 1
              ? `${fixedCount} verified ${fixedCount === 1 ? "fix" : "fixes"} raised the score by ${Math.round(lift)}. ${remaining || "Every finding is fixed."}`
              : active.length === 0
                ? "No weak encryption was found. No scanner finds everything, so treat this as a good sign, not a guarantee."
                : tier1 > 0
                  ? "Start with the automatic fixes below, then work through the findings from the top. The most urgent come first."
                  : "Nothing here can be fixed automatically. Work through the findings from the top. The most urgent come first."}
          </p>
        </div>
      </section>

      <div className="grid items-start gap-5 lg:grid-cols-[minmax(0,1fr)_300px]">
        <div className="flex min-w-0 flex-col gap-5">
          {active.length > 0 && <FixPanel scan={scan} />}
          <FindingsTable
            findings={scan.findings}
            onOpen={setOpen}
            filter={tableFilter}
            onFilterChange={setTableFilter}
          />
          <LabelGuide />
          <Tier2Changes findings={scan.findings} onInspect={setOpen} fixing={scan.status === "fixing"} />
          <PrPanel scan={scan} />
        </div>

        <aside aria-label="Plan and scan details" className="grid gap-5 md:grid-cols-2 lg:grid-cols-1">
          <Waves
            findings={scan.findings}
            activeFilter={tableFilter}
            onSelectWave={(wave) => {
              setTableFilter(wave);
              document.getElementById("findings-title")?.scrollIntoView({ block: "center" });
            }}
          />
          <section aria-labelledby="details-title" className="rounded-lg border border-abyss-3 bg-abyss-2 px-4 py-4 sm:px-5">
            <h2 id="details-title" className="text-base font-semibold">
              How this was scored
            </h2>
            <dl className="mt-3 space-y-2 text-sm">
              {[
                ["Standard", profile],
                ["Data lifetime", `${scan.data_shelf_life_years} years`],
                ["Possible matches", String(candidates)],
                ["False alarms set aside", String(fps)],
                ["Scan time", fmtDuration(m.latency_ms)],
                ...(m.total_cost_usd ? [["AI cost", fmtUsd(m.total_cost_usd)]] : []),
              ].map(([k, v]) => (
                <div key={k} className="flex justify-between gap-3">
                  <dt className="text-mist">{k}</dt>
                  <dd className="text-right tabular-nums">{v}</dd>
                </div>
              ))}
            </dl>
            <ProfileSimulator key={scan.id} scan={scan} />
          </section>
        </aside>
      </div>

      <FindingDrawer readOnly={!run || scan.status === "fixing"} finding={openFresh} shelfLife={scan.data_shelf_life_years} onClose={() => setOpen(null)} />
    </div>
  );
}

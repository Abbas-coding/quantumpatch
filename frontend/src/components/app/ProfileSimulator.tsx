"use client";

import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Clock, Loader2, ShieldAlert, ShieldCheck, SlidersHorizontal } from "lucide-react";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { toastError } from "@/app/providers";
import { useWorkspaceAccess } from "./useWorkspaceAccess";
import type { ComplianceProfile, ScanDetail } from "@/types";

const PROFILES: { id: ComplianceProfile; label: string; deadline: number; note: string }[] = [
  { id: "NIST_PQC", label: "NIST", deadline: 2035, note: "IR 8547" },
  { id: "CNSA_2_0", label: "CNSA 2.0", deadline: 2030, note: "Strictest" },
  { id: "EU_PQC", label: "EU PQC", deadline: 2032, note: "Hybrid" },
];

export function ProfileSimulator({ scan }: { scan: ScanDetail }) {
  const qc = useQueryClient();
  const { run } = useWorkspaceAccess();
  const [profile, setProfile] = useState<string>(scan.compliance_profile || "NIST_PQC");
  const [shelfLife, setShelfLife] = useState<number>(scan.data_shelf_life_years || 10);

  const tier2Count = scan.findings.filter((f) => !f.is_false_positive && f.fix_tier === "tier_2_review").length;
  const estMigrationYears = tier2Count === 0 ? 1 : tier2Count <= 5 ? 2 : 3;
  const activeProfile = PROFILES.find((p) => p.id === profile) ?? PROFILES[0];
  const yearsUntilDeadline = Math.max(0, activeProfile.deadline - new Date().getFullYear());
  const moscaTotal = shelfLife + estMigrationYears;
  const atRisk = moscaTotal > yearsUntilDeadline;
  const dirty = profile !== scan.compliance_profile || shelfLife !== scan.data_shelf_life_years;

  const updateMut = useMutation({
    mutationFn: (vars: { compliance_profile: string; data_shelf_life_years: number }) =>
      api.updateProfile(scan.id, vars),
    onSuccess: (updated) => {
      qc.setQueryData<ScanDetail>(["scan", scan.id], updated);
      for (const queryKey of [["scans"], ["report", scan.id], ["portfolio"], ["org-findings"]])
        void qc.invalidateQueries({ queryKey });
      const liveScore = updated.after_score ?? updated.before_score;
      toast.success(
        `Rescored under ${updated.compliance_profile} (${updated.data_shelf_life_years}y) → Readiness ${liveScore != null ? Math.round(liveScore) : "—"}/100`,
      );
    },
    onError: toastError,
  });

  const progressPct = Math.min(100, Math.round((moscaTotal / Math.max(1, yearsUntilDeadline + 5)) * 100));

  return (
    <div className="mt-5 border-t border-abyss-3 pt-4">
      <div className="flex items-center justify-between gap-2">
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-vellum/90">
          <SlidersHorizontal className="size-3.5 text-lattice" /> Try another standard or data lifetime
        </span>
      </div>

      <div className="mt-2.5 grid grid-cols-3 gap-1 rounded-lg border border-abyss-3 bg-abyss p-1">
        {PROFILES.map((p) => {
          const selected = profile === p.id;
          return (
            <button
              key={p.id}
              type="button"
              disabled={updateMut.isPending}
              aria-pressed={selected}
              onClick={() => setProfile(p.id)}
              className={`rounded-md px-2 py-1.5 text-left transition-colors outline-none focus-visible:ring-1 focus-visible:ring-lattice ${
                selected
                  ? "bg-abyss-3 text-vellum shadow-sm"
                  : "text-mist hover:bg-abyss-2 hover:text-vellum/90"
              }`}
            >
              <div className="text-[11.5px] font-semibold leading-tight">{p.label}</div>
              <div className="font-mono text-[10px] text-mist">{p.deadline}</div>
            </button>
          );
        })}
      </div>

      <div className="mt-4">
        <div className="flex items-baseline justify-between text-xs">
          <label htmlFor="qp-shelf-slider" className="text-mist">
            Years your data must stay secret
          </label>
          <span className="font-mono text-sm font-medium tabular-nums text-lattice">{shelfLife} yrs</span>
        </div>
        <input
          id="qp-shelf-slider"
          type="range"
          min={1}
          max={30}
          value={shelfLife}
          onChange={(e) => setShelfLife(Number(e.target.value))}
          disabled={updateMut.isPending}
          className="qp-slider mt-2"
        />
        <div className="mt-1 flex justify-between font-mono text-[10px] text-mist/80">
          <span>1y</span>
          <span>10y</span>
          <span>20y</span>
          <span>30y</span>
        </div>
      </div>

      <div
        className={`mt-3.5 rounded-md border px-3 py-2.5 text-xs ${
          atRisk ? "border-breach/35 bg-breach/[0.06]" : "border-seaglass/35 bg-seaglass/[0.06]"
        }`}
      >
        <div className="flex items-center justify-between gap-2 font-medium">
          <span className={`inline-flex items-center gap-1.5 ${atRisk ? "text-breach" : "text-seaglass"}`}>
            {atRisk ? <ShieldAlert className="size-3.5" /> : <ShieldCheck className="size-3.5" />}
            {atRisk ? "Not enough time" : "Enough time"}
          </span>
          <span className="font-mono text-[11px] text-vellum/80">
            {moscaTotal}y needed, {yearsUntilDeadline}y left
          </span>
        </div>
        <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-abyss-3">
          <div
            className="h-full rounded-full transition-all duration-300"
            style={{
              width: `${progressPct}%`,
              background: atRisk ? "var(--color-breach)" : "var(--color-seaglass)",
            }}
          />
        </div>
        <p className="mt-1.5 flex items-center gap-1 text-[11px] text-mist">
          <Clock className="size-3 shrink-0" />
          <span>
            {shelfLife}y of secrecy + about {estMigrationYears}y to migrate, against the {activeProfile.deadline} deadline
          </span>
        </p>
      </div>

      {dirty && (
        <div className="mt-3 rounded-md border border-lattice/30 bg-lattice/[0.06] p-3 text-xs">
          <p className="text-mist">
            {run
              ? "Preview only. Applying saves these settings to this report and recalculates its scores for everyone."
              : "Preview only. This report keeps its saved settings."}
          </p>
          <div className="mt-2.5 flex flex-wrap gap-2">
            {run && (
              <button
                type="button"
                disabled={updateMut.isPending}
                onClick={() => updateMut.mutate({ compliance_profile: profile, data_shelf_life_years: shelfLife })}
                className="inline-flex items-center gap-1.5 rounded-md bg-lattice px-3 py-1.5 font-medium text-abyss disabled:opacity-50"
              >
                {updateMut.isPending && <Loader2 className="size-3.5 animate-spin" aria-hidden />}
                Apply to report
              </button>
            )}
            <button
              type="button"
              disabled={updateMut.isPending}
              onClick={() => {
                setProfile(scan.compliance_profile || "NIST_PQC");
                setShelfLife(scan.data_shelf_life_years || 10);
              }}
              className="rounded-md border border-abyss-3 px-3 py-1.5 text-mist hover:text-vellum"
            >
              Reset
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

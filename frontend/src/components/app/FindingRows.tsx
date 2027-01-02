"use client";
import { useWorkspaceAccess } from "./useWorkspaceAccess";
import Link from "next/link";
import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api } from "@/lib/api";
import { severityTone, WAVE_LABEL } from "@/lib/format";
import type { OrgFinding } from "@/lib/findings";
import { FindingDrawer } from "./FindingDrawer";
import { TierBadge } from "./FindingsTable";

/** Finding details opened from a workspace list, outside the scan's own page. */
export function OrgFindingDrawer({
  finding,
  demo = false,
  onClose,
}: {
  finding: OrgFinding | null;
  demo?: boolean;
  onClose: () => void;
}) {
  const { run } = useWorkspaceAccess();
  const id = finding?.scan_id;
  const scan = useQuery({ queryKey: ["scan", id], queryFn: () => api.getScan(id!), enabled: !!id && !demo });
  return (
    <FindingDrawer
      finding={finding}
      shelfLife={demo ? undefined : scan.data?.data_shelf_life_years}
      readOnly={demo || !run || scan.data?.status === "fixing"}
      onClose={onClose}
    />
  );
}

export function FindingRows({ items, demo = false }: { items: OrgFinding[]; demo?: boolean }) {
  const [selected, setSelected] = useState<string | null>(null);
  const current = items.find((f) => f.id === selected);
  return (
    <>
      <div className="overflow-x-auto rounded-lg border border-abyss-3">
        <table className="w-full text-left text-sm whitespace-nowrap">
          <thead className="bg-abyss-2 text-xs text-mist">
            <tr>
              {["Risk", "Algorithm & location", "Repository", "Severity", "Wave", "Fix", "Status"].map(
                (h, i) => (
                  <th className={"px-4 py-3 font-medium " + (i > 1 ? "hidden md:table-cell" : "")} key={h}>
                    {h}
                  </th>
                ),
              )}
            </tr>
          </thead>
          <tbody className="divide-y divide-abyss-3">
            {items.map((f) => (
              <tr
                key={f.id}
                onClick={() => setSelected(f.id)}
                className="cursor-pointer hover:bg-abyss-2 focus-within:bg-abyss-2"
              >
                <td className={"px-4 font-mono font-semibold " + severityTone[f.severity]}>
                  {f.risk_score.toFixed(1)}
                </td>
                <td className="px-4">
                  <button
                    className="block py-3 text-left font-medium hover:text-lattice"
                    onClick={() => setSelected(f.id)}
                  >
                    {f.algorithm}
                    <span title={f.file_path} className="mt-1 block max-w-[60vw] truncate font-mono md:max-w-64 text-xs text-mist">
                      {f.file_path}:{f.line_start}
                    </span>
                  </button>
                </td>
                <td className="hidden px-4 md:table-cell">
                  {demo ? (
                    f.repo_name
                  ) : (
                    <Link
                      onClick={(e) => e.stopPropagation()}
                      href={"/scan/" + encodeURIComponent(f.scan_id)}
                      className="text-lattice hover:underline"
                    >
                      {f.repo_name}
                    </Link>
                  )}
                </td>
                <td className={"hidden px-4 capitalize md:table-cell " + severityTone[f.severity]}>{f.severity}</td>
                <td className="hidden px-4 text-mist md:table-cell">{WAVE_LABEL[f.migration_wave].replace("Wave ", "")}</td>
                <td className="hidden px-4 md:table-cell">
                  <TierBadge finding={f} />
                </td>
                <td className="hidden px-4 text-mist capitalize md:table-cell">{f.status === "fixed" && f.verification_json.tier2_auto ? "Verified" : f.status}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <OrgFindingDrawer finding={current ?? null} demo={demo} onClose={() => setSelected(null)} />
    </>
  );
}

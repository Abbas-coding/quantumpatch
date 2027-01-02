"use client";

import { useMutation, useQueryClient } from "@tanstack/react-query";
import { ExternalLink, GitPullRequest, Loader2 } from "lucide-react";
import type { GitHubPRResponse, ScanDetail } from "@/types";
import { api } from "@/lib/api";
import { toastError } from "@/app/providers";
import { CbomDialog } from "./CbomDialog";
import { CiConfigDialog } from "./CiConfigDialog";
import { ReportDialog } from "./ReportDialog";
import { useWorkspaceAccess } from "./useWorkspaceAccess";
import { isVerified, repoSlug } from "@/lib/format";

export function PrPanel({ scan }: { scan: ScanDetail }) {
  const qc = useQueryClient();
  const { run } = useWorkspaceAccess();
  const fixed = scan.after_score != null;
  const verified = scan.findings.filter(
    (f) => f.fix_tier === "tier_1_auto" && !f.is_false_positive && isVerified(f),
  ).length;
  const review = scan.findings.filter((f) => f.fix_tier === "tier_2_review" && !f.is_false_positive).length;

  const pr = useMutation({
    mutationFn: () =>
      api.openPr(scan.id, {
        title: `QuantumPatch: ${verified} verified post-quantum crypto upgrades`,
        include_tier_1_patches: true,
      }),
    onSuccess: (res: GitHubPRResponse) => {
      qc.setQueryData<ScanDetail>(["scan", scan.id], (old) => (old ? { ...old, pr_url: res.pr_url } : old));
      qc.invalidateQueries({ queryKey: ["scans"] });
    },
    onError: toastError,
  });

  const prUrl = pr.data?.pr_url ?? scan.pr_url;

  return (
    <section aria-labelledby="ship-title" className="rounded-lg border border-abyss-3 bg-abyss-2 px-4 py-4 sm:px-5">
      <h2 id="ship-title" className="text-base font-semibold">
        Export and open a pull request
      </h2>
      <p className="mt-1 max-w-[60ch] text-sm text-mist">
        Download the inventory for an audit, or open a pull request with the verified fixes.
        Changes that need review get their own pull requests.
      </p>

      <div className="mt-4 flex flex-wrap gap-2">
        <CbomDialog scanId={scan.id} repoName={repoSlug(scan.repo_url)} />
        <ReportDialog scanId={scan.id} repoName={repoSlug(scan.repo_url)} />
        <CiConfigDialog scanId={scan.id} />
        {!prUrl && (
          <button
            onClick={() => pr.mutate()}
            disabled={!run || !fixed || pr.isPending || scan.status === "fixing"}
            title={fixed ? undefined : "Run auto-fix first"}
            className="qp-btn qp-btn-primary"
          >
            {pr.isPending ? <Loader2 className="size-4 animate-spin" /> : <GitPullRequest className="size-4" />}
            {pr.isPending ? "Opening pull request…" : "Open pull request"}
          </button>
        )}
      </div>
      {!fixed && !prUrl && <p className="mt-2 text-xs text-mist">Run auto-fix first so the pull request only contains checked changes.</p>}

      {prUrl && (
        <a
          href={prUrl}
          target="_blank"
          rel="noreferrer"
          className="group mt-4 flex items-center gap-4 rounded-lg border border-seaglass/35 bg-seaglass/[0.06] px-4 py-3.5 hover:border-seaglass/60"
        >
          <span className="flex size-9 shrink-0 items-center justify-center rounded-full bg-seaglass/15">
            <GitPullRequest className="size-4.5 text-seaglass" />
          </span>
          <span className="min-w-0 flex-1">
            <span className="block text-sm font-medium text-vellum">
              {pr.data?.title ?? "Pull request opened"}
            </span>
            <span className="block truncate font-mono text-xs text-seaglass">{prUrl.replace("https://", "")}</span>
            <span className="mt-0.5 block text-xs text-mist">
              {verified} verified patches{review ? ` · ${review} migrations listed for review` : ""}
              {pr.data?.branch_name ? ` · ${pr.data.branch_name}` : ""}
            </span>
          </span>
          <ExternalLink className="size-4 shrink-0 text-mist group-hover:text-vellum" />
        </a>
      )}
    </section>
  );
}

"use client";
import { useState, useContext } from "react";
import Link from "next/link";
import { PRESET_REPOS } from "@/lib/mockData";
import { normalizeRepoUrl } from "@/components/landing/Launcher";
import { CurrentSession } from "@/components/auth/SessionGate";
import { pendingRepo } from "@/lib/pendingRepo";
import { useStartScan } from "./useStartScan";
import { ArrowRight } from "lucide-react";

export function FirstScan() {
  const [url, setUrl] = useState(pendingRepo);
  const [review, setReview] = useState(false);
  const repo = normalizeRepoUrl(url);
  const role = useContext(CurrentSession)?.active_org?.role;
  const scan = useStartScan();
  if (role === "viewer")
    return (
      <p>
        Ask a developer to run your first scan or{" "}
        <Link href="/demo" className="text-lattice">
          explore the demo
        </Link>
        .
      </p>
    );
  return (
    <section className="rounded-lg border border-abyss-3 bg-abyss-2 p-6">
      <h2 className="text-xl font-semibold">
        {review ? "Ready to scan?" : "Run your first scan"}
      </h2>
      {review && repo ? (
        <div className="mt-3 space-y-4">
          <p className="break-all font-mono text-sm">{repo}</p>
          <p className="text-sm text-mist">
            You can watch the scan live, then open a finding to review the evidence and suggested fixes. Scanning
            works without an AI key.
          </p>
          {(role === "owner" || role === "admin") && (
            <Link className="block text-sm text-lattice" href="/settings/ai-providers">
              Optional · Configure AI providers
            </Link>
          )}
          <button className="mr-4 text-sm text-mist" disabled={scan.isPending} onClick={() => setReview(false)}>
            Back
          </button>
          <button
            className="qp-btn qp-btn-primary"
            disabled={scan.isPending}
            onClick={() => scan.mutate({ repo_url: repo })}
          >
            {scan.isPending ? "Starting…" : "Start scan"}
          </button>
        </div>
      ) : (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (repo) setReview(true);
          }}
        >
          <div className="my-4 flex max-w-2xl flex-wrap gap-2">
            <input
              aria-label="GitHub repository"
              placeholder="https://github.com/owner/repo"
              className="min-w-0 grow rounded-lg border border-abyss-3 bg-abyss px-3 py-2 text-sm"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
            />
            <button
              disabled={!repo}
              className="qp-btn qp-btn-primary"
            >
              Continue <ArrowRight size={15} />
            </button>
          </div>
          {url && !repo && (
            <p className="mb-2 text-sm text-brass">Enter a GitHub URL with an owner and repository name.</p>
          )}
          <div className="flex flex-wrap gap-3 text-sm text-mist">
            Try a sample
            {PRESET_REPOS.map((r) => (
              <button
                key={r.url}
                type="button"
                className="text-lattice hover:underline"
                onClick={() => setUrl(r.url)}
              >
                {r.label}
              </button>
            ))}
            <Link className="underline" href="/demo">
              View demo without scanning
            </Link>
          </div>
        </form>
      )}
    </section>
  );
}

"use client";

import { useId, useLayoutEffect, useState, type FormEvent } from "react";
import { useRouter } from "next/navigation";
import { LoaderCircle } from "lucide-react";
import { api, ApiError } from "@/lib/api";
import { PRESET_REPOS } from "@/lib/mockData";
import { rememberRepo } from "@/lib/pendingRepo";
import { toastError } from "@/app/providers";

const GITHUB_REPO = /^(?:https?:\/\/)?(?:www\.)?github\.com\/([A-Za-z0-9-]+)\/([A-Za-z0-9._-]+?)(?:\.git)?\/?$/;

/** Returns a canonical https://github.com/owner/repo URL, or null if it isn't one. */
export function normalizeRepoUrl(input: string): string | null {
  const m = input.trim().match(GITHUB_REPO);
  return m ? `https://github.com/${m[1]}/${m[2]}` : null;
}

/** The landing page's scan form: paste a repository, or try a sample. `prominent` is the large one on a blue panel. */
export function Launcher({ inputId, prominent = false }: { inputId: string; prominent?: boolean }) {
  const router = useRouter();
  const errorId = useId();
  const hintId = useId();
  const [url, setUrl] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState<string | null>(null);

  // Next keeps this page alive in <Activity> after router.push. Reset the
  // spinner when it is hidden so "Back" shows a usable launcher.
  useLayoutEffect(() => () => setPending(null), []);

  async function launch(repoUrl: string, key: string) {
    setPending(key);
    try {
      const { scan_id } = await api.createScan({ repo_url: repoUrl });
      router.push(`/scan/${scan_id}`);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        rememberRepo(repoUrl);
        router.push("/login?next=/app");
      } else toastError(err);
      setPending(null);
    }
  }

  function onSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (pending) return;
    const normalized = normalizeRepoUrl(url);
    if (!normalized) {
      setError(
        url.trim()
          ? "That doesn’t look like a GitHub repository. Use github.com/owner/repo."
          : "Paste a GitHub repository address to scan.",
      );
      document.getElementById(inputId)?.focus();
      return;
    }
    setError(null);
    void launch(normalized, "custom");
  }

  const busy = pending !== null;

  return (
    <div className={prominent ? "lp-on-blue" : "max-w-2xl"}>
      <form onSubmit={onSubmit} noValidate aria-busy={busy}>
        <label htmlFor={inputId} className={prominent ? "sr-only" : "mb-2 block text-sm font-medium"}>
          GitHub repository
        </label>
        <div className="flex flex-col gap-2 sm:flex-row">
          <input
            id={inputId}
            name="repo_url"
            type="url"
            inputMode="url"
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            placeholder="github.com/owner/repo"
            value={url}
            onChange={(e) => {
              setUrl(e.target.value);
              if (error) setError(null);
            }}
            aria-invalid={error ? true : undefined}
            aria-describedby={error ? errorId : hintId}
            disabled={busy}
            className={`w-full min-w-0 shrink-0 rounded-lg border px-4 font-mono sm:w-auto sm:flex-1 sm:shrink ${
              prominent
                ? "h-12 border-transparent bg-white text-base text-abyss aria-invalid:border-abyss sm:text-lg"
                : "h-12 border-mist/50 bg-abyss-2 text-base aria-invalid:border-breach"
            }`}
          />
          <button type="submit" className="qp-btn qp-btn-primary h-12 px-6 text-base" disabled={busy}>
            {pending === "custom" && <LoaderCircle className="size-4 animate-spin" aria-hidden />}
            {pending === "custom" ? "Starting scan…" : "Scan repository"}
          </button>
        </div>
        {error ? (
          <p id={errorId} role="alert" className={`mt-2 text-sm ${prominent ? "font-semibold" : "text-breach"}`}>
            {error}
          </p>
        ) : (
          <p id={hintId} className={`mt-2 text-sm ${prominent ? "" : "text-mist"}`}>
            Scanning only reads your code. It works without an AI key.
          </p>
        )}
      </form>
      <div
        className={`flex flex-wrap items-center gap-2 text-sm ${prominent ? "mt-3" : "mt-4"}`}
        role="group"
        aria-label="Try a sample repository"
      >
        <span className={`mr-1 w-full sm:w-auto ${prominent ? "" : "text-mist"}`}>No repository handy? Scan a sample:</span>
        {PRESET_REPOS.map((p) => (
          <button
            key={p.url}
            type="button"
            className="qp-btn"
            disabled={busy}
            onClick={() => void launch(p.url, p.url)}
          >
            {pending === p.url && <LoaderCircle className="size-4 animate-spin" aria-hidden />}
            {p.label.replace("OWASP ", "")}
          </button>
        ))}
      </div>
    </div>
  );
}

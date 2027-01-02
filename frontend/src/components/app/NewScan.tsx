"use client";

import { useId, useState, type ReactNode } from "react";
import { Dialog } from "radix-ui";
import { Loader2, Plus, X } from "lucide-react";
import { normalizeRepoUrl } from "@/components/landing/Launcher";
import { useStartScan } from "./useStartScan";
import { useWorkspaceAccess } from "./useWorkspaceAccess";

/** A button that opens the "New scan" dialog in place. Hidden for people who can't run scans. */
export function NewScan({ className, children }: { className?: string; children?: ReactNode }) {
  const { run } = useWorkspaceAccess();
  const [open, setOpen] = useState(false);
  const [url, setUrl] = useState("");
  const [invalid, setInvalid] = useState(false);
  const inputId = useId();
  const errorId = useId();

  function change(next: boolean) {
    setOpen(next);
    if (!next) {
      setUrl("");
      setInvalid(false);
    }
  }
  const scan = useStartScan(() => change(false));
  if (!run) return null;

  return (
    <Dialog.Root open={open} onOpenChange={change}>
      <Dialog.Trigger
        className={
          className ??
          "inline-flex items-center gap-1.5 rounded-md bg-lattice px-3 py-1.5 text-sm font-medium text-abyss outline-none hover:opacity-90 focus-visible:ring-2 focus-visible:ring-vellum"
        }
      >
        {children ?? (
          <>
            <Plus className="size-4" aria-hidden /> New scan
          </>
        )}
      </Dialog.Trigger>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-40 bg-black/65 backdrop-blur-[2px]" />
        <Dialog.Content className="fixed left-1/2 top-1/2 z-50 max-h-[90dvh] w-[94vw] max-w-lg -translate-x-1/2 -translate-y-1/2 overflow-y-auto rounded-xl border border-abyss-3 bg-abyss p-6 shadow-2xl outline-none">
          <div className="flex items-center justify-between gap-4">
            <Dialog.Title className="text-lg font-semibold">New scan</Dialog.Title>
            <Dialog.Close aria-label="Close" className="rounded p-1 text-mist hover:bg-abyss-3 hover:text-vellum">
              <X className="size-4" />
            </Dialog.Close>
          </div>
          <Dialog.Description className="mt-1 text-sm text-mist">
            Paste a GitHub repository. Private ones need the GitHub App. Scanning only reads the code.
          </Dialog.Description>
          <form
            noValidate
            className="mt-5"
            onSubmit={(e) => {
              e.preventDefault();
              const repo = normalizeRepoUrl(url);
              if (!repo) setInvalid(true);
              else if (!scan.isPending) scan.mutate({ repo_url: repo });
            }}
          >
            <label htmlFor={inputId} className="mb-1.5 block text-sm">
              Repository address
            </label>
            <input
              id={inputId}
              type="url"
              inputMode="url"
              autoComplete="off"
              spellCheck={false}
              placeholder="https://github.com/owner/repo"
              value={url}
              disabled={scan.isPending}
              onChange={(e) => {
                setUrl(e.target.value);
                setInvalid(false);
              }}
              aria-invalid={invalid || undefined}
              aria-describedby={invalid ? errorId : undefined}
              className="w-full rounded-md border border-abyss-3 bg-abyss-2 px-3 py-2 font-mono text-sm outline-none focus:border-lattice"
            />
            {invalid && (
              <p id={errorId} role="alert" className="mt-2 text-sm text-brass">
                Enter a GitHub address with an owner and repository name.
              </p>
            )}
            <div className="mt-5 flex justify-end gap-2">
              <Dialog.Close className="rounded-md border border-abyss-3 px-3.5 py-2 text-sm text-mist hover:text-vellum">
                Cancel
              </Dialog.Close>
              <button
                type="submit"
                disabled={scan.isPending}
                className="inline-flex items-center gap-1.5 rounded-md bg-lattice px-4 py-2 text-sm font-medium text-abyss disabled:opacity-50"
              >
                {scan.isPending && <Loader2 className="size-4 animate-spin" aria-hidden />}
                {scan.isPending ? "Starting…" : "Start scan"}
              </button>
            </div>
          </form>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

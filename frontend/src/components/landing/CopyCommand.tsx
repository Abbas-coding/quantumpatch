"use client";

import { useState } from "react";
import { Check, Copy } from "lucide-react";
import { toast } from "sonner";

export function CopyCommand({ command }: { command: string }) {
  const [copied, setCopied] = useState(false);
  async function copy() {
    try {
      await navigator.clipboard.writeText(command);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      toast.error("Couldn’t copy. Select the command and copy it instead.");
    }
  }
  return (
    <div className="flex min-w-0 items-center gap-3 rounded-lg border border-abyss-3 bg-abyss p-2 pl-4">
      <code className="qp-scroll min-w-0 flex-1 overflow-x-auto font-mono text-sm whitespace-nowrap">{command}</code>
      <button type="button" onClick={copy} className="qp-btn shrink-0" aria-live="polite">
        {copied ? <Check className="size-4 text-seaglass" aria-hidden /> : <Copy className="size-4" aria-hidden />}
        {copied ? "Copied" : "Copy"}
      </button>
    </div>
  );
}

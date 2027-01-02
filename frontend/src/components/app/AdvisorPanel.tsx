"use client";

import { useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { Bot, Loader2, Send, User } from "lucide-react";
import { api } from "@/lib/api";
import { fmtUsd, PROFILE_LABEL } from "@/lib/format";
import { toastError } from "@/app/providers";
import type { AskAdvisorResponse, Finding, ScanDetail } from "@/types";

const STARTER_QUESTIONS = [
  "Which finding should we fix first?",
  "Do we meet NSA CNSA 2.0?",
  "What can be fixed without breaking anything?",
  "How do we move off RSA and elliptic curves?",
];

interface ChatTurn {
  id: string;
  role: "user" | "assistant";
  text: string;
  citations?: string[];
  costUsd?: number;
}

export function AdvisorPanel({
  scan,
  onSelectFinding,
}: {
  scan: ScanDetail;
  onSelectFinding: (finding: Finding) => void;
}) {
  const [turns, setTurns] = useState<ChatTurn[]>([]);
  const [draft, setDraft] = useState("");

  const ask = useMutation({
    mutationFn: (q: string) => api.askAdvisor(scan.id, q),
    onSuccess: (res: AskAdvisorResponse) => {
      setTurns((prev) => [
        ...prev,
        {
          id: `a_${Date.now()}`,
          role: "assistant",
          text: res.answer,
          citations: res.citations,
          costUsd: res.cost_usd,
        },
      ]);
    },
    onError: toastError,
  });

  const submitQuestion = (raw: string) => {
    const q = raw.trim();
    if (q.length < 2 || ask.isPending) return;
    setTurns((prev) => [...prev, { id: `u_${Date.now()}`, role: "user", text: q }]);
    setDraft("");
    ask.mutate(q);
  };

  const openCitation = (citation: string) => {
    const filePart = citation.split(":")[0]?.trim();
    if (!filePart) return;
    const match = scan.findings.find((f) => f.file_path === filePart && !f.is_false_positive);
    if (match) onSelectFinding(match);
  };

  return (
    <div className="mx-auto max-w-4xl space-y-4">
      <section className="rounded-lg border border-abyss-3 bg-abyss-2 p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="flex items-center gap-2 text-base font-semibold">
              Ask about this scan
            </h2>
            <p className="mt-1 text-sm text-mist">
              Get answers about these findings, what to fix first and how to move to the new standards.
            </p>
          </div>
          <span className="text-sm text-mist">
            {PROFILE_LABEL[scan.compliance_profile] ?? scan.compliance_profile} · {scan.data_shelf_life_years}-year data lifetime
          </span>
        </div>

        <div className="mt-4 flex flex-wrap gap-2">
          {STARTER_QUESTIONS.map((q) => (
            <button
              key={q}
              type="button"
              disabled={ask.isPending}
              onClick={() => submitQuestion(q)}
              className="rounded-full border border-abyss-3 bg-abyss px-3 py-1.5 text-left text-xs text-mist transition-colors hover:border-lattice/50 hover:text-vellum"
            >
              {q}
            </button>
          ))}
        </div>
      </section>

      <section className="rounded-lg border border-abyss-3 bg-abyss-2 p-5">
        {turns.length === 0 ? (
          <div className="py-10 text-center text-sm text-mist">
            Pick a question above, or ask your own about{" "}
            <span className="font-mono text-vellum">{scan.repo_url.replace("https://github.com/", "")}</span>.
          </div>
        ) : (
          <div className="space-y-4">
            {turns.map((t) => (
              <div
                key={t.id}
                className={`rounded-lg border p-4 ${
                  t.role === "user"
                    ? "ml-auto max-w-[85%] border-abyss-3 bg-abyss"
                    : "border-lattice/25 bg-lattice/[0.04]"
                }`}
              >
                <div className="mb-1.5 flex items-center justify-between gap-2 text-xs text-mist">
                  <span className="inline-flex items-center gap-1.5 font-medium text-vellum/90">
                    {t.role === "user" ? <User className="size-3.5 text-signal" /> : <Bot className="size-3.5 text-lattice" />}
                    {t.role === "user" ? "You" : "QuantumPatch"}
                  </span>
                  {t.costUsd != null && t.costUsd > 0 && (
                    <span className="font-mono text-xs text-mist">{fmtUsd(t.costUsd)}</span>
                  )}
                </div>
                <p className="whitespace-pre-wrap text-sm leading-relaxed text-vellum/95">{t.text}</p>
                {t.citations && t.citations.length > 0 && (
                  <div className="mt-3 flex flex-wrap gap-1.5 border-t border-abyss-3/60 pt-2.5">
                    {t.citations.map((cit) => (
                      <button
                        key={cit}
                        type="button"
                        onClick={() => openCitation(cit)}
                        className="rounded border border-abyss-3 bg-abyss px-2 py-0.5 font-mono text-xs text-lattice hover:border-lattice/60"
                      >
                        {cit}
                      </button>
                    ))}
                  </div>
                )}
              </div>
            ))}

            {ask.isPending && (
              <div className="flex items-center gap-2 rounded-lg border border-lattice/20 bg-lattice/[0.04] p-4 text-sm text-mist">
                <Loader2 className="size-4 animate-spin text-lattice" /> Reading the scan findings…
              </div>
            )}
          </div>
        )}

        <form
          onSubmit={(e) => {
            e.preventDefault();
            submitQuestion(draft);
          }}
          className="mt-4 flex gap-2 border-t border-abyss-3 pt-4"
        >
          <input
            type="text"
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            placeholder="Ask about a finding or how to replace it"
            disabled={ask.isPending}
            className="min-w-0 flex-1 rounded-md border border-abyss-3 bg-abyss px-3.5 py-2.5 text-sm text-vellum outline-none focus:border-lattice"
          />
          <button
            type="submit"
            disabled={ask.isPending || draft.trim().length < 2}
            className="qp-btn qp-btn-primary shrink-0"
          >
            <Send className="size-4" /> Ask
          </button>
        </form>
      </section>
    </div>
  );
}

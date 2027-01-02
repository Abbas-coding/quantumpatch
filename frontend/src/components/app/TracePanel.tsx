"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import {
  Brain,
  CheckCircle2,
  CircleDot,
  Eye,
  FileSearch,
  Flag,
  ShieldAlert,
  ShieldCheck,
  TriangleAlert,
  Wrench,
} from "lucide-react";
import type { ScanDetail, ScanStatus, TraceEvent } from "@/types";
import { fmtTime } from "@/lib/format";

// ---------------------------------------------------------------------------

const STAGES = [
  { key: "recon", label: "Download", hint: "Copy the code" },
  { key: "scanner", label: "Search", hint: "Find weak encryption" },
  { key: "analyst", label: "Check", hint: "Real risk or false alarm" },
  { key: "planner", label: "Plan", hint: "Order by urgency" },
] as const;
type StageKey = (typeof STAGES)[number]["key"];

/** Accept both schemas.py stage names and the contract PDF's ("scanning", "analyzing", ...). */
export function stageKey(stage: string): StageKey | "fix" | null {
  const s = stage.toLowerCase();
  if (s.includes("recon")) return "recon";
  if (s.includes("scan")) return "scanner";
  if (s.includes("analy")) return "analyst";
  if (s.includes("plan")) return "planner";
  if (s.includes("fix") || s.includes("remed") || s.includes("verif")) return "fix";
  return null;
}

type Verdict = { id: string; kind: "confirmed" | "dismissed"; text: string; detail?: string };

function verdictOf(e: TraceEvent): Verdict | null {
  if (e.event_type !== "finding_verdict") return null;
  // Backend sends payload.is_false_positive; the mock sends payload.verdict.
  const p = e.payload_json;
  const v = String(p.verdict ?? "").toLowerCase();
  const dismissed =
    typeof p.is_false_positive === "boolean"
      ? p.is_false_positive
      : v.includes("false") || v.includes("dismiss") || /false positive|^dismiss/i.test(e.message);
  // Backend messages are "LABEL: ALGO in file:line — reasoning"; build a compact title from the payload.
  const algo = typeof p.algorithm === "string" ? p.algorithm : null;
  const file = typeof p.file_path === "string" ? p.file_path : null;
  const sep = e.message.indexOf(" — ");
  const detail = sep >= 0 ? e.message.slice(sep + 3).trim() : undefined;
  const text = algo && file ? `${dismissed ? "Dismissed" : "Confirmed"} ${algo} · ${file}` : e.message;
  return { id: String(e.id ?? e.message), kind: dismissed ? "dismissed" : "confirmed", text, detail };
}

function confirmedCount(e: TraceEvent) {
  const ids = e.payload_json.finding_ids;
  return Array.isArray(ids) ? ids.length : 1;
}

// ---------------------------------------------------------------------------

export function TracePanel({
  events,
  complete,
  failed,
  status,
  quietFor = 0,
  totals,
  onViewReport,
}: {
  events: TraceEvent[];
  complete: boolean;
  failed: boolean;
  /** Scan status from polling: keeps the rail moving even if the stream is delayed. */
  status?: ScanStatus;
  /** Seconds since the last event while the scan is running. */
  quietFor?: number;
  /** Final counts. The log can leave findings out, so a finished scan shows these instead. */
  totals?: ScanDetail["metrics_json"];
  onViewReport: () => void;
}) {

  const { current, candidates, dismissed, confirmed, verdicts } = useMemo(() => {
    let current: StageKey = "recon";
    let candidates = 0;
    let dismissed = 0;
    let confirmed = 0;
    const verdicts: Verdict[] = [];
    for (const e of events) {
      const k = stageKey(e.stage);
      if (k && k !== "fix") current = k;
      const c = e.payload_json.candidate_count ?? e.payload_json.candidates ?? e.payload_json.raw_candidates;
      if (typeof c === "number") candidates = c;
      const v = verdictOf(e);
      if (v) {
        verdicts.push(v);
        if (v.kind === "dismissed") dismissed += 1;
        else confirmed += confirmedCount(e);
      }
    }
    return { current, candidates, dismissed, confirmed, verdicts };
  }, [events]);

  const fromEvents = STAGES.findIndex((s) => s.key === current);
  const fromStatus = status === "analyzing" ? 2 : status === "scanning" ? 1 : 0;
  const currentIdx = complete ? STAGES.length : Math.max(fromEvents, fromStatus);

  return (
    <div className="grid gap-5 lg:grid-cols-[minmax(0,1fr)_340px]">
      <section aria-labelledby="trace-title" className="min-w-0">
        <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
          <div>
            <h2 id="trace-title" className="text-xl font-semibold tracking-tight">
              Scan log
            </h2>
            <p className="mt-1 max-w-[62ch] text-sm text-mist">
              Every possible match is checked to see if it is a real risk: by AI if your workspace has it
              turned on, otherwise by built-in rules.
            </p>
          </div>
          {complete && !failed && (
            <button
              onClick={onViewReport}
              className="qp-btn qp-btn-primary"
            >
              View report
            </button>
          )}
        </div>

        <StageRail currentIdx={currentIdx} failed={failed} />
        <Terminal events={events} complete={complete} quietFor={quietFor} stage={STAGES[Math.min(currentIdx, STAGES.length - 1)].label} />
      </section>

      <aside aria-label="Results so far" className="flex min-w-0 flex-col gap-4">
        <div className="grid grid-cols-3 divide-x divide-abyss-3 rounded-lg border border-abyss-3 bg-abyss-2">
          <Counter label="Possible matches" value={(complete ? totals?.total_candidates : undefined) ?? candidates} tone="text-vellum" />
          <Counter label="False alarms" value={(complete ? totals?.false_positives : undefined) ?? dismissed} tone="text-seaglass" />
          <Counter label="Real risks" value={(complete ? totals?.confirmed_findings : undefined) ?? confirmed} tone="text-breach" />
        </div>

        <div className="flex min-h-0 flex-1 flex-col rounded-lg border border-abyss-3 bg-abyss-2">
          <div className="border-b border-abyss-3 px-4 py-2.5 text-sm font-medium">
            Decisions
          </div>
          <ul className="qp-scroll max-h-[420px] flex-1 space-y-px overflow-y-auto p-2">
            {verdicts.length === 0 && (
              <li className="px-2 py-6 text-center text-sm text-mist">
                Decisions appear here as each possible match is checked.
              </li>
            )}
              {verdicts.map((v) => (
                <li
                  key={v.id}
                  className="flex gap-2.5 rounded-md px-2 py-2 text-sm leading-snug"
                >
                  {v.kind === "dismissed" ? (
                    <ShieldCheck className="mt-0.5 size-4 shrink-0 text-seaglass" aria-label="False alarm" />
                  ) : (
                    <ShieldAlert className="mt-0.5 size-4 shrink-0 text-breach" aria-label="Real risk" />
                  )}
                  <span className="min-w-0">
                    <span className={`block break-words ${v.kind === "dismissed" ? "text-vellum/70" : "text-vellum"}`}>
                      {v.text}
                    </span>
                    {v.detail && <span className="mt-0.5 line-clamp-2 block text-xs text-mist">{v.detail}</span>}
                  </span>
                </li>
              ))}
          </ul>
        </div>
      </aside>
    </div>
  );
}

// ---------------------------------------------------------------------------

function Counter({ label, value, tone }: { label: string; value: number; tone: string }) {
  return (
    <div className="px-3 py-3 text-center">
      <div className={`text-3xl font-semibold tabular-nums ${tone}`}>
        {value}
      </div>
      <div className="mt-0.5 text-xs text-mist">{label}</div>
    </div>
  );
}

function StageRail({ currentIdx, failed }: { currentIdx: number; failed: boolean }) {
  const pct = Math.min(1, Math.max(0, currentIdx / (STAGES.length - 1)));
  return (
    <ol className="relative mb-4 grid grid-cols-4 gap-2 rounded-lg border border-abyss-3 bg-abyss-2 px-3 py-4 sm:px-5">
      {/* beam */}
      <div className="pointer-events-none absolute left-[12.5%] right-[12.5%] top-[27px] h-px bg-abyss-3" aria-hidden>
        <div className={`h-px ${failed ? "bg-breach" : "bg-lattice"}`} style={{ width: `${pct * 100}%` }} />
      </div>
      {STAGES.map((s, i) => {
        const state = i < currentIdx ? "done" : i === currentIdx ? "active" : "todo";
        return (
          <li key={s.key} className="relative flex flex-col items-center text-center">
            <span
              className={`relative z-10 flex size-[22px] items-center justify-center rounded-full border bg-abyss ${
                state === "done"
                  ? "border-seaglass text-seaglass"
                  : state === "active"
                    ? failed
                      ? "border-breach text-breach"
                      : "border-lattice text-lattice"
                    : "border-abyss-3 text-mist"
              }`}
            >
              {state === "done" ? (
                <CheckCircle2 className="size-3.5" />
              ) : state === "active" ? (
                <span className={`size-2 rounded-full ${failed ? "bg-breach" : "bg-lattice"}`} />
              ) : (
                <span className="size-1.5 rounded-full bg-current" />
              )}
            </span>
            <span className={`mt-2 text-sm font-medium ${state === "todo" ? "text-mist" : "text-vellum"}`}>
              {s.label}
            </span>
            <span className="hidden text-xs text-mist sm:block">{s.hint}</span>
          </li>
        );
      })}
    </ol>
  );
}

const EVENT_STYLE: Record<
  TraceEvent["event_type"],
  { Icon: typeof Brain; tone: string; label: string }
> = {
  stage: { Icon: Flag, tone: "text-lattice", label: "stage" },
  thought: { Icon: Brain, tone: "text-brass", label: "thinking" },
  tool_call: { Icon: Wrench, tone: "text-lattice", label: "tool" },
  observation: { Icon: Eye, tone: "text-mist", label: "read" },
  finding_verdict: { Icon: FileSearch, tone: "text-vellum", label: "decision" },
  fix_status: { Icon: Wrench, tone: "text-seaglass", label: "fix" },
  scan_complete: { Icon: CheckCircle2, tone: "text-seaglass", label: "done" },
  error: { Icon: TriangleAlert, tone: "text-breach", label: "error" },
};

function Terminal({
  events,
  complete,
  quietFor,
  stage,
}: {
  events: TraceEvent[];
  complete: boolean;
  quietFor: number;
  stage: string;
}) {
  const scroller = useRef<HTMLDivElement>(null);
  const [pinned, setPinned] = useState(true);

  useEffect(() => {
    const el = scroller.current;
    if (el && pinned) el.scrollTo({ top: el.scrollHeight });
  }, [events.length, pinned]);

  return (
    <div className="overflow-hidden rounded-lg border border-abyss-3 bg-abyss">
      <div className="flex items-center justify-between border-b border-abyss-3 px-4 py-2">
        <span className="font-mono text-xs text-mist">Activity</span>
        <span className="flex items-center gap-1.5 font-mono text-xs text-mist">
          {complete ? (
            <>
              <CheckCircle2 className="size-3.5 text-seaglass" /> Finished
            </>
          ) : (
            <>
              <CircleDot className="size-3.5 text-lattice" /> Running
            </>
          )}
        </span>
      </div>
      <div
        ref={scroller}
        onScroll={(e) => {
          const el = e.currentTarget;
          setPinned(el.scrollHeight - el.scrollTop - el.clientHeight < 40);
        }}
        className="qp-scroll h-[460px] overflow-y-auto px-2 py-2 font-mono text-sm"
        role="log"
        aria-live="polite"
      >
        {events.length === 0 && (
          <div className="flex h-full items-center justify-center text-mist">
            <span>
              {complete ? "No log was recorded for this scan." : quietFor >= 2 ? `${stage} working · ${quietFor}s` : "Connecting to the scan…"}
            </span>
          </div>
        )}
        {events.map((e, i) => {
          const st = EVENT_STYLE[e.event_type] ?? EVENT_STYLE.observation;
          const v = verdictOf(e);
          const tone = v ? (v.kind === "dismissed" ? "text-seaglass" : "text-breach") : st.tone;
          const isStage = e.event_type === "stage";
          return (
            <div
              key={e.id ?? i}
              className={`grid grid-cols-[auto_auto_minmax(0,1fr)] items-start gap-x-3 rounded px-2 py-1 ${
                isStage ? "mt-2 bg-lattice/5" : ""
              }`}
            >
              <span className="hidden text-mist sm:inline">{fmtTime(e.created_at)}</span>
              <span className={`flex w-[92px] items-center gap-1.5 ${tone}`}>
                <st.Icon className="size-3.5 shrink-0" />
                {st.label}
              </span>
              <span
                className={`break-words ${
                  isStage ? "font-medium text-vellum" : e.event_type === "thought" ? "italic text-vellum/80" : "text-vellum/90"
                }`}
              >
                {e.event_type === "tool_call" && e.tool_name && !e.message.startsWith(e.tool_name) && (
                  <span className="text-lattice">{e.tool_name} · </span>
                )}
                {v && e.message.includes(" — ") ? (
                  <>
                    <span className={tone}>{e.message.slice(0, e.message.indexOf(" — "))}</span>
                    <span className="block truncate text-mist">{e.message.slice(e.message.indexOf(" — ") + 3)}</span>
                  </>
                ) : (
                  e.message
                )}
              </span>
            </div>
          );
        })}
        {!complete && events.length > 0 && (
          <div className="flex items-center gap-2 px-2 py-1 text-lattice">
            <span>▍</span>
            {quietFor >= 3 && (
              <span className="text-mist">
                {stage} working · {quietFor}s
              </span>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

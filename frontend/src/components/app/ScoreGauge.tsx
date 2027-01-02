import { scoreColor } from "@/lib/format";

/** The readiness score: the number, and where it sits between 0 and 100. */
export function ScoreGauge({ before, after }: { before: number | null; after: number | null }) {
  const score = after ?? before;
  const color = scoreColor(score);
  const improved = after != null && before != null;
  return (
    <div>
      <p className="flex items-baseline gap-2">
        <span className="text-5xl font-semibold tracking-tight tabular-nums" style={{ color }}>
          {score == null ? "—" : Math.round(score)}
        </span>
        <span className="text-mist">out of 100{improved ? `, up from ${Math.round(before)}` : ""}</span>
      </p>
      <div data-play="run" className="relative mt-3 h-2 rounded-full bg-abyss-3" aria-hidden>
        <div className="lp-grow h-full rounded-full" style={{ width: `${score ?? 0}%`, background: color }} />
        {improved && <span className="absolute inset-y-0 w-0.5 bg-vellum" style={{ left: `${before}%` }} />}
      </div>
    </div>
  );
}

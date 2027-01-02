"use client";
import { useState } from "react";
import { fmtRelative, repoSlug, scoreColor } from "@/lib/format";
import type { PortfolioTrendPoint } from "@/types";
export function ReadinessTrend({
  points,
  onSelect,
}: {
  points: PortfolioTrendPoint[];
  onSelect: (scanId: string) => void;
}) {
  const scored = points.filter((p) => p.score != null);
  // One repository at a time: joining different repositories would look like one score changing.
  const repos = [...new Set(scored.map((p) => p.repo_url))];
  const [choice, setChoice] = useState<string | null>(null);
  const repo = choice && repos.includes(choice) ? choice : scored.at(-1)?.repo_url;
  const valid = scored.filter((p) => p.repo_url === repo);
  const [hovered, setHovered] = useState<PortfolioTrendPoint | null>(null);

  if (valid.length === 0) {
    return (
      <div className="flex h-40 items-center justify-center rounded-md border border-dashed border-abyss-3 text-sm text-mist">
        Scan a repository to see its score over time.
      </div>
    );
  }

  const picker =
    repos.length > 1 ? (
      <select
        aria-label="Repository"
        value={repo}
        onChange={(e) => {
          setChoice(e.target.value);
          setHovered(null);
        }}
        className="mb-2 max-w-full rounded-lg border border-abyss-3 bg-abyss px-3 py-1.5 text-sm"
      >
        {repos.map((r) => (
          <option key={r} value={r}>
            {repoSlug(r)}
          </option>
        ))}
      </select>
    ) : (
      <p className="truncate text-sm text-mist">{repoSlug(repo ?? "")}</p>
    );

  // A flat line says nothing a sentence can't say better.
  const latest = valid[valid.length - 1];
  if (valid.every((p) => Number(p.score).toFixed(1) === Number(latest.score).toFixed(1)))
    return (
      <div>
        {picker}
        <p className="mt-3 text-4xl font-semibold tracking-tight" style={{ color: scoreColor(latest.score) }}>
          {Number(latest.score).toFixed(1)}
          <span className="ml-2 text-base font-normal tracking-normal text-mist">out of 100</span>
        </p>
        <p className="mt-2 max-w-[48ch] text-sm text-mist">
          {valid.length === 1
            ? `One scan so far, ${fmtRelative(latest.created_at)}. Scan again after making changes to see the score move.`
            : `No change over the last ${valid.length} scans. Fix a finding and scan again to see it move.`}
        </p>
        <button type="button" className="qp-btn mt-4" onClick={() => onSelect(latest.scan_id)}>
          Open latest scan
        </button>
      </div>
    );

  const w = 720;
  const h = 150;
  const padX = 28;
  const padY = 20;
  const innerW = w - padX * 2;
  const innerH = h - padY * 2;

  const coords = valid.map((p, idx) => {
    const x = valid.length === 1 ? w / 2 : padX + (idx / (valid.length - 1)) * innerW;
    const score = Math.max(0, Math.min(100, Number(p.score ?? 0)));
    const y = padY + innerH - (score / 100) * innerH;
    return { ...p, x, y, score };
  });

  const poly = coords.map((c) => `${c.x},${c.y}`).join(" ");
  const area = `${coords[0].x},${padY + innerH} ${poly} ${coords[coords.length - 1].x},${padY + innerH}`;

  return (
    <div className="relative">
      {picker}
      <svg
        viewBox={`0 0 ${w} ${h}`}
        className="h-40 w-full overflow-visible"
        role="group"
        aria-label="Readiness score trendline"
      >
        <defs>
          <linearGradient id="qpTrendFill" x1="0" x2="0" y1="0" y2="1">
            <stop offset="0%" stopColor="var(--color-seaglass)" stopOpacity="0.28" />
            <stop offset="100%" stopColor="var(--color-seaglass)" stopOpacity="0.0" />
          </linearGradient>
        </defs>
        {[0, 50, 100].map((tick) => {
          const y = padY + innerH - (tick / 100) * innerH;
          return (
            <g key={tick}>
              <line x1={padX} x2={w - padX} y1={y} y2={y} stroke="var(--color-abyss-3)" strokeDasharray="3 4" />
              <text x={4} y={y + 4} fill="var(--color-mist)" fontSize="10" fontFamily="monospace">
                {tick}
              </text>
            </g>
          );
        })}
        {coords.length > 1 && <polygon points={area} fill="url(#qpTrendFill)" />}
        {coords.length > 1 && (
          <polyline
            fill="none"
            stroke="var(--color-seaglass)"
            strokeWidth="2.2"
            strokeLinejoin="round"
            strokeLinecap="round"
            points={poly}
          />
        )}
        {coords.map((c) => (
          <circle
            key={c.scan_id}
            tabIndex={0}
            role="link"
            aria-label={repoSlug(c.repo_url) + " readiness " + c.score}
            onFocus={() => setHovered(c)}
            onBlur={() => setHovered(null)}
            onKeyDown={(e) => {
              if (e.key === "Enter") onSelect(c.scan_id);
            }}
            cx={c.x}
            cy={c.y}
            r={hovered?.scan_id === c.scan_id ? 6 : 4.2}
            fill="var(--color-abyss)"
            stroke={scoreColor(c.score)}
            strokeWidth="2.2"
            className="cursor-pointer transition-all"
            onClick={() => onSelect(c.scan_id)}
            onMouseEnter={() => setHovered(c)}
            onMouseLeave={() => setHovered(null)}
          />
        ))}
      </svg>
      {hovered && (
        <div className="mt-2 flex flex-wrap items-center justify-between gap-2 rounded border border-abyss-3 bg-abyss-2 px-3 py-1.5 text-xs">
          <span className="font-mono text-vellum">{repoSlug(hovered.repo_url)}</span>
          <span className="font-mono text-seaglass">Readiness {Number(hovered.score ?? 0).toFixed(1)}/100</span>
          <span className="text-mist">{fmtRelative(hovered.created_at)} · click point to inspect</span>
        </div>
      )}
    </div>
  );
}

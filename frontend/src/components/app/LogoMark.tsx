export function LogoMark({ size = 22 }: { size?: number }) {
  // A 4×4 lattice of points inside an orbit; one point is patched (seaglass).
  const pts = [4.5, 9.5, 14.5, 19.5];
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden>
      <circle cx="12" cy="12" r="11.2" stroke="var(--color-lattice)" strokeOpacity="0.45" strokeWidth="0.9" />
      {pts.map((x) =>
        pts.map((y) => {
          const d = Math.hypot(x - 12, y - 12);
          if (d > 10) return null;
          const patched = x === 14.5 && y === 9.5;
          return (
            <circle
              key={`${x}-${y}`}
              cx={x}
              cy={y}
              r={patched ? 2.1 : 1.35}
              fill={patched ? "var(--color-seaglass)" : "var(--color-lattice)"}
              fillOpacity={patched ? 1 : 0.85}
            />
          );
        }),
      )}
    </svg>
  );
}

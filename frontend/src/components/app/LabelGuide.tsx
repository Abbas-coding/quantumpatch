/** Plain-language key to the short labels used in findings lists. */
export function LabelGuide({ className = "" }: { className?: string }) {
  return (
    <details className={"text-sm text-mist " + className}>
      <summary className="w-fit cursor-pointer text-lattice">What do these labels mean?</summary>
      <dl className="mt-3 grid max-w-3xl gap-x-5 gap-y-2 sm:grid-cols-[11rem_minmax(0,1fr)]">
        <dt className="text-vellum">Waves</dt>
        <dd>The suggested order: wave 1 is quick fixes, wave 2 is the riskiest remaining work, wave 3 can be scheduled.</dd>
        <dt className="text-vellum">Automatic (Tier 1)</dt>
        <dd>QuantumPatch can try the fix itself, and undoes it if a check fails.</dd>
        <dt className="text-vellum">You review (Tier 2)</dt>
        <dd>A bigger change that a person should review.</dd>
        <dt className="text-vellum">Needs a plan (Tier 2c)</dt>
        <dd>Stored data or another system depends on this, so it needs a migration plan. It is never changed automatically.</dd>
      </dl>
    </details>
  );
}

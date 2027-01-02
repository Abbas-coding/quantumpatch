"use client";

import Link from "next/link";

export default function ErrorPage({ error, reset }: { error: Error & { digest?: string }; reset: () => void }) {
  return (
    <main className="mx-auto flex w-full max-w-xl flex-1 flex-col justify-center px-5 py-20">
      <h1 className="text-3xl font-semibold tracking-tight">Something went wrong on this page</h1>
      <p className="mt-3 text-mist">Your scans are safe. Try again, or go back to your workspace.</p>
      {error.digest && <p className="mt-3 text-sm text-mist">Error reference: {error.digest}</p>}
      <div className="mt-6 flex flex-wrap gap-3">
        <button type="button" onClick={reset} className="qp-btn qp-btn-primary">Try again</button>
        <Link href="/app" className="qp-btn">Open workspace</Link>
      </div>
    </main>
  );
}

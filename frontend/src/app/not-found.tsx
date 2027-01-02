import Link from "next/link";

export const metadata = { title: "Page not found | QuantumPatch" };

export default function NotFound() {
  return (
    <main className="mx-auto flex w-full max-w-xl flex-1 flex-col justify-center px-5 py-20">
      <h1 className="text-3xl font-semibold tracking-tight">This page doesn’t exist</h1>
      <p className="mt-3 text-mist">The link may be old or mistyped. Your scans and findings are in your workspace.</p>
      <div className="mt-6 flex flex-wrap gap-3">
        <Link href="/app" className="qp-btn qp-btn-primary">Open workspace</Link>
        <Link href="/" className="qp-btn">Go to the home page</Link>
      </div>
    </main>
  );
}

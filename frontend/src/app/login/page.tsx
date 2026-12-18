import { Suspense } from "react";
import Link from "next/link";
import { SessionGate, SessionPending } from "@/components/auth/SessionGate";

export default function Page() {
  return (
    <Suspense fallback={<SessionPending />}>
      <SessionGate entry="/login">
        <main className="grid min-h-dvh place-content-center gap-4 text-center">
          <h1 className="text-xl font-semibold">Sign in required</h1>
          <p className="text-mist">This build doesn’t include the login form yet.</p>
          <Link className="text-lattice" href="/">Return to QuantumPatch</Link>
        </main>
      </SessionGate>
    </Suspense>
  );
}

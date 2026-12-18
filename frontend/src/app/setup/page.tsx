import { Suspense } from "react";
import Link from "next/link";
import { SessionGate, SessionPending } from "@/components/auth/SessionGate";

export default function Page() {
  return (
    <Suspense fallback={<SessionPending />}>
      <SessionGate entry="/setup">
        <main className="grid min-h-dvh place-content-center gap-4 text-center">
          <h1 className="text-xl font-semibold">Administrator setup required</h1>
          <p className="text-mist">This build doesn’t include the setup form yet.</p>
          <Link className="text-lattice" href="/">Return to QuantumPatch</Link>
        </main>
      </SessionGate>
    </Suspense>
  );
}

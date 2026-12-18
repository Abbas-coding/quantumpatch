import { Suspense, type ReactNode } from "react";
import { SessionGate, SessionPending } from "@/components/auth/SessionGate";

export default function ProtectedLayout({ children }: { children: ReactNode }) {
  return (
    <Suspense fallback={<SessionPending />}>
      <SessionGate>{children}</SessionGate>
    </Suspense>
  );
}

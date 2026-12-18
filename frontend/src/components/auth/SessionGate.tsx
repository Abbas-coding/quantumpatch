"use client";

import { createContext, useContext, type ReactNode } from "react";
import Link from "next/link";
import { redirect, usePathname, useSearchParams } from "next/navigation";
import { QueryScope } from "@/app/providers";
import { useLogout, useSession, useSetupStatus } from "@/hooks/use-session";
import { USE_MOCK } from "@/lib/api";
import { allowedEntry, authDestination, safeNext, sessionScope, type AuthEntry } from "@/lib/auth-routing";

const SignOut = createContext<ReturnType<typeof useLogout> | null>(null);

export function SignOutButton() {
  const logout = useContext(SignOut);
  if (!logout) return null;
  return (
    <button
      className="text-sm text-mist hover:text-vellum"
      disabled={logout.isPending}
      onClick={() => logout.mutate()}
    >
      {logout.isPending ? "Signing out…" : "Sign out"}
    </button>
  );
}

export function SessionPending() {
  return <main className="grid min-h-dvh place-items-center text-mist" role="status">Checking session…</main>;
}

export const SignupOpen = createContext(false);

type GateProps = { children: ReactNode; entry?: AuthEntry };

export function SessionGate(props: GateProps) {
  if (USE_MOCK) {
    if (props.entry) redirect("/app");
    return props.children;
  }
  return <LiveGate {...props} />;
}

function LiveGate({ children, entry }: GateProps) {
  const pathname = usePathname();
  const params = useSearchParams();
  const session = useSession();
  const unverified = session.data?.user?.email_verified === false;
  const setup = useSetupStatus(session.data === null || unverified);
  const logout = useLogout();

  if (session.isError || (session.data === null && setup.isError)) {
    const failed = session.isError ? session : setup;
    return (
      <main className="grid min-h-dvh place-content-center gap-4 text-center">
        <p role="alert">Couldn’t check your session. Check your connection and try again.</p>
        <button className="text-lattice" disabled={failed.isFetching} onClick={() => void failed.refetch()}>
          Try again
        </button>
      </main>
    );
  }
  if (session.isPending) return <SessionPending />;
  if (!session.data) {
    if (!setup.data) return <SessionPending />;
    const next = entry ? safeNext(params.get("next")) : pathname + (params.size ? "?" + params : "");
    if (entry !== allowedEntry(entry, setup.data)) {
      redirect(authDestination(setup.data.needs_setup, next));
    }
    return <SignupOpen.Provider value={setup.data.signup_mode === "open"}>{children}</SignupOpen.Provider>;
  }
  if (entry) redirect(safeNext(params.get("next")));

  return (
    <SignOut.Provider value={session.data.auth_method === "session" ? logout : null}>
      <QueryScope key={sessionScope(session.data)}>
        {unverified && setup.data?.email_enabled && (
          <p className="bg-abyss-2 px-4 py-2 text-center text-sm">
            Check your inbox to verify your email.{" "}
            <Link href="/verify-email" className="text-lattice hover:underline">Request another link</Link>
          </p>
        )}
        {session.data.active_org ? children : (
          <main className="grid min-h-dvh place-content-center gap-4 text-center">
            <p>Ask an organization owner for an invitation to access this workspace.</p>
            <SignOutButton />
          </main>
        )}
      </QueryScope>
    </SignOut.Provider>
  );
}

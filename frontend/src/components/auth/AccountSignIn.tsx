"use client";

import { useContext } from "react";
import { useSearchParams } from "next/navigation";
import { useSetupStatus } from "@/hooks/use-session";
import { githubError } from "@/lib/auth-routing";
import { AuthScreen, link } from "./AuthFields";
import { GitHubButton } from "./GitHubButton";
import { RecoveryLink } from "./RecoveryForm";
import { CurrentSession, SignOutButton } from "./SessionGate";

export function AccountSignIn() {
  const session = useContext(CurrentSession);
  const user = session?.user;
  const params = useSearchParams();
  const status = useSetupStatus(Boolean(user));
  const error = githubError(params.get("error"));

  return (
    <AuthScreen heading="Account" description={user?.email ?? "Sign in with a personal account to manage connected sign-ins."}>
      {error && <p role="alert" className="mt-4 text-breach">{error}</p>}
      {user && (
        <section className="mt-7 border-y border-abyss-3 py-6">
          <h2 className="text-lg font-medium">GitHub sign-in</h2>
          {user.github_login ? (
            <p role="status" className="mt-2 break-words text-seaglass">Connected as @{user.github_login}</p>
          ) : status.isError ? (
            <button className={link} onClick={() => void status.refetch()}>Retry loading sign-in options</button>
          ) : status.isPending ? (
            <p role="status">Checking sign-in options…</p>
          ) : status.data.providers.github ? (
            <>
              <p className="mt-2 text-sm text-mist">
                Sign in with GitHub using your profile and email addresses. This does not grant repository access.
              </p>
              <GitHubButton intent="link" />
            </>
          ) : <p className="mt-2 text-mist">GitHub sign-in is disabled on this server.</p>}
        </section>
      )}
      <RecoveryLink href="/app">Back to portfolio</RecoveryLink>
      <div className="mt-4"><SignOutButton /></div>
    </AuthScreen>
  );
}

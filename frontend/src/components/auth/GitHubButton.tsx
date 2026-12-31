"use client";

import { useState } from "react";
import { startGitHub, type GitHubIntent } from "@/lib/auth";
import { safeNext } from "@/lib/auth-routing";
import { ApiError } from "@/lib/http";
import { field } from "./AuthFields";

type Props = (GitHubIntent & { askPassword?: boolean }) | { intent: "login"; next: string };

export function GitHubButton(props: Props) {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const [password, setPassword] = useState("");
  const style = "mt-5 flex min-h-12 w-full items-center justify-center rounded-md border border-mist/60 bg-abyss-2 font-medium hover:border-lattice disabled:opacity-60";
  if (props.intent === "login") {
    const next = encodeURIComponent(safeNext(props.next));
    return <a className={style} href={`/api/auth/github/start?next=${next}`}>Continue with GitHub</a>;
  }

  async function start(intent: GitHubIntent) {
    setPending(true);
    setError("");
    try {
      window.location.assign(await startGitHub(intent));
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Couldn’t reach GitHub. Try again.");
      setPending(false);
    }
  }

  const { askPassword, ...intent } = props;
  return (
    <form onSubmit={(event) => {
      event.preventDefault();
      void start(askPassword ? { intent: "link", current_password: password } : intent);
    }}>
      {askPassword && (
        <label className="mt-5 block text-sm font-medium">
          Current password
          <input className={field} type="password" name="current_password" autoComplete="current-password" required
            maxLength={1024} value={password} onChange={(event) => setPassword(event.target.value)} />
        </label>
      )}
      <button type="submit" className={style} disabled={pending}>
        {pending ? "Opening GitHub…" : props.intent === "link" ? "Connect GitHub" : "Join with GitHub"}
      </button>
      {error && <p role="alert" className="mt-3 text-sm text-breach">{error}</p>}
    </form>
  );
}

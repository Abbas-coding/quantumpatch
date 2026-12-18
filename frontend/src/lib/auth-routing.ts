import type { Session, SetupStatus } from "./auth";

/** Only return to known app routes. Never forward fragments containing invite/reset tokens. */
export function safeNext(value: string | null): string {
  if (value === "/verify-email") return value;
  if (!value || !value.startsWith("/") || value.startsWith("//") || /[\\\s#]/.test(value)) return "/app";
  const url = new URL(value, "https://local.invalid");
  if (url.origin !== "https://local.invalid") return "/app";
  if (!/^\/(app|tls|scan\/[\w-]+)$/.test(url.pathname)) return "/app";
  return url.pathname + url.search;
}

export function authDestination(needsSetup: boolean, next: string) {
  const page = needsSetup ? "/setup" : "/login";
  return page + "?next=" + encodeURIComponent(safeNext(next));
}

/** A new scope remounts the protected subtree, including its query cache and streams. */
export function sessionScope(session: Session) {
  return JSON.stringify([
    session.auth_method,
    session.user?.id,
    session.active_org?.id,
    session.active_org?.role,
  ]);
}

export type AuthEntry = "/setup" | "/login" | "/signup";

/** First-run setup takes priority even on a direct link to registration. */
export function allowedEntry(
  entry: AuthEntry | undefined,
  status: Pick<SetupStatus, "needs_setup" | "signup_mode">,
): AuthEntry {
  if (status.needs_setup) return "/setup";
  if (entry === "/signup" && status.signup_mode === "open") return "/signup";
  return "/login";
}

import type { AuthEntry } from "./auth-routing";
import type { WorkspaceRole } from "@/types";
import { ApiError, request } from "@/lib/http";

export interface SetupStatus {
  needs_setup: boolean;
  signup_mode: "invite_only" | "open";
  providers: { password: boolean; github: boolean };
  email_enabled: boolean;
}

interface Membership {
  id: string;
  name: string;
  slug: string;
  role: WorkspaceRole;
}

export interface Session {
  auth_method: "session" | "dev" | "api_key";
  user: {
    id: string;
    name: string;
    email: string;
    email_verified: boolean;
    is_instance_admin: boolean;
    has_password: boolean;
    github_login: string | null;
    avatar_url: string | null;
  } | null;
  organizations: Membership[];
  active_org: Membership | null;
  csrf_token: string | null;
}

export async function getSession(signal?: AbortSignal): Promise<Session | null> {
  try {
    return await request<Session>("/api/auth/me", { signal });
  } catch (error) {
    if (error instanceof ApiError && error.status === 401) return null;
    throw error;
  }
}

export function getSetupStatus(signal?: AbortSignal) {
  return request<SetupStatus>("/api/auth/setup-status", { signal });
}

export function logout() {
  return request<{ ok: boolean }>("/api/auth/logout", { method: "POST" });
}

/** The backend starts the session with Set-Cookie. Never cache the submitted password. */
export async function authenticate(entry: AuthEntry, form: FormData) {
  const text = (key: string) => String(form.get(key) ?? "");
  const credentials = {
    email: text("email").trim(),
    password: text("password"),
    ...(entry === "/login" ? {} : { name: text("name").trim(), org_name: text("org_name").trim() }),
  };
  await request(`/api/auth${entry}`, { method: "POST", body: JSON.stringify(credentials) });
  // A successful POST alone doesn't confirm that the browser accepted the cookies.
  if ((await getSession())?.auth_method !== "session") {
    throw new ApiError("Allow cookies for this site and sign in again.", "SESSION_NOT_SAVED", 0);
  }
}

export function requestPasswordReset(email: string) {
  return request<{ ok: boolean; email_enabled: boolean }>("/api/auth/password/forgot", {
    method: "POST",
    body: JSON.stringify({ email: email.trim() }),
  });
}

export function resetPassword(token: string, password: string) {
  return request<{ ok: boolean }>("/api/auth/password/reset", {
    method: "POST",
    body: JSON.stringify({ token, password }),
  });
}

export function verifyEmail(token: string) {
  return request<{ ok: boolean }>("/api/auth/verify-email", {
    method: "POST",
    body: JSON.stringify({ token }),
  });
}

export function resendVerification() {
  return request<{ sent: boolean; already_verified: boolean }>("/api/auth/verify-email/resend", {
    method: "POST",
  });
}

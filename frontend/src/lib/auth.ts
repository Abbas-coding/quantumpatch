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

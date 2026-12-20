import { useContext } from "react";
import { CurrentSession } from "@/components/auth/SessionGate";
import { USE_MOCK } from "@/lib/api";

// Visibility only. The API enforces each permission.
export function useWorkspaceAccess() {
  const role = useContext(CurrentSession)?.active_org?.role;
  const owner = USE_MOCK || role === "owner";
  const manage = owner || role === "admin";
  return { owner, manage, run: manage || role === "developer" };
}

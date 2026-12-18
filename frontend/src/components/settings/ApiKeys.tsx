"use client";

import { useContext } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { CurrentSession } from "@/components/auth/SessionGate";
import { api, USE_MOCK } from "@/lib/api";
import { ConfirmAction } from "./ConfirmAction";
import { IssueForm, LoadError, row, secondary } from "./OrganizationControls";

const queryKey = ["api-keys"];

export function ApiKeys() {
  const actor = useContext(CurrentSession)?.active_org?.role;
  const client = useQueryClient();
  const keys = useQuery({ queryKey, queryFn: () => api.listApiKeys(), staleTime: 0 });
  const org = useQuery({ queryKey: ["current-org"], queryFn: () => api.getCurrentOrg() });
  const refresh = () => client.invalidateQueries({ queryKey });
  const revoke = useMutation({
    mutationFn: (id: string) => api.revokeApiKey(id),
    onSuccess: () => { toast.success("API key revoked"); },
    onSettled: refresh,
  });
  const active = keys.data?.filter((key) => !key.revoked_at).length;
  const limit = org.data?.limits.api_keys_limit;
  const role = USE_MOCK ? "admin" : actor;
  if (!role) return null;

  return (
    <section>
      <h2 className="text-xl font-semibold">API keys</h2>
      <p className={secondary}>Give each CLI, CI or MCP integration its own key. Choose the lowest role it needs.</p>
      <IssueForm actor={role} kind="API key"
        atLimit={limit != null && active != null && active >= limit}
        issue={async (name, role) => {
          const key = await api.createApiKey({ name, role });
          void refresh();
          return { value: key.token, message: `Created “${key.name}”` };
        }} />
      <h3 className="mt-9 text-lg font-medium">
        Organization keys
        {active != null && limit != null && <span className="ml-3 text-sm text-mist">{active} of {limit} active</span>}
      </h3>
      {keys.isPending ? <p role="status" className={secondary}>Loading keys…</p> :
        keys.isError ? <LoadError retry={() => void keys.refetch()} /> :
          keys.data.length === 0 ? <p className={secondary}>No API keys yet.</p> : (
            <ul>
              {keys.data.map((key) => (
                <li key={key.id} className={row}>
                  <div className="min-w-0">
                    <p className="break-words font-medium">{key.name}</p>
                    <p className={secondary}><code>{key.key_prefix}…</code> · {key.role}</p>
                    <p className={secondary}>
                      Created {new Date(key.created_at).toLocaleDateString()} ·{" "}
                      {key.last_used_at ? `Last used ${new Date(key.last_used_at).toLocaleDateString()}` : "Never used"}
                    </p>
                  </div>
                  {key.revoked_at ? <span className="text-sm text-mist">Revoked</span> : (
                    <ConfirmAction label="Revoke" title="Revoke API key?"
                      description={`Anything using “${key.name}” (${key.key_prefix}…) will lose access immediately. This cannot be undone.`}
                      pending={revoke.isPending} onConfirm={() => revoke.mutate(key.id)} />
                  )}
                </li>
              ))}
            </ul>
          )}
    </section>
  );
}

"use client";

import { useState } from "react";
import { useSearchParams } from "next/navigation";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Globe, Loader2, Radio, ShieldAlert, ShieldCheck, TriangleAlert } from "lucide-react";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { fmtRelative } from "@/lib/format";
import { toastError } from "@/app/providers";
import type { TLSProbeResult } from "@/types";
import { useWorkspaceAccess } from "./useWorkspaceAccess";
import { MonitoredEndpoints } from "./MonitoredEndpoints";
import { AppHeader } from "./AppHeader";

const PRESETS = ["cloudflare.com", "google.com", "github.com", "pq.cloudflareresearch.com"];

function verdictStyle(level: string | undefined, pqc: boolean) {
  if (pqc || level === "quantum-safe-kex") {
    return {
      label: "Quantum-safe key exchange",
      tone: "text-seaglass",
      Icon: ShieldCheck,
    };
  }
  if (level === "weak" || level === "legacy-tls-accepted") {
    return {
      label: level === "weak" ? "Weak connection or certificate" : "Accepts outdated TLS versions",
      tone: "text-breach",
      Icon: ShieldAlert,
    };
  }
  return {
    label: "Not quantum-safe yet",
    tone: "text-brass",
    Icon: TriangleAlert,
  };
}

type Fact = [label: string, value: string, tone?: string];

function Facts({ title, rows }: { title: string; rows: Fact[] }) {
  return (
    <section>
      <h3 className="text-sm font-semibold">{title}</h3>
      <dl className="mt-2 text-sm">
        {rows.map(([label, value, tone]) => (
          <div key={label} className="flex justify-between gap-4 border-t border-abyss-3 py-2">
            <dt className="shrink-0 text-mist">{label}</dt>
            <dd className={`text-right break-all ${tone ?? ""}`}>{value}</dd>
          </div>
        ))}
      </dl>
    </section>
  );
}

export function TlsProbeView() {
  const searchParams = useSearchParams();
  return <ProbeForm key={searchParams.toString()} />;
}

function ProbeForm() {
  const { run } = useWorkspaceAccess();
  const qc = useQueryClient();
  const searchParams = useSearchParams();
  const [domain, setDomain] = useState(() => searchParams.get("domain")?.trim() || "cloudflare.com");
  const [port, setPort] = useState(() => {
    const p = Number(searchParams.get("port"));
    return Number.isFinite(p) && p >= 1 && p <= 65535 ? p : 443;
  });
  const [selected, setSelected] = useState<TLSProbeResult | null>(null);

  const history = useQuery({
    queryKey: ["tls-probes"],
    queryFn: () => api.listTlsProbes(30),
  });

  const probe = useMutation({
    mutationFn: (vars: { domain: string; port: number }) => api.probeTls(vars),
    onSuccess: (res) => {
      setSelected(res);
      qc.setQueryData<TLSProbeResult[]>(["tls-probes"], (old) => {
        const list = old ?? [];
        return [res, ...list.filter((x) => x.id !== res.id)].slice(0, 30);
      });
      qc.invalidateQueries({ queryKey: ["tls-endpoints"] });
      qc.invalidateQueries({ queryKey: ["portfolio"] });
      toast.success(
        res.pqc_hybrid_supported
          ? `${res.domain} supports ${res.negotiated_group}`
          : `${res.domain} checked (${res.tls_version ?? "TLS"})`,
      );
    },
    onError: toastError,
  });

  const active = selected ?? history.data?.[0] ?? null;
  const raw = (active?.raw_json ?? {}) as Record<string, unknown>;
  const legacy = (raw.legacy_versions ?? {}) as Record<string, boolean | null>;
  const cert = (raw.cert ?? {}) as Record<string, unknown>;
  const style = active ? verdictStyle(String(raw.verdict_level ?? ""), active.pqc_hybrid_supported) : null;

  const runProbe = (targetDomain: string, targetPort: number) => {
    const cleaned = targetDomain.trim();
    if (!run || !cleaned || probe.isPending) return;
    setDomain(cleaned);
    probe.mutate({ domain: cleaned, port: targetPort });
  };

  return (
    <div className="flex min-h-dvh flex-col">
      <AppHeader />

      <main className="mx-auto w-full max-w-[1400px] flex-1 space-y-6 px-4 py-6 sm:px-6 sm:py-8">
        <section>
          <h1 className="text-2xl font-semibold tracking-tight">TLS endpoints</h1>
          <p className="mt-2 max-w-[70ch] text-sm text-mist">
            Check whether a live website’s traffic is protected from quantum computers, which TLS versions it accepts
            and what its certificate uses.
          </p>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              runProbe(domain, port);
            }}
            className="mt-5 flex flex-wrap gap-2.5"
          >
            <div className="relative min-w-[240px] flex-1">
              <Globe className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-mist" />
              <input
                type="text"
                aria-label="Domain"
                value={domain}
                onChange={(e) => setDomain(e.target.value)}
                placeholder="cloudflare.com"
                disabled={!run || probe.isPending}
                className="w-full rounded-md border border-abyss-3 bg-abyss py-2.5 pl-9 pr-3 font-mono text-sm text-vellum outline-none focus:border-lattice"
              />
            </div>
            <input
              type="number"
              min={1}
              max={65535}
              value={port}
              onChange={(e) => setPort(Math.max(1, Math.min(65535, Number(e.target.value) || 443)))}
              aria-label="Port"
              className="w-24 rounded-md border border-abyss-3 bg-abyss px-3 py-2.5 font-mono text-sm text-vellum outline-none focus:border-lattice"
            />
            <button
              type="submit"
              disabled={!run || probe.isPending || !domain.trim()}
              className="qp-btn qp-btn-primary"
            >
              {probe.isPending ? <Loader2 className="size-4 animate-spin" /> : <Radio className="size-4" aria-hidden />}
              {probe.isPending ? "Checking…" : "Check website"}
            </button>
          </form>

          <div className="mt-3 flex flex-wrap items-center gap-2">
            <span className="text-xs text-mist">Try one:</span>
            {PRESETS.map((host) => (
              <button
                key={host}
                type="button"
                disabled={!run || probe.isPending}
                onClick={() => runProbe(host, 443)}
                className="rounded-md border border-abyss-3 px-2.5 py-1 text-sm text-mist hover:text-vellum"
              >
                {host}
              </button>
            ))}
          </div>
        </section>

        <div className="grid items-start gap-6 lg:grid-cols-[minmax(0,1fr)_360px]">
          <section className="min-w-0">
            {active && style ? (
              <div className="rounded-lg border border-abyss-3 bg-abyss-2 p-5 sm:p-6">
                <h2 className="text-lg font-semibold break-all">
                  {active.domain}
                  {active.port !== 443 && `:${active.port}`}
                </h2>
                <p className={`mt-1 flex items-center gap-2 font-medium ${style.tone}`}>
                  <style.Icon className="size-4 shrink-0" aria-hidden />
                  {style.label}
                </p>
                <p className="mt-2 max-w-[70ch] text-sm text-mist">{String(raw.verdict ?? "Handshake completed.")}</p>
                {Boolean(raw.recommendation) && (
                  <p className="mt-4 max-w-[70ch] text-sm">
                    <span className="font-semibold">What to do: </span>
                    {String(raw.recommendation)}
                  </p>
                )}
                <div className="mt-6 grid gap-x-10 gap-y-6 md:grid-cols-2">
                  <Facts
                    title="Connection"
                    rows={[
                      ["TLS version", active.tls_version ?? "—"],
                      ["Key exchange", active.negotiated_group ?? "Classical", active.pqc_hybrid_supported ? "text-seaglass" : "text-brass"],
                      ["Cipher", active.cipher ?? "—"],
                      ...(["TLSv1.2", "TLSv1.1", "TLSv1.0"] as const).map((ver): Fact => {
                        const accepted = legacy[ver];
                        const old = ver !== "TLSv1.2";
                        return [
                          ver.replace("v", " "),
                          accepted == null ? "Not checked" : accepted ? "Accepted" : "Refused",
                          old && accepted ? "text-breach" : "",
                        ];
                      }),
                    ]}
                  />
                  <Facts
                    title="Certificate"
                    rows={[
                      ["Issued to", String(cert.subject_cn ?? active.domain)],
                      ["Issued by", String(cert.issuer_org ?? cert.issuer_cn ?? "—")],
                      ["Key", active.cert_algo ?? "—"],
                      ["Signature", String(cert.signature_algorithm ?? "—")],
                      [
                        "Expires",
                        cert.expired ? "Expired" : cert.days_to_expiry != null ? `In ${String(cert.days_to_expiry)} days` : "—",
                        cert.expired ? "text-breach" : "",
                      ],
                    ]}
                  />
                </div>
              </div>
            ) : (
              <div className="flex flex-col items-center gap-2 rounded-lg border border-abyss-3 bg-abyss-2 px-6 py-16 text-center text-sm text-mist">
                <Radio className="size-7 text-lattice" />
                Enter a website above to see if its traffic is safe from quantum computers.
              </div>
            )}
          </section>

          <aside className="rounded-lg border border-abyss-3 bg-abyss-2 p-4">
            <h2 className="text-sm font-semibold">Recent checks</h2>
            <div className="mt-3 space-y-1">
              {history.isPending && (
                <div className="flex items-center gap-2 py-4 text-xs text-mist">
                  <Loader2 className="size-3.5 animate-spin" /> Loading…
                </div>
              )}
              {history.data?.length === 0 && (
                <p className="py-4 text-xs text-mist">No checks yet.</p>
              )}
              {history.data?.map((item, idx) => {
                const isSelected = active?.id ? active.id === item.id : active?.domain === item.domain && idx === 0;
                return (
                  <button
                    key={item.id ?? `${item.domain}-${idx}`}
                    type="button"
                    onClick={() => setSelected(item)}
                    className={`w-full rounded-md px-3 py-2.5 text-left ${
                      isSelected
                        ? "bg-abyss-3/70"
                        : "hover:bg-abyss-3/40"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate text-sm font-medium">
                        {item.domain}:{item.port}
                      </span>
                      <span
                        className={`shrink-0 text-xs ${
                          item.pqc_hybrid_supported
                            ? "text-seaglass"
                            : "text-brass"
                        }`}
                      >
                        {item.pqc_hybrid_supported ? "Quantum-safe" : item.tls_version ?? "TLS"}
                      </span>
                    </div>
                    <div className="mt-1 flex items-center justify-between text-xs text-mist">
                      <span className="truncate">{item.negotiated_group ?? "classical"}</span>
                      <span>{item.created_at ? fmtRelative(item.created_at) : "just now"}</span>
                    </div>
                  </button>
                );
              })}
            </div>
          </aside>
        </div>
        <h2 className="text-xl font-semibold">Monitored endpoints</h2>
        <MonitoredEndpoints />
      </main>
    </div>
  );
}

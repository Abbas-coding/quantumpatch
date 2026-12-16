import { Suspense } from "react";
import type { Metadata } from "next";
import { PortfolioView } from "@/components/app/PortfolioView";

export const metadata: Metadata = {
  title: "Organization Portfolio | QuantumPatch",
  description:
    "Manage organization repositories, readiness trendlines, plan quotas, RBAC API keys, risk-acceptance suppressions, and monitored TLS endpoints.",
};

export default function PortfolioPage() {
  return (
    <Suspense fallback={<div className="min-h-dvh bg-abyss" />}>
      <PortfolioView />
    </Suspense>
  );
}

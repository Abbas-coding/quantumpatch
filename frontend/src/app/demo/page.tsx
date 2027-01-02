import Link from "next/link";
import { LabelGuide } from "@/components/app/LabelGuide";
import { LogoMark } from "@/components/app/LogoMark";
import { FindingRows } from "@/components/app/FindingRows";
import { sampleFindings } from "@/lib/sample-findings";

export const metadata = { title: "Interactive demo | QuantumPatch" };
export default function Demo() {
  const page = sampleFindings(new URLSearchParams("status=open"));
  return (
    <main className="mx-auto w-full max-w-6xl space-y-6 px-5 py-12">
      <div className="flex items-center justify-between">
        <Link href="/" className="flex items-center gap-2.5 text-lg font-semibold tracking-tight">
          <LogoMark size={26} />
          QuantumPatch
        </Link>
        <Link className="qp-btn qp-btn-primary" href="/#launch">
          Scan your repository
        </Link>
      </div>
      <h1 className="text-3xl font-semibold tracking-tight">Explore sample findings</h1>
      <p className="max-w-[68ch] text-mist">
        Select a finding to see the code, the reason and what to do. This is sample data, so nothing you do here
        changes a repository.
      </p>
      <LabelGuide />
      <FindingRows items={page.items} demo />
    </main>
  );
}

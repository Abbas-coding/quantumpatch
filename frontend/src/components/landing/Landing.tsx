import Link from "next/link";
import { LogoMark } from "@/components/app/LogoMark";
import { CharacterField } from "./CharacterField";
import { CopyCommand } from "./CopyCommand";
import { ExampleResults } from "./ExampleResults";
import { LaunchFocus } from "./LaunchFocus";
import { Launcher } from "./Launcher";
import { Story } from "./Story";
import { display } from "./font";

const REPO = "https://github.com/Abbas-coding/quantumpatch";
const DOCS = `${REPO}/blob/main/docs`;

const CHANGES = [
  { from: "MD5, SHA-1", to: "SHA-256", how: "Fixed for you", note: "Unless stored data depends on it" },
  { from: "DES, 3DES", to: "AES-256-GCM", how: "Fixed for you", note: "Unless stored data depends on it" },
  { from: "TLS 1.2 and older", to: "TLS 1.3", how: "Fixed for you", note: "In code and settings it can check" },
  { from: "RSA, ECDSA signatures", to: "ML-DSA", how: "You review", note: "Every verifier has to change too" },
  { from: "ECDH, DH key exchange", to: "ML-KEM", how: "You review", note: "Both sides have to support it" },
];

const wrap = "w-full px-4 sm:px-[4vw]";
const h2 = "lp-display text-[clamp(2.25rem,6.4vw,7rem)] leading-[0.92] text-balance";
const textLink = "text-signal underline decoration-signal/40 underline-offset-4 hover:decoration-signal";

export function Landing() {
  return (
    <div className={display.variable}>
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-50 focus:rounded-lg focus:bg-abyss-2 focus:px-4 focus:py-2"
      >
        Skip to content
      </a>
      <LaunchFocus />
      <header className="sticky top-0 z-20 border-b border-abyss-3 bg-abyss-0">
        <div className={`${wrap} flex h-16 items-center gap-3 sm:gap-6`}>
          <Link href="/" className="flex items-center gap-2.5 text-lg font-semibold tracking-tight">
            <LogoMark size={26} />
            QuantumPatch
          </Link>
          <nav aria-label="Main" className="ml-auto flex items-center gap-1 text-sm sm:gap-2">
            <a href="#how" className="hidden rounded-lg px-3 py-2 hover:text-signal md:block">
              How it works
            </a>
            <Link href="/demo" className="hidden rounded-lg px-3 py-2 hover:text-signal sm:block">
              Demo
            </Link>
            <a href={`${DOCS}/README.md`} className="hidden rounded-lg px-3 py-2 hover:text-signal sm:block">
              Guides
            </a>
            <Link href="/app" className="qp-btn ml-2 whitespace-nowrap">
              Open workspace
            </Link>
          </nav>
        </div>
      </header>

      <main id="main">
        <section
          id="launch"
          aria-labelledby="hero-title"
          className="relative flex min-h-[calc(100svh-4rem)] scroll-mt-16 flex-col justify-center gap-8 px-4 pt-8 pb-8 sm:gap-0 sm:px-[4vw] sm:pt-5 overflow-hidden"
        >
          <CharacterField kind="wall" />
          <div className="relative">
            <h1 id="hero-title" className="lp-display lp-hero-title">
              Make your <br className="hidden sm:block" />
              code <br />
              <span className="whitespace-nowrap">quantum-safe.</span>
            </h1>
            <CharacterField kind="letters" />
          </div>
          <div className="lp-hero-panel relative w-full max-w-[46rem] self-center rounded-2xl bg-signal p-5 text-abyss sm:-mt-[min(2.5svh,1.1vw)] sm:px-6">
            <h2 className="text-xl font-semibold tracking-tight sm:text-2xl">Scan your GitHub repository</h2>
            <p className="mt-0.5 mb-3 text-sm text-pretty">
              Find encryption that quantum computers could break, see what to fix first, and get a pull request.
            </p>
            <Launcher inputId="repo-url" prominent />
          </div>
        </section>
        <Story />

        <section aria-labelledby="start-title" className="bg-seaglass text-abyss">
          <div className={`${wrap} grid items-end gap-x-[6vw] gap-y-12 py-14 sm:py-20 lg:grid-cols-[minmax(0,1fr)_minmax(0,40rem)]`}>
            <h2 id="start-title" className={h2}>
              See what your code uses
            </h2>
            <div className="rounded-xl bg-abyss p-5 text-vellum sm:p-8">
              <Launcher inputId="repo-url-end" />
            </div>
          </div>
        </section>

        <section id="how" aria-labelledby="how-title" className={`${wrap} pt-20 sm:pt-28`}>
          <h2 id="how-title" className={h2}>
            Every problem, with a clear next step
          </h2>
          <p className="mt-6 mb-10 max-w-[60ch] text-lg text-pretty text-mist">
            You get one list, most urgent first, and a clear answer for each: fixed for you, yours to review, or nothing
            to worry about. This is sample data.{" "}
            <Link href="/demo" className={textLink}>
              Open the full demo
            </Link>
          </p>
          <ExampleResults />
        </section>

        <section aria-labelledby="change-title" className={`${wrap} pt-20 sm:pt-28`}>
          <h2 id="change-title" className={h2}>
            What changes in your code
          </h2>
          <table className="mt-10 w-full text-left">
            <caption className="sr-only">What QuantumPatch replaces, and how</caption>
            <thead className="sr-only">
              <tr>
                <th scope="col">Found</th>
                <th scope="col">Replaced with</th>
                <th scope="col">How</th>
              </tr>
            </thead>
            <tbody>
              {CHANGES.map((c) => (
                <tr key={c.from} className="lp-swap grid gap-x-8 border-t border-abyss-3 py-5 sm:py-7 lg:table-row lg:py-0">
                  <th scope="row" className="lp-display text-[clamp(1.5rem,3.3vw,3.75rem)] leading-none lg:py-7 lg:pr-8">
                    <span className="lp-old">{c.from}</span>
                  </th>
                  <td className="lp-display pt-1 text-[clamp(1.5rem,3.3vw,3.75rem)] leading-none whitespace-nowrap text-seaglass lg:py-7 lg:pr-8">
                    {c.to}
                  </td>
                  <td className="pt-3 align-middle lg:py-7">
                    <span className={c.how === "You review" ? "text-brass" : "text-seaglass"}>{c.how}</span>
                    <span className="mt-0.5 block text-sm text-mist">{c.note}</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <div className="mt-4 grid gap-x-[6vw] gap-y-5 border-t border-abyss-3 pt-8 text-lg text-pretty text-mist lg:grid-cols-2">
            <p>
              Every automatic fix has to pass a syntax check and a second scan, or it is undone. If a change could lock
              users out or break another system, you get a plan instead.
            </p>
            <p>
              In our{" "}
              <a href={`${REPO}/blob/main/packages/engine/benchmarks/README.md`} className={textLink}>public benchmark</a>{" "}
              it finds 97% of known problems, and 78% of what it reports is real. No scanner finds everything, so{" "}
              <a href={`${DOCS}/results.md`} className={textLink}>learn how to read your results</a>.
            </p>
          </div>
        </section>

        <section aria-labelledby="local-title" className="mt-20 bg-signal text-abyss sm:mt-28">
          <div className={`${wrap} py-14 sm:py-20`}>
            <h2 id="local-title" className={h2}>
              Or run it on your own computer
            </h2>
            <div className="mt-10 grid items-end gap-x-[6vw] gap-y-8 lg:grid-cols-[minmax(0,34rem)_minmax(0,1fr)]">
              <div className="rounded-xl bg-abyss text-vellum">
                <CopyCommand command="uvx quantumpatch scan ." />
              </div>
              <p className="max-w-[60ch] text-lg text-pretty">
                The same scan runs in your terminal, with no account and no AI, so your code never leaves your machine. Add it to your{" "}
                <a href={`${DOCS}/ci.md`} className="font-medium underline underline-offset-4">CI checks</a>, or use it from an{" "}
                <a href={`${REPO}/blob/main/packages/mcp/README.md`} className="font-medium underline underline-offset-4">AI assistant</a>. It
                reads Python, JavaScript, TypeScript, Go, Java, Kotlin, C#, C, C++, PHP and Ruby, plus nginx, Terraform,
                Kubernetes, certificates and dependency files.
              </p>
            </div>
          </div>
        </section>
      </main>

      <footer>
        <div className={`${wrap} flex flex-wrap items-center justify-between gap-x-8 gap-y-4 py-8 text-sm text-mist`}>
          <p>QuantumPatch is open source and early (0.x).</p>
          <nav aria-label="Footer" className="flex flex-wrap gap-x-6 gap-y-2">
            <a className="hover:text-vellum" href={REPO}>GitHub</a>
            <a className="hover:text-vellum" href={`${DOCS}/README.md`}>Guides</a>
            <a className="hover:text-vellum" href={`${REPO}/blob/main/SECURITY.md`}>Security</a>
            <a className="hover:text-vellum" href={`${REPO}#help-and-contributing`}>License and help</a>
          </nav>
        </div>
      </footer>
    </div>
  );
}

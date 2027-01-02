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

const PROMISES = [
  { title: "Most urgent first", text: "You always know what to fix next, and why it matters." },
  { title: "Fixes are checked", text: "Every automatic fix is checked and scanned again. If something is wrong, it is undone." },
  { title: "You stay in control", text: "Fixes arrive as a pull request. Nothing is merged until you approve it." },
];

const wrap = "w-full px-4 sm:px-[4vw]";
const h2 = "lp-display text-[clamp(2.25rem,6.4vw,7rem)] leading-[0.92] text-balance";
const textLink = "text-signal underline decoration-signal/40 underline-offset-4 hover:decoration-signal";

export function Landing() {
  return (
    <div className={`lp-page ${display.variable}`}>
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
              Find weak encryption, see what to fix first, and get fixes ready for your review.
            </p>
            <Launcher />
          </div>
        </section>
        <Story />

        <section id="how" aria-labelledby="how-title" className={`${wrap} pt-20 sm:pt-28`}>
          <h2 id="how-title" className={h2}>
            Every problem, with a clear next step
          </h2>
          <p className="mt-6 mb-10 max-w-[60ch] text-lg text-pretty text-mist">
            A few examples from a sample project.{" "}
            <Link href="/demo" className={textLink}>
              Open the full demo
            </Link>
          </p>
          <ExampleResults />
        </section>

        <section aria-label="What you can count on" className={`${wrap} pt-20 sm:pt-28`}>
          <ul>
            {PROMISES.map((p) => (
              <li
                key={p.title}
                className="grid items-baseline gap-x-[4vw] gap-y-2 border-t border-abyss-3 py-7 sm:py-9 lg:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]"
              >
                <h2 className="lp-display text-[clamp(1.9rem,4.6vw,5rem)] leading-none text-balance">{p.title}</h2>
                <p className="max-w-[44ch] text-lg text-pretty text-mist">{p.text}</p>
              </li>
            ))}
          </ul>
          <div className="flex flex-wrap items-center gap-x-6 gap-y-4 border-t border-abyss-3 pt-8">
            <a href="#launch" className="qp-btn qp-btn-primary h-12 px-6 text-base">
              Scan your repository
            </a>
            <p className="text-mist">
              No scanner finds everything.{" "}
              <a href={`${REPO}/blob/main/packages/engine/benchmarks/README.md`} className={textLink}>
                See how this one performs
              </a>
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
                The same scan, with no account and no AI, so your code never leaves your machine. See{" "}
                <a href={`${DOCS}/README.md`} className="font-medium underline underline-offset-4">the guides</a> for supported
                languages and automatic checks.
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

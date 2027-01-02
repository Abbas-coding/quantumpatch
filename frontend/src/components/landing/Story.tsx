"use client";

import { useEffect, useRef, useSyncExternalStore, type ReactNode } from "react";
import { createBlockWords } from "./blockWords";

const never = () => () => {};
const thisYear = () => new Date().getFullYear();
const CUTOFF = 2035;

const say = "lp-display text-[clamp(2.1rem,min(5.4vw,11svh),5.5rem)] leading-[0.95] text-balance";
const more = "mt-4 max-w-[58ch] text-pretty text-vellum/85 sm:text-lg";

function Scene({ long, children }: { long: string; children: ReactNode }) {
  return (
    <section data-scene className={long}>
      <div className="sticky top-0 flex h-svh items-end px-4 pb-12 sm:px-[4vw] sm:pb-[7vh]">
        <div data-quiet className="lg:max-w-[52vw]">
          {children}
        </div>
      </div>
    </section>
  );
}

/**
 * Why it matters, in two short scenes that the scroll moves through. All of the text is ordinary page content, so
 * it reads the same without the canvas. With reduced motion each scene is a still picture.
 */
export function Story() {
  const root = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const now = useSyncExternalStore(never, thisYear, () => 2027);
  const then = Math.max(CUTOFF, now);

  useEffect(() => {
    const el = canvas.current, box = root.current;
    if (!el || !box) return;
    const words = createBlockWords(el, { from: now, to: then }, getComputedStyle(box.querySelector(".lp-display")!).fontFamily);
    if (!words) return;
    const scenes = [...box.querySelectorAll<HTMLElement>("[data-scene]")];
    const quiet = [...box.querySelectorAll<HTMLElement>("[data-quiet]")];
    const calm = window.matchMedia("(prefers-reduced-motion: reduce)");
    let raf = 0, at = -1, visible = false, size = "";

    /** Where the scroll is in the story. */
    function place() {
      const vh = window.innerHeight;
      let scene = 0, f = 0;
      scenes.forEach((s, i) => {
        const r = s.getBoundingClientRect();
        if (i && r.top > vh / 2) return;
        scene = i;
        f = Math.min(0.999, Math.max(0, (vh / 2 - r.top) / (r.height - vh / 2)));
      });
      return scene + (calm.matches ? 0.999 : f);
    }
    function frame() {
      raf = 0;
      const parent = el!.parentElement!;
      const nowSize = `${parent.clientWidth}x${parent.clientHeight}`;
      if (nowSize !== size) {
        size = nowSize;
        // The free space runs from under the page header to above the taller caption, as they sit while pinned.
        const header = document.querySelector("header")?.offsetHeight ?? 0;
        const caption = Math.min(
          ...quiet.map((q) => parent.clientHeight - parseFloat(getComputedStyle(q.parentElement!).paddingBottom) - q.offsetHeight),
        );
        words!.resize(header + 16, caption - 32);
      }
      const goal = place();
      const gap = goal - at;
      // Follow the scroll softly, but never replay the story after a jump.
      at = calm.matches || at < 0 || Math.abs(gap) > 1.2 || Math.abs(gap) < 0.002 ? goal : at + gap * 0.22;
      words!.draw(at, quiet.map((q) => q.getBoundingClientRect()).filter((r) => r.bottom > 0 && r.top < window.innerHeight));
      if (at !== goal) wake();
    }
    function wake() {
      if (!raf && visible) raf = requestAnimationFrame(frame);
    }
    const view = new IntersectionObserver(([e]) => {
      visible = e.isIntersecting;
      wake();
    });
    view.observe(box);
    void document.fonts.ready.then(() => {
      size = "";
      wake();
    });
    window.addEventListener("scroll", wake, { passive: true });
    window.addEventListener("resize", wake);
    calm.addEventListener("change", wake);
    return () => {
      cancelAnimationFrame(raf);
      view.disconnect();
      window.removeEventListener("scroll", wake);
      window.removeEventListener("resize", wake);
      calm.removeEventListener("change", wake);
    };
  }, [now, then]);

  return (
    <div ref={root} className="relative">
      <div className="pointer-events-none sticky top-0 h-svh overflow-hidden" aria-hidden>
        <canvas ref={canvas} className="block font-mono" />
      </div>
      <div className="relative -mt-[100svh]">
        <Scene long="h-[130svh]">
          <h2 className={say}>Today’s encryption has an end date.</h2>
          <p className={more}>
            A large enough quantum computer could break much of the encryption that protects logins, payments and private
            data. US guidance plans to retire the most common kinds after 2035 (
            <a className="text-signal underline underline-offset-4" href="https://csrc.nist.gov/pubs/ir/8547/ipd">
              see the plan
            </a>
            ), and changing them takes time.
          </p>
        </Scene>
        <Scene long="h-[150svh]">
          <h2 className={say}>Stronger protection is ready.</h2>
          <p className={more}>
            New standards built to resist quantum computers already exist. QuantumPatch shows you where your code needs
            them.
          </p>
        </Scene>
      </div>
    </div>
  );
}

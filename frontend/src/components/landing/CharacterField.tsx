"use client";

import { useEffect, useRef } from "react";
import { codeCells, codeTexture, GLYPHS } from "./blockWords";

/** How long the opening scan takes, in seconds. Under five, so it never needs a pause button. */
const SCAN = 4.2;

/**
 * Source code drawn as a grid of characters. `wall` fills the first screen: a scan passes over it once as the page
 * opens, and weak encryption turns into its replacement. `letters` lies over the headline in the page's background
 * colour, so it only shows inside the letters and the heading underneath stays ordinary, sharp text. In both, the
 * characters scramble around the mouse.
 */
export function CharacterField({ kind }: { kind: "wall" | "letters" }) {
  const ref = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const canvas = ref.current, box = canvas?.parentElement;
    const ctx = canvas?.getContext("2d");
    if (!canvas || !box || !ctx) return;
    const wall = kind === "wall";
    const calm = window.matchMedia("(prefers-reduced-motion: reduce)");
    const css = getComputedStyle(document.documentElement);
    const color = (name: string) => css.getPropertyValue(`--color-${name}`).trim();
    const font = getComputedStyle(canvas).fontFamily;
    // [colour, strength]: resting, scrambling, weak, replaced
    const INK: [string, number][] = wall
      ? [["#2a3b6c", 1], [color("signal"), 0.6], [color("breach"), 0.9], [color("seaglass"), 0.75]]
      : [[color("abyss"), 0.36], [color("abyss"), 0.75]];
    let cols = 0, rows = 0, cw = 10, ch = 14, raf = 0, began = 0, last = 0;
    let before = codeCells(0, 0, false), after = before;
    let hash = new Float32Array(0), heat = new Float32Array(0), drawn = new Int16Array(0);

    function put(i: number, g: number, ink: number) {
      const key = g * 4 + ink;
      if (drawn[i] === key) return;
      drawn[i] = key;
      const x = (i % cols) * cw, y = Math.floor(i / cols) * ch;
      ctx!.clearRect(x, y, cw, ch);
      if (!g) return;
      [ctx!.fillStyle, ctx!.globalAlpha] = INK[ink];
      ctx!.fillText(GLYPHS[g], x + cw / 2, y + ch / 2);
    }
    function frame(time: number) {
      raf = 0;
      began ||= time;
      const t = calm.matches ? SCAN : (time - began) / 1000;
      const step = Math.min(0.1, (time - last) / 1000);
      last = time;
      let busy = t < SCAN;
      const front = (t / SCAN) * 1.4 - 0.15;
      for (let i = 0; i < hash.length; i++) {
        const gap = front - (i % cols) / cols - (hash[i] - 0.5) * 0.08;
        if (heat[i] > 0) {
          heat[i] -= step;
          busy = true;
        }
        if (heat[i] > 0 || (t < SCAN && gap > 0 && gap < 0.12)) {
          // Characters change about eight times a second, each at its own moment.
          put(i, 1 + ((Math.floor(hash[i] * 9400 + time / 120) * 31) % 94), 1);
        } else {
          const side = t >= SCAN || gap > 0 ? after : before;
          put(i, side.text[i], wall && side.marks[i] ? (side === after ? 3 : 2) : 0);
        }
      }
      if (busy) wake();
    }
    function wake() {
      if (!raf) raf = requestAnimationFrame(frame);
    }
    function resize() {
      const dpr = Math.min(2, window.devicePixelRatio || 1);
      const w = box!.clientWidth, h = box!.clientHeight * (wall ? 1 : 1.08); // room for the tail of the q
      if (wall) [cw, ch] = w < 640 ? [7, 13] : w < 1600 ? [9, 16] : [11, 19];
      else [cw, ch] = w < 640 ? [5, 7] : w < 1400 ? [8, 11] : [10, 14];
      cols = Math.ceil(w / cw);
      rows = Math.ceil(h / ch);
      canvas!.width = cols * cw * dpr;
      canvas!.height = rows * ch * dpr;
      canvas!.style.width = `${cols * cw}px`;
      canvas!.style.height = `${rows * ch}px`;
      ctx!.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx!.font = `500 ${cw * 1.5}px ${font}`;
      ctx!.textAlign = "center";
      ctx!.textBaseline = "middle";
      before = wall ? codeCells(cols, rows, false) : codeTexture(cols, rows);
      after = wall ? codeCells(cols, rows, true) : before;
      hash = Float32Array.from({ length: cols * rows }, () => Math.random());
      heat = new Float32Array(cols * rows);
      drawn = new Int16Array(cols * rows).fill(-1);
      wake();
    }
    function stir(e: PointerEvent) {
      if (calm.matches || e.pointerType === "touch") return;
      const at = canvas!.getBoundingClientRect();
      const x = e.clientX - at.left, y = e.clientY - at.top, reach = 110;
      if (x < -reach || y < -reach || x > at.width + reach || y > at.height + reach) return;
      for (let r = Math.max(0, Math.floor((y - reach) / ch)); r < Math.min(rows, (y + reach) / ch); r++)
        for (let c = Math.max(0, Math.floor((x - reach) / cw)); c < Math.min(cols, (x + reach) / cw); c++) {
          const i = r * cols + c;
          if (after.text[i] && Math.hypot(c * cw - x, r * ch - y) < reach * (0.6 + hash[i] * 0.4)) heat[i] = 0.35 + hash[i] * 0.6;
        }
      wake();
    }
    const size = new ResizeObserver(resize);
    size.observe(box);
    void document.fonts.ready.then(resize);
    window.addEventListener("pointermove", stir, { passive: true });
    calm.addEventListener("change", wake);
    return () => {
      cancelAnimationFrame(raf);
      size.disconnect();
      window.removeEventListener("pointermove", stir);
      calm.removeEventListener("change", wake);
    };
  }, [kind]);
  return <canvas ref={ref} aria-hidden className="pointer-events-none absolute top-0 left-0 max-w-none font-mono" />;
}

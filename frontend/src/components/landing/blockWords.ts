/**
 * The big words in the landing page's two scenes. The screen is a wall of source code, one character per cell, and
 * the words are built out of the same cells. Characters scramble where something is changing.
 */
export const GLYPHS = " " + Array.from({ length: 94 }, (_, i) => String.fromCharCode(33 + i)).join("");
const glyph = (ch: string) => Math.max(0, GLYPHS.indexOf(ch));

/** Example code. [old|new] is what the replacement changes. */
const CODE = [
  "def reset_token(user):",
  "    raw = f'{user.id}:{time.time()}'",
  "    return hashlib.[md5|sha256](raw.encode()).hexdigest()",
  "",
  "ssl_protocols [TLSv1.2|TLSv1.3];",
  "ssl_certificate /etc/nginx/certs/shop.pem;",
  "",
  "const key = crypto.generateKeyPairSync('[rsa|ml-dsa-65]');",
  "const signature = crypto.sign(null, data, key.privateKey);",
  "",
  "func checksum(data []byte) string {",
  "    sum := [sha1|sha256].Sum(data)",
  "    return hex.EncodeToString(sum[:])",
  "}",
  "",
  "cipher = Cipher([TripleDES|AES](key), mode)",
  "encryptor = cipher.encryptor()",
  "",
  "resource \"aws_lb_listener\" \"https\" {",
  "  port       = 443",
  "  ssl_policy = \"ELBSecurityPolicy-[TLS-1-2|TLS13-1-2]\"",
  "}",
  "",
];
const BLOCK = 62; // characters per column of code

/** Characters as positions in GLYPHS, with the ones a replacement touches marked. */
type Cells = { text: Uint8Array; marks: Uint8Array };

/** The example code run together without gaps, for an even texture. */
export function codeTexture(cols: number, rows: number): Cells {
  const run = CODE.join("").replace(/\[([^\]|]+)\|([^\]]+)\]/g, "$2").replace(/\s+/g, "");
  const text = Uint8Array.from({ length: cols * rows }, (_, i) => glyph(run[(i + Math.floor(i / cols) * 37) % run.length]));
  return { text, marks: new Uint8Array(cols * rows) };
}

/** The example code laid out in columns, before or after the replacement. */
export function codeCells(cols: number, rows: number, replaced: boolean): Cells {
  const text = new Uint8Array(cols * rows), marks = new Uint8Array(cols * rows);
  for (let r = 0; r < rows; r++)
    for (let block = 0; block * BLOCK < cols; block++) {
      let c = block * BLOCK + 2;
      const end = Math.min(cols, (block + 1) * BLOCK);
      for (const part of CODE[(r + block * 9) % CODE.length].split(/(\[[^\]|]+\|[^\]]+\])/)) {
        const pair = /^\[([^\]|]+)\|([^\]]+)\]$/.exec(part);
        for (const chr of pair ? pair[replaced ? 2 : 1] : part) {
          if (c < end) {
            text[r * cols + c] = glyph(chr);
            marks[r * cols + c] = pair ? 1 : 0;
          }
          c++;
        }
      }
    }
  return { text, marks };
}

const clamp = (n: number) => Math.min(1, Math.max(0, n));

export type BlockWords = {
  /** `top` and `bottom` bound the free space above the caption, where the word has to fit. */
  resize(top: number, bottom: number): void;
  /** `at` is the place in the story: 0–1 the date, 1–2 the replacement. `keep` is the caption, which stays dark. */
  draw(at: number, keep: DOMRect[]): void;
};

export function createBlockWords(
  canvas: HTMLCanvasElement,
  years: { from: number; to: number },
  family: string,
): BlockWords | null {
  const ctx = canvas.getContext("2d", { alpha: false });
  const stencil = document.createElement("canvas");
  const sctx = stencil.getContext("2d", { willReadFrequently: true });
  const atlas = document.createElement("canvas");
  const actx = atlas.getContext("2d");
  if (!ctx || !sctx || !actx) return null;

  const css = getComputedStyle(document.documentElement);
  const [navy, blue, red, green] = ["abyss", "signal", "breach", "seaglass"].map((n) => css.getPropertyValue(`--color-${n}`).trim());
  // [background, character]
  const TONES = [
    [navy, "#2c3d6b"], [blue, "#3f83d1"], [red, "#d75461"], [green, "#52b591"], [navy, "#35606a"], [navy, "#7fa6e6"],
  ];
  const NAVY = 0, BLUE = 1, RED = 2, GREEN = 3, NEXT = 4, LIT = 5;

  let cols = 0, rows = 0, cw = 11, ch = 16, tw = 11, th = 16;
  let hash = new Float32Array(0), drawn = new Int16Array(0);
  let before: Uint8Array = new Uint8Array(0), after = before;
  const masks = new Map<string, Uint8Array>();
  let free = { top: 0, bottom: 0 };

  function resize(top: number, bottom: number) {
    free = { top, bottom };
    const box = canvas.parentElement!.getBoundingClientRect();
    const dpr = Math.min(2, window.devicePixelRatio || 1);
    [cw, ch] = box.width < 640 ? [5, 8] : box.width < 1600 ? [9, 14] : [11, 17];
    tw = Math.round(cw * dpr);
    th = Math.round(ch * dpr);
    cw = tw / dpr;
    ch = th / dpr;
    cols = Math.ceil(box.width / cw);
    rows = Math.ceil(box.height / ch);
    canvas.width = cols * tw;
    canvas.height = rows * th;
    canvas.style.width = `${cols * cw}px`;
    canvas.style.height = `${rows * ch}px`;
    hash = Float32Array.from({ length: cols * rows }, () => Math.random());
    drawn = new Int16Array(cols * rows).fill(-1);
    before = codeCells(cols, rows, false).text;
    after = codeCells(cols, rows, true).text;
    masks.clear();

    atlas.width = GLYPHS.length * tw;
    atlas.height = TONES.length * th;
    actx!.font = `500 ${Math.round(tw * 1.5)}px ${getComputedStyle(canvas).fontFamily}`;
    actx!.textAlign = "center";
    actx!.textBaseline = "middle";
    TONES.forEach(([back, front], t) => {
      actx!.fillStyle = back;
      actx!.fillRect(0, t * th, atlas.width, th);
      actx!.fillStyle = front;
      for (let g = 1; g < GLYPHS.length; g++) actx!.fillText(GLYPHS[g], (g + 0.5) * tw, (t + 0.53) * th);
    });
  }

  /** Which blocks a word covers, set as large as fits in the free space above the caption. */
  function mask(text: string): Uint8Array {
    const hit = masks.get(text);
    if (hit) return hit;
    const out = new Uint8Array(cols * rows);
    sctx!.setTransform(1, 0, 0, 1, 0, 0);
    sctx!.font = `800 100px ${family}`;
    // Capitals and digits are about 0.72 of the font size tall.
    const px = Math.min(
      ((cols * cw * 0.92) / sctx!.measureText(text).width) * 100,
      rows * ch * 0.5,
      Math.max(60, free.bottom - free.top) / 0.72,
    );
    const half = px * 0.36;
    const middle = Math.max(free.top + half, Math.min(rows * ch * 0.35, free.bottom - half));
    stencil.width = cols;
    stencil.height = rows;
    sctx!.setTransform(1 / cw, 0, 0, 1 / ch, 0, 0);
    sctx!.font = `800 ${px}px ${family}`;
    sctx!.fillText(text, cols * cw * 0.04, middle + half);
    const data = sctx!.getImageData(0, 0, cols, rows).data;
    for (let i = 0; i < out.length; i++) out[i] = data[i * 4 + 3] > 120 ? 1 : 0;
    masks.set(text, out);
    return out;
  }

  function draw(at: number, keep: DOMRect[]) {
    const n = cols * rows;
    if (!n) return;
    const swap = at >= 1;
    const f = clamp(swap ? at - 1 : at);
    const origin = canvas.getBoundingClientRect();
    const dark = new Uint8Array(n);
    for (const q of keep) {
      const c0 = Math.max(0, Math.floor((q.left - origin.left) / cw) - 2), c1 = Math.min(cols, Math.ceil((q.right - origin.left) / cw) + 2);
      const r0 = Math.max(0, Math.floor((q.top - origin.top) / ch) - 1), r1 = Math.min(rows, Math.ceil((q.bottom - origin.top) / ch) + 1);
      for (let r = r0; r < r1; r++) dark.fill(1, r * cols + c0, r * cols + Math.max(c0, c1));
    }

    // The years race past while the scene scrolls in.
    const word = swap
      ? mask(cols < 100 ? "RISK" : "AT RISK")
      : mask(String(years.from + Math.round((years.to - years.from) * clamp((f - 0.06) / 0.36))));
    const next = swap ? mask(cols < 100 ? "SAFE" : "SECURE") : null;
    const front = (f - 0.4) * 2.6 - 0.1;

    for (let i = 0; i < n; i++) {
      const c = i % cols;
      let tone = NAVY, g = before[i];
      // A different character every few pixels of scrolling, so it only moves when the page does.
      const scrambled = 1 + (Math.floor(hash[i] * 94 + at * 90) % 94);
      if (dark[i]) g = 0;
      else if (next) {
        const gap = front - (c / cols + (hash[i] - 0.5) * 0.14);
        if (gap > 0) {
          tone = next[i] ? NEXT : GREEN;
          g = gap < 0.12 ? scrambled : after[i];
        } else {
          tone = word[i] ? RED : gap > -0.12 && hash[i] > 0.5 ? LIT : NAVY;
          if (word[i] || gap > -0.12) g = scrambled;
        }
      } else if (word[i] && hash[i] < f * 9) {
        tone = BLUE;
        g = scrambled;
      }
      const key = tone * 128 + g;
      if (drawn[i] === key) continue;
      drawn[i] = key;
      ctx!.drawImage(atlas, g * tw, tone * th, tw, th, c * tw, ((i - c) / cols) * th, tw, th);
    }
  }

  return { resize, draw };
}

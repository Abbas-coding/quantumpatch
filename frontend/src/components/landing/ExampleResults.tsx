"use client";

import { Tabs } from "radix-ui";

type Line = { n?: number; text: string; kind?: "hit" | "del" | "add" };
type Example = {
  id: string;
  file: string;
  state: "review" | "auto" | "plan" | "safe";
  risk: string;
  what: string;
  why: string;
  action: string;
  code: Line[];
};

const STATE = {
  auto: { label: "Fixed for you", tone: "text-seaglass" },
  review: { label: "You review", tone: "text-brass" },
  plan: { label: "Needs a plan", tone: "text-brass" },
  safe: { label: "False alarm", tone: "text-mist" },
} as const;

/** One of each outcome, from the same sample project as the demo page. */
const EXAMPLES: Example[] = [
  {
    id: "rsa",
    file: "introduction/views.py:388",
    state: "review",
    risk: "Critical",
    what: "Login tokens",
    why: "A quantum computer could fake a login for anyone.",
    action: "Other services check these tokens too, so you get a suggested change to review first.",
    code: [
      { n: 386, text: "def issue_token(payload):" },
      { n: 387, text: "    private_key = rsa.generate_private_key(", kind: "hit" },
      { n: 388, text: "        public_exponent=65537, key_size=2048)", kind: "hit" },
      { n: 389, text: '    token = jwt.encode(payload, private_key, algorithm="RS256")', kind: "hit" },
      { n: 390, text: "    return token" },
    ],
  },
  {
    id: "md5",
    file: "introduction/views.py:214",
    state: "auto",
    risk: "High",
    what: "Password reset links",
    why: "These links use an old method that is already broken, so an attacker could take over an account.",
    action: "It is replaced with a modern method, ready for you to approve.",
    code: [
      { n: 212, text: "def gen_reset_token(email):" },
      { n: 213, text: "    raw = (email + str(time.time())).encode()" },
      { n: 214, text: "    return hashlib.md5(raw).hexdigest()", kind: "del" },
      { n: 214, text: "    return hashlib.sha256(raw).hexdigest()", kind: "add" },
    ],
  },
  {
    id: "password",
    file: "introduction/views.py:212",
    state: "plan",
    risk: "High",
    what: "Stored passwords",
    why: "They are easy to crack if the database leaks, but a quick swap would lock every user out.",
    action: "You get a step-by-step plan that upgrades each password the next time its owner signs in.",
    code: [
      { n: 212, text: "hashed = hashlib.md5(password.encode()).hexdigest()", kind: "hit" },
      { n: 213, text: "if hashed == user.password_hash:" },
      { n: 214, text: "    login(request, user)" },
    ],
  },
  {
    id: "etag",
    file: "introduction/static_cache.py:8",
    state: "safe",
    risk: "None",
    what: "Labels for public files",
    why: "It looks risky, but nothing secret depends on it here.",
    action: "Nothing. It is set aside, with the reason.",
    code: [{ n: 8, text: "etag = hashlib.md5(file_bytes).hexdigest()" }],
  },
];

const LINE = { hit: "bg-breach/15", del: "bg-breach/15", add: "bg-seaglass/15" } as const;

export function ExampleResults() {
  return (
    <Tabs.Root
      defaultValue="rsa"
      orientation="vertical"
      className="overflow-hidden rounded-xl border border-abyss-3 bg-abyss-2 lg:grid lg:grid-cols-[20rem_minmax(0,1fr)]"
    >
      <Tabs.List
        aria-label="Sample findings"
        className="grid grid-cols-2 border-b border-abyss-3 lg:block lg:border-r lg:border-b-0"
      >
        {EXAMPLES.map((e) => (
          <Tabs.Trigger
            key={e.id}
            value={e.id}
            className="flex w-full flex-col justify-start border-abyss-3 px-4 py-3.5 text-left -outline-offset-2 hover:bg-abyss-3/40 data-[state=active]:bg-abyss-3/70 lg:border-b lg:px-5 lg:py-4 lg:last:border-b-0"
          >
            <span className="flex flex-col items-baseline justify-between gap-x-3 sm:flex-row">
              <span className="font-medium">{e.what}</span>
              <span className={`text-sm ${STATE[e.state].tone}`}>{STATE[e.state].label}</span>
            </span>
            <span className="mt-0.5 block text-sm text-mist">Risk: {e.risk}</span>
          </Tabs.Trigger>
        ))}
      </Tabs.List>
      {EXAMPLES.map((e) => (
        <Tabs.Content key={e.id} value={e.id} data-play="run" className="min-w-0 p-5 -outline-offset-2 sm:p-7 lg:min-h-[23rem]">
          <h3 className="text-xl font-semibold tracking-tight">{e.what}</h3>
          <p className="mt-1 font-mono text-sm break-all text-mist">{e.file}</p>
          <pre
            tabIndex={0}
            aria-label={`Code in ${e.file}`}
            className="qp-scroll mt-5 overflow-x-auto rounded-lg bg-abyss py-3 font-mono text-sm leading-6"
          >
            <code className="block w-max min-w-full">
              {e.code.map((l, i) => (
                <span key={i} className={`block pr-5 ${l.kind ? LINE[l.kind] : ""} ${l.kind === "add" ? "lp-wipe" : ""}`}>
                  <span className="inline-block w-12 pr-3 text-right text-mist select-none">{l.n}</span>
                  <span className="inline-block w-4 text-mist select-none">
                    {l.kind === "del" ? "−" : l.kind === "add" ? "+" : ""}
                  </span>
                  {l.text}
                </span>
              ))}
            </code>
          </pre>
          <dl className="mt-6 grid gap-5 sm:grid-cols-2 sm:gap-8">
            <div>
              <dt className="font-medium">Why it matters</dt>
              <dd className="mt-1 text-mist">{e.why}</dd>
            </div>
            <div>
              <dt className="font-medium">What happens next</dt>
              <dd className="mt-1 text-mist">{e.action}</dd>
            </div>
          </dl>
        </Tabs.Content>
      ))}
    </Tabs.Root>
  );
}

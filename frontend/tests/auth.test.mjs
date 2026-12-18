import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import test from "node:test";

// Node's native TypeScript loader doesn't resolve Next.js path aliases.
const hooks = registerHooks({
  resolve(specifier, context, next) {
    if (specifier === "@/lib/http") {
      return { url: new URL("../src/lib/http.ts", import.meta.url).href, shortCircuit: true };
    }
    return next(specifier, context);
  },
});
const { authenticate } = await import("../src/lib/auth.ts");
hooks.deregister();

function form() {
  const data = new FormData();
  data.set("email", " user@example.org ");
  data.set("password", " keep spaces ");
  data.set("name", " Example ");
  data.set("org_name", " ");
  return data;
}

test("password requests send the fields for each endpoint and confirm the session", async (t) => {
  const fetch = t.mock.method(globalThis, "fetch", async (path) =>
    Response.json(path === "/api/auth/me" ? { auth_method: "session" } : {}),
  );
  for (const entry of ["/setup", "/signup", "/login"]) {
    await authenticate(entry, form());
    const [path, init] = fetch.mock.calls.at(-2).arguments;
    assert.equal(path, "/api/auth" + entry);
    assert.equal(init.method, "POST");
    assert.deepEqual(JSON.parse(init.body), {
      email: "user@example.org",
      password: " keep spaces ",
      ...(entry === "/login" ? {} : { name: "Example", org_name: "" }),
    });
    assert.equal(fetch.mock.calls.at(-1).arguments[0], "/api/auth/me");
  }
});

test("blocked cookies cannot produce a successful sign-in", async (t) => {
  t.mock.method(globalThis, "fetch", async (path) =>
    path === "/api/auth/me" ? new Response(null, { status: 401 }) : Response.json({}),
  );
  await assert.rejects(authenticate("/login", form()), { code: "SESSION_NOT_SAVED" });
});

test("lockout and credential failures preserve the backend message without retrying", async (t) => {
  for (const [status, code] of [[429, "TOO_MANY_ATTEMPTS"], [401, "INVALID_CREDENTIALS"]]) {
    const detail = "Sign-in failed";
    const fetch = t.mock.method(globalThis, "fetch", async () => Response.json({ code, detail }, { status }));
    await assert.rejects(authenticate("/login", form()), { status, code, detail });
    assert.equal(fetch.mock.callCount(), 1);
    fetch.mock.restore();
  }
});

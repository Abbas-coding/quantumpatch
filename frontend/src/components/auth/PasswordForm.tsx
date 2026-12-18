"use client";

import { useContext, useState, type FormEvent } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { ArrowRight, Eye, EyeOff, LoaderCircle } from "lucide-react";
import { LogoMark } from "@/components/app/AppHeader";
import { authenticate } from "@/lib/auth";
import { safeNext, type AuthEntry } from "@/lib/auth-routing";
import { ApiError } from "@/lib/http";
import { SignupOpen } from "./SessionGate";

const copy = {
  "/setup": {
    heading: "Set up QuantumPatch",
    description: "Create the first administrator account. You’ll own the default organization.",
    action: "Create administrator account",
  },
  "/login": {
    heading: "Sign in",
    description: "Access your repositories, scans and findings.",
    action: "Sign in",
  },
  "/signup": {
    heading: "Create your account",
    description: "Start a new organization to scan your repositories.",
    action: "Create account",
  },
};

const field = "mt-2 block h-12 w-full rounded-md border border-mist/60 bg-abyss-2 px-3 text-base text-vellum caret-lattice outline-none focus:border-lattice focus:ring-1 focus:ring-lattice";
const link = "font-medium text-lattice underline-offset-4 hover:underline";

export function PasswordForm({ entry }: { entry: AuthEntry }) {
  const signupOpen = useContext(SignupOpen);
  const next = safeNext(useSearchParams().get("next"));
  const query = "?next=" + encodeURIComponent(next);
  const creating = entry !== "/login";
  const { heading, description, action } = copy[entry];
  const [visible, setVisible] = useState(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const [showLogin, setShowLogin] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending) return;
    const form = new FormData(event.currentTarget);
    setPending(true);
    setError("");
    setShowLogin(false);
    try {
      await authenticate(entry, form);
      // Discard any cached pages from the previous account.
      window.location.replace(next);
      return;
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.code === "ALREADY_SET_UP" || err.code === "SIGNUP_INVITE_ONLY") {
          window.location.replace("/login" + query);
          return;
        }
        if (err.code === "SETUP_REQUIRED") {
          window.location.replace("/setup" + query);
          return;
        }
        setShowLogin(err.code === "SESSION_NOT_SAVED" && entry === "/setup");
        setError(err.detail);
      } else {
        setError("Something went wrong. Please try again.");
      }
    }
    setPending(false);
  }

  return (
    <main className="mx-auto flex min-h-dvh w-full max-w-[30rem] flex-col justify-center px-6 py-10 sm:px-10">
      <Link href="/" className="mb-10 flex w-fit items-center gap-2 text-lg font-semibold tracking-tight">
        <LogoMark size={30} />
        <span>Quantum<span className="text-lattice">Patch</span></span>
      </Link>
      <h1 className="text-3xl font-semibold tracking-tight">{heading}</h1>
      <p className="mt-2 text-pretty text-mist">{description}</p>

      <form method="post" onSubmit={submit} aria-busy={pending} className="mt-7">
        <fieldset disabled={pending} className="space-y-5 text-sm font-medium">
          {creating && (
            <>
              <label className="block">
                Name <span className="font-normal text-mist">(optional)</span>
                <input className={field} name="name" autoComplete="name" maxLength={200} />
              </label>
              <label className="block">
                Organization <span className="font-normal text-mist">(optional)</span>
                <input className={field} name="org_name" autoComplete="organization" maxLength={120} />
              </label>
            </>
          )}
          <label className="block">
            Email address
            <input className={field} type="email" name="email" autoComplete="username"
              autoCapitalize="none" spellCheck={false} required maxLength={320} />
          </label>
          <div>
            <label htmlFor="password">Password</label>
            <div className="relative">
              <input
                className={field + " pr-12"}
                id="password"
                name="password"
                type={visible ? "text" : "password"}
                required
                minLength={creating ? 12 : undefined}
                maxLength={creating ? 256 : 1024}
                autoComplete={creating ? "new-password" : "current-password"}
                autoCapitalize="none"
                spellCheck={false}
                aria-describedby={creating ? "password-help" : undefined}
              />
              <button
                type="button"
                onClick={() => setVisible(!visible)}
                aria-label={visible ? "Hide password" : "Show password"}
                className="absolute inset-y-0 right-0 grid w-12 place-items-center rounded-md text-mist hover:text-vellum"
              >
                {visible ? <EyeOff size={19} /> : <Eye size={19} />}
              </button>
            </div>
            {creating && (
              <p id="password-help" className="mt-2 font-normal text-mist">
                Use 12–256 characters. Avoid common passwords and your email address.
              </p>
            )}
          </div>
          {error && (
            <p role="alert" className="text-breach">
              {error} {showLogin && <Link className={link} href={"/login" + query}>Sign in</Link>}
            </p>
          )}
          <button type="submit" className="flex min-h-12 w-full items-center justify-center gap-2 rounded-md bg-brass px-4 text-base font-semibold text-abyss hover:brightness-110 disabled:opacity-70">
            {pending ? <LoaderCircle size={18} className="animate-spin motion-reduce:animate-none" /> : null}
            {pending ? "Please wait…" : action}
            {!pending && <ArrowRight size={18} />}
          </button>
        </fieldset>
      </form>

      {entry === "/login" && (
        <p className="mt-6 text-center text-sm text-mist">
          {signupOpen ? (
            <>New to QuantumPatch? <Link className={link} href={"/signup" + query}>Create an account</Link></>
          ) : "Need access? Ask an administrator for an invitation."}
        </p>
      )}
      {entry === "/signup" && (
        <p className="mt-6 text-center text-sm text-mist">
          Already have an account? <Link className={link} href={"/login" + query}>Sign in</Link>
        </p>
      )}
    </main>
  );
}

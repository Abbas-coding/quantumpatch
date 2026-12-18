"use client";

import { useContext, type ReactNode } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { AppHeader } from "@/components/app/AppHeader";
import { CurrentSession } from "@/components/auth/SessionGate";
import { personalSettings } from "@/lib/auth-routing";

export default function SettingsLayout({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const session = useContext(CurrentSession);
  return (
    <>
      <AppHeader />
      <main className="mx-auto w-full max-w-4xl px-5 py-10 sm:px-8 sm:py-14">
        <h1 className="text-3xl font-semibold tracking-tight">Settings</h1>
        {session?.user ? (
          <div className="mt-7 grid gap-8 sm:grid-cols-[10rem_minmax(0,1fr)] sm:gap-12">
            <nav aria-label="Personal settings" className="flex flex-wrap gap-1 self-start sm:flex-col">
              {personalSettings.map(({ href, label }) => (
                <Link key={href} href={href} aria-current={pathname === href ? "page" : undefined}
                  className="rounded-md px-3 py-2 text-sm font-medium text-mist hover:text-vellum aria-[current=page]:bg-abyss-3 aria-[current=page]:text-lattice">
                  {label}
                </Link>
              ))}
            </nav>
            <div className="min-w-0">{children}</div>
          </div>
        ) : (
          <p className="mt-4 text-mist">Sign in with a personal account to manage settings.</p>
        )}
      </main>
    </>
  );
}

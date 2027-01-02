"use client";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useContext, type ReactNode } from "react";
import { LayoutGrid, FolderGit2, ScanSearch, GitPullRequest, Radio, Settings2 } from "lucide-react";
import { CurrentSession } from "@/components/auth/SessionGate";
import { USE_MOCK } from "@/lib/api";

export function WorkspaceNav({ children }: { children: ReactNode }) {
  const path = usePathname();
  const session = useContext(CurrentSession);
  const links = [
    ["/app", "Overview", LayoutGrid, "Overview"],
    ["/app/repos", "Repositories", FolderGit2, "Repos"],
    ["/app/findings", "Findings", ScanSearch, "Findings"],
    ["/app/fixes", "Fixes & PRs", GitPullRequest, "Fixes"],
    ["/tls", "TLS endpoints", Radio, "TLS"],
    [
      USE_MOCK ? "/settings/api-keys" : session?.user ? "/settings/account" : "/settings/members",
      "Settings",
      Settings2,
      "Settings",
    ],
  ] as const;
  return (
    <div className="min-h-dvh w-full bg-abyss text-vellum lg:grid lg:grid-cols-[13rem_minmax(0,1fr)]">
      <nav aria-label="Workspace" className="border-b border-abyss-3 bg-abyss-2/50 lg:border-r lg:border-b-0">
        <div className="grid grid-cols-6 gap-1 p-2 lg:sticky lg:top-0 lg:flex lg:flex-col lg:px-3 lg:py-5">
          <span className="mb-5 hidden truncate px-3 font-mono text-xs uppercase tracking-widest text-mist lg:block">
            {session?.active_org?.name ?? "Workspace"}
          </span>
          {links.map(([href, title, Icon, short]) => (
            <Link
              key={href}
              href={href}
              aria-label={title}
              aria-current={
                path === href || (title === "Settings" && path.startsWith("/settings/")) ? "page" : undefined
              }
              // A scan belongs to a repository, so its page highlights that section.
              data-section={title === "Repositories" && path.startsWith("/scan/") ? "" : undefined}
              className="flex min-w-0 flex-col items-center gap-1 rounded-lg px-1 py-2 text-[11px] font-medium sm:text-xs lg:flex-row lg:gap-3 lg:px-3 lg:py-2.5 lg:text-sm text-mist transition-colors hover:bg-abyss-3 hover:text-vellum aria-[current=page]:bg-lattice/10 aria-[current=page]:text-lattice data-[section]:bg-lattice/10 data-[section]:text-lattice"
            >
              <Icon className="size-4" />
              <span className="lg:hidden">{short}</span>
              <span className="hidden lg:inline">{title}</span>
            </Link>
          ))}
        </div>
      </nav>
      <div className="min-w-0">{children}</div>
    </div>
  );
}

/** Remembers the repository someone typed before they had to sign in, so they don't type it twice. */
const KEY = "qp:pending-repo";

export function rememberRepo(url: string) {
  try {
    sessionStorage.setItem(KEY, url);
  } catch {
    // Storage can be blocked. They type it again.
  }
}

export function pendingRepo(): string {
  try {
    return sessionStorage.getItem(KEY) ?? "";
  } catch {
    return ""; // also the server, which has no sessionStorage
  }
}

export function forgetRepo() {
  try {
    sessionStorage.removeItem(KEY);
  } catch {
    // Nothing was stored.
  }
}

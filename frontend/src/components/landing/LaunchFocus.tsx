"use client";

import { useEffect } from "react";

/** Links to /#launch put the cursor in the scan form. */
export function LaunchFocus() {
  useEffect(() => {
    const go = () => {
      if (window.location.hash === "#launch") document.getElementById("repo-url")?.focus();
    };
    go();
    window.addEventListener("hashchange", go);
    return () => window.removeEventListener("hashchange", go);
  }, []);
  return null;
}

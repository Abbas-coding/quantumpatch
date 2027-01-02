import { Archivo } from "next/font/google";

/** The landing page's voice: a wide, heavy grotesk. The app itself doesn't load it. */
export const display = Archivo({ subsets: ["latin"], axes: ["wdth"], variable: "--font-archivo", display: "swap" });

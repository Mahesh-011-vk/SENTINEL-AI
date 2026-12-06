import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "SentinelAI — Universal Application Security Intelligence Platform",
  description:
    "Enterprise application security intelligence, deterministic risk prioritization, multi-engine assessment, and verified remediation.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="h-full antialiased">
      <body className="min-h-full flex flex-col font-sans text-[#1F1D1A] selection:bg-[#46583E]/20 selection:text-[#1F1D1A]">
        {children}
      </body>
    </html>
  );
}

import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "AI Scam Shield — explainable scam detection",
  description:
    "Paste a suspicious message, check a link, or upload a screenshot. Get a risk score, the exact manipulation tactics used, and what to do next.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body className="min-h-screen bg-ink-950 text-slate-200 antialiased">{children}</body>
    </html>
  );
}

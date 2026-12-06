"use client";

import { useState } from "react";
import { redactPii } from "@/lib/extract";
import type { AnalysisResult } from "@/lib/types";

function buildWarningText(result: AnalysisResult, excerpt: string) {
  const tactics = Array.from(new Set(result.red_flags.map((f) => f.tactic))).slice(0, 4);
  const verdict =
    result.risk_level === "HIGH_RISK"
      ? "HIGH RISK"
      : result.risk_level === "SUSPICIOUS"
        ? "SUSPICIOUS"
        : "LOW RISK";

  return [
    "⚠️ SCAM WARNING — AI Scam Shield",
    "",
    `Verdict: ${verdict} (${result.risk_score}/100)`,
    `Type: ${result.scam_category}`,
    tactics.length ? `Tactics: ${tactics.join(", ")}` : "",
    "",
    "Message seen:",
    `"${excerpt}"`,
    "",
    "Do not click links, call numbers or share OTPs / card details from this message.",
    "Verify through the organisation's official app or the number printed on your card.",
  ]
    .filter(Boolean)
    .join("\n");
}

export function ShareCard({ result, content }: { result: AnalysisResult; content: string }) {
  const [copied, setCopied] = useState(false);
  const excerpt = redactPii(content).slice(0, 220);
  const text = buildWarningText(result, excerpt);

  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  }

  function download() {
    const canvas = document.createElement("canvas");
    const width = 900;
    const padding = 44;
    const lines: string[] = [];
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    ctx.font = "16px system-ui, sans-serif";
    for (const raw of text.split("\n")) {
      const words = raw.split(" ");
      let line = "";
      for (const word of words) {
        const candidate = line ? `${line} ${word}` : word;
        if (ctx.measureText(candidate).width > width - padding * 2) {
          lines.push(line);
          line = word;
        } else {
          line = candidate;
        }
      }
      lines.push(line);
    }

    const height = padding * 2 + lines.length * 24 + 40;
    canvas.width = width;
    canvas.height = height;

    ctx.fillStyle = "#0a0e17";
    ctx.fillRect(0, 0, width, height);
    ctx.fillStyle = result.risk_level === "HIGH_RISK" ? "#ff5c72" : "#f5b942";
    ctx.fillRect(0, 0, width, 6);

    ctx.textBaseline = "top";
    lines.forEach((line, i) => {
      const isTitle = i === 0;
      const isWarning = line.startsWith("Verdict:") || line.startsWith("Type:");
      ctx.font = isTitle ? "bold 22px system-ui, sans-serif" : "16px system-ui, sans-serif";
      ctx.fillStyle = isTitle ? "#ffffff" : isWarning ? "#9fd8ff" : "#c8d2e0";
      ctx.fillText(line, padding, padding + i * 24);
    });

    const link = document.createElement("a");
    link.download = `scam-warning-${result.risk_score}.png`;
    link.href = canvas.toDataURL("image/png");
    link.click();
  }

  return (
    <div className="rounded-xl border border-white/10 bg-ink-850/60 p-4">
      <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
        Shareable alert card
      </p>
      <p className="mt-2 whitespace-pre-wrap break-words text-[12.5px] leading-relaxed text-slate-400">
        {text}
      </p>
      <div className="mt-3 flex flex-wrap gap-2">
        <button type="button" onClick={copy} className="btn-ghost text-xs">
          {copied ? "Copied ✓" : "Copy warning"}
        </button>
        <button type="button" onClick={download} className="btn-ghost text-xs">
          Download PNG
        </button>
      </div>
      <p className="mt-2 text-[11px] text-slate-500">
        Personal details are redacted before sharing.
      </p>
    </div>
  );
}

"use client";

import { useState } from "react";
import type { ActionPlan } from "@/lib/types";

type Mode = "none" | "clicked";

export function ActionPlanPanel({ plan }: { plan: ActionPlan }) {
  const [mode, setMode] = useState<Mode>("none");
  const steps = mode === "none" ? plan.preventative : plan.remediation;

  return (
    <div>
      <div className="mb-3 inline-flex rounded-xl border border-white/10 bg-ink-850 p-1">
        <button
          type="button"
          onClick={() => setMode("none")}
          className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
            mode === "none" ? "bg-ink-700 text-white" : "text-slate-400 hover:text-slate-200"
          }`}
        >
          I haven&apos;t clicked yet
        </button>
        <button
          type="button"
          onClick={() => setMode("clicked")}
          className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
            mode === "clicked" ? "bg-signal-danger/20 text-signal-danger" : "text-slate-400 hover:text-slate-200"
          }`}
        >
          I already clicked / shared info
        </button>
      </div>

      <ol className="space-y-2.5">
        {steps.map((step, i) => (
          <li key={i} className="flex gap-3 text-[13px] leading-relaxed text-slate-300">
            <span
              className={`mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full text-[10px] font-bold ${
                mode === "none"
                  ? "bg-signal-safe/15 text-signal-safe"
                  : "bg-signal-danger/15 text-signal-danger"
              }`}
            >
              {i + 1}
            </span>
            <span>{step}</span>
          </li>
        ))}
      </ol>

      {plan.verification.length > 0 && (
        <div className="mt-4 rounded-xl border border-signal-info/25 bg-signal-info/5 p-3.5">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-signal-info">
            Verify without touching the link
          </p>
          <ul className="mt-2 space-y-1.5">
            {plan.verification.map((line, i) => (
              <li key={i} className="text-[13px] leading-relaxed text-slate-300">
                • {line}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

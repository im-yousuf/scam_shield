"use client";

import type { AnalysisResult } from "@/lib/types";
import { RiskGauge } from "./RiskGauge";
import { HighlightedMessage, RedFlagList } from "./RedFlagPanel";
import { ActionPlanPanel } from "./ActionPlanPanel";
import { ShareCard } from "./ShareCard";

function signalChips(result: AnalysisResult) {
  const s = result.technical_signals;
  const chips: { label: string; ok?: boolean }[] = [];

  if (s.domain_age_days !== null) {
    chips.push({
      label: `Domain age: ${s.domain_age_days} day${s.domain_age_days === 1 ? "" : "s"}`,
      ok: s.domain_age_days > 180,
    });
  }
  if (s.domains_found.length > 0) {
    chips.push({ label: `Domain: ${s.domains_found[0]}` });
  }
  if (s.safe_browsing_checked) {
    chips.push({
      label: s.safe_browsing_flagged ? "Safe Browsing: flagged" : "Safe Browsing: clear",
      ok: !s.safe_browsing_flagged,
    });
  }
  if (s.redirect_hops > 0) {
    chips.push({ label: `${s.redirect_hops} redirect${s.redirect_hops === 1 ? "" : "s"} traced` });
  }
  if (s.brand_mimicry) chips.push({ label: `Impersonates ${s.brand_mimicry}` });
  if (s.risky_tld) chips.push({ label: "High-abuse TLD" });
  if (s.url_blocked) chips.push({ label: "Blocked non-public address", ok: false });
  if (s.punycode) chips.push({ label: "Punycode host" });
  if (s.uses_plain_http) chips.push({ label: "No HTTPS" });
  if (chips.length === 0) chips.push({ label: "No links detected" });

  return chips;
}

export function ResultView({
  result,
  content,
  onReset,
}: {
  result: AnalysisResult;
  content: string;
  onReset: () => void;
}) {
  const chips = signalChips(result);
  const tone =
    result.risk_level === "HIGH_RISK"
      ? "border-signal-danger/40"
      : result.risk_level === "SUSPICIOUS"
        ? "border-signal-warn/40"
        : "border-signal-safe/40";

  return (
    <div className={`rise mt-6 space-y-5 rounded-2xl border bg-ink-900/70 p-5 shadow-glow ${tone}`}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <p className="text-[11px] font-semibold uppercase tracking-[0.2em] text-slate-500">
            Verdict
          </p>
          <h2 className="mt-1 text-xl font-semibold text-white">{result.scam_category}</h2>
          <p className="mt-2 max-w-2xl break-words text-sm leading-relaxed text-slate-400">{result.summary}</p>
        </div>
        <button type="button" onClick={onReset} className="btn-ghost text-xs">
          New check
        </button>
      </div>

      <div className="grid gap-5 md:grid-cols-[190px_1fr] lg:grid-cols-[220px_1fr]">
        <div className="rounded-xl border border-white/10 bg-ink-850/50 p-4">
          <RiskGauge score={result.risk_score} level={result.risk_level} />
          <div className="mt-3 space-y-1 border-t border-white/5 pt-3 text-[11px] text-slate-500">
            <div className="flex justify-between">
              <span>Heuristic</span>
              <span className="text-slate-300">{result.engine.deterministic_score}</span>
            </div>
            <div className="flex justify-between">
              <span>AI semantic</span>
              <span className="text-slate-300">
                {result.engine.llm_used ? result.engine.llm_score : "off"}
              </span>
            </div>
            <div className="flex justify-between">
              <span>Latency</span>
              <span className="text-slate-300">{result.engine.latency_ms} ms</span>
            </div>
          </div>
        </div>

        <div className="space-y-4">
          <div className="flex flex-wrap gap-2">
            {chips.map((chip, i) => (
              <span
                key={i}
                className={`chip ${
                  chip.ok === true
                    ? "border-signal-safe/30 bg-signal-safe/10 text-signal-safe"
                    : chip.ok === false
                      ? "border-signal-danger/30 bg-signal-danger/10 text-signal-danger"
                      : "text-slate-300"
                }`}
              >
                {chip.label}
              </span>
            ))}
          </div>

          <div className="rounded-xl border border-white/10 bg-ink-850/50 p-4">
            <p className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              What was flagged in the message
            </p>
            <HighlightedMessage content={content} flags={result.red_flags} />
          </div>
        </div>
      </div>

      <div className="grid gap-5 md:grid-cols-2">
        <div>
          <p className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            Why it was flagged ({result.red_flags.length})
          </p>
          <RedFlagList flags={result.red_flags} />
        </div>
        <div className="space-y-4">
          <div>
            <p className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              What to do now
            </p>
            <ActionPlanPanel plan={result.action_plan} />
          </div>
          <ShareCard result={result} content={content} />
        </div>
      </div>

      {result.engine.notes.length > 0 && (
        <p className="break-words border-t border-white/5 pt-3 text-[11px] text-slate-500">
          {result.engine.notes.join(" ")}
        </p>
      )}
    </div>
  );
}

"use client";

import { useMemo } from "react";
import type { RedFlag } from "@/lib/types";

/** Builds segments of the original text, wrapping exact red-flag substrings. */
function useHighlighted(content: string, flags: RedFlag[]) {
  return useMemo(() => {
    const ranges: { start: number; end: number }[] = [];
    const lower = content.toLowerCase();
    for (const flag of flags) {
      const needle = flag.trigger_text.trim().toLowerCase();
      if (!needle || needle.length < 3) continue;
      let index = lower.indexOf(needle);
      while (index !== -1) {
        ranges.push({ start: index, end: index + needle.length });
        index = lower.indexOf(needle, index + needle.length);
      }
    }
    if (ranges.length === 0) return [{ text: content, flagged: false }];

    ranges.sort((a, b) => a.start - b.start);
    const merged: { start: number; end: number }[] = [];
    for (const range of ranges) {
      const last = merged[merged.length - 1];
      if (last && range.start <= last.end) {
        last.end = Math.max(last.end, range.end);
      } else {
        merged.push({ ...range });
      }
    }

    const segments: { text: string; flagged: boolean }[] = [];
    let cursor = 0;
    for (const range of merged) {
      if (range.start > cursor) {
        segments.push({ text: content.slice(cursor, range.start), flagged: false });
      }
      segments.push({ text: content.slice(range.start, range.end), flagged: true });
      cursor = range.end;
    }
    if (cursor < content.length) {
      segments.push({ text: content.slice(cursor), flagged: false });
    }
    return segments;
  }, [content, flags]);
}

const CATEGORY_TONE: Record<string, string> = {
  "Technical / Domain": "text-signal-info border-signal-info/30 bg-signal-info/10",
  "Psychological Manipulation": "text-signal-warn border-signal-warn/30 bg-signal-warn/10",
  "Credential Harvesting": "text-signal-danger border-signal-danger/30 bg-signal-danger/10",
  "Payment Request": "text-signal-danger border-signal-danger/30 bg-signal-danger/10",
  Impersonation: "text-[#c9a2ff] border-[#c9a2ff]/30 bg-[#c9a2ff]/10",
  "Remote Access": "text-signal-warn border-signal-warn/30 bg-signal-warn/10",
  Obfuscation: "text-signal-danger border-signal-danger/30 bg-signal-danger/10",
};

export function HighlightedMessage({ content, flags }: { content: string; flags: RedFlag[] }) {
  const segments = useHighlighted(content, flags);
  return (
    <p className="whitespace-pre-wrap break-words font-mono text-[13px] leading-relaxed text-slate-300">
      {segments.map((segment, i) =>
        segment.flagged ? (
          <mark key={i} className="flag">
            {segment.text}
          </mark>
        ) : (
          <span key={i}>{segment.text}</span>
        ),
      )}
    </p>
  );
}

export function RedFlagList({ flags }: { flags: RedFlag[] }) {
  if (flags.length === 0) {
    return (
      <p className="text-sm text-slate-500">
        No manipulation phrases or risky links were matched in this content.
      </p>
    );
  }

  return (
    <ul className="space-y-3">
      {flags.map((flag, i) => {
        const tone = CATEGORY_TONE[flag.category] ?? "text-slate-300 border-white/15 bg-white/5";
        return (
          <li key={`${flag.tactic}-${i}`} className="rounded-xl border border-white/10 bg-ink-850/60 p-3.5">
            <div className="flex flex-wrap items-center gap-2">
              <span className={`chip ${tone}`}>{flag.category}</span>
              <span className="text-sm font-semibold text-white">{flag.tactic}</span>
            </div>
            <p className="mt-2 select-all break-words font-mono text-xs text-signal-danger/90">
              “{flag.trigger_text}”
            </p>
            <p className="mt-1.5 text-[13px] leading-relaxed text-slate-400">{flag.explanation}</p>
          </li>
        );
      })}
    </ul>
  );
}

"use client";

import type { RiskLevel } from "@/lib/types";

const LEVEL_META: Record<RiskLevel, { label: string; color: string; text: string }> = {
  SAFE: { label: "Likely safe", color: "#2ee6a8", text: "text-signal-safe" },
  SUSPICIOUS: { label: "Suspicious", color: "#f5b942", text: "text-signal-warn" },
  HIGH_RISK: { label: "High risk", color: "#ff5c72", text: "text-signal-danger" },
};

export function RiskGauge({ score, level }: { score: number; level: RiskLevel }) {
  const meta = LEVEL_META[level];
  const clamped = Math.max(0, Math.min(100, score));
  const radius = 80;
  const circumference = Math.PI * radius;
  const offset = circumference * (1 - clamped / 100);

  return (
    <div className="flex flex-col items-center">
      <svg viewBox="0 0 200 116" className="w-full max-w-[240px]" role="img" aria-label={`Risk score ${clamped} out of 100, ${meta.label}`}>
        <defs>
          <linearGradient id="gauge-grad" x1="0" y1="0" x2="1" y2="0">
            <stop offset="0%" stopColor="#2ee6a8" />
            <stop offset="55%" stopColor="#f5b942" />
            <stop offset="100%" stopColor="#ff5c72" />
          </linearGradient>
        </defs>
        <path
          d={`M 20 100 A ${radius} ${radius} 0 0 1 180 100`}
          fill="none"
          stroke="rgba(255,255,255,0.08)"
          strokeWidth="14"
          strokeLinecap="round"
        />
        <path
          d={`M 20 100 A ${radius} ${radius} 0 0 1 180 100`}
          fill="none"
          stroke="url(#gauge-grad)"
          strokeWidth="14"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          style={{ transition: "stroke-dashoffset 700ms ease-out" }}
        />
        <text x="100" y="86" textAnchor="middle" className="fill-white" style={{ fontSize: 34, fontWeight: 700 }}>
          {clamped}
        </text>
        <text x="100" y="105" textAnchor="middle" className="fill-slate-500" style={{ fontSize: 10, letterSpacing: 2 }}>
          / 100 RISK
        </text>
      </svg>
      <span className={`mt-1 text-sm font-semibold ${meta.text}`}>{meta.label}</span>
    </div>
  );
}

export function levelColor(level: RiskLevel) {
  return LEVEL_META[level].color;
}

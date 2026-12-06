export type InputType = "text" | "url" | "image";

export type RiskLevel = "SAFE" | "SUSPICIOUS" | "HIGH_RISK";

export type FlagCategory =
  | "Technical / Domain"
  | "Psychological Manipulation"
  | "Credential Harvesting"
  | "Payment Request"
  | "Impersonation"
  | "Remote Access"
  | "Obfuscation";

export interface RedFlag {
  trigger_text: string;
  category: FlagCategory;
  /** Short, human-readable name of the tactic, e.g. "Artificial Urgency". */
  tactic: string;
  explanation: string;
  /** Deterministic weight (0 = purely informational, from the LLM or domain trace). */
  weight: number;
}

export interface TechnicalSignals {
  urls_found: string[];
  domains_found: string[];
  domain_age_days: number | null;
  safe_browsing_flagged: boolean;
  safe_browsing_checked: boolean;
  expanded_url: string | null;
  redirect_hops: number;
  url_blocked: boolean;
  risky_tld: boolean;
  brand_mimicry: string | null;
  punycode: boolean;
  ip_literal: boolean;
  uses_plain_http: boolean;
}

export interface ActionPlan {
  preventative: string[];
  remediation: string[];
  verification: string[];
}

export interface AnalysisResult {
  risk_score: number;
  risk_level: RiskLevel;
  scam_category: string;
  summary: string;
  red_flags: RedFlag[];
  action_plan: ActionPlan;
  technical_signals: TechnicalSignals;
  engine: {
    deterministic_score: number;
    llm_score: number | null;
    llm_used: boolean;
    blocklist_override: boolean;
    latency_ms: number;
    notes: string[];
  };
}

export interface AnalyzeRequest {
  input_type: InputType;
  content: string | null;
  image_base64: string | null;
}

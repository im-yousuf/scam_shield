import type {
  ActionPlan,
  AnalysisResult,
  AnalyzeRequest,
  RedFlag,
  RiskLevel,
  TechnicalSignals,
} from "./types";
import { extractUrls, normalizeUrl, redactPii, safeDomain, truncate } from "./extract";
import { scanText, type ScamFamily } from "./heuristics";
import { inspectDomain } from "./domains";
import { checkSafeBrowsing, lookupDomainAge, traceRedirects } from "./forensics";
import { decodeImageDataUrl } from "./security/image";
import { analyzeWithLlm, lastLlmFailure, llmEnabled } from "./llm";
import { labelForFamily, playbookFor } from "./playbook";

const FAMILIES: ScamFamily[] = [
  "banking",
  "job",
  "delivery",
  "tech_support",
  "crypto",
  "prize",
  "advance_fee",
  "impersonation",
  "generic",
];

export class AnalyzeError extends Error {
  status: number;
  constructor(message: string, status = 400) {
    super(message);
    this.status = status;
  }
}

function emptySignals(): TechnicalSignals {
  return {
    urls_found: [],
    domains_found: [],
    domain_age_days: null,
    safe_browsing_flagged: false,
    safe_browsing_checked: false,
    expanded_url: null,
    redirect_hops: 0,
    url_blocked: false,
    risky_tld: false,
    brand_mimicry: null,
    punycode: false,
    ip_literal: false,
    uses_plain_http: false,
  };
}

function levelFor(score: number): RiskLevel {
  if (score >= 70) return "HIGH_RISK";
  if (score >= 35) return "SUSPICIOUS";
  return "SAFE";
}

/**
 * Concrete lures (a fake parcel, a fake recruiter) name the scam better than the
 * generic "advance fee" frame that almost every scam contains, so they get a small bonus.
 */
const SPECIFICITY: Record<ScamFamily, number> = {
  delivery: 8,
  job: 8,
  tech_support: 8,
  crypto: 8,
  banking: 6,
  prize: 4,
  impersonation: 2,
  advance_fee: 0,
  generic: -4,
};

function pickFamily(scores: Record<string, number>): ScamFamily {
  if (!Object.values(scores).some((value) => value > 0)) return "generic";

  let best: ScamFamily = "generic";
  let bestScore = Number.NEGATIVE_INFINITY;
  for (const family of FAMILIES) {
    const s = (scores[family] ?? 0) + SPECIFICITY[family];
    if (s > bestScore) {
      best = family;
      bestScore = s;
    }
  }
  return best;
}

function dedupeFlags(flags: RedFlag[]): RedFlag[] {
  // The LLM often re-flags a phrase the heuristics already caught; keep the stronger card.
  const byTrigger = new Map<string, RedFlag>();
  for (const flag of flags) {
    const key = flag.trigger_text.trim().toLowerCase();
    const existing = byTrigger.get(key);
    if (!existing || flag.weight > existing.weight) byTrigger.set(key, flag);
  }
  return Array.from(byTrigger.values())
    .sort((a, b) => b.weight - a.weight)
    .slice(0, 10);
}

function buildSummary(
  category: string,
  tactics: string[],
  signals: TechnicalSignals,
  score: number,
): string {
  if (score === 0 && tactics.length === 0) {
    return "No manipulation patterns or risky links were detected in this content. It still pays to verify any request for money or credentials through an official channel.";
  }
  const parts: string[] = [];
  const opener =
    score >= 70
      ? `This is a high-risk ${category.toLowerCase()} pattern.`
      : score >= 35
        ? `This looks suspicious — it matches ${category.toLowerCase()} patterns.`
        : `Only weak warning signs were found, but the wording resembles ${category.toLowerCase()}.`;
  parts.push(opener);

  if (tactics.length) {
    parts.push(`It leans on ${tactics.slice(0, 3).join(", ").toLowerCase()}.`);
  }
  if (signals.brand_mimicry) {
    parts.push(
      `The link is dressed up as ${signals.brand_mimicry} but is served from an unrelated domain.`,
    );
  } else if (signals.domain_age_days !== null && signals.domain_age_days < 30) {
    parts.push(`The domain itself was registered only ${signals.domain_age_days} days ago.`);
  }
  if (signals.safe_browsing_flagged) {
    parts.push("Google Safe Browsing already lists the URL as malicious.");
  }
  if (signals.redirect_hops > 0) {
    parts.push(`The link bounces through ${signals.redirect_hops} redirect(s) to hide its destination.`);
  }
  return parts.join(" ");
}

export async function analyze(input: AnalyzeRequest): Promise<AnalysisResult> {
  const started = Date.now();
  const notes: string[] = [];

  const isImage = input.input_type === "image";
  let content = (input.content ?? "").trim();

  if (isImage && !input.image_base64) {
    throw new AnalyzeError("No screenshot data was received.", 400);
  }
  if (!isImage && !content) {
    throw new AnalyzeError("Paste some text or a link to analyze.", 400);
  }
  // Validate the full input, then truncate: truncating first would hide the overflow.
  if (content.length > 5000) {
    throw new AnalyzeError("Text is longer than the 5,000 character limit.", 413);
  }
  content = truncate(content, 5000);
  if (isImage && !llmEnabled()) {
    throw new AnalyzeError(
      "Screenshot analysis needs a vision model. Set GEMINI_API_KEY on the server to enable OCR and image review — text and link checks work without it.",
      503,
    );
  }

  let imagePayload: { base64: string; mimeType: string } | undefined;
  if (isImage && input.image_base64) {
    // Magic bytes, declared MIME, byte size and pixel dimensions are all verified here.
    const decoded = decodeImageDataUrl(input.image_base64);
    if (!decoded) {
      throw new AnalyzeError(
        "Screenshot must be a valid PNG, JPG or WebP under 4 MB and 6000px per side.",
        415,
      );
    }
    imagePayload = { base64: decoded.base64, mimeType: decoded.mimeType };
  }

  // A URL-only submission is the URL itself; everything else is body text.
  if (!isImage && input.input_type === "url" && content && !/\s/.test(content)) {
    content = normalizeUrl(content);
  }

  // Screenshots: transcribe first, then run that text through the same pipeline.
  let preLlm: Awaited<ReturnType<typeof analyzeWithLlm>> = null;
  if (isImage && imagePayload) {
    preLlm = await analyzeWithLlm("(screenshot)", "screenshot upload", imagePayload).catch(
      () => null,
    );
    const transcribed = preLlm?.extracted_text?.trim() ?? "";
    if (!transcribed) {
      throw new AnalyzeError(
        "Could not read any text from that screenshot. Try a sharper image, or paste the message as text.",
        422,
      );
    }
    content = truncate(transcribed);
  }

  const { urls, domains } = extractUrls(content);
  const signals = emptySignals();
  signals.urls_found = urls.map((u) => truncate(u, 300));
  signals.domains_found = domains;

  const primaryUrl = urls[0] ? normalizeUrl(urls[0]) : null;
  const primaryDomain = primaryUrl ? safeDomain(primaryUrl) : null;

  const textScan = scanText(content);
  const domainFlags: RedFlag[] = [];
  let domainScore = 0;

  // Non-web schemes are never fetched or resolved, but they are a strong tell.
  const schemeMatch = content.match(
    /\b(?:file|gopher|ftp|ftps|smb|ldap|dict|data|javascript|vbscript|jar|telnet):/i,
  );
  if (schemeMatch) {
    domainScore += 20;
    domainFlags.push({
      trigger_text: schemeMatch[0],
      category: "Obfuscation",
      tactic: "Dangerous URI Scheme",
      explanation: `Uses the "${schemeMatch[0]}" scheme. Links in real bank, courier or government messages are ordinary web addresses, and this scheme is not opened here.`,
      weight: 20,
    });
  }

  if (primaryUrl && primaryDomain) {
    const verdict = inspectDomain(primaryUrl, primaryDomain);
    domainFlags.push(...verdict.flags);
    domainScore += verdict.score;
    signals.risky_tld = verdict.riskyTld;
    signals.brand_mimicry = verdict.brandMimicry;
    signals.punycode = verdict.punycode;
    signals.ip_literal = verdict.ipLiteral;
    signals.uses_plain_http = verdict.plainHttp;
  }

  // Deterministic network checks and the LLM run in parallel, each with its own timeout.
  const forensics = (async () => {
    if (!primaryUrl) return;
    const [trace, age, sb] = await Promise.all([
      traceRedirects(primaryUrl),
      primaryDomain ? lookupDomainAge(primaryDomain) : Promise.resolve(null),
      checkSafeBrowsing(urls.map((u) => normalizeUrl(u))),
    ]);
    signals.expanded_url = trace.expandedUrl;
    signals.redirect_hops = trace.hops;
    if (trace.reason === "private") signals.url_blocked = true;
    signals.domain_age_days = age;
    signals.safe_browsing_checked = sb.checked;
    signals.safe_browsing_flagged = sb.flagged;
  })().catch(() => {
    notes.push("Network forensics were unavailable for this request.");
  });

  const semantic = preLlm
    ? Promise.resolve(preLlm)
    : analyzeWithLlm(
        redactPii(truncate(content, 3000)),
        `domains=${domains.join(",") || "none"}; risky_tld=${signals.risky_tld}; brand_mimicry=${signals.brand_mimicry ?? "none"}`,
      ).catch(() => null);

  const [llm] = await Promise.all([semantic, forensics]);
  const llmUsed = Boolean(llm);

  if (!llmUsed) {
    const failure = lastLlmFailure();
    notes.push(
      failure === "no_key"
        ? "No GEMINI_API_KEY is set on the server — running the deterministic engine only."
        : failure === "quota"
          ? "The language model's API quota is exhausted — running the deterministic engine only until it resets or billing is enabled."
          : "The language model did not return a usable verdict; deterministic analysis only.",
    );
  }
  if (signals.url_blocked) {
    domainFlags.push({
      trigger_text: primaryUrl ?? "link",
      category: "Obfuscation",
      tactic: "Blocked Non-Public Destination",
      explanation:
        "The link resolves to a private, loopback or internal address, or redirects into one. No legitimate bank, courier or government page is served from such an address.",
      weight: 30,
    });
    domainScore += 30;
    notes.push("Outbound request to a non-public address was blocked.");
  }

  const allFlags = dedupeFlags([
    ...textScan.flags,
    ...domainFlags,
    ...(llm?.red_flags ?? []),
  ]);

  const familyScores = { ...textScan.familyScores };
  if (signals.brand_mimicry) {
    familyScores.impersonation = (familyScores.impersonation ?? 0) + 20;
  }
  if (signals.safe_browsing_flagged) {
    familyScores[familyScores.banking ? "banking" : "generic"] += 10;
  }

  const family = pickFamily(familyScores);
  const playbookLabel = labelForFamily(family);

  // Score fusion: deterministic 40%, contextual LLM 60%; blocklist overrides to 95+.
  const deterministic = Math.min(
    97,
    textScan.flags.reduce((sum, f) => sum + f.weight, 0) + domainScore,
  );
  const fused = llmUsed
    ? Math.round(0.4 * deterministic + 0.6 * (llm?.risk_score ?? deterministic))
    : deterministic;
  const blocklistOverride = signals.safe_browsing_flagged;
  const score = blocklistOverride ? Math.max(fused, 95) : fused;

  const clean = score < 35 && allFlags.length === 0;
  const category =
    llmUsed && llm?.scam_category && !clean
      ? llm.scam_category
      : clean
        ? "No scam pattern detected"
        : playbookLabel;
  const actionPlan: ActionPlan = playbookFor(family, category);

  let summary = llm?.summary?.trim() || "";
  if (summary.length < 40) {
    summary = buildSummary(category, textScan.tactics, signals, score);
  }

  if (notes.length === 0 && !signals.safe_browsing_checked && urls.length > 0) {
    notes.push("Safe Browsing was not queried (no API key configured).");
  }

  return {
    risk_score: Math.max(0, Math.min(100, score)),
    risk_level: levelFor(score),
    scam_category: category.slice(0, 80),
    summary: summary.slice(0, 800),
    red_flags: allFlags,
    action_plan: actionPlan,
    technical_signals: signals,
    engine: {
      deterministic_score: deterministic,
      llm_score: llmUsed ? (llm?.risk_score ?? null) : null,
      llm_used: llmUsed,
      blocklist_override: blocklistOverride,
      latency_ms: Date.now() - started,
      notes,
    },
  };
}

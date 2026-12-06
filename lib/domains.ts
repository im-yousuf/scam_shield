import type { RedFlag } from "./types";

/** Brands most commonly cloned in consumer scams, with their real registered domains. */
export const BRANDS: { name: string; domains: string[] }[] = [
  { name: "HDFC Bank", domains: ["hdfcbank.com"] },
  { name: "ICICI Bank", domains: ["icicibank.com"] },
  { name: "State Bank of India", domains: ["onlinesbi.sbi", "sbi.co.in"] },
  { name: "Axis Bank", domains: ["axisbank.com"] },
  { name: "Kotak Bank", domains: ["kotak.com"] },
  { name: "PayPal", domains: ["paypal.com"] },
  { name: "Amazon", domains: ["amazon.com", "amazon.in"] },
  { name: "Netflix", domains: ["netflix.com"] },
  { name: "Microsoft", domains: ["microsoft.com", "live.com"] },
  { name: "Apple", domains: ["apple.com", "icloud.com"] },
  { name: "Google", domains: ["google.com", "gmail.com"] },
  { name: "IRS", domains: ["irs.gov"] },
  { name: "India Post", domains: ["indiapost.gov.in"] },
  { name: "FedEx", domains: ["fedex.com"] },
  { name: "DHL", domains: ["dhl.com"] },
  { name: "USPS", domains: ["usps.com"] },
  { name: "WhatsApp", domains: ["whatsapp.com"] },
  { name: "Telegram", domains: ["telegram.org"] },
  { name: "Binance", domains: ["binance.com"] },
  { name: "Coinbase", domains: ["coinbase.com"] },
  { name: "Steam", domains: ["steampowered.com"] },
  { name: "LinkedIn", domains: ["linkedin.com"] },
];

export const RISKY_TLDS = new Set([
  "xyz",
  "top",
  "tk",
  "ml",
  "ga",
  "cf",
  "gq",
  "buzz",
  "click",
  "live",
  "icu",
  "rest",
  "cyou",
  "sbs",
  "fit",
  "cam",
  "quest",
  "cfd",
  "zip",
  "mov",
  "country",
  "stream",
  "download",
  "loan",
  "work",
  "support",
]);

/** Keywords scammers glue onto brand names: "secure-hdfc-kyc.xyz". */
const LURE_WORDS =
  /(secure|verify|kyc|login|signin|update|account|alert|support|billing|payment|refund|helpdesk|service|auth|wallet|recovery|unlock|portal|online)/i;

export function levenshtein(a: string, b: string): number {
  if (a === b) return 0;
  if (!a.length) return b.length;
  if (!b.length) return a.length;
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const row = [i];
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      row[j] = Math.min(prev[j] + 1, row[j - 1] + 1, prev[j - 1] + cost);
    }
    prev = row;
  }
  return prev[b.length];
}

/** Collapses visual homoglyphs so "paypa1" reads as "paypal". */
export function deHomoglyph(value: string): string {
  return value
    .replace(/0/g, "o")
    .replace(/1/g, "l")
    .replace(/3/g, "e")
    .replace(/5/g, "s")
    .replace(/7/g, "t")
    .replace(/rn/g, "m")
    .replace(/vv/g, "w");
}

/** Returns the registrable domain minus its TLD, e.g. "secure-hdfc-kyc.xyz" -> "secure-hdfc-kyc". */
export function domainLabel(hostname: string): string {
  const clean = hostname.replace(/^www\./, "");
  const parts = clean.split(".");
  if (parts.length <= 2) return parts[0];
  return parts[parts.length - 2];
}

export function tldOf(hostname: string): string {
  const parts = hostname.split(".");
  return parts[parts.length - 1];
}

export interface DomainVerdict {
  flags: RedFlag[];
  score: number;
  brandMimicry: string | null;
  riskyTld: boolean;
  punycode: boolean;
  ipLiteral: boolean;
  plainHttp: boolean;
}

export function inspectDomain(url: string, hostname: string): DomainVerdict {
  const flags: RedFlag[] = [];
  const punycode = hostname.includes("xn--");
  const ipLiteral = /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname);
  const plainHttp = /^http:\/\//i.test(url);
  const tld = tldOf(hostname);
  const riskyTld = RISKY_TLDS.has(tld);
  const label = domainLabel(hostname);
  const squashed = deHomoglyph(label).replace(/[^a-z0-9]/g, "");

  let brandMimicry: string | null = null;
  let score = 0;

  for (const brand of BRANDS) {
    const ownsIt = brand.domains.some(
      (d) => hostname === d || hostname === `www.${d}` || hostname.endsWith(`.${d}`),
    );
    if (ownsIt) continue;

    const brandKey = brand.name.toLowerCase().split(" ")[0].replace(/[^a-z0-9]/g, "");
    const containsBrand = squashed.includes(brandKey) || hostname.includes(brandKey);
    const nearMiss =
      levenshtein(squashed, brandKey) <= 2 && squashed.length >= brandKey.length - 1;

    if (containsBrand || nearMiss) {
      brandMimicry = brand.name;
      score += containsBrand ? 34 : 30;
      flags.push({
        trigger_text: url,
        category: "Technical / Domain",
        tactic: "Lookalike / Typosquatted Domain",
        explanation: `"${hostname}" mimics ${brand.name}, whose real domain is ${brand.domains[0]}. The registered domain here is not owned by ${brand.name}.`,
        weight: containsBrand ? 34 : 30,
      });
      break;
    }
  }

  if (riskyTld) {
    score += 16;
    flags.push({
      trigger_text: url,
      category: "Technical / Domain",
      tactic: "High-Abuse TLD",
      explanation: `".${tld}" is consistently one of the most abused top-level domains for phishing campaigns because it is cheap and rarely used by real banks.`,
      weight: 16,
    });
  }

  if (LURE_WORDS.test(hostname) && !brandMimicry) {
    score += 10;
    flags.push({
      trigger_text: url,
      category: "Technical / Domain",
      tactic: "Lure Keyword Domain",
      explanation: `The domain "${hostname}" packs security-sounding keywords together, a pattern used to make an untrusted site look official.`,
      weight: 10,
    });
  }

  if (punycode) {
    score += 24;
    flags.push({
      trigger_text: url,
      category: "Obfuscation",
      tactic: "Punycode / Homograph Attack",
      explanation:
        "This link uses punycode (xn--), which can render foreign characters to visually impersonate a trusted brand.",
      weight: 24,
    });
  }

  if (ipLiteral) {
    score += 22;
    flags.push({
      trigger_text: url,
      category: "Obfuscation",
      tactic: "Raw IP Address",
      explanation:
        "Legitimate institutions serve their login pages from brand domains, never from a bare IP address.",
      weight: 22,
    });
  }

  if (plainHttp) {
    score += 12;
    flags.push({
      trigger_text: url,
      category: "Technical / Domain",
      tactic: "No Transport Encryption",
      explanation:
        "The link uses plain HTTP, so anything you type there travels unencrypted. Real login pages enforce HTTPS.",
      weight: 12,
    });
  }

  if (/@/.test(url.replace(/^[a-z]+:\/\//i, "").split("/")[0])) {
    score += 24;
    flags.push({
      trigger_text: url,
      category: "Obfuscation",
      tactic: "Credential-in-URL Trick",
      explanation:
        "The URL contains an '@' before the real host, a trick used to make a malicious destination look like a familiar domain.",
      weight: 24,
    });
  }

  return { flags, score, brandMimicry, riskyTld, punycode, ipLiteral, plainHttp };
}

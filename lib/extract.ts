/**
 * Ingestion helpers: pull URLs, emails and phone numbers out of untrusted text
 * and redact PII before anything is logged.
 */

const TLD_HINT =
  "com|net|org|info|biz|xyz|top|tk|ml|ga|cf|gq|click|live|shop|icu|buzz|rest|site|online|app|dev|io|co|in|us|uk|de|ru|cn|me|link|cc|win|vip|fit|cyou|sbs|work|support|help|pay|bank|zip|mov|review|country|stream|download|loan|quest|cfd";

const URL_RE = new RegExp(
  // IPv6 literals first, so "http://[::1]:80" is not cut short at the bracket.
  `(?:https?:\\/\\/)?\\[[0-9a-fA-F:.]+\\](?::\\d{1,5})?(?:\\/[^\\s<>"'\\)\\]]*)?` +
    `|(?:https?:\\/\\/|www\\.)[^\\s<>"'\\)\\]}]+` +
    `|(?<![\\w@.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+(?:${TLD_HINT})(?::\\d{2,5})?(?:\\/[^\\s<>"'\\)\\]}]*)?`,
  "gi",
);

export function normalizeUrl(raw: string): string {
  const trimmed = raw.trim().replace(/[.,;:!?]+$/, "");
  if (/^https?:\/\//i.test(trimmed)) return trimmed;
  return `https://${trimmed.replace(/^\/+/, "")}`;
}

export function safeDomain(url: string): string | null {
  try {
    const host = new URL(normalizeUrl(url)).hostname.toLowerCase().replace(/\.$/, "");
    return host.replace(/^\[|\]$/g, "");
  } catch {
    return null;
  }
}

export function extractUrls(content: string): { urls: string[]; domains: string[] } {
  const found = content.match(URL_RE) ?? [];
  const urls: string[] = [];
  const domains = new Set<string>();

  for (const candidate of found) {
    // Drop sentence fragments like "e.g." or version numbers.
    if (/^\d+\.\d+$/.test(candidate)) continue;

    // An explicit scheme is always worth reporting, even for localhost or a bare host:
    // those are exactly the cases the URL validator must reject (and flag).
    const explicitScheme = /^https?:\/\//i.test(candidate) || /^\[/.test(candidate);
    const normalized = normalizeUrl(candidate);
    const domain = safeDomain(normalized);
    if (!domain) continue;
    if (!explicitScheme && !domain.includes(".")) continue;

    if (!urls.includes(candidate)) urls.push(candidate);
    domains.add(domain);
  }

  return { urls: urls.slice(0, 8), domains: Array.from(domains).slice(0, 8) };
}

export function extractEmails(content: string): string[] {
  return content.match(/[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/gi) ?? [];
}

export function extractPhones(content: string): string[] {
  return content.match(/(?:\+?\d[\d\s().-]{7,}\d)/g) ?? [];
}

/** Masks emails, phone numbers, long account/card numbers and national IDs. */
export function redactPii(content: string): string {
  return content
    .replace(/[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/gi, "[email]")
    .replace(/\b\d{12,19}\b/g, "[account]")
    .replace(/\b\d{4}[\s-]\d{4}[\s-]\d{4}\b/g, "[id]")
    .replace(/(?:\+?\d[\d\s().-]{8,}\d)/g, "[phone]");
}

export function truncate(content: string, max = 5000): string {
  return content.length > max ? content.slice(0, max) : content;
}

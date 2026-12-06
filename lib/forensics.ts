/**
 * Server-side network forensics. Untrusted URLs are never rendered or fetched by the
 * browser, and the server only performs header-only HEAD probes against public hosts.
 */

import { probe } from "./security/http";
import { assertResolvesPublic, parsePublicUrl, UrlRejected } from "./security/url";

const HOP_TIMEOUT_MS = 2000;
const MAX_HOPS = 5;
const TOTAL_BUDGET_MS = 4000;

export type TraceReason = "private" | "unresolved" | "error" | null;

export interface TraceResult {
  expandedUrl: string | null;
  finalUrl: string | null;
  hops: number;
  chain: string[];
  reason: TraceReason;
}

function fail(reason: TraceReason, chain: string[]): TraceResult {
  return {
    expandedUrl: chain.length > 1 ? chain[chain.length - 1] : null,
    finalUrl: chain[chain.length - 1] ?? null,
    hops: Math.max(0, chain.length - 1),
    chain,
    reason,
  };
}

/**
 * Follows redirects with HEAD only (no body download, no JS), re-validating every hop
 * so a public URL cannot bounce the server into private address space.
 */
export async function traceRedirects(rawUrl: string): Promise<TraceResult> {
  let current: URL;
  try {
    current = parsePublicUrl(rawUrl);
  } catch {
    return fail("private", []);
  }

  const chain = [current.toString()];
  const started = Date.now();
  let hops = 0;

  for (let i = 0; i < MAX_HOPS; i++) {
    if (Date.now() - started > TOTAL_BUDGET_MS) break;

    try {
      await assertResolvesPublic(current.hostname);
    } catch (error) {
      const reason: TraceReason =
        error instanceof UrlRejected && /non-public|not publicly routable/i.test(error.message)
          ? "private"
          : "unresolved";
      return fail(reason, chain);
    }

    let status: number;
    let location: string | null;
    try {
      ({ status, location } = await probe(current, HOP_TIMEOUT_MS));
    } catch {
      return fail("error", chain);
    }

    if (!location || status < 300 || status >= 400) break;

    let next: URL;
    try {
      next = parsePublicUrl(new URL(location, current).toString());
    } catch {
      // A redirect aimed at private space is a strong malicious signal, not a lookup failure.
      return fail("private", chain);
    }

    current = next;
    chain.push(current.toString());
    hops += 1;
  }

  return {
    expandedUrl: hops > 0 ? chain[chain.length - 1] : null,
    finalUrl: current.toString(),
    hops,
    chain,
    reason: null,
  };
}

/** RDAP is the HTTP-based WHOIS replacement and returns registration events. */
export async function lookupDomainAge(domain: string): Promise<number | null> {
  if (!/^[a-z0-9.-]{1,253}$/.test(domain) || !domain.includes(".")) return null;

  try {
    const res = await fetch(`https://rdap.org/domain/${encodeURIComponent(domain)}`, {
      signal: AbortSignal.timeout(2800),
      redirect: "follow",
      headers: { accept: "application/rdap+json, application/json" },
    });
    if (!res.ok) return null;

    const data = (await res.json()) as {
      events?: { eventAction?: string; eventDate?: string }[];
    };
    const registration = data.events?.find((e) => e.eventAction === "registration");
    if (!registration?.eventDate) return null;

    const created = new Date(registration.eventDate).getTime();
    if (Number.isNaN(created)) return null;

    return Math.max(0, Math.floor((Date.now() - created) / 86_400_000));
  } catch {
    return null;
  }
}

export interface SafeBrowsingResult {
  checked: boolean;
  flagged: boolean;
}

export async function checkSafeBrowsing(urls: string[]): Promise<SafeBrowsingResult> {
  const key = process.env.GOOGLE_SAFE_BROWSING_API_KEY;
  if (!key || urls.length === 0) return { checked: false, flagged: false };

  try {
    const res = await fetch(
      `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(key)}`,
      {
        method: "POST",
        signal: AbortSignal.timeout(3000),
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          client: { clientId: "ai-scam-shield", clientVersion: "1.0.0" },
          threatInfo: {
            threatTypes: [
              "MALWARE",
              "SOCIAL_ENGINEERING",
              "UNWANTED_SOFTWARE",
              "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            platformTypes: ["ANY_PLATFORM"],
            threatEntryTypes: ["URL"],
            threatEntries: urls.slice(0, 5).map((url) => ({ url })),
          },
        }),
      },
    );
    if (!res.ok) return { checked: false, flagged: false };

    const data = (await res.json()) as { matches?: unknown[] };
    return { checked: true, flagged: Array.isArray(data.matches) && data.matches.length > 0 };
  } catch {
    return { checked: false, flagged: false };
  }
}

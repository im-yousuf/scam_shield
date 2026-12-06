import dns from "node:dns/promises";
import { isIP } from "node:net";
import { isPublicAddress } from "./ip";

export class UrlRejected extends Error {}

const BLOCKED_SUFFIXES =
  /\.(local|localhost|internal|intranet|lan|home|corp|private|localdomain|test|invalid|example|onion)$/i;

const MAX_URL_LENGTH = 2048;

/**
 * Accepts only public http(s) URLs on standard ports, with no embedded credentials.
 * Everything else (file:, gopher:, data:, IP literals in private ranges, odd ports)
 * is rejected before any network call is made.
 */
export function parsePublicUrl(raw: string): URL {
  const trimmed = raw.trim();
  if (!trimmed) throw new UrlRejected("Empty URL");
  if (trimmed.length > MAX_URL_LENGTH) throw new UrlRejected("URL is too long");

  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    throw new UrlRejected("Malformed URL");
  }

  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new UrlRejected(`Protocol ${url.protocol} is not allowed`);
  }
  if (url.username || url.password) {
    throw new UrlRejected("Credentials in URLs are not allowed");
  }
  if (url.port && url.port !== "80" && url.port !== "443") {
    throw new UrlRejected(`Port ${url.port} is not allowed`);
  }

  // WHATWG keeps brackets on IPv6 hostnames; strip them before address checks.
  const host = url.hostname.toLowerCase().replace(/\.$/, "").replace(/^\[|\]$/g, "");
  if (!host) throw new UrlRejected("Missing host");

  // WHATWG parsing normalises decimal/hex/octal IPv4 spellings, so isIP is authoritative.
  if (isIP(host)) {
    if (!isPublicAddress(host)) throw new UrlRejected("Address is not publicly routable");
    return url;
  }

  if (!host.includes(".")) throw new UrlRejected("Host must be a public domain name");
  if (BLOCKED_SUFFIXES.test(host)) throw new UrlRejected("Host is not a public domain");
  if (host.length > 253) throw new UrlRejected("Host is too long");

  return url;
}

/**
 * Rejects hostnames that resolve to private space. The authoritative check happens
 * again at connect time inside safeRequest, which closes the DNS-rebinding window.
 */
export async function assertResolvesPublic(host: string): Promise<void> {
  if (isIP(host)) {
    if (!isPublicAddress(host)) throw new UrlRejected("Address is not publicly routable");
    return;
  }

  let records: { address: string }[];
  try {
    records = await dns.lookup(host, { all: true, verbatim: true });
  } catch {
    throw new UrlRejected("Host could not be resolved");
  }

  if (records.length === 0) throw new UrlRejected("Host did not resolve");
  for (const record of records) {
    if (!isPublicAddress(record.address)) {
      throw new UrlRejected("Host resolves to a non-public address");
    }
  }
}

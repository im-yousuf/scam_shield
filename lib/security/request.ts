export class RequestRejected extends Error {
  status: number;
  constructor(message: string, status = 400) {
    super(message);
    this.status = status;
  }
}

export const MAX_BODY_BYTES = 8 * 1024 * 1024; // fits a 4 MB screenshot once base64-encoded

/** Streams the body with a hard byte ceiling, so chunked requests cannot bypass Content-Length. */
export async function readBodyLimited(request: Request, maxBytes = MAX_BODY_BYTES): Promise<string> {
  const declared = Number(request.headers.get("content-length") ?? "");
  if (Number.isFinite(declared) && declared > maxBytes) {
    throw new RequestRejected("Request body is too large.", 413);
  }

  const body = request.body;
  if (!body) throw new RequestRejected("Request body is required.", 400);

  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => undefined);
        throw new RequestRejected("Request body is too large.", 413);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  return Buffer.concat(chunks).toString("utf8");
}

/**
 * Rejects cross-site submissions. A browser always sends Origin on a cross-site POST,
 * so a mismatch is CSRF. Requests with no Origin (curl, server-to-server) are allowed
 * but still rate limited and validated.
 */
export function assertSameOrigin(request: Request): void {
  const origin = request.headers.get("origin");
  if (!origin) return;

  const host = request.headers.get("host");
  if (!host) throw new RequestRejected("Missing host header.", 400);

  let originHost: string;
  try {
    originHost = new URL(origin).host;
  } catch {
    throw new RequestRejected("Malformed Origin header.", 403);
  }

  if (originHost.toLowerCase() !== host.toLowerCase()) {
    throw new RequestRejected("Cross-origin requests are not allowed.", 403);
  }
}

/**
 * Trust proxy headers only when explicitly enabled: otherwise a client could spoof
 * X-Forwarded-For and dodge its own rate limit.
 */
export function clientKey(request: Request): string {
  if (process.env.TRUST_PROXY === "1") {
    const forwarded = request.headers.get("x-forwarded-for");
    const first = forwarded?.split(",")[0]?.trim();
    if (first) return first;
    const real = request.headers.get("x-real-ip");
    if (real) return real.trim();
  }
  return "local";
}

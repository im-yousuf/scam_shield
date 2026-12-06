/**
 * In-process abuse controls. They bound cost per instance (the endpoint spends the
 * owner's model credits), and a global bucket keeps one noisy client from starving others.
 * Swap for a shared store (Redis/D1) when running more than one instance.
 */

interface Bucket {
  count: number;
  resetAt: number;
}

const buckets = new Map<string, Bucket>();
const MAX_BUCKETS = 10_000;

function take(key: string, limit: number, windowMs: number): { allowed: boolean; retryAfter: number } {
  const now = Date.now();
  const existing = buckets.get(key);

  if (!existing || existing.resetAt <= now) {
    if (buckets.size >= MAX_BUCKETS) {
      for (const [k, bucket] of buckets) {
        if (bucket.resetAt <= now) buckets.delete(k);
      }
      if (buckets.size >= MAX_BUCKETS) buckets.clear();
    }
    buckets.set(key, { count: 1, resetAt: now + windowMs });
    return { allowed: true, retryAfter: 0 };
  }

  if (existing.count >= limit) {
    return { allowed: false, retryAfter: Math.ceil((existing.resetAt - now) / 1000) };
  }

  existing.count += 1;
  return { allowed: true, retryAfter: 0 };
}

const CLIENT_WINDOW_MS = 5 * 60_000;
const CLIENT_LIMIT = 20;
const GLOBAL_WINDOW_MS = 60_000;
const GLOBAL_LIMIT = 40;

export function checkRateLimit(clientKey: string): { allowed: boolean; retryAfter: number } {
  const global = take("__global__", GLOBAL_LIMIT, GLOBAL_WINDOW_MS);
  if (!global.allowed) return global;
  return take(`client:${clientKey}`, CLIENT_LIMIT, CLIENT_WINDOW_MS);
}

/** Caps how many analyses run at once so a burst cannot exhaust sockets or memory. */
const MAX_CONCURRENT = 6;
let inFlight = 0;

export function acquireSlot(): boolean {
  if (inFlight >= MAX_CONCURRENT) return false;
  inFlight += 1;
  return true;
}

export function releaseSlot(): void {
  inFlight = Math.max(0, inFlight - 1);
}

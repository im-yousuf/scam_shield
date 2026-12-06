/**
 * Adversarial verification of the hardening: SSRF, CSRF, size limits, rate limiting,
 * headers, error leakage and secret exposure.
 *
 * Run against a throwaway instance so the rate-limit test does not consume the
 * budget of the server you are using:
 *   PORT=3100 bun run start &
 *   BASE_URL=http://127.0.0.1:3100 bun run security-check
 */

export {};

const BASE = process.env.BASE_URL ?? "http://127.0.0.1:3100";
let failures = 0;

function check(name: string, passed: boolean, detail = "") {
  if (!passed) failures += 1;
  console.log(`${passed ? "PASS" : "FAIL"}  ${name}${detail ? ` — ${detail}` : ""}`);
}

async function post(body: unknown, headers: Record<string, string> = {}) {
  const res = await fetch(`${BASE}/api/v1/analyze`, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
  let json: Record<string, unknown> = {};
  try {
    json = (await res.json()) as Record<string, unknown>;
  } catch {
    json = {};
  }
  return { status: res.status, json, headers: res.headers };
}

const analyze = (content: string) => ({ input_type: "text", content, image_base64: null });

// 1. Baseline still works.
const ok = await post(analyze("URGENT: verify your KYC at http://secure-hdfc-kyc.xyz now"));
check("legitimate analysis returns 200", ok.status === 200, `status ${ok.status}`);

// 2–5. SSRF attempts must be blocked, not fetched.
const ssrfTargets = [
  "http://127.0.0.1:3000/",
  "http://169.254.169.254/latest/meta-data/",
  "http://[::1]:80/",
  "http://2130706433/",
  "file:///etc/passwd",
  "http://0x7f000001/admin",
  "http://localhost/admin",
  "gopher://127.0.0.1:6379/_INFO",
];

for (const target of ssrfTargets) {
  const res = await post(analyze(`Please verify your account at ${target} within 2 hours.`));
  const signals = (res.json.technical_signals ?? {}) as { url_blocked?: boolean };
  const flags = (res.json.red_flags ?? []) as { tactic?: string }[];
  const flagged = flags.some(
    (f) => f.tactic === "Dangerous URI Scheme" || f.tactic === "Blocked Non-Public Destination",
  );
  const blocked = res.status === 200 && (signals.url_blocked === true || flagged);
  check(
    `SSRF blocked: ${target}`,
    blocked,
    `status ${res.status} url_blocked=${signals.url_blocked} flagged=${flagged}`,
  );
}

// 6. Cross-site POST is rejected.
const csrf = await post(analyze("hello"), { origin: "http://evil.example" });
check("cross-origin POST rejected", csrf.status === 403, `status ${csrf.status}`);

// 7. Oversized body is rejected before parsing.
const huge = "a".repeat(9 * 1024 * 1024);
const big = await post(analyze(huge));
check("oversized body rejected", big.status === 413, `status ${big.status}`);

// 8. Non-string / array payloads are rejected.
const arrayBody = await post([1, 2, 3]);
check("array payload rejected", arrayBody.status >= 400, `status ${arrayBody.status}`);

// 9. Image validation: spoofed type, GIF, and non-image data.
const gif = `data:image/png;base64,${Buffer.from("GIF89a").toString("base64")}`;
const gifRes = await post({ input_type: "image", content: null, image_base64: gif });
check("spoofed image type rejected", gifRes.status === 415, `status ${gifRes.status}`);

const junk = await post({
  input_type: "image",
  content: null,
  image_base64: `data:image/png;base64,${Buffer.from("not an image at all").toString("base64")}`,
});
check("non-image bytes rejected", junk.status === 415, `status ${junk.status}`);

// 10. Text over the 5,000 character contract is rejected.
const longText = await post(analyze("x".repeat(5200)));
check("over-length text rejected", longText.status === 413, `status ${longText.status}`);

// 11. Secrets must never appear in a response.
const bodyText = JSON.stringify(ok.json);
const leaked = [process.env.GEMINI_API_KEY, process.env.GOOGLE_SAFE_BROWSING_API_KEY].filter(
  (value): value is string => Boolean(value && value.length > 8),
);
check(
  "no API key in response",
  leaked.every((value) => !bodyText.includes(value)),
  `${leaked.length} key(s) checked`,
);

// 12. Security headers on the page and the API.
const page = await fetch(`${BASE}/`);
const csp = page.headers.get("content-security-policy") ?? "";
check("CSP present", csp.includes("frame-ancestors 'none'"), csp.slice(0, 40));
check("frame-ancestors denies embedding", csp.includes("frame-ancestors 'none'"));
check("nosniff present", page.headers.get("x-content-type-options") === "nosniff");
check("no server banner", !page.headers.get("x-powered-by"));
check("referrer policy", page.headers.get("referrer-policy") === "no-referrer");

// 13. The env file must not be web-reachable.
const envProbe = await fetch(`${BASE}/.env`);
check(".env not served", envProbe.status === 404, `status ${envProbe.status}`);

// 14. Rate limiting (last: it consumes the window on this instance).
let sawLimit = false;
for (let i = 0; i < 40 && !sawLimit; i++) {
  const res = await post(analyze("test message"));
  if (res.status === 429) sawLimit = true;
}
check("rate limit engages", sawLimit);

console.log(`\n${failures === 0 ? "All security checks passed." : `${failures} security check(s) FAILED.`}`);
process.exit(failures === 0 ? 0 : 1);

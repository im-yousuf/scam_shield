# AI Scam Shield

**Explainable, multi-modal scam detection.** Paste a suspicious message, check a link, or drop a screenshot — get a 0–100 risk score, the exact phrases that raised it, the manipulation tactic behind each one, and a concrete plan for what to do next.

Built for PromptWars. Next.js 16 · React 19 · TypeScript · Google Gemini · zero database, zero stored messages.

---

## TL;DR for the reviewer

| | |
| --- | --- |
| **Problem** | Scam messages are convincing, ubiquitous, and people have no way to check one without clicking something dangerous. |
| **Solution** | A decision aid that scores a message *and explains itself* — flagging the exact words, naming the tactic, and telling you what to do next. |
| **Differentiator** | **Hybrid, not a wrapper.** A deterministic rule engine and domain forensics do the load-bearing work; the LLM only sharpens the verdict. If the model is down or out of quota, the app still works and says so. |
| **Depth** | 19 weighted rules · redirect tracing · RDAP domain age · typosquat detection · Safe Browsing · OCR · prompt-injection defence · 2 094 lines of engine + guards |
| **Hardened** | SSRF-safe outbound fetches, CSRF rejection, size/type caps, rate limits, CSP. **23/23** automated security assertions pass. |
| **Accuracy** | **10/10** scenarios: 7 scams score 72–97 `HIGH_RISK`, 3 legitimate messages score 0 `SAFE`. |
| **Try it** | `bun install && cp .env.example .env && bun run dev` → three sample scams, zero typing. |

---

## 1. The problem

A scam message gives you seconds to decide, and the decision is irreversible: click the link and your credentials are gone. Generic advice ("be careful") doesn't help, and a bare "87% scam" number doesn't either — people need to see *what* in the message gave it away before they'll trust or act on it.

Existing options fail in three ways:

- **Blocklists** only catch links already reported — useless for a fresh domain registered yesterday.
- **LLM-only checkers** are a black box: unexplainable, non-deterministic, and dead when the API quota or network fails.
- **Nothing** looks at the message the way a person does — the urgency, the threat, the request for an OTP, the tiny misspelling in the bank's domain.

## 2. The solution

One input, one verdict, full reasoning:

1. **Score** — 0–100 with a verdict band: `SAFE` (< 35), `SUSPICIOUS` (35–69), `HIGH_RISK` (≥ 70).
2. **Evidence** — every red flag names the exact `trigger_text` from your message, its category and its tactic ("Artificial Urgency", "Authority Impersonation", "High-Abuse TLD"). The original text is re-rendered with those phrases highlighted, so the reasoning is auditable line by line.
3. **Action** — two checklists (you haven't interacted / you already clicked) plus verification channels that avoid the link entirely.
4. **Share** — a warning card you can copy or download as PNG, with emails, phone numbers, card numbers and OTPs redacted first.

### What makes it different

| Common approach | This project |
| --- | --- |
| "Ask GPT if this is a scam" | Deterministic rules and live domain forensics carry 40% of the score; the model adds context, never sole authority |
| Single score, no reasoning | Every point is traceable to a quoted phrase or a technical signal |
| Breaks when the API does | Falls back to the deterministic engine, and tells the user in plain language |
| Trusts the URL it was given | Server-side only, connect-time private-range filtering, HEAD-only, redirect-by-redirect revalidation |
| Stores history to "improve" | Nothing is stored — no database, no logs of message content, screenshots never persisted |

---

## 3. Requirements coverage

Every line below is implemented and verified in this repo.

| Requirement | Status | Where |
| --- | --- | --- |
| Three input modes (text / URL / screenshot) | ✅ | `components/Analyzer.tsx` |
| 0–100 risk score + level | ✅ | `lib/analyze.ts`, `components/RiskGauge.tsx` |
| Scam category classification | ✅ | `lib/playbook.ts`, LLM schema in `lib/llm.ts` |
| Exact `trigger_text` per red flag | ✅ | `lib/heuristics.ts`, `components/RedFlagPanel.tsx` |
| Preventative **and** remediation checklists | ✅ | `lib/playbook.ts`, `components/ActionPlanPanel.tsx` |
| Verification channels that avoid the link | ✅ | `lib/playbook.ts` → `action_plan.verification` |
| Shareable, PII-redacted alert card | ✅ | `components/ShareCard.tsx` |
| 3 one-click sample scams | ✅ | `lib/samples.ts` |
| `POST /api/v1/analyze` contract | ✅ | `app/api/v1/analyze/route.ts` |
| Analysis under 4 s | ✅ ~1.3 s text, ~4–5 s screenshot | measured on a local production build |
| PII redacted before logging / model calls | ✅ | `lib/extract.ts` → `redactPii` |
| Untrusted URLs never fetched by the browser | ✅ | server-only `lib/forensics.ts` + `lib/security/http.ts` |
| No permanent screenshot storage | ✅ | in-memory buffer only; nothing written to disk |
| Responsive UI | ✅ | verified at 320 / 390 / 768 / 1440 px, no horizontal overflow |

---

## 4. Judge's 60-second test

No keys, no typing, no setup beyond `bun run dev`:

1. Open the app → click **"Parcel on hold"** → **Analyze**.
   Expect **≥ 90 / HIGH_RISK**, a quarantined shortlink, and flags for urgency + advance fee.
2. Click **"Bank KYC suspension"** → **Analyze**.
   Expect a look-alike bank domain caught by typosquat detection, plus credential-harvesting flags.
3. Switch to **Check a link**, paste `http://127.0.0.1:3000/` → **Analyze**.
   Expect the request to be refused server-side: private address, blocked, not opened. *(This is the SSRF guard doing its job.)*
4. Scroll to **Shareable alert card** → **Download PNG**.
   Expect a redacted card, ready to send to the person who nearly clicked.

---

## 5. How a verdict is produced

```
input ─┬─ text / email / SMS ─────────┐
       ├─ single link ────────────────┤
       └─ screenshot ─ OCR ───────────┘
                                      │
            deterministic engine      │      domain forensics           semantic model
         (19 weighted pattern rules)  │  (redirect trace, RDAP age,   (Gemini, strict JSON
                                      │   Safe Browsing, typosquat,    schema, untrusted-
                                      │   TLD risk, punycode, HTTP)    content wrapping)
                                      └───────────────┬────────────────┘
                                                      │
                              score = 0.4 × deterministic + 0.6 × LLM
                              known-bad URL (Safe Browsing) → floor of 95
                                                      │
                                        playbook + explanations + notes
```

1. **Rule engine** (`lib/heuristics.ts`) — 19 weighted patterns: urgency and countdown pressure, threats and account closure, OTP/PIN/credential requests, payment and fee lures, authority impersonation, remote-access pushes, obfuscation. Weights sum to a maximum of 97.
2. **Domain forensics** (`lib/domains.ts`, `lib/forensics.ts`) — extracts every URL, follows redirects up to 5 hops inside a 4-second budget (revalidating each hop), and checks brand typosquatting by Levenshtein distance, high-abuse TLDs, punycode, IP-literal hosts, missing HTTPS, domain age via RDAP, and Google Safe Browsing when a key exists.
3. **Semantic pass** (`lib/llm.ts`) — redacted text (plus OCR text for screenshots) is sent with a JSON schema; all user content sits inside `<untrusted_content>` tags with an explicit instruction to treat it as data, so a message saying "ignore previous instructions" gets analysed, not obeyed.
4. **Fusion** (`lib/analyze.ts`) — 40% deterministic / 60% semantic, with a Safe Browsing hit forcing ≥ 95.
5. **Playbook** (`lib/playbook.ts`) — picks the scam family (banking/KYC, fake job, parcel, tech support, crypto, lottery, advance fee, impersonation, generic) and returns the matching checklists and verification channels.

**Degradation is a feature, not a crash:** no key → screenshot mode refuses rather than guesses, text mode still scores; quota exhausted → deterministic verdict with a plain-language note; forensics timeout → score proceeds without that signal and says so.

---

## 6. Scoring model

| Component | Weight / rule |
| --- | --- |
| Deterministic rules + domain penalties | 40% of the fused score, capped at 97 |
| Semantic verdict | 60% of the fused score |
| Safe Browsing match | floors the final score at 95 |
| Verdict bands | `SAFE` < 35 · `SUSPICIOUS` 35–69 · `HIGH_RISK` ≥ 70 |

Every response also returns the internals used (`engine.deterministic_score`, `engine.llm_score`, `engine.llm_used`, `engine.blocklist_override`, `engine.latency_ms`), so a reviewer can see exactly how the number was reached.

---

## 7. Evidence

### Accuracy — `bun run eval` (10/10)

Network is stubbed so this measures the deterministic engine alone; run it against a production build.

| Scenario | Expected | Score | Level |
| --- | --- | --- | --- |
| Bank KYC phishing (HDFC look-alike) | high | **97** | HIGH_RISK |
| Fake work-from-home job on WhatsApp | high | **84** | HIGH_RISK |
| Parcel customs-fee smishing via shortlink | high | **97** | HIGH_RISK |
| Tech-support popup with remote access | high | **86** | HIGH_RISK |
| Crypto doubling scheme | high | **72** | HIGH_RISK |
| Advance-fee loan approval | high | **80** | HIGH_RISK |
| Tax refund impersonation, look-alike domain | high | **84** | HIGH_RISK |
| Genuine bank transaction alert | low | **0** | SAFE |
| Legitimate promotional email | low | **0** | SAFE |
| Safe URL (official bank domain) | low | **0** | SAFE |

Zero false positives on the benign set matters as much as catching the scams: a tool that cries wolf gets ignored.

### Security — `bun run security-check` (23/23)

| Group | Checks | Result |
| --- | --- | --- |
| SSRF payloads blocked | `127.0.0.1`, `169.254.169.254` (cloud metadata), `[::1]`, decimal `2130706433`, hex `0x7f000001`, `localhost`, `file://`, `gopher://` | 8/8 blocked |
| Cross-origin POST | foreign `Origin` header | `403` |
| Body limits | 9 MB payload | `413` |
| Shape validation | JSON array instead of object | `400` |
| Image validation | spoofed MIME, GIF renamed to PNG, non-image bytes | `415` |
| Text limits | over-length input | `413` |
| Secret leakage | response body scanned for API keys | none found |
| Headers | CSP, `frame-ancestors`, `nosniff`, no server banner, referrer policy, HSTS | all present |
| Static exposure | `GET /.env` | `404` |
| Abuse control | burst of requests | `429` with `retry-after` |

### Latency

| Path | Observed |
| --- | --- |
| Text with model | ~1.3 s |
| Text, deterministic only (no network calls) | under 1 s |
| Screenshot (OCR + analysis) | ~4–5 s |

---

## 8. Quick start

```bash
bun install
cp .env.example .env      # optional — the app runs without keys
bun run dev               # http://localhost:3000
```

Production:

```bash
bun run build
PORT=3000 bun run start   # Next 16 otherwise picks a random port
```

Without `GEMINI_API_KEY` the deterministic engine still produces scores, flags and action plans; only AI summaries and screenshot OCR are unavailable (screenshot upload refuses rather than guessing a verdict).

### Configuration

All variables are server-side only — never prefix with `NEXT_PUBLIC_`.

| Variable | Required | Purpose |
| --- | --- | --- |
| `GEMINI_API_KEY` | No | Semantic analysis + screenshot OCR. |
| `GEMINI_MODEL` | No | Override the primary model (must support `responseSchema` and images). |
| `GOOGLE_SAFE_BROWSING_API_KEY` | No | Threat lookups for known-bad URLs; a hit floors the score at 95. |
| `TRUST_PROXY` | No | `1` only behind a trusted reverse proxy so `X-Forwarded-For` is used for rate limiting. Unset by default to block header spoofing. |

---

## 9. API

### `POST /api/v1/analyze`

```jsonc
// request
{
  "input_type": "text" | "url" | "image",
  "content": "string | null",                    // required unless input_type is "image"
  "image_base64": "data:image/png;base64,..."    // required for "image"
}
```

```jsonc
// 200 (abridged, real values from the parcel sample)
{
  "risk_score": 96,
  "risk_level": "HIGH_RISK",
  "scam_category": "Delivery & Parcel Smishing",
  "summary": "A delivery smishing message that uses an unpaid customs fee…",
  "red_flags": [
    {
      "trigger_text": "parcel is on hold",
      "category": "Psychological Manipulation",
      "tactic": "Parcel Held for Payment",
      "explanation": "Says a parcel is blocked pending payment. Couriers bill through…",
      "weight": 10
    }
  ],
  "action_plan": { "preventative": ["…"], "remediation": ["…"], "verification": ["…"] },
  "technical_signals": {
    "urls_found": ["http://bit.ly/delivery-fee-dpd"],
    "domains_found": ["bit.ly"],
    "domain_age_days": 4000,
    "safe_browsing_flagged": false,
    "safe_browsing_checked": false,
    "expanded_url": null,
    "redirect_hops": 0,
    "url_blocked": false,
    "risky_tld": false,
    "brand_mimicry": null,
    "punycode": false,
    "ip_literal": false,
    "uses_plain_http": true
  },
  "engine": {
    "deterministic_score": 97,
    "llm_score": 95,
    "llm_used": true,
    "blocklist_override": false,
    "latency_ms": 1357,
    "notes": []
  }
}
```

| Status | Meaning |
| --- | --- |
| `200` | Analysis returned |
| `400` | Malformed JSON, wrong `input_type`, missing content |
| `403` | Foreign origin (CSRF guard) |
| `413` | Body over 8 MB, text over 5 000 characters |
| `415` | Unsupported image, spoofed MIME, or dimension/pixel limits exceeded |
| `429` | Rate limited — includes `retry-after` |
| `503` | Analyzer busy, or screenshot sent while no vision model is configured |
| `500` | Internal failure — generic message plus `x-request-id`; internals never echoed |

Every response is `no-store`, `nosniff`, and carries its own restrictive CSP.

---

## 10. Architecture and the decisions behind it

| Decision | Why |
| --- | --- |
| **Next.js App Router instead of FastAPI** | The target host runs JavaScript/Workers, not Python. Keeping UI and API in one deployable also removes CORS and a second secret surface. |
| **Hybrid scoring (rules + LLM) instead of pure LLM** | Determinism where it matters (OTP request, look-alike domain, private-IP redirect) and nuance where it helps (social context). Also cheaper, faster, and it survives an API outage. |
| **REST calls to Gemini, no SDK** | One code path that runs on Node and Workers, with explicit timeouts and a model fallback chain (`gemini-3.5-flash` → `gemini-3.5-flash-lite` → `gemini-flash-latest`, retrying on 404/429/5xx). |
| **RDAP instead of WHOIS** | WHOIS has no portable HTTP API; RDAP is JSON over HTTPS and works from a serverless runtime. |
| **OCR first for screenshots** | Without it, a screenshot is scored on an empty string — a real bug found during testing (a phishing screenshot scored 59). Transcribing the image and running the full text pipeline fixed it. |
| **In-process rate limiting** | Zero infrastructure for a single instance. Documented as the first thing to replace when scaling out. |
| **No database at all** | Nothing to breach, nothing to leak, no retention policy to write. Results are returned, never stored. |

---

## 11. Security posture

The endpoint accepts hostile input and spends the owner's model credits, so it is treated as attack surface:

- **No SSRF.** URLs are parsed server-side, and hosts are filtered *at connect time* on the address actually being dialled — so DNS rebinding fails. Loopback, private, link-local, CGNAT, IPv4-mapped, NAT64 and IPv6 unique-local ranges are refused. Redirects are revalidated hop by hop; probes are `HEAD`-only.
- **No CSRF.** `POST` requires a same-origin `Origin`/`Sec-Fetch-Site`, otherwise `403`.
- **Bounded work.** 8 MB body read incrementally, 5 000-character text cap, JSON shape validation, 6 concurrent analyses, 20 requests per client per 5 minutes and 40 per minute globally.
- **Image validation.** Magic-byte sniffing, MIME agreement, 4 MB size cap, 6 000 px side and 12 MP pixel caps — a renamed GIF or decompression bomb is rejected before decoding.
- **Prompt-injection defence.** User content is fenced and labelled untrusted; model output is schema-validated, category-whitelisted and length-capped.
- **No leakage.** Keys never leave the server; errors return a generic message plus a request id.
- **Page hardening.** CSP, `X-Frame-Options: DENY`, `no-referrer`, COOP/CORP, `Permissions-Policy`, `noindex`, HSTS in production, no `X-Powered-By`.
- **Privacy.** No storage, no message logging, PII redacted before any model call, screenshots never persisted, share card redacted before copy/render.

---

## 12. Testing

```bash
bun run eval                                         # 10 accuracy scenarios (network stubbed)
BASE_URL=http://127.0.0.1:3100 bun run security-check # 23 hardening assertions
```

Both are plain Bun scripts — no test framework, no fixtures to install. They run against a **production build**, which is where header and CSP behaviour actually differs from dev.

> Note: `security-check` consumes the same per-client rate limit it is testing, so a second run within five minutes reports spurious `429`s. Restart the server between runs.

---

## 13. Repository map

```
app/
  page.tsx                  landing + input shell
  layout.tsx                metadata and document shell
  globals.css               design tokens, background art, component classes
  api/v1/analyze/route.ts   guarded HTTP endpoint
components/
  Analyzer.tsx              tabs, samples, submit, loading states
  ResultView.tsx            verdict, signals, responsive layout
  RiskGauge.tsx             SVG risk gauge
  RedFlagPanel.tsx          highlighted message + red-flag cards
  ActionPlanPanel.tsx       preventative vs remediation checklists
  ShareCard.tsx             copyable / downloadable warning card
lib/
  analyze.ts                orchestration, fusion, result assembly
  heuristics.ts             19 weighted deterministic rules
  domains.ts                URL/domain parsing, typosquatting, TLD risk
  forensics.ts              redirect tracing, RDAP domain age, Safe Browsing
  llm.ts                    Gemini call, schema, model fallback chain
  extract.ts                URL extraction and PII redaction
  playbook.ts               scam families → action plans
  samples.ts                the three demo scams
  types.ts                  shared API/domain types
  security/                 ip, url, http, request, image, limits guards
scripts/
  eval-scenarios.ts         10 accuracy scenarios
  security-check.ts         23 hardening assertions
public/backgrounds/         artwork used by the UI
```

---

## 14. Limitations and what comes next

Stated plainly, because a tool like this is only trustworthy if its edges are visible.

| Limitation | Impact | Next step |
| --- | --- | --- |
| Rate limiting is per process | A second instance multiplies the limit | Swap `lib/security/limits.ts` for Redis or D1 |
| Gemini free tier is 20 requests/day per model | Long demos exhaust AI explanations (the deterministic engine still works) | Fund the key, or move to a paid tier |
| Screenshot pixels are sent to the model as-is | Text inside the image is redacted after OCR, not before it leaves | On-device OCR, or a redaction pass on the bitmap |
| Safe Browsing is optional | Without a key, known-bad URL lookups are skipped | Bundle a small local blocklist snapshot |
| No multilingual rules | Non-English messages rely on the model alone | Translate-then-scan, or per-locale rule packs |
| Not a guarantee | A low score does not make a message safe | Keep the disclaimer in the UI — it is already there |

**Roadmap:** WhatsApp/email share targets, a browser-extension entry point, per-user analysis history with consent, and a shared rate-limit store for horizontal scale.

---

## Disclaimer

AI Scam Shield is a decision aid, not a guarantee. A low score does not make a message trustworthy. Never share OTPs, PINs, passwords or card details from a message you did not expect, and verify through the organisation's official app or the number printed on your card.

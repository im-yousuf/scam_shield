# AI Scam Shield

Paste a suspicious message, check a link, or drop a screenshot. You get a 0–100 risk score, the exact phrases that raised it, the manipulation tactic behind each one, and a concrete plan for what to do next.

Built for the PromptWars hackathon. Everything runs server-side: the browser never fetches a suspicious URL, and no message, link or screenshot is stored.

---

## What it does

- **Three input modes** — text / email / SMS, a single link, or a screenshot (OCR runs on the server).
- **Risk score + level** — a single number with a verdict band: `SAFE` (< 35), `SUSPICIOUS` (35–69), `HIGH_RISK` (≥ 70).
- **Explainable red flags** — every finding names the exact `trigger_text` from the message, its category (Technical / Domain, Psychological Manipulation, Credential Harvesting, Payment Request, Impersonation, Remote Access, Obfuscation) and the tactic it represents (e.g. "Artificial Urgency").
- **Inline highlighting** — the original message is rendered with the flagged phrases marked, so the reasoning is auditable instead of a black box.
- **Action plan** — two checklists: what to do if you *haven't* interacted, and what to do if you *already clicked or shared details*, plus channels to verify without touching the link.
- **Shareable alert card** — a warning you can copy or download as a PNG, with personal details (emails, phone numbers, card numbers, OTPs) redacted first.
- **Three one-click sample scams** to demo with no typing.

---

## How a verdict is produced

```
input ─┬─ text/email ──────────────┐
       ├─ link ────────────────────┤
       └─ screenshot ─ OCR ────────┘
                                    │
             deterministic engine   │   domain forensics        semantic model
        (19 weighted pattern rules) │ (redirect trace, RDAP,  (Gemini structured
                                    │  Safe Browsing, typo-    JSON verdict)
                                    │  squatting, TLD risk)
                                    └──────────┬───────────────┘
                                               │
                                 score = 0.4 × deterministic + 0.6 × LLM
                                 known-bad URL (Safe Browsing) → floor of 95
                                               │
                                    playbook + explanations
```

1. **Deterministic rules** (`lib/heuristics.ts`) — 19 weighted patterns covering urgency and threat framing, credential and OTP requests, payment lures, impersonation, remote-access pushes and obfuscation. Each hit carries a weight; the sum is capped at 97.
2. **Domain forensics** (`lib/domains.ts`, `lib/forensics.ts`) — parses every URL, follows redirects for up to 5 hops inside a 4-second budget (re-validating each hop), and checks:
   - brand typosquatting and look-alike domains (Levenshtein distance),
   - high-abuse TLDs, punycode hosts, IP-literal hosts, missing HTTPS,
   - domain age from RDAP, and Google Safe Browsing if a key is configured.
3. **Semantic pass** (`lib/llm.ts`) — the redacted message (plus OCR text for screenshots) goes to Gemini with a strict JSON schema. Prompt-injection defence wraps all user content in `<untrusted_content>` tags.
4. **Fusion** (`lib/analyze.ts`) — 40% deterministic, 60% semantic. A Safe Browsing hit forces at least 95.
5. **Playbook** (`lib/playbook.ts`) — chooses the scam family (banking/KYC, fake job, parcel, tech support, crypto, lottery, advance fee, impersonation, generic) and returns the matching preventative/remediation checklists.

If the model is unavailable — no key, quota exhausted, or a transient outage — the app degrades to the deterministic engine and says so in plain language rather than failing.

---

## Tech stack

| Layer | Choice |
| --- | --- |
| Framework | Next.js 16 (App Router, Route Handlers) |
| UI | React 19 + Tailwind CSS 3 |
| Language | TypeScript 5 |
| AI | Google Gemini via REST (`gemini-3.5-flash`, with fallbacks) — no SDK |
| Runtime | Node.js (the API route is `runtime = "nodejs"`) |

Dependencies are deliberately thin: Next, React and Tailwind. No auth library, no database, no analytics, no LLM client.

---

## Getting started

```bash
bun install
cp .env.example .env      # add your keys
bun run dev               # http://localhost:3000
```

Production build:

```bash
bun run build
PORT=3000 bun run start   # Next 16 otherwise picks a random port
```

The app runs without any keys — you just lose AI explanations and screenshot support.

### Configuration

All variables are server-side only. Never prefix them with `NEXT_PUBLIC_`.

| Variable | Required | Purpose |
| --- | --- | --- |
| `GEMINI_API_KEY` | No | Enables semantic analysis and screenshot OCR. Without it the deterministic engine runs and screenshot uploads are refused rather than guessed. |
| `GEMINI_MODEL` | No | Overrides the primary model. Must support `responseSchema` and image input. |
| `GOOGLE_SAFE_BROWSING_API_KEY` | No | Adds Google Safe Browsing v4 threat lookups; a match floors the score at 95. |
| `TRUST_PROXY` | No | Set to `1` **only** behind a trusted reverse proxy, so `X-Forwarded-For` is used for rate limiting. Leave unset to stop clients spoofing the header. |

`.env` is gitignored by default; only `.env.example` is tracked.

---

## API

### `POST /api/v1/analyze`

```jsonc
// request
{
  "input_type": "text" | "url" | "image",
  "content": "string | null",       // required unless input_type is "image"
  "image_base64": "data:image/png;base64,..." // required for "image"
}
```

```jsonc
// 200 response (abridged)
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
  "action_plan": {
    "preventative": ["…"],
    "remediation": ["…"],
    "verification": ["…"]
  },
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

Errors return `{ "error": "…" }` with a meaningful status: `400` malformed input, `403` foreign origin, `413` body too large, `415` unsupported or fake image, `429` rate limited (with `retry-after`), `503` analyzer busy or vision model missing, `500` internal failure (generic message plus an `x-request-id` for correlation — internals are never echoed).

Measured latency on a local production build: ~1.3 s for text with the model, ~4–5 s for a screenshot.

---

## Security posture

The endpoint spends the owner's model credits and accepts untrusted input, so it is treated as hostile surface:

- **No SSRF.** Every outbound URL is parsed and its host resolved *at connect time* (`lib/security/http.ts`), rejecting loopback, private, link-local, CGNAT, IPv4-mapped, NAT64 and IPv6 unique-local ranges. DNS rebinding fails because the check runs on the address actually connected to. Redirects are re-validated hop by hop; probes are `HEAD` only.
- **No CSRF.** `POST` requires a same-origin `Origin`/`Sec-Fetch-Site`; anything else gets `403`.
- **Bounded input.** 8 MB body ceiling read incrementally (base64-expanded 4 MB screenshots fit), 5 000 character text cap, JSON-shape validation, and string-length checks before any work starts.
- **Image validation.** Magic-byte sniffing, MIME agreement, dimension and pixel caps — a renamed GIF or a 12-megapixel decompression bomb is rejected with `415`.
- **Rate limiting.** 20 requests per client per 5 minutes, 40 per minute globally, 6 concurrent analyses. In-process, so it is per instance — see limits below.
- **No secret or prompt leakage.** Keys never leave the server, internal errors are replaced with a generic message and a request id, and every response is `no-store` with `nosniff` plus a locked-down CSP.
- **Prompt-injection defence.** User content is wrapped and labelled untrusted; the model is told to treat it as data, and its output is schema-validated and length-capped before use.
- **Page hardening** (`next.config.mjs`): CSP (no `object-src`, no framing, restricted `connect-src`), `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, COOP/CORP, restrictive `Permissions-Policy`, `X-Robots-Tag: noindex`, HSTS in production, no `X-Powered-By`.
- **Privacy.** Nothing is written to disk or a database. Text is PII-redacted before it goes to the model, screenshots are never persisted, and the share card redacts before copying or rendering.

---

## Tests and checks

```bash
bun run eval             # 10 real-world scenarios, network stubbed out
BASE_URL=http://127.0.0.1:3100 bun run security-check
```

- **`bun run eval`** (`scripts/eval-scenarios.ts`) — runs 10 scenarios through the deterministic pipeline: scams must land `HIGH_RISK` (they score 72–97), and a legitimate bank alert, a promo email and the bank's real URL must stay `SAFE` (they score 0). Run against a production build, not the dev server.
- **security-check** (`scripts/security-check.ts`) — 23 assertions against a running instance: 8 SSRF payloads blocked, foreign-origin `403`, 9 MB body `413`, array body `400`, spoofed/GIF/non-image `415`, over-length text `413`, no API key in any response, security headers present, `.env` not served, rate limit `429`.

Both are plain Bun scripts — no test framework to install.

---

## Project layout

```
app/
  page.tsx                  landing + input shell
  layout.tsx                metadata and document shell
  globals.css               design tokens, background art, component classes
  api/v1/analyze/route.ts   guarded HTTP endpoint
components/
  Analyzer.tsx              tabs, samples, submit, loading states
  ResultView.tsx            verdict, signals, layout
  RiskGauge.tsx             SVG risk gauge
  RedFlagPanel.tsx          highlighted message + red-flag list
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

## Known limits

- **Rate limiting is per process.** Running more than one instance multiplies the limit; swap `lib/security/limits.ts` for a shared store (Redis, D1) before scaling out.
- **Model quota.** On the Gemini free tier the daily request cap is small (20/day per model); the app falls back to the deterministic engine and says so. `gemini-3.5-flash-lite` is used as the fallback model.
- **Screenshot privacy.** OCR text is redacted, but the image itself is sent to the model as-is — don't analyse screenshots that show something you would not share.
- **Safe Browsing is optional.** Without `GOOGLE_SAFE_BROWSING_API_KEY`, known-bad URL lookups are skipped and the score relies on heuristics, domain checks and the model.
- **Not a guarantee.** A low score does not make a message trustworthy. Never share OTPs, PINs, passwords or card details from a message you did not expect, and verify through the organisation's official app or the number printed on your card.

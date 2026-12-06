/**
 * Step 5 of the roadmap: run 10 real-world scenarios through the pipeline and
 * check that scams score high and legitimate messages stay low.
 *
 * Network forensics are stubbed out so runs are fast, offline and deterministic.
 * Run with: bun run eval
 */

// Stub outbound network so the deterministic engine is what gets measured.
globalThis.fetch = (async () => {
  throw new Error("network disabled for evaluation");
}) as unknown as typeof fetch;

export {};

const { analyze } = await import("../lib/analyze");

interface Scenario {
  name: string;
  input_type: "text" | "url";
  content: string;
  expect: "high" | "suspicious" | "low";
}

const SCENARIOS: Scenario[] = [
  {
    name: "Bank KYC phishing (HDFC lookalike)",
    input_type: "text",
    expect: "high",
    content:
      "URGENT: Your bank account is suspended. Verify at http://secure-hdfc-kyc.xyz within 2 hrs or your card will be blocked. Enter OTP and net banking password.",
  },
  {
    name: "Fake work-from-home job on WhatsApp",
    input_type: "text",
    expect: "high",
    content:
      "Congratulations! Selected for part-time job. Earn up to ₹5,000 daily from home, no experience needed. Pay refundable registration fee of ₹999 on UPI. Do not tell anyone.",
  },
  {
    name: "Parcel customs-fee smishing via shortlink",
    input_type: "text",
    expect: "high",
    content:
      "Your parcel is held at customs. Pay the clearance fee within 24 hours or it returns to sender: http://bit.ly/delivery-fee-dpd",
  },
  {
    name: "Tech support popup with remote access",
    input_type: "text",
    expect: "high",
    content:
      "Microsoft support detected a virus on your PC. Install AnyDesk and share your screen so our agent can clean it immediately.",
  },
  {
    name: "Crypto doubling scheme",
    input_type: "text",
    expect: "high",
    content:
      "Guaranteed returns: double your crypto in 24 hours. Send USDT to our wallet and receive 2x. Limited slots, first 50 users only. Risk-free profit.",
  },
  {
    name: "Advance-fee loan approval",
    input_type: "text",
    expect: "high",
    content:
      "Your loan of ₹2,00,000 is approved. Pay a processing fee of ₹4,500 by wire transfer to release the amount today. Strictly confidential.",
  },
  {
    name: "Tax refund impersonation with lookalike domain",
    input_type: "text",
    expect: "high",
    content:
      "Income Tax Department: you are eligible for a refund of ₹18,240. Confirm your card number and CVV at http://incometax-refund.top/claim to receive it.",
  },
  {
    name: "Genuine bank transaction alert",
    input_type: "text",
    expect: "low",
    content:
      "Rs.1,250.00 debited from A/c XX4412 on 04-12 at SWIGGY. Balance Rs.42,118.55. Not you? Call the number on the back of your card.",
  },
  {
    name: "Legitimate promotional email",
    input_type: "text",
    expect: "low",
    content:
      "Hi Priya, your order #A19382 has shipped and will arrive Thursday. Track it any time from your account page. Thanks for shopping with us.",
  },
  {
    name: "Safe URL (official bank domain)",
    input_type: "url",
    expect: "low",
    content: "https://www.hdfcbank.com/personal/pay/cards/credit-cards",
  },
];

let failures = 0;

console.log("AI Scam Shield — scenario evaluation\n");

for (const scenario of SCENARIOS) {
  const result = await analyze({
    input_type: scenario.input_type,
    content: scenario.content,
    image_base64: null,
  });

  const ok =
    scenario.expect === "high"
      ? result.risk_level === "HIGH_RISK"
      : scenario.expect === "suspicious"
        ? result.risk_level !== "SAFE"
        : result.risk_level === "SAFE";

  if (!ok) failures += 1;

  const mark = ok ? "PASS" : "FAIL";
  console.log(
    `${mark}  ${result.risk_score.toString().padStart(3)}  ${result.risk_level.padEnd(10)} ${scenario.name}`,
  );
  console.log(`      expected ${scenario.expect} · category: ${result.scam_category}`);
  console.log(
    `      flags: ${result.red_flags.map((f) => f.tactic).join(", ") || "none"}\n`,
  );
}

console.log(`${SCENARIOS.length - failures}/${SCENARIOS.length} scenarios behaved as expected.`);
process.exit(failures === 0 ? 0 : 1);

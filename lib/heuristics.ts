import type { FlagCategory, RedFlag } from "./types";

export interface TriggerRule {
  id: string;
  tactic: string;
  category: FlagCategory;
  pattern: RegExp;
  weight: number;
  explain: (match: string) => string;
  /** Groups the rule into a scam family for classification. */
  family: ScamFamily;
}

export type ScamFamily =
  | "banking"
  | "job"
  | "delivery"
  | "tech_support"
  | "crypto"
  | "prize"
  | "advance_fee"
  | "impersonation"
  | "generic";

const cap = (s: string) => s.replace(/\s+/g, " ").trim();

export const TRIGGER_RULES: TriggerRule[] = [
  {
    id: "urgency",
    tactic: "Artificial Urgency",
    category: "Psychological Manipulation",
    family: "generic",
    weight: 16,
    pattern:
      /\b(urgent(ly)?|immediately|within\s+\d+\s*(hrs?|hours?|minutes?|mins?)|act\s+now|right\s+away|last\s+chance|final\s+(notice|warning|reminder)|expires?\s+(today|soon|in\s+\d+)|before\s+it'?s\s+too\s+late)\b/i,
    explain: () =>
      "A countdown pressure tactic. Real institutions give you time and a paper trail; scammers need you to act before you think.",
  },
  {
    id: "threat",
    tactic: "Fear & Threat of Loss",
    category: "Psychological Manipulation",
    family: "banking",
    weight: 22,
    pattern:
      /\b(account\s+(will\s+be\s+)?(suspended|blocked|frozen|locked|deactivated|closed)|legal\s+action|arrest|warrant|police\s+(case|complaint)|penalt(y|ies)|your\s+(sim|number|card)\s+will\s+be\s+(blocked|deactivated)|unauthori[sz]ed\s+(transaction|login))\b/i,
    explain: (m) =>
      `"${cap(m)}" threatens you with a consequence to trigger panic. Banks do not freeze accounts over a link.`,
  },
  {
    id: "authority",
    tactic: "Authority Impersonation",
    category: "Impersonation",
    family: "impersonation",
    weight: 18,
    pattern:
      /\b(hdfc|icici|sbi|axis\s+bank|kotak|paypal|amazon|netflix|microsoft|apple\s+support|irs|income\s+tax|rbi|reserve\s+bank|uidai|aadhaar|pan\s+card|epfo|customs|fedex|dhl|ups|dpd|royal\s+mail|usps|social\s+security|medicare|hmrc|post\s+office)\b/i,
    explain: (m) =>
      `Names a trusted brand or authority ("${cap(m)}") so you stop questioning the sender. Always verify through the brand's own app or number.`,
  },
  {
    id: "credentials",
    tactic: "Credential Harvesting",
    category: "Credential Harvesting",
    family: "banking",
    weight: 28,
    pattern:
      /\b(kyc|otp|one[-\s]?time\s+password|cvv|pin\s+(number|code)|net\s?banking|internet\s+banking|verify\s+your\s+(account|identity|details)|update\s+your\s+(kyc|details|information)|re[-\s]?authenticate|confirm\s+your\s+(password|card|details)|login\s+credentials?)\b/i,
    explain: (m) =>
      `Asks for "${cap(m)}" — exactly the material that lets an attacker take over an account. No bank asks for OTP, PIN or CVV over a message.`,
  },
  {
    id: "payment",
    tactic: "Advance-Fee Request",
    category: "Payment Request",
    family: "advance_fee",
    weight: 26,
    pattern:
      /\b(processing\s+fee|registration\s+fee|security\s+deposit|refundable\s+deposit|clearance\s+(fee|charge)|customs\s+(fee|duty)|pay\s+.{0,20}to\s+(release|unlock|receive)|transfer\s+.{0,15}(usdt|btc|bitcoin)|gift\s+card|google\s+play\s+card|steam\s+card|wire\s+transfer|upi\s+(id|payment)|gpay|phonepe|paytm)\b/i,
    explain: (m) =>
      `Requests money up front ("${cap(m)}"). Anything that requires a fee before you receive something is an advance-fee scam.`,
  },
  {
    id: "greed",
    tactic: "Greed & Easy Money",
    category: "Psychological Manipulation",
    family: "job",
    weight: 20,
    pattern:
      /\b(earn\s+(up\s+to\s+)?[₹$£€]?\s?\d[\d,.]*\s*(per\s+(day|hour|week)|daily|monthly)|guaranteed\s+(returns?|profit|income)|double\s+your\s+(money|crypto|investment)|risk[-\s]?free|work\s+from\s+home|part[-\s]?time\s+job|no\s+experience\s+(needed|required)|daily\s+(payout|income|earning))\b/i,
    explain: (m) =>
      `Promises outsized, effortless reward ("${cap(m)}"). Fraudulent job and investment offers always front-load the money fantasy.`,
  },
  {
    id: "prize",
    tactic: "Unearned Prize",
    category: "Psychological Manipulation",
    family: "prize",
    weight: 20,
    pattern:
      /\b(congratulations|you\s+have\s+won|you'?ve\s+won|winner|lottery|lucky\s+draw|prize|claim\s+your\s+(reward|prize|gift)|selected\s+(as\s+a\s+)?winner)\b/i,
    explain: (m) =>
      `Announces a prize you never entered ("${cap(m)}"). Real lotteries do not run through WhatsApp, SMS or unsolicited email.`,
  },
  {
    id: "secrecy",
    tactic: "Isolation & Secrecy",
    category: "Psychological Manipulation",
    family: "generic",
    weight: 18,
    pattern:
      /\b(do\s+not\s+(tell|inform|discuss)|don'?t\s+tell\s+anyone|keep\s+this\s+(confidential|secret)|between\s+(us|you\s+and\s+me)|strictly\s+confidential)\b/i,
    explain: () =>
      "Asks you to hide the conversation. Isolation stops family and bank staff from spotting the scam — that is the point.",
  },
  {
    id: "delay",
    tactic: "Coercive Conversation Shift",
    category: "Psychological Manipulation",
    family: "tech_support",
    weight: 28,
    pattern:
      /\b(anydesk|teamviewer|quick\s+support|screen\s+shar(ing|e)|remote\s+(access|desktop)|install\s+(this|the)\s+app|download\s+.{0,20}(apk|remote))\b/i,
    explain: (m) =>
      `Wants remote control of your device ("${cap(m)}"). Genuine support never needs it from an unsolicited message.`,
  },
  {
    id: "scarcity",
    tactic: "Scarcity",
    category: "Psychological Manipulation",
    family: "generic",
    weight: 10,
    pattern:
      /\b(limited\s+(time|slots?|seats?|offer)|only\s+\d+\s+(left|slots?|seats?)|first\s+\d+\s+(people|users)|while\s+stocks?\s+last)\b/i,
    explain: () => "Manufactured scarcity removes the time you would spend verifying.",
  },
  {
    id: "impersonation_hi",
    tactic: "Informal Authority Greeting",
    category: "Impersonation",
    family: "impersonation",
    weight: 8,
    pattern:
      /\b(dear\s+(customer|user|valued\s+customer|account\s+holder)|this\s+is\s+(officer|agent|support\s+team)\b)/i,
    explain: (m) =>
      `Uses a generic greeting ("${cap(m)}") instead of your name — a strong tell that the sender does not actually know you.`,
  },
];

TRIGGER_RULES.push(
  {
    id: "tech_virus",
    tactic: "Fabricated Infection Alert",
    category: "Psychological Manipulation",
    family: "tech_support",
    weight: 24,
    pattern:
      /\b((virus|malware|trojan|spyware)\s+(was\s+)?(detected|found)|detected\s+(a\s+)?(virus|malware|trojan)|(virus|malware)\s+on\s+your\s+(pc|computer|device)|your\s+(pc|computer|laptop|device)\s+is\s+(infected|hacked|compromised)|security\s+alert\s+from\s+(microsoft|apple|windows))\b/i,
    explain: (m) =>
      `Claims a device problem you cannot see ("${cap(m)}"). Legitimate vendors surface alerts inside the operating system, never in a pop-up or call.`,
  },
  {
    id: "crypto_send",
    tactic: "Irreversible Crypto Payment",
    category: "Payment Request",
    family: "crypto",
    weight: 24,
    pattern:
      /\b(send|transfer|deposit|top\s?up)\s+[\w₹$.,\s]{0,30}?(usdt|btc|bitcoin|eth|crypto|wallet\s+address|e-?wallet)\b/i,
    explain: (m) =>
      `Asks for crypto or wallet funding ("${cap(m)}"). Crypto transfers cannot be reversed, which is exactly why fraud relies on them.`,
  },
  {
    id: "crypto_double",
    tactic: "Guaranteed Multiplication Offer",
    category: "Psychological Manipulation",
    family: "crypto",
    weight: 18,
    pattern:
      /\b(\d+x|double|triple|quadruple)\s+(your\s+)?(crypto|investment|money|btc|usdt|returns?|capital)\b/i,
    explain: (m) =>
      `Promises multiplied capital ("${cap(m)}"). No regulated product guarantees a multiple in a fixed window.`,
  },
  {
    id: "job_context",
    tactic: "Unsolicited Job Offer",
    category: "Psychological Manipulation",
    family: "job",
    weight: 16,
    pattern:
      /\b(selected\s+for\s+(the\s+)?(job|role|position)|recruiter|hiring\s+(you|for)|joining\s+fee|training\s+fee|telegram\s+(group|channel)|hr\s+team\s+on\s+whatsapp)\b/i,
    explain: (m) =>
      `Frames the contact as recruitment ("${cap(m)}"). Real hiring starts from a listing you applied to, on the company's own domain.`,
  },
  {
    id: "delivery_hold",
    tactic: "Parcel Held for Payment",
    category: "Psychological Manipulation",
    family: "delivery",
    weight: 30,
    pattern:
      /\b((parcel|package|shipment|consignment)\s+(is\s+)?(held|on\s+hold|stuck|awaiting|pending)|redelivery\s+fee|customs\s+(fee|duty|clearance))\b/i,
    explain: (m) =>
      `Says a parcel is blocked pending payment ("${cap(m)}"). Couriers bill through the sender or your account, not a link in an SMS.`,
  },
  {
    id: "release_payment",
    tactic: "Payment-to-Release Condition",
    category: "Payment Request",
    family: "advance_fee",
    weight: 20,
    pattern:
      /\b(fee|payment|deposit|charge)\s+.{0,40}?(to|before)\s+(release|unlock|activate|disburse|receive|claim)\b/i,
    explain: (m) =>
      `Ties your own money to a release condition ("${cap(m)}"). Money that requires a payment to receive is not yours yet.`,
  },
  {
    id: "loan_approval",
    tactic: "Unsolicited Loan Approval",
    category: "Psychological Manipulation",
    family: "advance_fee",
    weight: 16,
    pattern:
      /\b(loan\s+(of\s+[^.]{0,20})?(is\s+)?(approved|sanctioned)|pre[\s-]?approved\s+(loan|credit)|instant\s+loan|disburse)\b/i,
    explain: (m) =>
      `Announces a loan you never applied for ("${cap(m)}"). Lenders do not approve credit over an unsolicited message.`,
  },
);

export interface TextScan {
  flags: RedFlag[];
  familyScores: Record<string, number>;
  tactics: string[];
}

export function scanText(content: string): TextScan {
  const flags: RedFlag[] = [];
  const familyScores: Record<string, number> = {};
  const tactics: string[] = [];

  for (const rule of TRIGGER_RULES) {
    const match = content.match(rule.pattern);
    if (!match) continue;
    const trigger = match[0];
    flags.push({
      trigger_text: trigger,
      category: rule.category,
      tactic: rule.tactic,
      explanation: rule.explain(trigger),
      weight: rule.weight,
    });
    familyScores[rule.family] = (familyScores[rule.family] ?? 0) + rule.weight;
    tactics.push(rule.tactic);
  }

  return { flags, familyScores, tactics };
}

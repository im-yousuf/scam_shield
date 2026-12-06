import type { ActionPlan } from "./types";
import type { ScamFamily } from "./heuristics";

interface Playbook extends ActionPlan {
  label: string;
}

const GENERIC: Playbook = {
  label: "Generic Social Engineering",
  preventative: [
    "Do not click any link in this message or reply to the sender.",
    "Block and report the sender in the app or mail client you received it in.",
    "Verify the claim through an official app you already have, not a link you were sent.",
  ],
  remediation: [
    "If you already replied, stop sharing information and end the conversation.",
    "Change the password of any account you may have typed details into, and turn on two-factor authentication.",
    "Report the message to your local cybercrime portal and to the brand being impersonated.",
  ],
  verification: [
    "Open the organisation's website by typing its address yourself, or use its official app.",
    "Call the number printed on your card, statement or bill — never the number in the message.",
  ],
};

const PLAYBOOKS: Record<ScamFamily, Playbook> = {
  generic: GENERIC,
  banking: {
    label: "Banking & KYC Phishing",
    preventative: [
      "Do not open the link and do not enter any details. Banks never collect KYC, OTP, PIN or CVV through a link.",
      "Screenshot the message, then block and report the sender.",
      "Check your account only inside the bank's official app, where you are already signed in.",
    ],
    remediation: [
      "If you entered credentials or an OTP, call your bank's fraud line now and ask for the account to be frozen.",
      "Change your net-banking password and transaction PIN from the official app, then enable two-factor authentication.",
      "Ask your bank to reverse or dispute any debit you did not authorise, and file a complaint reference number.",
      "Warn anyone who may have been sent the same message using the shareable alert card.",
    ],
    verification: [
      "Call the number printed on the back of your debit or credit card.",
      "Use the bank's official app to view a genuine notice — real KYC prompts appear inside the app, not in a link.",
      "Search the bank's official domain yourself before trusting any address in the message.",
    ],
  },
  job: {
    label: "Fake Job / Employment Scam",
    preventative: [
      "Do not pay any registration, training, laptop or security-deposit fee. Legitimate employers never charge candidates.",
      "Do not share ID documents, bank details or OTPs with a recruiter you met on WhatsApp or Telegram.",
      "Verify the recruiter exists on the company's official careers page and LinkedIn.",
    ],
    remediation: [
      "If you paid, contact your bank immediately and report the transfer as fraud.",
      "Stop sharing documents; if you sent ID proofs, monitor for identity misuse and report it.",
      "Report the recruiter's profile and number to the platform and the impersonated company's HR team.",
    ],
    verification: [
      "Email the company using the careers address on its own website, not the one in the message.",
      "Ask for a formal offer letter from the company's corporate domain before any next step.",
    ],
  },
  delivery: {
    label: "Delivery & Parcel Smishing",
    preventative: [
      "Do not pay a 'redelivery' or 'customs' fee through the link. Track the parcel on the courier's official site with its real tracking number.",
      "Check whether you are actually expecting a parcel from that courier before acting.",
      "Report the SMS as spam and block the shortcode.",
    ],
    remediation: [
      "If you entered card details, freeze the card through your bank's app and dispute any charge.",
      "If you installed anything from the link, uninstall it and run a security scan.",
    ],
    verification: [
      "Open the courier's official app or website and paste the tracking number there.",
      "Compare the sending domain against the courier's published domain.",
    ],
  },
  tech_support: {
    label: "Tech Support Scam",
    preventative: [
      "Do not install AnyDesk, TeamViewer or any remote-access tool at a caller's request.",
      "Microsoft, Apple and Google never call with unsolicited warnings about your device.",
      "Hang up, then restart your computer and check it yourself.",
    ],
    remediation: [
      "Disconnect the remote session and uninstall the remote-access software immediately.",
      "Disconnect from the internet, then run a full antivirus scan and change passwords from a different device.",
      "If you gave card details, call your bank and cancel the card.",
      "Report the number to your telecom regulator and the impersonated company.",
    ],
    verification: [
      "Contact the vendor through its official support site you navigate to yourself.",
      "Ask for a callback number you can look up independently before continuing.",
    ],
  },
  crypto: {
    label: "Crypto & Investment Fraud",
    preventative: [
      "Do not send funds to an address or wallet shared in a message, and do not 'top up' to unlock a withdrawal.",
      "Treat guaranteed returns, doubling schemes and celebrity endorsements as fraud by default.",
      "Check whether the platform is registered with your financial regulator before depositing anything.",
    ],
    remediation: [
      "Stop all further deposits. Withdrawals that require a new fee are the core of the scam.",
      "Report the wallet address and platform to your financial regulator and cybercrime portal.",
      "Preserve screenshots of the chats, transfers and website for the complaint.",
    ],
    verification: [
      "Search your regulator's public register for the platform's legal name.",
      "Ask for the company's registered address and cross-check it against official records.",
    ],
  },
  prize: {
    label: "Lottery / Prize Scam",
    preventative: [
      "You cannot win a lottery you never entered. Do not pay tax, delivery or processing fees to claim a prize.",
      "Do not share bank details, photos of ID or OTPs with a 'claims agent'.",
      "Block the sender and report the message.",
    ],
    remediation: [
      "If you paid a fee, report the transaction to your bank as fraud right away.",
      "If you shared identity documents, monitor your credit and report suspected identity theft.",
    ],
    verification: [
      "Find the lottery operator's official site yourself and search for the claimed draw.",
      "Call the operator's published helpline, not a number from the message.",
    ],
  },
  advance_fee: {
    label: "Advance-Fee Fraud",
    preventative: [
      "Never pay a fee to receive a refund, prize, loan, inheritance or parcel.",
      "Do not send money by UPI, gift card, crypto or wire to someone you have not met.",
      "Block the sender and keep the message as evidence.",
    ],
    remediation: [
      "Report the transfer to your bank immediately; the first hours matter most for recovery.",
      "File a complaint with your national cybercrime portal and attach the payment reference.",
      "Stop all contact — further payments will be requested.",
    ],
    verification: [
      "Contact the organisation through a number or address you found independently.",
      "Ask for a written policy reference and check it on the organisation's official site.",
    ],
  },
  impersonation: {
    label: "Impersonation / Authority Scam",
    preventative: [
      "Do not act on the message. Contact the organisation through its official channel you look up yourself.",
      "Do not share OTPs, passwords or ID documents with anyone claiming to be an official.",
      "Report the message to the real organisation's fraud team.",
    ],
    remediation: [
      "If you shared details, change affected passwords and notify the organisation's fraud desk.",
      "If money moved, call your bank and report the transaction as authorised by deception.",
    ],
    verification: [
      "Look up the organisation's published phone number and call it.",
      "Log in to the official app or portal directly to see whether the notice exists there.",
    ],
  },
};

export function playbookFor(family: ScamFamily, categoryLabel: string): ActionPlan {
  const book = PLAYBOOKS[family] ?? GENERIC;
  if (categoryLabel && categoryLabel !== book.label) {
    return {
      preventative: book.preventative,
      remediation: book.remediation,
      verification: book.verification,
    };
  }
  return {
    preventative: book.preventative,
    remediation: book.remediation,
    verification: book.verification,
  };
}

export function labelForFamily(family: ScamFamily): string {
  return (PLAYBOOKS[family] ?? GENERIC).label;
}

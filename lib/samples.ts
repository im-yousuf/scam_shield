export interface Sample {
  id: string;
  label: string;
  blurb: string;
  inputType: "text" | "url";
  content: string;
}

export const SAMPLES: Sample[] = [
  {
    id: "bank-kyc",
    label: "Bank KYC suspension",
    blurb: "Bank impersonation + urgency",
    inputType: "text",
    content:
      "URGENT: Your bank account is suspended. Verify at http://secure-hdfc-kyc.xyz within 2 hrs or your card will be blocked. Enter your OTP and net banking password to complete KYC.",
  },
  {
    id: "job-offer",
    label: "WhatsApp job offer",
    blurb: "Fake recruiter + upfront fee",
    inputType: "text",
    content:
      "Congratulations! You are selected for a part-time job. Earn up to ₹5,000 daily from home, no experience needed. Pay a refundable registration fee of ₹999 on UPI to activate your account. Do not tell anyone, this offer is strictly confidential.",
  },
  {
    id: "parcel-link",
    label: "Parcel on hold",
    blurb: "Smishing + shortlink",
    inputType: "text",
    content:
      "Your parcel is on hold due to unpaid customs fee. Pay within 24 hours or it will be returned: http://bit.ly/delivery-fee-dpd",
  },
];

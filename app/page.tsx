import { Analyzer } from "@/components/Analyzer";

function ShieldMark() {
  return (
    <svg viewBox="0 0 24 24" className="h-7 w-7" aria-hidden="true">
      <path
        d="M12 2.5 4.5 5.6v6.2c0 4.4 3 8.3 7.5 9.7 4.5-1.4 7.5-5.3 7.5-9.7V5.6L12 2.5Z"
        fill="none"
        stroke="#5cc8ff"
        strokeWidth="1.6"
        strokeLinejoin="round"
      />
      <path
        d="M8.6 11.8l2.3 2.3 4.5-4.6"
        fill="none"
        stroke="#2ee6a8"
        strokeWidth="1.9"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export default function Home() {
  return (
    <main className="mx-auto w-full max-w-5xl px-4 pb-16 pt-8 sm:pt-12">
      <header className="hero-art mb-7 flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5">
            <ShieldMark />
            <span className="text-[11px] font-semibold uppercase tracking-[0.28em] text-slate-500">
              Explainable scam detection
            </span>
          </div>
          <h1 className="mt-2 text-3xl font-semibold tracking-tight text-white sm:text-4xl">
            AI Scam Shield
          </h1>
          <p className="mt-2 max-w-xl text-sm leading-relaxed text-slate-400">
            Paste a message, check a link, or drop a screenshot. You get a risk score, the exact
            phrases that gave it away, the manipulation tactic behind each one, and what to do next.
          </p>
        </div>
        <div className="flex flex-wrap gap-2 text-[11px] text-slate-500">
          <span className="chip">Hybrid heuristics + LLM</span>
          <span className="chip">Links inspected server-side</span>
          <span className="chip">Nothing stored</span>
        </div>
      </header>

      <Analyzer />

      <footer className="mt-10 border-t border-white/5 pt-5 text-[11px] leading-relaxed text-slate-600">
        AI Scam Shield is a decision aid, not a guarantee. A low score does not make a message
        trustworthy — never share OTPs, PINs, passwords or card details, and verify through the
        organisation&apos;s official app or the number printed on your card.
      </footer>
    </main>
  );
}

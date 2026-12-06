"use client";

import { useRef, useState } from "react";
import type { AnalysisResult } from "@/lib/types";
import { SAMPLES } from "@/lib/samples";
import { ResultView } from "./ResultView";

type Tab = "text" | "url" | "image";

const TABS: { id: Tab; label: string }[] = [
  { id: "text", label: "Paste text / email" },
  { id: "url", label: "Check a link" },
  { id: "image", label: "Upload screenshot" },
];

const MAX_CHARS = 5000;

export function Analyzer() {
  const [tab, setTab] = useState<Tab>("text");
  const [text, setText] = useState("");
  const [url, setUrl] = useState("");
  const [image, setImage] = useState<{ dataUrl: string; name: string } | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [analyzed, setAnalyzed] = useState("");
  const fileRef = useRef<HTMLInputElement>(null);

  const payloadContent = tab === "url" ? url.trim() : text.trim();
  const canSubmit =
    !loading && (tab === "image" ? Boolean(image) : payloadContent.length > 0);

  function reset() {
    setResult(null);
    setError(null);
    setAnalyzed("");
  }

  function switchTab(next: Tab) {
    setTab(next);
    setError(null);
  }

  async function submit(event?: React.FormEvent) {
    event?.preventDefault();
    if (!canSubmit) return;

    setLoading(true);
    setError(null);
    setResult(null);

    const body =
      tab === "image"
        ? { input_type: "image", content: null, image_base64: image?.dataUrl ?? null }
        : { input_type: tab, content: payloadContent, image_base64: null };

    try {
      const res = await fetch("/api/v1/analyze", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data?.error ?? "Analysis failed. Try again.");
        return;
      }
      setAnalyzed(tab === "image" ? (image?.name ?? "Screenshot") : payloadContent);
      setResult(data as AnalysisResult);
    } catch {
      setError("Could not reach the analyzer. Check your connection and try again.");
    } finally {
      setLoading(false);
    }
  }

  function loadSample(id: string) {
    const sample = SAMPLES.find((s) => s.id === id);
    if (!sample) return;
    reset();
    setTab("text");
    setText(sample.content);
  }

  function onFile(file: File | undefined) {
    if (!file) return;
    if (!/^image\/(png|jpe?g|webp)$/.test(file.type)) {
      setError("Use a PNG, JPG or WebP screenshot.");
      return;
    }
    if (file.size > 4 * 1024 * 1024) {
      setError("Screenshot must be under 4 MB.");
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      setImage({ dataUrl: String(reader.result), name: file.name });
      setError(null);
      reset();
    };
    reader.readAsDataURL(file);
  }

  return (
    <section>
      <form onSubmit={submit} className="panel p-4 sm:p-5">
        <div className="flex gap-1 rounded-xl border border-white/10 bg-ink-900 p-1">
          {TABS.map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => switchTab(t.id)}
              className={`tab ${tab === t.id ? "tab-active" : ""}`}
            >
              {t.label}
            </button>
          ))}
        </div>

        <div className="mt-4">
          {tab === "text" && (
            <div>
              <textarea
                value={text}
                onChange={(e) => setText(e.target.value.slice(0, MAX_CHARS))}
                rows={6}
                placeholder="Paste the suspicious SMS, email or WhatsApp message… e.g. “URGENT: your account is suspended, verify at …”"
                className="field resize-y font-mono text-[13px]"
                maxLength={MAX_CHARS}
              />
              <div className="mt-1.5 flex flex-col gap-0.5 text-[11px] text-slate-500 sm:flex-row sm:items-center sm:justify-between sm:gap-3">
                <span>Nothing is stored. Text is redacted before any external call.</span>
                <span className="shrink-0 tabular-nums">
                  {text.length}/{MAX_CHARS}
                </span>
              </div>
            </div>
          )}

          {tab === "url" && (
            <div>
              <input
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://secure-hdfc-kyc.xyz/login"
                className="field font-mono text-[13px]"
                spellCheck={false}
              />
              <p className="mt-1.5 text-[11px] text-slate-500">
                The link is inspected server-side only. It is never opened in your browser.
              </p>
            </div>
          )}

          {tab === "image" && (
            <div>
              <div
                onDragOver={(e) => e.preventDefault()}
                onDrop={(e) => {
                  e.preventDefault();
                  onFile(e.dataTransfer.files?.[0]);
                }}
                onClick={() => fileRef.current?.click()}
                className="flex cursor-pointer flex-col items-center justify-center rounded-xl border border-dashed border-white/15 bg-ink-850 px-4 py-10 text-center transition hover:border-signal-info/50"
              >
                <span className="text-sm font-medium text-slate-300">
                  {image ? image.name : "Drop a screenshot, or click to choose a file"}
                </span>
                <span className="mt-1 text-[11px] text-slate-500">
                  PNG, JPG or WebP · up to 4 MB · OCR runs on the server
                </span>
                <input
                  ref={fileRef}
                  type="file"
                  accept="image/png,image/jpeg,image/webp"
                  className="hidden"
                  onChange={(e) => onFile(e.target.files?.[0])}
                />
              </div>
              {image && (
                // eslint-disable-next-line @next/next/no-img-element
                <img
                  src={image.dataUrl}
                  alt="Screenshot to analyze"
                  className="mt-3 max-h-56 rounded-xl border border-white/10"
                />
              )}
            </div>
          )}
        </div>

        <div className="mt-4 flex flex-wrap items-center gap-3">
          <button type="submit" disabled={!canSubmit} className="btn-primary">
            {loading ? "Analyzing…" : "Analyze"}
          </button>

          <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-500">
            <span>Try a sample scam:</span>
            {SAMPLES.map((sample) => (
              <button
                key={sample.id}
                type="button"
                onClick={() => loadSample(sample.id)}
                className="rounded-lg border border-white/10 px-2.5 py-1 text-slate-300 transition hover:border-signal-info/40 hover:text-white"
                title={sample.blurb}
              >
                {sample.label}
              </button>
            ))}
          </div>
        </div>

        {error && (
          <p className="mt-3 rounded-xl border border-signal-danger/30 bg-signal-danger/10 px-3 py-2 text-[13px] text-signal-danger">
            {error}
          </p>
        )}
      </form>

      {loading && (
        <div className="mt-5 space-y-3">
          {["Matching manipulation patterns", "Tracing link redirects and domain age", "Scoring and explaining"].map(
            (step, i) => (
              <div
                key={step}
                className="flex items-center gap-3 rounded-xl border border-white/5 bg-ink-900/60 px-4 py-3 text-[13px] text-slate-400"
                style={{ animationDelay: `${i * 150}ms` }}
              >
                <span className="h-2 w-2 animate-pulse rounded-full bg-signal-info" />
                {step}
              </div>
            ),
          )}
        </div>
      )}

      {result && !loading && (
        <ResultView result={result} content={analyzed} onReset={reset} />
      )}
    </section>
  );
}

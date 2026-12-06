import { NextResponse } from "next/server";
import { analyze, AnalyzeError } from "@/lib/analyze";
import { acquireSlot, checkRateLimit, releaseSlot } from "@/lib/security/limits";
import { assertSameOrigin, clientKey, readBodyLimited, RequestRejected } from "@/lib/security/request";
import type { AnalyzeRequest, InputType } from "@/lib/types";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const VALID_TYPES: InputType[] = ["text", "url", "image"];

/** Every response is private, uncached and not sniffable. */
function json(body: unknown, status: number, extra?: Record<string, string>) {
  return NextResponse.json(body, {
    status,
    headers: {
      "cache-control": "no-store, no-cache, must-revalidate, private",
      "x-content-type-options": "nosniff",
      "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
      ...extra,
    },
  });
}

export async function POST(request: Request) {
  try {
    assertSameOrigin(request);
  } catch (error) {
    const status = error instanceof RequestRejected ? error.status : 403;
    return json({ error: "Request rejected." }, status);
  }

  const limit = checkRateLimit(clientKey(request));
  if (!limit.allowed) {
    return json({ error: "Too many checks. Please wait a moment and try again." }, 429, {
      "retry-after": String(limit.retryAfter),
    });
  }

  if (!acquireSlot()) {
    return json({ error: "The analyzer is busy. Try again in a few seconds." }, 503, {
      "retry-after": "5",
    });
  }

  try {
    let text: string;
    try {
      text = await readBodyLimited(request);
    } catch (error) {
      const status = error instanceof RequestRejected ? error.status : 400;
      return json({ error: status === 413 ? "Request body is too large." : "Malformed request." }, status);
    }

    let body: Partial<AnalyzeRequest>;
    try {
      body = JSON.parse(text) as Partial<AnalyzeRequest>;
    } catch {
      return json({ error: "Request body must be JSON." }, 400);
    }

    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return json({ error: "Request body must be a JSON object." }, 400);
    }

    const inputType = body.input_type;
    if (!inputType || !VALID_TYPES.includes(inputType)) {
      return json({ error: 'input_type must be one of "text", "url" or "image".' }, 400);
    }

    const content = typeof body.content === "string" ? body.content : null;
    const imageBase64 = typeof body.image_base64 === "string" ? body.image_base64 : null;

    if (inputType !== "image" && !content?.trim()) {
      return json({ error: "content is required." }, 400);
    }
    if (inputType === "image" && !imageBase64) {
      return json({ error: "image_base64 is required for image input." }, 400);
    }

    const result = await analyze({
      input_type: inputType,
      content,
      image_base64: imageBase64,
    });

    return json(result, 200);
  } catch (error) {
    if (error instanceof AnalyzeError) {
      return json({ error: error.message }, error.status);
    }
    // Never echo internal details or user content to the client.
    const requestId = crypto.randomUUID();
    console.error(`[analyze] failed request=${requestId} name=${error instanceof Error ? error.name : "unknown"}`);
    return json({ error: "Analysis failed. Please try again." }, 500, {
      "x-request-id": requestId,
    });
  } finally {
    releaseSlot();
  }
}

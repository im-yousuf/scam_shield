import dns from "node:dns";
import http from "node:http";
import https from "node:https";
import { isPublicAddress } from "./ip";

export interface ProbeResult {
  status: number;
  location: string | null;
}

const USER_AGENT = "AIScamShield/1.0 (+metadata-only; no-js)";

type LookupCb = (
  err: NodeJS.ErrnoException | null,
  address: string,
  family: number,
) => void;

/**
 * Resolves at connect time and refuses to hand a private address back to the socket
 * layer. This is what actually defeats DNS rebinding: the check happens on the exact
 * address the connection is about to use, not on an earlier lookup.
 */
function guardedLookup(hostname: string, _options: unknown, callback: LookupCb): void {
  dns.lookup(hostname, { all: true, verbatim: true }, (error, addresses) => {
    if (error) {
      callback(error, "", 0);
      return;
    }
    const list = addresses as { address: string; family: number }[];
    const safe = list.filter((entry) => isPublicAddress(entry.address));
    if (safe.length === 0) {
      callback(Object.assign(new Error("Blocked non-public address"), { code: "EBLOCKED" }), "", 0);
      return;
    }
    callback(null, safe[0].address, safe[0].family);
  });
}

/**
 * Performs a single HEAD request (never GET, so no response body is ever downloaded)
 * with a hard timeout, no redirect following and no connection reuse.
 */
export function probe(url: URL, timeoutMs: number): Promise<ProbeResult> {
  return new Promise((resolve, reject) => {
    const transport = url.protocol === "https:" ? https : http;
    const port = url.port ? Number(url.port) : url.protocol === "https:" ? 443 : 80;

    let settled = false;
    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      fn();
    };

    const request = transport.request(
      {
        protocol: url.protocol,
        hostname: url.hostname,
        port,
        path: `${url.pathname}${url.search}`,
        method: "HEAD",
        agent: false,
        headers: {
          "user-agent": USER_AGENT,
          accept: "text/html,*/*;q=0.5",
          connection: "close",
        },
        // Node's typings expect LookupFunction; the guard matches its runtime contract.
        lookup: guardedLookup as unknown as http.RequestOptions["lookup"],
      },
      (response) => {
        const status = response.statusCode ?? 0;
        const location = response.headers.location ?? null;
        response.destroy();
        finish(() => resolve({ status, location }));
      },
    );

    request.setTimeout(timeoutMs, () => {
      request.destroy(Object.assign(new Error("Timeout"), { code: "ETIMEDOUT" }));
    });
    request.on("error", (error) => finish(() => reject(error)));
    request.end();
  });
}

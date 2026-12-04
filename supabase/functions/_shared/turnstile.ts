// Cloudflare Turnstile verification for the exchange Edge Function, through
// the siteverify API:
// https://developers.cloudflare.com/turnstile/get-started/server-side-validation/

const SITEVERIFY_URL =
  "https://challenges.cloudflare.com/turnstile/v0/siteverify";
/** As for Google's calls: a hung siteverify is a plain Error (503), not the
 * platform's 504 after 150 s. */
const TIMEOUT_MS = 5_000;

/** Machine-readable reason a check failed, for the exchange endpoint's logs. */
export type TurnstileFailure =
  | "bad_token"
  | "token_expired"
  | "challenge_mismatch";

export class TurnstileError extends Error {
  readonly reason: TurnstileFailure;

  constructor(reason: TurnstileFailure) {
    super(`Turnstile verification failed: ${reason}`);
    this.name = "TurnstileError";
    this.reason = reason;
  }
}

export interface TurnstileInput {
  /** The token the widget passed to its `callback`. */
  token: string;
  /** The widget's secret key. */
  secret: string;
  /** The challenge the app rendered the widget with, as `cData`. */
  challenge: string;
  /** For tests. */
  fetch?: typeof globalThis.fetch;
}

/**
 * Asks siteverify about `token` and returns the hostname the widget ran on.
 * Throws `TurnstileError` when Cloudflare rejects the token or it carries
 * another challenge, and a plain `Error` for anything else (a wrong secret,
 * Cloudflare failing, or a call that takes over 5 seconds).
 */
export async function verifyTurnstile(
  { token, secret, challenge, fetch = globalThis.fetch }: TurnstileInput,
): Promise<string> {
  const response = await fetch(SITEVERIFY_URL, {
    method: "POST",
    body: new URLSearchParams({ secret, response: token }),
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  const result = await response.json().catch(() => {
    throw new Error(`siteverify failed: HTTP ${response.status}`);
  });
  if (result.success !== true) {
    const codes = result["error-codes"];
    // Never issued for this site key; or spent already, or over 5 minutes old.
    if (codes?.includes("invalid-input-response")) {
      throw new TurnstileError("bad_token");
    }
    if (codes?.includes("timeout-or-duplicate")) {
      throw new TurnstileError("token_expired");
    }
    // invalid-input-secret, internal-error, ...: not the browser's fault.
    throw new Error(
      `siteverify failed: HTTP ${response.status}: ${JSON.stringify(codes)}`,
    );
  }
  // Fail closed: a missing challenge would otherwise match a token without
  // cData, such as the ones Cloudflare's test keys give.
  if (!challenge || result.cdata !== challenge) {
    throw new TurnstileError("challenge_mismatch");
  }
  return result.hostname;
}

// Requires a valid App Check token in your own Edge Functions, for the ones
// that never reach Postgres through RLS (sending email, calling a paid API).
// The token is checked by app_check.verified() itself, through the
// public.app_check_verified() wrapper over the Data API: no second copy of the
// check, and no database driver.

/**
 * How long a valid token is trusted without asking Postgres again. A token
 * revoked, or expired, while an instance has it cached still passes there for
 * up to this long.
 */
const CACHE_TTL_MS = 60_000;
/** Most tokens cached per instance. When full, the oldest entry goes. */
const CACHE_MAX = 1000;
/** How long to wait for Postgres before answering 503. */
const CHECK_TIMEOUT_MS = 5_000;

// SHA-256 of the token (base64) -> when to ask Postgres again. Only valid
// tokens are cached, so random tokens from an attacker cannot push them out.
// shortcut: requests that arrive together before the first answer each ask
// Postgres; share the pending check if bursts of new tokens show up in load.
const cache = new Map<string, number>();

export interface RequireAppCheckOptions {
  /** Defaults to `SUPABASE_URL`, which every Edge Function has. */
  supabaseUrl?: string;
  /**
   * A key with the `anon` role: defaults to the `default` key of
   * `SUPABASE_PUBLISHABLE_KEYS`, or else `SUPABASE_ANON_KEY`.
   */
  apiKey?: string;
  /** For tests. */
  fetch?: typeof globalThis.fetch;
  /** For tests: the current time in milliseconds. */
  now?: number;
  /**
   * Requires a limited-use token (`getLimitedUseToken()` in the app) in the
   * `x-app-check-limited-use` header instead, and uses it up through
   * `app_check.consume()`: the same token is refused after that. Checked in
   * Postgres on every call, never cached. A normal token is refused, with
   * `limited_use_token_required`.
   */
  consume?: boolean;
  /**
   * Added to every response it returns, such as your function's CORS headers:
   * a browser hides a 401 without them from the app (Flutter web).
   */
  headers?: HeadersInit;
}

/**
 * Returns `null` when the request's `x-app-check` header holds a valid token,
 * or with `consume`, when `x-app-check-limited-use` holds an unused one.
 * Otherwise returns the response to send: 401 when the token is missing or
 * invalid (`app_check_required`, or `limited_use_token_required` with
 * `consume`), 503 when it cannot be checked (the client should keep its
 * token and retry), and 204 with `headers` to a CORS preflight (`OPTIONS`).
 */
export async function requireAppCheck(
  req: Request,
  {
    supabaseUrl,
    apiKey,
    fetch = globalThis.fetch,
    now = Date.now(),
    consume = false,
    headers,
  }: RequireAppCheckOptions = {},
): Promise<Response | null> {
  // A browser's CORS preflight never carries the token, and a 401 to it fails
  // the call it asks for. Answered, never null: the function does not run.
  if (req.method === "OPTIONS") {
    return new Response(null, { status: 204, headers });
  }
  const deny = (status: 401 | 503, error: string) =>
    Response.json({ error }, { status, headers });
  // Not app_check_required, which tells the app to drop its normal token.
  const required = consume
    ? "limited_use_token_required"
    : "app_check_required";
  const header = consume ? "x-app-check-limited-use" : "x-app-check";
  const token = req.headers.get(header);
  if (!token) return deny(401, required);

  const key = btoa(String.fromCharCode(
    ...new Uint8Array(
      await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token)),
    ),
  ));
  if (!consume) {
    if ((cache.get(key) ?? 0) > now) return null;
    cache.delete(key);
  }

  let valid: unknown;
  try {
    supabaseUrl ??= Deno.env.get("SUPABASE_URL");
    // Read only when not passed: a caller with explicit options may run
    // without env access. A project with no publishable key yet has {} there.
    if (apiKey == null) {
      const keys = Deno.env.get("SUPABASE_PUBLISHABLE_KEYS");
      apiKey = (keys ? JSON.parse(keys).default : undefined) ||
        Deno.env.get("SUPABASE_ANON_KEY");
    }
    if (!supabaseUrl || !apiKey) {
      throw new Error("SUPABASE_URL or the publishable key is not set");
    }
    // PostgREST puts the forwarded header in request.headers, where
    // verified() and consume() read it. POST, not GET: a read replica load
    // balancer sends it to the primary, which has a token the moment it is
    // issued, and consume() needs a read-write transaction.
    const response = await fetch(
      `${supabaseUrl}/rest/v1/rpc/${
        consume ? "app_check_consume" : "app_check_verified"
      }`,
      {
        method: "POST",
        headers: {
          apikey: apiKey,
          // As the Flutter client: an sb_ key is not a JWT, and Supabase
          // rejects it as a Bearer token.
          ...(apiKey.startsWith("sb_")
            ? {}
            : { authorization: `Bearer ${apiKey}` }),
          "content-type": "application/json",
          // The wrapper is in public, whichever schema the Data API lists
          // first.
          "content-profile": "public",
          [header]: token,
        },
        body: "{}",
        // A hung database is a 503 too, not a request held until the limit.
        signal: AbortSignal.timeout(CHECK_TIMEOUT_MS),
      },
    );
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}: ${await response.text()}`);
    }
    valid = await response.json();
  } catch (error) {
    console.error("requireAppCheck: cannot check the token:", error);
    return deny(503, "app_check_unavailable");
  }
  if (valid === false) return deny(401, required);
  if (valid !== true) {
    console.error("requireAppCheck: unexpected answer:", valid);
    return deny(503, "app_check_unavailable");
  }

  if (consume) return null;
  if (cache.size >= CACHE_MAX) cache.delete(cache.keys().next().value!);
  cache.set(key, now + CACHE_TTL_MS);
  return null;
}

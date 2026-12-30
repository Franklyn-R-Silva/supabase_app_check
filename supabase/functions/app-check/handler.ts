// The app-check Edge Function: hands out single-use challenges and exchanges a
// Play Integrity token, an App Attest attestation/assertion or a Cloudflare
// Turnstile token bound to one (or a debug token, without one) for an App Check
// token, or a limited-use one for app_check.consume(). The HTTP contract is in
// docs/reference.md ("HTTP contract"). The database is reached through the
// service_role-only public wrappers in supabase/app_check.sql, over PostgREST
// rpc.
import {
  APP_VERDICTS,
  type AppVerdict,
  decodeIntegrityToken,
  DEVICE_VERDICTS,
  type DeviceVerdict,
  PlayIntegrityError,
  type ServiceAccount,
  verifyVerdict,
} from "../_shared/play_integrity.ts";
import {
  AppAttestError,
  verifyAssertion,
  verifyAttestation,
} from "../_shared/app_attest.ts";
import { TurnstileError, verifyTurnstile } from "../_shared/turnstile.ts";

/** Lifetime of an App Check token, passed to app_check_issue_token. */
const TOKEN_TTL_SECONDS = 3600;
/** Lifetime of a limited-use token: it is for one call, made right away. */
const LIMITED_USE_TTL_SECONDS = 300;
/** How long to wait for the database before answering 503. */
const RPC_TIMEOUT_MS = 5_000;
/** 4x a real App Attest attestation request (about 7.5 KB), the largest body. */
const MAX_BODY_BYTES = 32 * 1024;
/** Requests per minute from one address, both routes together: 30 exchanges,
 * the per-IP rate Supabase Auth allows for token refreshes. */
const DEFAULT_RATE_LIMIT = 60;
/** Shortest APP_CHECK_DEBUG_TOKENS entry: 128 random bits in hex (`openssl
 * rand -hex 16`). uuidgen gives 36 characters, `openssl rand -base64 32` 44;
 * anything shorter is likely typed by hand, and guessable. */
const MIN_DEBUG_TOKEN_LENGTH = 32;
/** An app version as the metrics store it; anything else is "unknown". It
 * lands in a table, so it is short and has only the characters versions use
 * (1.2.3+42). */
const APP_VERSION = /^[0-9A-Za-z._+-]{1,32}$/;
/** For Flutter web, a cross-origin caller: the browser asks before it sends
 * apikey or JSON, and hides Date, which the client measures the token's
 * lifetime against, unless it is exposed. */
const CORS = {
  "access-control-allow-origin": "*",
  "access-control-allow-headers":
    "authorization, x-client-info, apikey, content-type",
  "access-control-allow-methods": "POST",
  "access-control-expose-headers": "date",
};

let warnedNoClientIp = false;

// The Supabase Edge Runtime's global; plain Deno (the tests) has none.
const edgeRuntime = (globalThis as {
  EdgeRuntime?: { waitUntil(promise: Promise<unknown>): void };
}).EdgeRuntime;

export interface Deps {
  /** Reads a secret. Defaults to `Deno.env.get`. */
  env?: (name: string) => string | undefined;
  /** For PostgREST, Google and Cloudflare. Defaults to the global `fetch`. */
  fetch?: typeof globalThis.fetch;
  /** Defaults to the current time. */
  now?: Date;
  /** Keeps the instance alive for the metrics write, which runs after the
   * response. Defaults to `EdgeRuntime.waitUntil`. */
  waitUntil?: (promise: Promise<unknown>) => void;
}

/** What an exchange is counted under, filled in as the exchange learns it. */
interface Labels {
  platform: string;
  appVersion: string;
}

const appVersion = (value: unknown) =>
  typeof value === "string" && APP_VERSION.test(value) ? value : "unknown";

/** The client's fault: 400 for a malformed request, 401 for an untrusted
 * one, 413 for a body too large, 429 past the rate limit. */
class Refusal extends Error {
  constructor(
    readonly status: 400 | 401 | 413 | 429,
    readonly reason: string,
    readonly retryAfter?: number,
  ) {
    super(reason);
  }
}

const json = (
  status: number,
  body: unknown,
  headers: Record<string, string> = {},
) => Response.json(body, { status, headers: { ...CORS, ...headers } });

const utf8 = (s: string) => new TextEncoder().encode(s);
const hex = (bytes: Uint8Array) =>
  Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
// bytea in PostgREST's JSON, both ways: "\x" and lowercase hex.
const bytea = (bytes: Uint8Array) => `\\x${hex(bytes)}`;

function fromBytea(value: unknown): Uint8Array {
  if (typeof value !== "string" || !/^\\x(?:[0-9a-f]{2})*$/.test(value)) {
    throw new Error(`unexpected bytea from PostgREST: ${value}`);
  }
  return Uint8Array.from(
    value.slice(2).match(/../g) ?? [],
    (h) => parseInt(h, 16),
  );
}

export async function handle(
  req: Request,
  {
    env = (name) => Deno.env.get(name),
    fetch = globalThis.fetch,
    now = new Date(),
    waitUntil = (promise) => edgeRuntime?.waitUntil(promise),
  }: Deps = {},
): Promise<Response> {
  const route = new URL(req.url).pathname.split("/").pop();
  if (route !== "challenge" && route !== "exchange") {
    return json(404, { error: "not_found" });
  }
  if (req.method === "OPTIONS") {
    // Echoed: a client that adds its own (a tracing client's sentry-trace)
    // would fail a fixed list, and treat it as being offline.
    const asked = req.headers.get("access-control-request-headers");
    return new Response(null, {
      status: 204,
      headers: asked
        ? { ...CORS, "access-control-allow-headers": asked }
        : CORS,
    });
  }
  if (req.method !== "POST") return json(405, { error: "method_not_allowed" });

  const labels: Labels = { platform: "unknown", appVersion: "unknown" };
  let response: Response;
  let verdict: string;
  try {
    await rateLimit(req, env, fetch, now);
    if (route === "challenge") {
      const challenge = await rpc(env, fetch, "app_check_issue_challenge", {});
      return json(200, { challenge });
    }
    response = await exchange(req, env, fetch, now, labels);
    verdict = labels.platform === "debug" ? "debug" : "verified";
  } catch (error) {
    const refusal = error instanceof PlayIntegrityError ||
        error instanceof AppAttestError || error instanceof TurnstileError
      ? new Refusal(401, error.reason)
      : error;
    if (refusal instanceof Refusal) {
      console.warn(`app-check: ${refusal.status} ${refusal.reason}`);
      response = json(
        refusal.status,
        // Only the log and the metrics tell it apart: anyone could otherwise
        // learn whether production takes debug tokens.
        {
          error: refusal.reason === "debug_disabled"
            ? "unknown_debug_token"
            : refusal.reason,
        },
        refusal.retryAfter ? { "retry-after": String(refusal.retryAfter) } : {},
      );
      verdict = `rejected:${refusal.reason}`;
    } else {
      // Misconfiguration, Google, Cloudflare or the database: never the
      // device's fault.
      // Same answer as requireAppCheck(): keep your state and retry later.
      console.error("app-check:", error);
      response = json(503, { error: "app_check_unavailable" });
      verdict = "unavailable";
    }
  }
  // Not a 429: the rate limit keeps a flood away from the database, and
  // counting what it refuses would bring the flood back.
  if (route === "exchange" && verdict !== "rejected:rate_limited") {
    waitUntil(countExchange(env, fetch, labels, verdict));
  }
  return response;
}

/** Counts the exchange in app_check.exchange_counts. Never throws: a failed
 * write is logged, and the exchange's response is already decided. */
async function countExchange(
  env: (name: string) => string | undefined,
  fetch: typeof globalThis.fetch,
  labels: Labels,
  verdict: string,
): Promise<void> {
  try {
    await rpc(env, fetch, "app_check_count_exchange", {
      p_platform: labels.platform,
      p_app_version: labels.appVersion,
      p_verdict: verdict,
    });
  } catch (error) {
    console.error("app-check: metrics:", error);
  }
}

async function exchange(
  req: Request,
  env: (name: string) => string | undefined,
  fetch: typeof globalThis.fetch,
  now: Date,
  labels: Labels,
): Promise<Response> {
  const body = await readJson(req);
  const field = (name: string): string | undefined => {
    const value = body?.[name];
    return typeof value === "string" && value !== "" ? value : undefined;
  };
  const base64 = (name: string): Uint8Array | undefined => {
    const value = field(name);
    try {
      return value === undefined
        ? undefined
        : Uint8Array.from(atob(value), (c) => c.charCodeAt(0));
    } catch {
      throw new Refusal(400, "bad_request");
    }
  };
  const platform = field("platform") ?? "";
  if (["android", "ios", "web", "debug"].includes(platform)) {
    labels.platform = platform;
  }
  // The app's choice, checked like any exchange; anything but true is normal.
  const limitedUse = body?.limitedUse === true;
  const ttl = limitedUse ? LIMITED_USE_TTL_SECONDS : TOKEN_TTL_SECONDS;

  const issue = async (
    appId: string,
    platform: "android" | "ios" | "web" | "debug",
  ) => {
    // The app's own word, so counted only once it is verified: a rejected
    // client cannot fill the table with versions of its choosing. Android's
    // comes from Google's verdict instead.
    if (platform !== "android") {
      labels.appVersion = appVersion(body?.appVersion);
    }
    const token = await rpc(env, fetch, "app_check_issue_token", {
      p_app_id: appId,
      p_platform: platform,
      p_ttl: `${ttl} seconds`,
      // Only when set, so a database from before it still issues normal ones.
      ...(limitedUse ? { p_limited_use: true } : {}),
    });
    // From the request's start, so a little before the database's own expiry.
    const expiresAt = new Date(now.getTime() + ttl * 1000);
    return json(200, { token, expiresAt: expiresAt.toISOString() });
  };

  // No challenge: it stops a captured attestation from being replayed, and a
  // debug token is a secret its holder can send any number of times anyway.
  if (platform === "debug") {
    const debugToken = field("debugToken");
    if (!debugToken) throw new Refusal(400, "bad_request");
    await checkDebugToken(env, debugToken);
    return await issue("debug", "debug");
  }

  const challenge = field("challenge");
  if (!challenge) throw new Refusal(400, "bad_request");

  // Checked first and consumed once, before Google, Apple or Cloudflare is
  // asked.
  const consume = async () => {
    const ok = await rpc(env, fetch, "app_check_consume_challenge", {
      p_challenge: challenge,
    });
    if (ok !== true) throw new Refusal(401, "bad_challenge");
  };

  switch (platform) {
    case "android": {
      const integrityToken = field("integrityToken");
      if (!integrityToken) throw new Refusal(400, "bad_request");
      const config = androidConfig(env);
      await consume();
      const requestHash = hex(
        new Uint8Array(
          await crypto.subtle.digest("SHA-256", utf8(challenge)),
        ),
      );
      const payload = await decodeIntegrityToken({
        integrityToken,
        packageName: config.packageName,
        serviceAccount: config.serviceAccount,
        fetch,
      });
      // Signed by Google, so counted for rejected verdicts too. A string, and
      // only when appRecognitionVerdict is not UNEVALUATED.
      labels.appVersion = appVersion(
        (payload as { appIntegrity?: { versionCode?: unknown } } | undefined)
          ?.appIntegrity?.versionCode,
      );
      verifyVerdict({ ...config, payload, requestHash, now });
      return await issue(config.packageName, "android");
    }

    case "ios": {
      const keyId = base64("keyId");
      const attestation = base64("attestation");
      const assertion = base64("assertion");
      // A key id and exactly one of attestation (new key) or assertion.
      if (!keyId || !attestation === !assertion) {
        throw new Refusal(400, "bad_request");
      }
      const appId = secret(env, "APP_ATTEST_APP_ID");
      const environment = env("APP_ATTEST_ENVIRONMENT") || "production";
      if (environment !== "production" && environment !== "development") {
        throw new Error(
          "APP_ATTEST_ENVIRONMENT must be production or development",
        );
      }
      await consume();
      const p_key_id = bytea(keyId);

      if (attestation) {
        const { publicKey } = verifyAttestation({
          attestationObject: attestation,
          keyId,
          challenge: utf8(challenge),
          appId,
          production: environment === "production",
          now,
        });
        // false when the key is already stored: it keeps its counter.
        await rpc(env, fetch, "app_check_store_app_attest_key", {
          p_key_id,
          p_app_id: appId,
          p_public_key: bytea(publicKey),
        });
      } else {
        const [key] = await rpc(env, fetch, "app_check_app_attest_key", {
          p_key_id,
        }) as { public_key: unknown; counter: number }[];
        if (!key) throw new Refusal(401, "unknown_key");
        const { counter } = verifyAssertion({
          assertion: assertion!,
          clientData: utf8(challenge),
          publicKey: fromBytea(key.public_key),
          previousCounter: key.counter,
          appId,
        });
        // Only moves forward: a concurrent assertion with this counter got it.
        const moved = await rpc(
          env,
          fetch,
          "app_check_update_app_attest_counter",
          { p_key_id, p_counter: counter },
        );
        if (moved !== true) throw new Refusal(401, "counter_replay");
      }
      return await issue(appId, "ios");
    }

    case "web": {
      const turnstileToken = field("turnstileToken");
      if (!turnstileToken) throw new Refusal(400, "bad_request");
      const turnstileSecret = secret(env, "TURNSTILE_SECRET_KEY");
      await consume();
      // The page's hostname, one of the widget's allowed hostnames.
      const hostname = await verifyTurnstile({
        token: turnstileToken,
        secret: turnstileSecret,
        challenge,
        fetch,
      });
      return await issue(hostname, "web");
    }

    default:
      throw new Refusal(400, "bad_request");
  }
}

/** The JSON body, or undefined if it is not JSON. Reads at most
 * MAX_BODY_BYTES, whatever Content-Length says, then refuses with 413. */
async function readJson(
  req: Request,
): Promise<Record<string, unknown> | undefined> {
  const chunks: Uint8Array[] = [];
  let size = 0;
  for await (const chunk of req.body ?? []) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) throw new Refusal(413, "body_too_large");
    chunks.push(chunk);
  }
  try {
    return JSON.parse(await new Blob(chunks).text());
  } catch {
    return undefined;
  }
}

/** Counts the request against the client's address; 429 past the limit. */
async function rateLimit(
  req: Request,
  env: (name: string) => string | undefined,
  fetch: typeof globalThis.fetch,
  now: Date,
): Promise<void> {
  // Cloudflare, in front of the Supabase platform, sets it to the address the
  // request came from, replacing what the client sent (documented for the
  // Data API, not for Edge Functions: see docs/reference.md). Not
  // x-forwarded-for: the client's own value comes first in it.
  const ip = req.headers.get("cf-connecting-ip");
  if (!ip) {
    // Self-hosted or local: no address to trust, so no limit. Verification
    // is unchanged.
    if (!warnedNoClientIp) {
      console.warn(
        "app-check: no cf-connecting-ip header, requests are not rate limited",
      );
      warnedNoClientIp = true;
    }
    return;
  }
  const limit = Number(env("APP_CHECK_RATE_LIMIT") || DEFAULT_RATE_LIMIT);
  if (!Number.isInteger(limit) || limit < 1) {
    throw new Error(
      "APP_CHECK_RATE_LIMIT must be a whole number of requests per minute, 1 or more",
    );
  }
  // Keyed: a plain hash of one of the 2^32 IPv4 addresses is easy to reverse.
  const key = await crypto.subtle.importKey(
    "raw",
    utf8(serviceRoleKey(env)),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const ipHash = await crypto.subtle.sign("HMAC", key, utf8(subnet(ip)));
  const count = await rpc(env, fetch, "app_check_count_request", {
    p_ip_hash: bytea(new Uint8Array(ipHash)),
  });
  // null > limit is false: anything but a number must fail closed, as a 503.
  if (typeof count !== "number") {
    throw new Error(
      `app_check_count_request returned ${JSON.stringify(count)}`,
    );
  }
  if (count > limit) {
    // Until the minute the database counts in is over, by this clock.
    throw new Refusal(429, "rate_limited", 60 - now.getUTCSeconds());
  }
}

/** What the rate limit counts: an IPv6 client can use any address in its
 * /64, so the /64; an IPv4 address as it is. */
function subnet(ip: string): string {
  // IPv4, also when written as IPv4-mapped IPv6 (::ffff:192.0.2.1).
  if (ip.includes(".")) return ip.slice(ip.lastIndexOf(":") + 1);
  const [head, tail] = ip.split("::").map((part) =>
    part ? part.split(":") : []
  );
  const groups = tail
    ? [...head, ...Array(8 - head.length - tail.length).fill("0"), ...tail]
    : head;
  return groups.slice(0, 4).map((g) => parseInt(g, 16).toString(16)).join(":");
}

/** Refuses unless `token` is one of the comma-separated APP_CHECK_DEBUG_TOKENS;
 * none set means debug is off. Never compared as strings: verify() checks the
 * token against each entry's HMAC-SHA256 under a key made for this call. It
 * compares in constant time, and a MAC under a key nobody else has would leak
 * nothing through timing anyway (the "double HMAC" comparison). */
async function checkDebugToken(
  env: (name: string) => string | undefined,
  token: string,
): Promise<void> {
  const entries = (env("APP_CHECK_DEBUG_TOKENS") ?? "").split(",")
    .map((entry) => entry.trim()).filter(Boolean);
  if (entries.length === 0) throw new Refusal(401, "debug_disabled");
  const short = entries.findIndex((e) => e.length < MIN_DEBUG_TOKEN_LENGTH);
  if (short !== -1) {
    // Its position, never its value: the log must not leak a token.
    throw new Error(
      `APP_CHECK_DEBUG_TOKENS entry ${short + 1} is too short`,
    );
  }
  const key = await crypto.subtle.generateKey(
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );
  for (const entry of entries) {
    const mac = await crypto.subtle.sign("HMAC", key, utf8(entry));
    if (await crypto.subtle.verify("HMAC", key, mac, utf8(token))) return;
  }
  throw new Refusal(401, "unknown_debug_token");
}

function secret(
  env: (name: string) => string | undefined,
  name: string,
): string {
  const value = env(name);
  if (!value) throw new Error(`missing secret ${name}`);
  return value;
}

/** The default secret key of SUPABASE_SECRET_KEYS, else the legacy
 * SUPABASE_SERVICE_ROLE_KEY, as requireAppCheck() picks the publishable key.
 * Both act as service_role. */
function serviceRoleKey(env: (name: string) => string | undefined): string {
  const keys = env("SUPABASE_SECRET_KEYS");
  let key: string | undefined;
  try {
    key = keys ? JSON.parse(keys).default : undefined;
  } catch {
    // Not JSON.parse's own message, which can quote the secret.
    throw new Error("SUPABASE_SECRET_KEYS must be a JSON object");
  }
  // A project with no secret key yet has {} there.
  return key || secret(env, "SUPABASE_SERVICE_ROLE_KEY");
}

function androidConfig(env: (name: string) => string | undefined) {
  const packageName = secret(env, "PLAY_INTEGRITY_PACKAGE_NAME");
  const certificateSha256Digest = secret(
    env,
    "PLAY_INTEGRITY_CERTIFICATE_DIGEST",
  );
  // Play Console shows the digest in hex; Google's verdict has base64url.
  if (!/^[A-Za-z0-9_-]{43}$/.test(certificateSha256Digest)) {
    throw new Error(
      "PLAY_INTEGRITY_CERTIFICATE_DIGEST must be the certificate's SHA-256 in base64url without padding (43 characters), not hex",
    );
  }
  const requiredDeviceVerdict = (env("PLAY_INTEGRITY_DEVICE_VERDICT") ||
    "MEETS_DEVICE_INTEGRITY") as DeviceVerdict;
  if (!DEVICE_VERDICTS.includes(requiredDeviceVerdict)) {
    throw new Error(
      `PLAY_INTEGRITY_DEVICE_VERDICT must be one of ${DEVICE_VERDICTS}`,
    );
  }
  const requiredAppVerdict = (env("PLAY_INTEGRITY_APP_VERDICT") ||
    "PLAY_RECOGNIZED") as AppVerdict;
  if (!APP_VERDICTS.includes(requiredAppVerdict)) {
    throw new Error(
      `PLAY_INTEGRITY_APP_VERDICT must be one of ${APP_VERDICTS}`,
    );
  }
  let serviceAccount: Partial<ServiceAccount> | undefined;
  try {
    serviceAccount = JSON.parse(secret(env, "PLAY_INTEGRITY_SERVICE_ACCOUNT"));
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error;
    // Not logged: JSON.parse's message quotes the secret.
  }
  if (
    typeof serviceAccount?.client_email !== "string" ||
    typeof serviceAccount.private_key !== "string"
  ) {
    throw new Error(
      "PLAY_INTEGRITY_SERVICE_ACCOUNT must be the service account's JSON key",
    );
  }
  return {
    packageName,
    certificateSha256Digest,
    requiredDeviceVerdict,
    requiredAppVerdict,
    serviceAccount: serviceAccount as ServiceAccount,
  };
}

/** Calls a public.app_check_* wrapper with serviceRoleKey(). */
async function rpc(
  env: (name: string) => string | undefined,
  fetch: typeof globalThis.fetch,
  fn: string,
  args: Record<string, unknown>,
): Promise<unknown> {
  const url = secret(env, "SUPABASE_URL");
  const key = serviceRoleKey(env);
  const response = await fetch(`${url}/rest/v1/rpc/${fn}`, {
    method: "POST",
    headers: {
      apikey: key,
      // A secret key is not a JWT: Supabase takes it in apikey only.
      ...(key.startsWith("sb_secret_")
        ? {}
        : { authorization: `Bearer ${key}` }),
      "content-type": "application/json",
      // The wrappers are in public, whichever schema the Data API lists first.
      "content-profile": "public",
    },
    body: JSON.stringify(args),
    signal: AbortSignal.timeout(RPC_TIMEOUT_MS),
  });
  if (!response.ok) {
    throw new Error(
      `rpc ${fn} failed: HTTP ${response.status}: ${await response.text()}`,
    );
  }
  return await response.json();
}

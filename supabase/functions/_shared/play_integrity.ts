// Play Integrity verification for the exchange Edge Function. Decodes a
// standard-request token through Google's decodeIntegrityToken API, then checks
// the verdict. Follows
// https://developer.android.com/google/play/integrity/standard and
// https://developer.android.com/google/play/integrity/verdicts

const TOKEN_URL = "https://oauth2.googleapis.com/token";
const SCOPE = "https://www.googleapis.com/auth/playintegrity";
/**
 * Per Google call, so a hung call is a plain Error (503), as the database's
 * calls are, and not the platform's 504 after 150 s. A decode takes well
 * under a second.
 */
const GOOGLE_TIMEOUT_MS = 5_000;
/** How old `requestDetails.timestampMillis` may be. */
const MAX_TOKEN_AGE_MS = 5 * 60_000;
/** Weakest to strongest. */
export const DEVICE_VERDICTS = [
  "MEETS_BASIC_INTEGRITY",
  "MEETS_DEVICE_INTEGRITY",
  "MEETS_STRONG_INTEGRITY",
] as const;

export type DeviceVerdict = typeof DEVICE_VERDICTS[number];

/** Weakest to strongest. Never UNEVALUATED: a replayed token gets it. */
export const APP_VERDICTS = [
  "UNRECOGNIZED_VERSION",
  "PLAY_RECOGNIZED",
] as const;

export type AppVerdict = typeof APP_VERDICTS[number];

/** Machine-readable reason a check failed, for the exchange endpoint's logs. */
export type PlayIntegrityFailure =
  | "bad_token"
  | "bad_format"
  | "package_mismatch"
  | "request_hash_mismatch"
  | "token_expired"
  | "app_not_recognized"
  | "certificate_mismatch"
  | "device_not_trusted";

export class PlayIntegrityError extends Error {
  readonly reason: PlayIntegrityFailure;

  constructor(reason: PlayIntegrityFailure) {
    super(`Play Integrity verification failed: ${reason}`);
    this.name = "PlayIntegrityError";
    this.reason = reason;
  }
}

function check(ok: unknown, reason: PlayIntegrityFailure): asserts ok {
  if (!ok) throw new PlayIntegrityError(reason);
}

const utf8 = (s: string) => new TextEncoder().encode(s);
const base64Url = (bytes: Uint8Array) =>
  btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_")
    .replace(/=+$/, "");

/** The two fields this module needs from the service account's JSON key. */
export interface ServiceAccount {
  client_email: string;
  /** PKCS#8 PEM, as in the JSON key file. */
  private_key: string;
}

let cachedToken:
  | { email: string; token: string; expiresAt: number }
  | undefined;

// OAuth 2.0 for service accounts: a signed JWT exchanged for an access token,
// https://developers.google.com/identity/protocols/oauth2/service-account
async function accessToken(
  { client_email, private_key }: ServiceAccount,
  fetch: typeof globalThis.fetch,
): Promise<string> {
  const now = Date.now();
  if (cachedToken?.email === client_email && cachedToken.expiresAt > now) {
    return cachedToken.token;
  }
  const iat = Math.floor(now / 1000);
  const unsigned = [
    { alg: "RS256", typ: "JWT" },
    { iss: client_email, scope: SCOPE, aud: TOKEN_URL, iat, exp: iat + 3600 },
  ].map((part) => base64Url(utf8(JSON.stringify(part)))).join(".");
  const key = await crypto.subtle.importKey(
    "pkcs8",
    Uint8Array.from(
      atob(private_key.replace(/-----[A-Z ]+-----|\s/g, "")),
      (c) => c.charCodeAt(0),
    ),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    key,
    utf8(unsigned),
  );
  const response = await fetch(TOKEN_URL, {
    method: "POST",
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion: `${unsigned}.${base64Url(new Uint8Array(signature))}`,
    }),
    signal: AbortSignal.timeout(GOOGLE_TIMEOUT_MS),
  });
  if (!response.ok) {
    throw new Error(
      `Google OAuth token request failed: HTTP ${response.status}: ${await response
        .text()}`,
    );
  }
  const { access_token, expires_in } = await response.json();
  // A minute early, so the token cannot expire between this check and Google.
  cachedToken = {
    email: client_email,
    token: access_token,
    expiresAt: now + (expires_in - 60) * 1000,
  };
  return access_token;
}

export interface DecodeInput {
  /** The token from `StandardIntegrityTokenProvider.request()`. */
  integrityToken: string;
  /** The app's package name: Google decodes the token for this package. */
  packageName: string;
  /** A service account of the app's Google Cloud project. */
  serviceAccount: ServiceAccount;
  /** For tests. */
  fetch?: typeof globalThis.fetch;
}

/**
 * Decodes a token with Google's decodeIntegrityToken API and returns its
 * `tokenPayloadExternal`, to pass to `verifyVerdict`. Throws
 * `PlayIntegrityError("bad_token")` when Google rejects the token (HTTP 400),
 * and a plain `Error` for any other failure (credentials, quota, network, or a
 * call to Google that takes over 5 seconds).
 */
export async function decodeIntegrityToken(
  { integrityToken, packageName, serviceAccount, fetch = globalThis.fetch }:
    DecodeInput,
): Promise<unknown> {
  const response = await fetch(
    `https://playintegrity.googleapis.com/v1/${
      encodeURIComponent(packageName)
    }:decodeIntegrityToken`,
    {
      method: "POST",
      headers: {
        authorization: `Bearer ${await accessToken(serviceAccount, fetch)}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ integrity_token: integrityToken }),
      // After the access token is awaited above, so each call gets its own 5 s.
      signal: AbortSignal.timeout(GOOGLE_TIMEOUT_MS),
    },
  );
  if (!response.ok) {
    const detail = await response.text();
    if (response.status === 400) throw new PlayIntegrityError("bad_token");
    throw new Error(
      `decodeIntegrityToken failed: HTTP ${response.status}: ${detail}`,
    );
  }
  return (await response.json()).tokenPayloadExternal;
}

interface Payload {
  requestDetails?: Record<string, unknown>;
  appIntegrity?: Record<string, unknown>;
  deviceIntegrity?: Record<string, unknown>;
}

export interface VerdictInput {
  /** `tokenPayloadExternal`, as `decodeIntegrityToken` returns it. */
  payload: unknown;
  /** The app's package name. */
  packageName: string;
  /**
   * SHA-256 of the app signing certificate, base64url without padding, the
   * form Google uses in `certificateSha256Digest`. Play Console shows it in
   * hex under App integrity > App signing; for an APK installed outside Google
   * Play, it is the certificate `apksigner verify --print-certs` prints.
   */
  certificateSha256Digest: string;
  /** The `requestHash` the app passed to `StandardIntegrityTokenRequest`. */
  requestHash: string;
  /** Weakest device label to accept, or any stronger one. Defaults to MEETS_DEVICE_INTEGRITY. */
  requiredDeviceVerdict?: DeviceVerdict;
  /**
   * Weakest app verdict to accept. Defaults to PLAY_RECOGNIZED;
   * UNRECOGNIZED_VERSION also accepts an app installed outside Google Play. The
   * package name and the certificate are checked either way.
   */
  requiredAppVerdict?: AppVerdict;
  /** Defaults to now. */
  now?: Date;
}

/** Checks a decoded verdict. Throws `PlayIntegrityError`. */
export function verifyVerdict({
  payload,
  packageName,
  certificateSha256Digest,
  requestHash,
  requiredDeviceVerdict = "MEETS_DEVICE_INTEGRITY",
  requiredAppVerdict = "PLAY_RECOGNIZED",
  now = new Date(),
}: VerdictInput): void {
  // Fail closed: a missing challenge would otherwise match a token without one.
  check(requestHash, "request_hash_mismatch");
  const {
    requestDetails: request,
    appIntegrity: app,
    deviceIntegrity: device,
  } = (payload ?? {}) as Payload;
  const timestamp = Number(request?.timestampMillis);
  check(request && app && device && Number.isFinite(timestamp), "bad_format");

  // requestDetails first, as Google asks: this app, this request, recently.
  check(request.requestPackageName === packageName, "package_mismatch");
  check(request.requestHash === requestHash, "request_hash_mismatch");
  check(now.getTime() - timestamp <= MAX_TOKEN_AGE_MS, "token_expired");

  // Google clears the verdicts (UNEVALUATED, no device verdict) of a token
  // decoded repeatedly, not necessarily on the second decode: the replay guard
  // is the single-use challenge in requestHash (#12).
  check(
    APP_VERDICTS.slice(APP_VERDICTS.indexOf(requiredAppVerdict))
      .some((verdict) => verdict === app.appRecognitionVerdict),
    "app_not_recognized",
  );
  check(app.packageName === packageName, "package_mismatch");
  const digests = app.certificateSha256Digest;
  check(
    Array.isArray(digests) && digests.includes(certificateSha256Digest),
    "certificate_mismatch",
  );

  // MEETS_BASIC_INTEGRITY and MEETS_STRONG_INTEGRITY are opt-in labels, so a
  // device that meets device integrity may not list basic: accept stronger.
  const labels = device.deviceRecognitionVerdict;
  check(
    Array.isArray(labels) &&
      DEVICE_VERDICTS.slice(DEVICE_VERDICTS.indexOf(requiredDeviceVerdict))
        .some((label) => labels.includes(label)),
    "device_not_trusted",
  );
}

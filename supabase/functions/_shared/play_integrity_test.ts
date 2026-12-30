// Run with tool/test_deno.sh.
//
// Payloads follow the format in
// https://developer.android.com/google/play/integrity/verdicts. Google's
// servers are replaced by a fake fetch that checks the signed JWT and the
// decode request.
import {
  assert,
  assertEquals,
  assertRejects,
  assertThrows,
} from "jsr:@std/assert@1.0.19";
import {
  type AppVerdict,
  decodeIntegrityToken,
  type DeviceVerdict,
  PlayIntegrityError,
  type PlayIntegrityFailure,
  verifyVerdict,
} from "./play_integrity.ts";

const PACKAGE = "com.example.app";
const DIGEST = "-sYXRdwJA3hvue3mKpYrOZ9zSPC7b4mbgzJmdZEDO5w";
const REQUEST_HASH = "2cp24z6dGFHWRJcGKmTpmHdk8tdJdYsKt7LkNuqDsF4";
const NOW = new Date("2026-12-03T12:00:00Z");

const payload = () => ({
  requestDetails: {
    requestPackageName: PACKAGE,
    requestHash: REQUEST_HASH,
    timestampMillis: String(NOW.getTime() - 2_000),
  },
  appIntegrity: {
    appRecognitionVerdict: "PLAY_RECOGNIZED",
    packageName: PACKAGE,
    certificateSha256Digest: [DIGEST],
    versionCode: "42",
  },
  deviceIntegrity: {
    deviceRecognitionVerdict: ["MEETS_DEVICE_INTEGRITY"] as string[],
  },
  accountDetails: { appLicensingVerdict: "LICENSED" },
});

const verify = (
  p: unknown,
  requiredDeviceVerdict?: DeviceVerdict,
  requiredAppVerdict?: AppVerdict,
) =>
  verifyVerdict({
    payload: p,
    packageName: PACKAGE,
    certificateSha256Digest: DIGEST,
    requestHash: REQUEST_HASH,
    requiredDeviceVerdict,
    requiredAppVerdict,
    now: NOW,
  });

function assertFails(
  reason: PlayIntegrityFailure,
  p: unknown,
  required?: DeviceVerdict,
  requiredApp?: AppVerdict,
) {
  const error = assertThrows(
    () => verify(p, required, requiredApp),
    PlayIntegrityError,
  );
  assertEquals(error.reason, reason);
}

Deno.test("accepts a genuine verdict", () => {
  verify(payload());
});

Deno.test("accepts a stronger device label than required", () => {
  const p = payload();
  p.deviceIntegrity.deviceRecognitionVerdict = [
    "MEETS_BASIC_INTEGRITY",
    "MEETS_DEVICE_INTEGRITY",
    "MEETS_STRONG_INTEGRITY",
  ];
  verify(p);
  // Basic is opt-in: a device that only lists device integrity still meets it.
  verify(payload(), "MEETS_BASIC_INTEGRITY");
});

Deno.test("rejects a weaker device label than required", () => {
  assertFails("device_not_trusted", payload(), "MEETS_STRONG_INTEGRITY");
  const p = payload();
  p.deviceIntegrity.deviceRecognitionVerdict = ["MEETS_BASIC_INTEGRITY"];
  assertFails("device_not_trusted", p);
  p.deviceIntegrity.deviceRecognitionVerdict = ["MEETS_VIRTUAL_INTEGRITY"];
  assertFails("device_not_trusted", p);
});

Deno.test("rejects a device without a verdict", () => {
  const p = payload();
  delete (p.deviceIntegrity as Partial<typeof p.deviceIntegrity>)
    .deviceRecognitionVerdict;
  assertFails("device_not_trusted", p);
});

Deno.test("rejects a malformed payload", () => {
  assertFails("bad_format", undefined);
  assertFails("bad_format", {});
  const { deviceIntegrity: _, ...noDevice } = payload();
  assertFails("bad_format", noDevice);
  const p = payload();
  p.requestDetails.timestampMillis = "yesterday";
  assertFails("bad_format", p);
});

Deno.test("rejects a token for another app or request", () => {
  let p = payload();
  p.requestDetails.requestPackageName = "com.attacker.app";
  assertFails("package_mismatch", p);
  p = payload();
  p.appIntegrity.packageName = "com.attacker.app";
  assertFails("package_mismatch", p);
  p = payload();
  p.requestDetails.requestHash = "another-request";
  assertFails("request_hash_mismatch", p);
});

Deno.test("fails closed without an expected request hash", () => {
  // A challenge lookup that finds nothing must not match a token without one.
  for (const requestHash of [undefined, ""]) {
    const p = payload();
    (p.requestDetails as Record<string, unknown>).requestHash = requestHash;
    const error = assertThrows(
      () =>
        verifyVerdict({
          payload: p,
          packageName: PACKAGE,
          certificateSha256Digest: DIGEST,
          requestHash: requestHash as string,
          now: NOW,
        }),
      PlayIntegrityError,
    );
    assertEquals(error.reason, "request_hash_mismatch");
  }
});

Deno.test("rejects an old token", () => {
  const p = payload();
  p.requestDetails.timestampMillis = String(NOW.getTime() - 5 * 60_000 - 1);
  assertFails("token_expired", p);
});

Deno.test("rejects an app Google Play does not recognize", () => {
  const p = payload();
  p.appIntegrity.appRecognitionVerdict = "UNRECOGNIZED_VERSION";
  assertFails("app_not_recognized", p);
});

Deno.test("UNRECOGNIZED_VERSION, when asked for, accepts only your own signed app", () => {
  const unrecognized = () => {
    const p = payload();
    p.appIntegrity.appRecognitionVerdict = "UNRECOGNIZED_VERSION";
    return p;
  };
  const fails = (reason: PlayIntegrityFailure, p: unknown) =>
    assertFails(reason, p, undefined, "UNRECOGNIZED_VERSION");

  verify(unrecognized(), undefined, "UNRECOGNIZED_VERSION");
  verify(payload(), undefined, "UNRECOGNIZED_VERSION"); // PLAY_RECOGNIZED

  let p = unrecognized();
  p.appIntegrity.certificateSha256Digest = ["another-digest"];
  fails("certificate_mismatch", p);
  p = unrecognized();
  p.appIntegrity.packageName = "com.attacker.app";
  fails("package_mismatch", p);
  p = unrecognized();
  p.deviceIntegrity.deviceRecognitionVerdict = ["MEETS_BASIC_INTEGRITY"];
  fails("device_not_trusted", p);
  // Neither is a verdict on the app, even next to the right certificate.
  for (const verdict of ["UNEVALUATED", undefined]) {
    p = payload();
    (p.appIntegrity as Record<string, unknown>).appRecognitionVerdict = verdict;
    fails("app_not_recognized", p);
  }
});

Deno.test("rejects a replayed token", () => {
  // What Google returns once a token has been decoded repeatedly.
  const p = payload();
  p.appIntegrity = {
    appRecognitionVerdict: "UNEVALUATED",
  } as typeof p.appIntegrity;
  p.deviceIntegrity = {} as typeof p.deviceIntegrity;
  assertFails("app_not_recognized", p);
});

Deno.test("rejects another signing certificate", () => {
  const p = payload();
  p.appIntegrity.certificateSha256Digest = ["another-digest"];
  assertFails("certificate_mismatch", p);
  // A string is not a list: no substring match.
  (p.appIntegrity as Record<string, unknown>).certificateSha256Digest =
    `x${DIGEST}`;
  assertFails("certificate_mismatch", p);
});

const fromBase64Url = (s: string) =>
  Uint8Array.from(
    atob(s.replace(/-/g, "+").replace(/_/g, "/")),
    (c) => c.charCodeAt(0),
  );
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status });

/** A service account with a fresh key, and a fetch that plays Google. */
async function fakeGoogle(
  decode: (init?: RequestInit) => Response | Promise<Response>,
  packageName = PACKAGE,
  decodeUrl =
    `https://playintegrity.googleapis.com/v1/${PACKAGE}:decodeIntegrityToken`,
) {
  const { privateKey, publicKey } = await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  );
  const pkcs8 = new Uint8Array(
    await crypto.subtle.exportKey("pkcs8", privateKey),
  );
  const serviceAccount = {
    // Unique per test: the access token cache is keyed by email.
    client_email: `${crypto.randomUUID()}@example.iam.gserviceaccount.com`,
    private_key: `-----BEGIN PRIVATE KEY-----\n${
      btoa(String.fromCharCode(...pkcs8)).replace(/.{64}/g, "$&\n")
    }\n-----END PRIVATE KEY-----\n`,
  };
  const calls = { token: 0, decode: 0 };
  const fetch: typeof globalThis.fetch = async (input, init) => {
    assert(init?.signal, "a hung Google call must time out");
    const url = String(input);
    if (url === "https://oauth2.googleapis.com/token") {
      calls.token++;
      const form = new URLSearchParams(init?.body as URLSearchParams);
      assertEquals(
        form.get("grant_type"),
        "urn:ietf:params:oauth:grant-type:jwt-bearer",
      );
      const [header, claims, signature] = form.get("assertion")!.split(".");
      assert(
        await crypto.subtle.verify(
          "RSASSA-PKCS1-v1_5",
          publicKey,
          fromBase64Url(signature),
          new TextEncoder().encode(`${header}.${claims}`),
        ),
      );
      const decodePart = (part: string) =>
        JSON.parse(new TextDecoder().decode(fromBase64Url(part)));
      assertEquals(decodePart(header), { alg: "RS256", typ: "JWT" });
      const { iss, scope, aud, iat, exp } = decodePart(claims);
      assertEquals(
        { iss, scope, aud, lifetime: exp - iat },
        {
          iss: serviceAccount.client_email,
          scope: "https://www.googleapis.com/auth/playintegrity",
          aud: "https://oauth2.googleapis.com/token",
          lifetime: 3600,
        },
      );
      return json({ access_token: `token-${calls.token}`, expires_in: 3599 });
    }
    calls.decode++;
    assertEquals(url, decodeUrl);
    assertEquals(init?.method, "POST");
    assertEquals(
      new Headers(init?.headers).get("authorization"),
      `Bearer token-${calls.token}`,
    );
    assertEquals(JSON.parse(String(init?.body)), {
      integrity_token: "integrity-token",
    });
    return decode(init);
  };
  const run = () =>
    decodeIntegrityToken({
      integrityToken: "integrity-token",
      packageName,
      serviceAccount,
      fetch,
    });
  return { calls, run };
}

Deno.test("decodes through Google and reuses the access token", async () => {
  const google = await fakeGoogle(() =>
    json({ tokenPayloadExternal: payload() })
  );
  assertEquals(await google.run(), payload());
  assertEquals(await google.run(), payload());
  assertEquals(google.calls, { token: 1, decode: 2 });
});

Deno.test("asks for a new access token a minute before it expires", async () => {
  const google = await fakeGoogle(() =>
    json({ tokenPayloadExternal: payload() })
  );
  const realNow = Date.now;
  let now = realNow();
  Date.now = () => now;
  try {
    await google.run(); // expires_in: 3599
    now += 3_538_000;
    await google.run();
    assertEquals(google.calls, { token: 1, decode: 2 });
    now += 1_000;
    await google.run();
    assertEquals(google.calls, { token: 2, decode: 3 });
  } finally {
    Date.now = realNow;
  }
});

Deno.test("keeps the package name inside its URL path segment", async () => {
  const google = await fakeGoogle(
    () => json({ tokenPayloadExternal: payload() }),
    "com.example.app/../v2?x=1#",
    "https://playintegrity.googleapis.com/v1/com.example.app%2F..%2Fv2%3Fx%3D1%23:decodeIntegrityToken",
  );
  await google.run();
});

Deno.test("a token Google cannot decode is bad_token", async () => {
  const google = await fakeGoogle(() =>
    json({ error: { code: 400, status: "INVALID_ARGUMENT" } }, 400)
  );
  const error = await assertRejects(google.run, PlayIntegrityError);
  assertEquals(error.reason, "bad_token");
});

Deno.test("other Google failures are plain errors", async () => {
  const google = await fakeGoogle(() =>
    json({ error: { code: 429, status: "RESOURCE_EXHAUSTED" } }, 429)
  );
  const error = await assertRejects(google.run, Error, "HTTP 429");
  assert(!(error instanceof PlayIntegrityError));
});

Deno.test("a Google call that hangs is a plain error after 5 s", async () => {
  const timeout = AbortSignal.timeout;
  const delays: number[] = [];
  // Real timers, but 1 ms instead of 5 s so the test does not wait.
  AbortSignal.timeout = (ms) => (delays.push(ms), timeout.call(AbortSignal, 1));
  try {
    // Never answers: only the abort settles it, as with a real fetch.
    const google = await fakeGoogle(({ signal } = {}) =>
      new Promise<Response>((_, reject) =>
        signal?.addEventListener("abort", () => reject(signal.reason))
      )
    );
    const error = await assertRejects(google.run, Error);
    assert(!(error instanceof PlayIntegrityError)); // 503, not 401
    assertEquals(delays, [5_000, 5_000]); // the OAuth token, then the decode
  } finally {
    AbortSignal.timeout = timeout;
  }
});

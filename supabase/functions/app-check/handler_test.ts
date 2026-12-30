// Run with tool/test_deno.sh.
//
// The handler runs for real, with the real verifiers; PostgREST, Google and
// Cloudflare are a fake fetch. The fake database behaves like supabase/app_check.sql
// (single-use challenges, a counter that only moves forward, requests counted
// per address, all in one minute, exchanges counted), whose own tests
// are in supabase/test/app_check_test.sql. iOS attestations are Apple's real
// ones from the fixtures; assertions are signed here with a fresh P-256 key.
import { assert, assertEquals, assertMatch } from "jsr:@std/assert@1.0.19";
import { concat } from "jsr:@std/bytes@1.0.6";
import { encodeCbor } from "jsr:@std/cbor@0.1.10";
import { p256 } from "npm:@noble/curves@2.4.0/nist.js";
import { hmac } from "npm:@noble/hashes@2.4.0/hmac.js";
import { sha256 } from "npm:@noble/hashes@2.4.0/sha2.js";
import { APP_ID, DEV, NOW } from "../_shared/app_attest_fixtures.ts";
import { handle } from "./handler.ts";

const SUPABASE_URL = "https://project.supabase.co";
const SERVICE_KEY = "service-role-key";
const SECRET_KEY = "sb_secret_default";
const PACKAGE = "com.example.app";
const DIGEST = "-sYXRdwJA3hvue3mKpYrOZ9zSPC7b4mbgzJmdZEDO5w";

const utf8 = (s: string) => new TextEncoder().encode(s);
const b64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));
const hex = (bytes: Uint8Array) =>
  Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
const bytea = (bytes: Uint8Array) => `\\x${hex(bytes)}`;

// Rejections and failures are logged: kept here, for the tests to read.
const logs: string[] = [];
console.warn = console.error = (...args: unknown[]) => {
  logs.push(args.map(String).join(" "));
};

const { privateKey } = await crypto.subtle.generateKey(
  {
    name: "RSASSA-PKCS1-v1_5",
    modulusLength: 2048,
    publicExponent: new Uint8Array([1, 0, 1]),
    hash: "SHA-256",
  },
  true,
  ["sign", "verify"],
);
const SERVICE_ACCOUNT = JSON.stringify({
  client_email: "app-check@example.iam.gserviceaccount.com",
  private_key: `-----BEGIN PRIVATE KEY-----\n${
    b64(new Uint8Array(await crypto.subtle.exportKey("pkcs8", privateKey)))
  }\n-----END PRIVATE KEY-----\n`,
});

const ENV: Record<string, string | undefined> = {
  SUPABASE_URL,
  SUPABASE_SERVICE_ROLE_KEY: SERVICE_KEY,
  PLAY_INTEGRITY_PACKAGE_NAME: PACKAGE,
  PLAY_INTEGRITY_CERTIFICATE_DIGEST: DIGEST,
  PLAY_INTEGRITY_SERVICE_ACCOUNT: SERVICE_ACCOUNT,
  APP_ATTEST_APP_ID: APP_ID,
  APP_ATTEST_ENVIRONMENT: "development",
  TURNSTILE_SECRET_KEY: "turnstile-secret",
};

/** A verdict for `challenge`, as Google decodes it. */
const verdict = (challenge: string) => ({
  requestDetails: {
    requestPackageName: PACKAGE,
    requestHash: hex(sha256(utf8(challenge))),
    timestampMillis: String(NOW.getTime() - 2_000),
  },
  appIntegrity: {
    appRecognitionVerdict: "PLAY_RECOGNIZED",
    packageName: PACKAGE,
    certificateSha256Digest: [DIGEST],
    versionCode: "42" as string | undefined,
  },
  deviceIntegrity: { deviceRecognitionVerdict: ["MEETS_DEVICE_INTEGRITY"] },
});

type Key = { app_id: string; public_key: string; counter: number };

/** A fake PostgREST, Google and Cloudflare behind one fetch, and the handler
 * on top. */
function backend(env = ENV, now = NOW) {
  const db = {
    challenges: new Set<string>(),
    keys: new Map<string, Key>(),
    tokens: [] as Record<string, unknown>[],
    /** Requests per p_ip_hash, all in one minute. */
    counts: new Map<string, number>(),
    /** The apikey headers PostgREST got. */
    apikeys: new Set<string>(),
    /** rpc names called, in order, except app_check_count_exchange. */
    calls: [] as string[],
    /** Exchanges counted, as "platform appVersion verdict". */
    metrics: [] as string[],
    /** rpc names that fail with HTTP 500. */
    down: new Set<string>(),
    /** rpc names answered with this body instead. */
    fixed: new Map<string, unknown>(),
    /** rpc names that never answer. */
    hung: new Set<string>(),
  };
  const google = { calls: 0, status: 200, payload: undefined as unknown };
  /** siteverify: `answer` for every token, and the tokens it was asked about. */
  const cloudflare = { tokens: [] as string[], answer: {} as unknown };

  const respond = (
    url: string,
    init?: RequestInit,
  ): Response | Promise<Response> => {
    if (url === "https://oauth2.googleapis.com/token") {
      return Response.json({ access_token: "access", expires_in: 3600 });
    }
    if (url.startsWith("https://playintegrity.googleapis.com/")) {
      google.calls++;
      return google.status === 200
        ? Response.json({ tokenPayloadExternal: google.payload })
        : Response.json({ error: {} }, { status: google.status });
    }
    if (url === "https://challenges.cloudflare.com/turnstile/v0/siteverify") {
      const form = new URLSearchParams(init?.body as URLSearchParams);
      assertEquals(form.get("secret"), env.TURNSTILE_SECRET_KEY);
      cloudflare.tokens.push(form.get("response")!);
      return Response.json(cloudflare.answer);
    }
    const prefix = `${SUPABASE_URL}/rest/v1/rpc/`;
    assert(url.startsWith(prefix), url);
    const headers = new Headers(init?.headers);
    assertEquals(init?.method, "POST");
    const apikey = headers.get("apikey")!;
    db.apikeys.add(apikey);
    // A legacy service_role key is also the bearer token; a secret key, which
    // is not a JWT, goes in apikey only.
    assertEquals(
      headers.get("authorization"),
      apikey.startsWith("sb_secret_") ? null : `Bearer ${apikey}`,
    );
    assertEquals(headers.get("content-type"), "application/json");
    // The wrappers are in public, whichever schema the Data API lists first.
    assertEquals(headers.get("content-profile"), "public");
    assert(init?.signal, "a hung database must time out");
    const fn = url.slice(prefix.length);
    const args = JSON.parse(String(init?.body));
    // Not in calls: every exchange ends with one.
    if (fn !== "app_check_count_exchange") db.calls.push(fn);
    if (db.hung.has(fn)) return new Promise(() => {});
    if (db.down.has(fn)) return new Response("down", { status: 500 });
    if (db.fixed.has(fn)) return Response.json(db.fixed.get(fn));
    if (fn === "app_check_count_exchange") {
      db.metrics.push(
        `${args.p_platform} ${args.p_app_version} ${args.p_verdict}`,
      );
      return Response.json(db.metrics.length);
    }

    const key = db.keys.get(args.p_key_id);
    switch (fn) {
      case "app_check_count_request": {
        const count = (db.counts.get(args.p_ip_hash) ?? 0) + 1;
        db.counts.set(args.p_ip_hash, count);
        return Response.json(count);
      }
      case "app_check_issue_challenge": {
        const challenge = crypto.randomUUID();
        db.challenges.add(challenge);
        return Response.json(challenge);
      }
      case "app_check_consume_challenge":
        return Response.json(db.challenges.delete(args.p_challenge));
      case "app_check_store_app_attest_key":
        if (key) return Response.json(false);
        db.keys.set(args.p_key_id, {
          app_id: args.p_app_id,
          public_key: args.p_public_key,
          counter: 0,
        });
        return Response.json(true);
      case "app_check_app_attest_key":
        return Response.json(
          key ? [{ public_key: key.public_key, counter: key.counter }] : [],
        );
      case "app_check_update_app_attest_counter":
        if (!key || !(key.counter < args.p_counter)) {
          return Response.json(false);
        }
        key.counter = args.p_counter;
        return Response.json(true);
      case "app_check_issue_token":
        db.tokens.push(args);
        return Response.json(`token-${db.tokens.length}`);
    }
    throw new Error(`unexpected rpc ${fn}`);
  };
  const fetch: typeof globalThis.fetch = (input, init) =>
    Promise.resolve(respond(String(input), init));
  /** What the handler handed to waitUntil: the metrics writes. */
  const pending: Promise<unknown>[] = [];

  /** The handler's response; `ip` is what Cloudflare would put in cf-connecting-ip. */
  const send = (route: string, body?: unknown, method = "POST", ip?: string) =>
    handle(
      new Request(`http://localhost/app-check/${route}`, {
        method,
        headers: ip ? { "cf-connecting-ip": ip } : {},
        body: body === undefined
          ? undefined
          : typeof body === "string" || body instanceof ReadableStream
          ? body
          : JSON.stringify(body),
      }),
      {
        env: (name) => env[name],
        fetch,
        now,
        waitUntil: (promise) => pending.push(promise),
      },
    );
  /** The response, once the metrics write after it is done too. */
  const call = async (...args: Parameters<typeof send>) => {
    const response = await send(...args);
    const result = { status: response.status, body: await response.json() };
    await Promise.all(pending);
    return result;
  };
  /** A challenge the fake database knows, without calling the handler. */
  const challenge = (value: string = crypto.randomUUID()) => {
    db.challenges.add(value);
    return value;
  };
  return { db, google, cloudflare, pending, send, call, challenge };
}

const TOKEN = (n: number) => ({
  token: `token-${n}`,
  expiresAt: new Date(NOW.getTime() + 3600_000).toISOString(),
});
const unavailable = { status: 503, body: { error: "app_check_unavailable" } };

// --- challenge route --------------------------------------------------------

Deno.test("challenge: a new single-use challenge from the database", async () => {
  const { db, call } = backend();
  const { status, body } = await call("challenge");
  assertEquals(status, 200);
  assertEquals(db.calls, ["app_check_issue_challenge"]);
  assert(db.challenges.has(body.challenge));
});

Deno.test("unknown routes are 404, other methods 405", async () => {
  const { db, call } = backend();
  assertEquals((await call("tokens", {})).status, 404);
  assertEquals((await call("challenge", undefined, "GET")).status, 405);
  assertEquals((await call("exchange", undefined, "GET")).status, 405);
  assertEquals(db.calls, []);
});

Deno.test("CORS: a browser gets the preflight, and every answer with Date exposed", async () => {
  const { db, pending, send } = backend();
  const preflight = await send("exchange", undefined, "OPTIONS");
  assertEquals(preflight.status, 204);
  assertEquals(Object.fromEntries(preflight.headers), {
    "access-control-allow-origin": "*",
    "access-control-allow-headers":
      "authorization, x-client-info, apikey, content-type",
    "access-control-allow-methods": "POST",
    "access-control-expose-headers": "date",
  });
  // A client that adds its own headers (a tracing client's sentry-trace)
  // gets them allowed.
  const asked = "authorization, apikey, content-type, sentry-trace, baggage";
  const echoed = await handle(
    new Request("http://localhost/app-check/challenge", {
      method: "OPTIONS",
      headers: { "access-control-request-headers": asked },
    }),
  );
  assertEquals(echoed.status, 204);
  assertEquals(echoed.headers.get("access-control-allow-headers"), asked);
  assertEquals(echoed.headers.get("access-control-allow-origin"), "*");
  assertEquals(echoed.headers.get("access-control-allow-credentials"), null);
  assertEquals(db.calls, []);

  for (
    const response of [
      await send("challenge"),
      await send("exchange", {}), // 400
      await send("tokens", {}), // 404
    ]
  ) {
    assertEquals(response.headers.get("access-control-allow-origin"), "*");
    assertEquals(response.headers.get("access-control-expose-headers"), "date");
    await response.body?.cancel();
  }
  await Promise.all(pending);
});

// --- Android ----------------------------------------------------------------

Deno.test("android: a genuine verdict gets a token, once per challenge", async () => {
  const { db, google, call } = backend();
  const { body: { challenge } } = await call("challenge");
  google.payload = verdict(challenge);
  const request = { platform: "android", challenge, integrityToken: "t" };

  assertEquals(await call("exchange", request), {
    status: 200,
    body: TOKEN(1),
  });
  assertEquals(db.tokens, [
    { p_app_id: PACKAGE, p_platform: "android", p_ttl: "3600 seconds" },
  ]);
  assertEquals(db.calls, [
    "app_check_issue_challenge",
    "app_check_consume_challenge",
    "app_check_issue_token",
  ]);

  // The same challenge again: refused before Google is asked.
  assertEquals(await call("exchange", request), {
    status: 401,
    body: { error: "bad_challenge" },
  });
  assertEquals(google.calls, 1);
  assertEquals(db.tokens.length, 1);
});

Deno.test("android: a rejected verdict is 401 with its reason", async () => {
  const { db, google, challenge, call } = backend();
  const exchange = (c: string) =>
    call("exchange", {
      platform: "android",
      challenge: c,
      integrityToken: "t",
    });

  const c1 = challenge();
  const virtual = verdict(c1);
  virtual.deviceIntegrity.deviceRecognitionVerdict = [
    "MEETS_VIRTUAL_INTEGRITY",
  ];
  google.payload = virtual;
  assertEquals(await exchange(c1), {
    status: 401,
    body: { error: "device_not_trusted" },
  });

  // A genuine token bound to another challenge.
  google.payload = verdict(challenge());
  assertEquals(await exchange(challenge()), {
    status: 401,
    body: { error: "request_hash_mismatch" },
  });

  google.status = 400; // Google cannot decode it
  assertEquals(await exchange(challenge()), {
    status: 401,
    body: { error: "bad_token" },
  });
  assertEquals(db.tokens, []);
  assert(logs.includes("app-check: 401 bad_token"));
});

Deno.test("android: PLAY_INTEGRITY_APP_VERDICT lets in an app from outside Google Play", async () => {
  const exchange = async (appVerdict: string | undefined) => {
    const { google, challenge, call } = backend({
      ...ENV,
      PLAY_INTEGRITY_APP_VERDICT: appVerdict,
    });
    const c = challenge();
    const payload = verdict(c);
    payload.appIntegrity.appRecognitionVerdict = "UNRECOGNIZED_VERSION";
    google.payload = payload;
    return await call("exchange", {
      platform: "android",
      challenge: c,
      integrityToken: "t",
    });
  };

  for (const appVerdict of [undefined, "", "PLAY_RECOGNIZED"]) {
    assertEquals(await exchange(appVerdict), {
      status: 401,
      body: { error: "app_not_recognized" },
    });
  }
  assertEquals(await exchange("UNRECOGNIZED_VERSION"), {
    status: 200,
    body: TOKEN(1),
  });
});

Deno.test("limitedUse: true gets a single-use token for 5 minutes, after the same checks", async () => {
  const { db, google, challenge, call } = backend();
  const exchange = (c: string, limitedUse: unknown) => {
    google.payload = verdict(c);
    return call("exchange", {
      platform: "android",
      challenge: c,
      integrityToken: "t",
      limitedUse,
    });
  };

  const c = challenge();
  assertEquals(await exchange(c, true), {
    status: 200,
    body: {
      token: "token-1",
      expiresAt: new Date(NOW.getTime() + 300_000).toISOString(),
    },
  });
  // Its challenge is used up like any other.
  assertEquals(await exchange(c, true), {
    status: 401,
    body: { error: "bad_challenge" },
  });
  // Anything but true is a normal token.
  for (const limitedUse of ["true", 1, null]) {
    assertEquals(await exchange(challenge(), limitedUse), {
      status: 200,
      body: TOKEN(db.tokens.length),
    });
  }
  const normal = {
    p_app_id: PACKAGE,
    p_platform: "android",
    p_ttl: "3600 seconds",
  };
  assertEquals(db.tokens, [
    { ...normal, p_ttl: "300 seconds", p_limited_use: true },
    normal,
    normal,
    normal,
  ]);
});

// --- iOS ----------------------------------------------------------------------

const DEV_CHALLENGE = new TextDecoder().decode(DEV.challenge);
const attestation = (challenge: string) => ({
  platform: "ios",
  challenge,
  keyId: b64(DEV.keyId),
  attestation: b64(DEV.attestation),
});

Deno.test("ios: the first exchange stores the attested key, counter 0", async () => {
  const { db, challenge, call } = backend();
  assertEquals(await call("exchange", attestation(challenge(DEV_CHALLENGE))), {
    status: 200,
    body: TOKEN(1),
  });
  const key = db.keys.get(bytea(DEV.keyId))!;
  assertEquals([key.app_id, key.counter], [APP_ID, 0]);
  assertEquals(key.public_key.length, 2 + 65 * 2); // \x and a 65-byte point
  assertEquals(db.tokens, [
    { p_app_id: APP_ID, p_platform: "ios", p_ttl: "3600 seconds" },
  ]);
});

Deno.test("ios: a rejected attestation is 401 with its reason, key not stored", async () => {
  // Signed for another challenge than the one consumed.
  let { db, challenge, call } = backend();
  assertEquals(await call("exchange", attestation(challenge())), {
    status: 401,
    body: { error: "nonce_mismatch" },
  });
  assertEquals(db.keys.size, 0);

  // A development key where production is required.
  ({ db, challenge, call } = backend({
    ...ENV,
    APP_ATTEST_ENVIRONMENT: "production",
  }));
  assertEquals(await call("exchange", attestation(challenge(DEV_CHALLENGE))), {
    status: 401,
    body: { error: "aaguid_mismatch" },
  });
  assertEquals([db.keys.size, db.tokens.length], [0, 0]);
});

Deno.test("ios: attesting a stored key again does not reset its counter", async () => {
  const { db, challenge, call } = backend();
  await call("exchange", attestation(challenge(DEV_CHALLENGE)));
  db.keys.get(bytea(DEV.keyId))!.counter = 7;
  assertEquals(
    (await call("exchange", attestation(challenge(DEV_CHALLENGE))))
      .status,
    200,
  );
  assertEquals(db.keys.get(bytea(DEV.keyId))!.counter, 7);
});

// An App Attest key of our own: Apple's key id is the SHA-256 of the point.
const secretKey = p256.utils.randomSecretKey();
const publicKey = p256.getPublicKey(secretKey, false);
const keyId = sha256(publicKey);

/** An assertion over `challenge`, signed the way App Attest does. */
function assertion(challenge: string, counter: number) {
  const authenticatorData = new Uint8Array(37);
  authenticatorData.set(sha256(utf8(APP_ID)));
  new DataView(authenticatorData.buffer).setUint32(33, counter);
  const nonce = sha256(concat([authenticatorData, sha256(utf8(challenge))]));
  const signature = p256.sign(sha256(nonce), secretKey, {
    prehash: false,
    format: "der",
  });
  return {
    platform: "ios",
    challenge,
    keyId: b64(keyId),
    assertion: b64(encodeCbor({ signature, authenticatorData })),
  };
}

function withKey() {
  const fake = backend();
  fake.db.keys.set(bytea(keyId), {
    app_id: APP_ID,
    public_key: bytea(publicKey),
    counter: 0,
  });
  return fake;
}

Deno.test("ios: assertions verify against the stored key and move its counter", async () => {
  const { db, challenge, call } = withKey();
  const counter = () => db.keys.get(bytea(keyId))!.counter;

  assertEquals(await call("exchange", assertion(challenge(), 1)), {
    status: 200,
    body: TOKEN(1),
  });
  assertEquals(counter(), 1);
  assertEquals(db.calls, [
    "app_check_consume_challenge",
    "app_check_app_attest_key",
    "app_check_update_app_attest_counter",
    "app_check_issue_token",
  ]);

  // The same counter again, with a fresh challenge.
  assertEquals(await call("exchange", assertion(challenge(), 1)), {
    status: 401,
    body: { error: "counter_replay" },
  });
  assertEquals((await call("exchange", assertion(challenge(), 5))).status, 200);
  assertEquals(counter(), 5);
  assertEquals(db.tokens.length, 2);
});

Deno.test("ios: of two concurrent assertions with one counter, one gets a token", async () => {
  const { db, challenge, call } = withKey();
  const results = await Promise.all([
    call("exchange", assertion(challenge(), 1)),
    call("exchange", assertion(challenge(), 1)),
  ]);
  assertEquals(results.map((r) => r.status).sort(), [200, 401]);
  assertEquals(results.find((r) => r.status === 401)!.body, {
    error: "counter_replay",
  });
  // Both read counter 0 and verified: the conditional update decided.
  assertEquals(
    db.calls.filter((c) => c === "app_check_update_app_attest_counter").length,
    2,
  );
  assertEquals(db.tokens.length, 1);
});

Deno.test("ios: an assertion for another challenge or an unknown key is 401", async () => {
  const { db, challenge, call } = withKey();
  const signedForOther = {
    ...assertion(challenge(), 1),
    challenge: challenge(),
  };
  assertEquals(await call("exchange", signedForOther), {
    status: 401,
    body: { error: "bad_signature" },
  });

  const unknown = { ...assertion(challenge(), 1), keyId: b64(DEV.keyId) };
  assertEquals(await call("exchange", unknown), {
    status: 401,
    body: { error: "unknown_key" },
  });
  assertEquals([db.keys.get(bytea(keyId))!.counter, db.tokens.length], [0, 0]);
});

// --- web ----------------------------------------------------------------------

/** What siteverify answers for a token the widget made with `challenge` as
 * cData (none with Cloudflare's test keys). */
const passed = (challenge?: string) => ({
  success: true,
  hostname: "app.example.com",
  "error-codes": [],
  cdata: challenge,
});
const web = (challenge: string) => ({
  platform: "web",
  challenge,
  turnstileToken: "t",
});

Deno.test("web: a Turnstile token for the challenge gets a token, once per challenge", async () => {
  const { db, cloudflare, call } = backend();
  const { body: { challenge } } = await call("challenge");
  cloudflare.answer = passed(challenge);

  assertEquals(await call("exchange", web(challenge)), {
    status: 200,
    body: TOKEN(1),
  });
  assertEquals(db.tokens, [
    { p_app_id: "app.example.com", p_platform: "web", p_ttl: "3600 seconds" },
  ]);
  assertEquals(db.calls, [
    "app_check_issue_challenge",
    "app_check_consume_challenge",
    "app_check_issue_token",
  ]);

  // The same challenge again: refused before Cloudflare is asked.
  assertEquals(await call("exchange", web(challenge)), {
    status: 401,
    body: { error: "bad_challenge" },
  });
  assertEquals(cloudflare.tokens, ["t"]);
});

Deno.test("web: app_id is the hostname siteverify reports, never one the client sends", async () => {
  const { db, cloudflare, challenge, call } = backend();
  const c = challenge();
  cloudflare.answer = passed(c);
  const forged = {
    ...web(c),
    hostname: "attacker.example",
    appId: "attacker.example",
    app_id: "attacker.example",
    p_app_id: "attacker.example",
  };
  assertEquals((await call("exchange", forged)).status, 200);
  assertEquals(db.tokens.map((t) => t.p_app_id), ["app.example.com"]);
});

Deno.test("web: limitedUse: true gets a 5-minute limited-use token, as on mobile", async () => {
  const { db, cloudflare, challenge, call } = backend();
  const c = challenge();
  cloudflare.answer = passed(c);
  assertEquals(await call("exchange", { ...web(c), limitedUse: true }), {
    status: 200,
    body: {
      token: "token-1",
      expiresAt: new Date(NOW.getTime() + 300_000).toISOString(),
    },
  });
  assertEquals(db.tokens, [{
    p_app_id: "app.example.com",
    p_platform: "web",
    p_ttl: "300 seconds",
    p_limited_use: true,
  }]);
});

Deno.test("web: a token Cloudflare rejects, or made for another challenge, is 401", async () => {
  const { db, cloudflare, challenge, call } = backend();
  const exchange = async (answer: unknown) => {
    cloudflare.answer = answer;
    return (await call("exchange", web(challenge()))).body.error;
  };
  assertEquals(
    await exchange({
      success: false,
      "error-codes": ["invalid-input-response"],
    }),
    "bad_token",
  );
  assertEquals(
    await exchange({ success: false, "error-codes": ["timeout-or-duplicate"] }),
    "token_expired",
  );
  assertEquals(await exchange(passed(challenge())), "challenge_mismatch");
  assertEquals(await exchange(passed()), "challenge_mismatch"); // test keys
  assertEquals(db.tokens, []);
  assert(logs.includes("app-check: 401 challenge_mismatch"));
});

Deno.test("web: a wrong secret or Cloudflare failing is a 503, not the browser's fault", async () => {
  const { db, cloudflare, challenge, call } = backend();
  for (
    const answer of [
      { success: false, "error-codes": ["invalid-input-secret"] },
      { success: false, "error-codes": ["internal-error"] },
    ]
  ) {
    cloudflare.answer = answer;
    assertEquals(await call("exchange", web(challenge())), unavailable);
  }
  assertEquals(db.tokens, []);
});

// --- debug --------------------------------------------------------------------

const DEBUG_TOKEN = "0f6a3c2e-6b1d-4c8e-9a57-3e2d1f0b9c84"; // uuidgen
const OTHER_DEBUG_TOKEN = "q8Jx2mV0bT6nR4sW1yZ7cA3dF5gH9kL0pN2uE4iO6r8="; // openssl rand -base64 32
const debugEnv = (tokens?: string) => ({
  ...ENV,
  APP_CHECK_DEBUG_TOKENS: tokens,
});
const debug = (debugToken: unknown) => ({ platform: "debug", debugToken });

Deno.test("debug: a listed token gets a debug token, without a challenge", async () => {
  const { db, call } = backend(
    debugEnv(` ${OTHER_DEBUG_TOKEN} , ${DEBUG_TOKEN},`),
  );
  for (const token of [DEBUG_TOKEN, OTHER_DEBUG_TOKEN]) {
    assertEquals((await call("exchange", debug(token))).status, 200);
  }
  assertEquals(db.tokens, [
    { p_app_id: "debug", p_platform: "debug", p_ttl: "3600 seconds" },
    { p_app_id: "debug", p_platform: "debug", p_ttl: "3600 seconds" },
  ]);
  assertEquals(db.calls, ["app_check_issue_token", "app_check_issue_token"]);
});

Deno.test("debug: compared by HMAC verify(), in constant time, never as strings", async () => {
  const verified: { algorithm: unknown; mac: number; data: unknown }[] = [];
  const original = crypto.subtle.verify;
  crypto.subtle.verify = (algorithm, key, signature, data) => {
    verified.push({ algorithm, mac: signature.byteLength, data });
    return original.call(crypto.subtle, algorithm, key, signature, data);
  };
  const { call } = backend(debugEnv(`${OTHER_DEBUG_TOKEN},${DEBUG_TOKEN}`));
  try {
    assertEquals((await call("exchange", debug(DEBUG_TOKEN))).status, 200);
    assertEquals((await call("exchange", debug("x".repeat(36)))).status, 401);
  } finally {
    crypto.subtle.verify = original;
  }
  // The token against each entry's 32-byte MAC, until one matches.
  assertEquals(verified, [
    { algorithm: "HMAC", mac: 32, data: utf8(DEBUG_TOKEN) },
    { algorithm: "HMAC", mac: 32, data: utf8(DEBUG_TOKEN) },
    { algorithm: "HMAC", mac: 32, data: utf8("x".repeat(36)) },
    { algorithm: "HMAC", mac: 32, data: utf8("x".repeat(36)) },
  ]);
});

Deno.test("debug: an unlisted token is 401 unknown_debug_token, not logged", async () => {
  const { db, call } = backend(debugEnv(DEBUG_TOKEN));
  logs.length = 0;
  for (
    const token of [
      OTHER_DEBUG_TOKEN,
      DEBUG_TOKEN.slice(0, -1) + "5", // the last character differs
      DEBUG_TOKEN.slice(0, -1), // a prefix
      `${DEBUG_TOKEN}0`,
      DEBUG_TOKEN.toUpperCase(),
      ` ${DEBUG_TOKEN}`,
    ]
  ) {
    assertEquals(await call("exchange", debug(token)), {
      status: 401,
      body: { error: "unknown_debug_token" },
    }, token);
    assert(!logs.some((line) => line.includes(token.trim())), "token logged");
  }
  assertEquals([db.calls, db.tokens], [[], []]);
  assert(logs.includes("app-check: 401 unknown_debug_token"));
});

Deno.test("debug: without APP_CHECK_DEBUG_TOKENS it is off, and answers as for an unknown token", async () => {
  for (const tokens of [undefined, "", " , "]) {
    const { db, call } = backend(debugEnv(tokens));
    logs.length = 0;
    // Not debug_disabled: anyone could learn whether debug is on.
    assertEquals(await call("exchange", debug(DEBUG_TOKEN)), {
      status: 401,
      body: { error: "unknown_debug_token" },
    }, JSON.stringify(tokens));
    assertEquals(db.calls, []);
    // The log and the metrics still tell the two apart.
    assert(logs.includes("app-check: 401 debug_disabled"));
    assertEquals(db.metrics, ["debug unknown rejected:debug_disabled"]);
  }
});

Deno.test("debug: an entry under 32 characters is a 503 that names its position, not its value", async () => {
  const { db, google, challenge, call } = backend(
    debugEnv(`${DEBUG_TOKEN}, s3cr3t-but-short`),
  );
  logs.length = 0;
  // Even for a listed token: the whole list is misconfigured.
  assertEquals(await call("exchange", debug(DEBUG_TOKEN)), unavailable);
  assert(logs.some((line) => line.includes("APP_CHECK_DEBUG_TOKENS entry 2")));
  assert(!logs.some((line) => line.includes("s3cr3t")), "secret logged");
  assertEquals(db.tokens, []);

  // Android and iOS are not affected.
  const c = challenge();
  google.payload = verdict(c);
  assertEquals(
    (await call("exchange", {
      platform: "android",
      challenge: c,
      integrityToken: "t",
    })).status,
    200,
  );
});

Deno.test("debug: the rate limit applies", async () => {
  const { db, call } = backend({
    ...debugEnv(DEBUG_TOKEN),
    APP_CHECK_RATE_LIMIT: "1",
  });
  const exchange = () => call("exchange", debug(DEBUG_TOKEN), "POST", IP);
  assertEquals((await exchange()).status, 200);
  assertEquals(await exchange(), {
    status: 429,
    body: { error: "rate_limited" },
  });
  assertEquals(db.calls, [
    "app_check_count_request",
    "app_check_issue_token",
    "app_check_count_request",
  ]);
});

// --- both platforms -----------------------------------------------------------

Deno.test("an unknown, used or expired challenge is 401 before Google or Apple", async () => {
  const { db, google, call } = backend();
  google.payload = verdict(DEV_CHALLENGE);
  for (
    const request of [
      { platform: "android", challenge: DEV_CHALLENGE, integrityToken: "t" },
      attestation(DEV_CHALLENGE),
    ]
  ) {
    assertEquals(await call("exchange", request), {
      status: 401,
      body: { error: "bad_challenge" },
    });
  }
  assertEquals([google.calls, db.keys.size, db.tokens.length], [0, 0, 0]);
});

Deno.test("a consumed-challenge answer other than true is a refusal", async () => {
  for (const answer of [null, 1, "true", {}]) {
    const { db, google, call, challenge } = backend();
    const c = challenge();
    google.payload = verdict(c);
    db.fixed.set("app_check_consume_challenge", answer);
    assertEquals(
      await call("exchange", {
        platform: "android",
        challenge: c,
        integrityToken: "t",
      }),
      { status: 401, body: { error: "bad_challenge" } },
      JSON.stringify(answer),
    );
    assertEquals(db.tokens.length, 0);
  }
});

Deno.test("a malformed request is 400 and leaves the challenge unused", async () => {
  const { db, challenge, call } = backend();
  const c = challenge();
  const ios = { platform: "ios", challenge: c, keyId: b64(DEV.keyId) };
  for (
    const body of [
      "not json",
      "[]",
      "null",
      {},
      { platform: "web", challenge: c },
      { platform: "android", challenge: c },
      { platform: "android", integrityToken: "t" },
      { platform: "android", challenge: 42, integrityToken: "t" },
      { platform: "android", challenge: "", integrityToken: "t" },
      ios,
      { ...ios, keyId: undefined, assertion: "AAAA" },
      { ...ios, attestation: "AAAA", assertion: "AAAA" },
      { ...ios, assertion: "not base64!" },
      { ...ios, keyId: "s_134MbeEEZDZKCvOTf-jZgNhpoDwdXZ8cKfTym8FUg" }, // base64url
      { platform: "web", turnstileToken: "t" },
      { platform: "web", challenge: c, turnstileToken: 42 },
      { platform: "debug", challenge: c },
      { platform: "debug", debugToken: 42 },
      { platform: "debug", debugToken: "" },
    ]
  ) {
    assertEquals(await call("exchange", body), {
      status: 400,
      body: { error: "bad_request" },
    }, JSON.stringify(body));
  }
  assertEquals(db.calls, []);
  assert(db.challenges.has(c));
});

Deno.test("missing or invalid secrets are a 503 that names them", async () => {
  const cases: [Record<string, string | undefined>, string][] = [
    [{ SUPABASE_URL: undefined }, "SUPABASE_URL"],
    [{ SUPABASE_SERVICE_ROLE_KEY: "" }, "SUPABASE_SERVICE_ROLE_KEY"],
    [{ SUPABASE_SECRET_KEYS: '{"default": "s3cr3t"' }, "SUPABASE_SECRET_KEYS"],
    [{ PLAY_INTEGRITY_PACKAGE_NAME: undefined }, "PLAY_INTEGRITY_PACKAGE_NAME"],
    [
      { PLAY_INTEGRITY_CERTIFICATE_DIGEST: "FA:C6:17:45" },
      "PLAY_INTEGRITY_CERTIFICATE_DIGEST",
    ],
    [
      { PLAY_INTEGRITY_SERVICE_ACCOUNT: undefined },
      "PLAY_INTEGRITY_SERVICE_ACCOUNT",
    ],
    [
      { PLAY_INTEGRITY_SERVICE_ACCOUNT: '{"private_key": "s3cr3t"' },
      "PLAY_INTEGRITY_SERVICE_ACCOUNT",
    ],
    [
      { PLAY_INTEGRITY_DEVICE_VERDICT: "MEETS_VIRTUAL_INTEGRITY" },
      "PLAY_INTEGRITY_DEVICE_VERDICT",
    ],
    [
      { PLAY_INTEGRITY_APP_VERDICT: "UNEVALUATED" },
      "PLAY_INTEGRITY_APP_VERDICT",
    ],
    [{ APP_ATTEST_APP_ID: undefined }, "APP_ATTEST_APP_ID"],
    [{ APP_ATTEST_ENVIRONMENT: "staging" }, "APP_ATTEST_ENVIRONMENT"],
    [{ TURNSTILE_SECRET_KEY: undefined }, "TURNSTILE_SECRET_KEY"],
  ];
  for (const [change, name] of cases) {
    const { db, google, cloudflare, challenge, call } = backend({
      ...ENV,
      ...change,
    });
    const c = challenge(DEV_CHALLENGE);
    const request = name.startsWith("PLAY_INTEGRITY")
      ? { platform: "android", challenge: c, integrityToken: "t" }
      : name.startsWith("TURNSTILE")
      ? web(c)
      : attestation(c);
    logs.length = 0;
    assertEquals(await call("exchange", request), {
      status: 503,
      body: { error: "app_check_unavailable" },
    }, name);
    assert(logs.some((line) => line.includes(name)), name);
    assert(!logs.some((line) => line.includes("s3cr3t")), "secret logged");
    // Nothing was used up or asked for.
    assert(db.challenges.has(c), name);
    assertEquals(
      [db.calls, google.calls, cloudflare.tokens],
      [[], 0, []],
      name,
    );
  }
  const { call } = backend({ ...ENV, SUPABASE_URL: undefined });
  assertEquals((await call("challenge")).status, 503);
});

Deno.test("Google or the database failing is a 503, not the device's fault", async () => {
  const android = (fake: ReturnType<typeof backend>) => {
    const c = fake.challenge();
    fake.google.payload = verdict(c);
    return fake.call("exchange", {
      platform: "android",
      challenge: c,
      integrityToken: "t",
    });
  };

  let fake = backend();
  fake.google.status = 429; // quota
  assertEquals(await android(fake), unavailable);
  fake.google.status = 503;
  assertEquals(await android(fake), unavailable);

  for (
    const fn of [
      "app_check_consume_challenge",
      "app_check_issue_token",
    ]
  ) {
    fake = backend();
    fake.db.down.add(fn);
    assertEquals(await android(fake), unavailable, fn);
  }
  for (
    const fn of [
      "app_check_app_attest_key",
      "app_check_update_app_attest_counter",
    ]
  ) {
    fake = withKey();
    fake.db.down.add(fn);
    assertEquals(
      await fake.call("exchange", assertion(fake.challenge(), 1)),
      unavailable,
      fn,
    );
  }
  fake = backend();
  fake.db.down.add("app_check_store_app_attest_key");
  assertEquals(
    await fake.call("exchange", attestation(fake.challenge(DEV_CHALLENGE))),
    unavailable,
  );
  fake = backend();
  fake.db.down.add("app_check_issue_challenge");
  assertEquals(await fake.call("challenge"), unavailable);
});

// --- abuse: rate limit and body size ------------------------------------------

const IP = "203.0.113.7";

Deno.test("both routes count against one limit per address; past it, 429 before the database or Google", async () => {
  const { db, google, send, call, challenge } = backend({
    ...ENV,
    APP_CHECK_RATE_LIMIT: "3",
  });
  const c = challenge();
  google.payload = verdict(c);
  const android = { platform: "android", challenge: c, integrityToken: "t" };

  for (let i = 0; i < 3; i++) {
    assertEquals((await call("challenge", undefined, "POST", IP)).status, 200);
  }
  assertEquals(db.calls.slice(0, 2), [
    "app_check_count_request",
    "app_check_issue_challenge",
  ]);
  const issued = db.challenges.size;
  for (
    const response of [
      await send("exchange", android, "POST", IP),
      await send("challenge", undefined, "POST", IP),
    ]
  ) {
    assertEquals(response.status, 429);
    assertEquals(response.headers.get("retry-after"), "60");
    assertEquals(await response.json(), { error: "rate_limited" });
  }
  assert(db.challenges.has(c), "the challenge is not used");
  assertEquals([db.challenges.size, google.calls], [issued, 0]);
  assertEquals(db.calls.slice(-2), [
    "app_check_count_request",
    "app_check_count_request",
  ]);
  assert(logs.includes("app-check: 429 rate_limited"));

  // Another address has its own count.
  assertEquals(
    await call("exchange", android, "POST", "203.0.113.8"),
    { status: 200, body: TOKEN(1) },
  );
  assertEquals(db.calls.slice(-3), [
    "app_check_count_request",
    "app_check_consume_challenge",
    "app_check_issue_token",
  ]);
});

Deno.test("Retry-After is the rest of the minute", async () => {
  const { send } = backend(
    { ...ENV, APP_CHECK_RATE_LIMIT: "1" },
    new Date("2024-06-01T00:00:45.500Z"),
  );
  await (await send("challenge", undefined, "POST", IP)).json();
  const response = await send("challenge", undefined, "POST", IP);
  await response.json();
  assertEquals([response.status, response.headers.get("retry-after")], [
    429,
    "15",
  ]);
});

Deno.test("an IPv6 /64 counts as one address, and the database gets a keyed hash", async () => {
  const { db, call } = backend();
  for (
    const ip of [
      "2001:db8:1:2::1",
      "2001:0DB8:1:2:ffff:ffff:ffff:ffff", // the same /64
      "2001:db8:1:3::1", // the next /64
      "2001:db8::1",
      "2001:db8:0:0:1::", // the same /64
      "203.0.113.7",
      "::ffff:203.0.113.7", // the same IPv4 address
      "203.0.113.8",
    ]
  ) {
    assertEquals((await call("challenge", undefined, "POST", ip)).status, 200);
  }
  assertEquals([...db.counts.values()], [2, 1, 2, 2, 1]);
  for (const hash of db.counts.keys()) assertMatch(hash, /^\\x[0-9a-f]{64}$/);
  // Not a plain SHA-256, which anyone could reverse over the IPv4 space.
  assert(!db.counts.has(bytea(sha256(utf8(IP)))));
});

Deno.test("the database gets the default secret key, else the legacy service_role key", async () => {
  const keys = JSON.stringify({
    default: SECRET_KEY,
    other: "sb_secret_other",
  });
  const cases: [Record<string, string | undefined>, string][] = [
    // A project with the legacy keys disabled.
    [
      { SUPABASE_SECRET_KEYS: keys, SUPABASE_SERVICE_ROLE_KEY: undefined },
      SECRET_KEY,
    ],
    [{ SUPABASE_SECRET_KEYS: keys }, SECRET_KEY],
    // A project with no secret key yet.
    [{ SUPABASE_SECRET_KEYS: "{}" }, SERVICE_KEY],
    [{}, SERVICE_KEY],
  ];
  for (const [change, key] of cases) {
    const { db, call } = backend({ ...debugEnv(DEBUG_TOKEN), ...change });
    assertEquals((await call("challenge", undefined, "POST", IP)).status, 200);
    assertEquals(
      (await call("exchange", debug(DEBUG_TOKEN), "POST", IP)).status,
      200,
    );
    assertEquals([...db.apikeys], [key], key);
    assertEquals(db.metrics, ["debug unknown debug"], key);
    // The rate limit's hash is keyed with it too.
    assertEquals(
      [...db.counts.keys()],
      [bytea(hmac(sha256, utf8(key), utf8(IP)))],
      key,
    );
  }
});

Deno.test("without cf-connecting-ip nothing is counted, and verification is unchanged", async () => {
  const { db, google, call, challenge } = backend({
    ...ENV,
    APP_CHECK_RATE_LIMIT: "1",
  });
  assertEquals((await call("challenge")).status, 200);
  assertEquals((await call("challenge")).status, 200);
  const c = challenge();
  google.payload = verdict(challenge()); // bound to another challenge
  assertEquals(
    await call("exchange", {
      platform: "android",
      challenge: c,
      integrityToken: "t",
    }),
    { status: 401, body: { error: "request_hash_mismatch" } },
  );
  assertEquals(db.counts.size, 0);
  assert(!db.calls.includes("app_check_count_request"));
});

Deno.test("the rate limit failing is a 503, not a way around it", async () => {
  const { db, google, call, challenge } = backend();
  db.down.add("app_check_count_request");
  const c = challenge();
  google.payload = verdict(c);
  assertEquals(await call("challenge", undefined, "POST", IP), unavailable);
  assertEquals(
    await call(
      "exchange",
      { platform: "android", challenge: c, integrityToken: "t" },
      "POST",
      IP,
    ),
    unavailable,
  );
  assert(db.challenges.has(c), "the challenge is not used");
  assertEquals([db.calls, google.calls], [[
    "app_check_count_request",
    "app_check_count_request",
  ], 0]);
});

Deno.test("a count that is not a number is a 503, not a way around the limit", async () => {
  for (const answer of [null, "1", [], {}]) {
    const { db, call } = backend();
    db.fixed.set("app_check_count_request", answer);
    assertEquals(
      await call("challenge", undefined, "POST", IP),
      unavailable,
      JSON.stringify(answer),
    );
    assertEquals(db.calls, ["app_check_count_request"]);
    assertEquals(db.challenges.size, 0);
  }
});

Deno.test("an invalid APP_CHECK_RATE_LIMIT is a 503 that names it", async () => {
  for (const value of ["0", "-1", "1.5", "lots"]) {
    const { db, call } = backend({ ...ENV, APP_CHECK_RATE_LIMIT: value });
    logs.length = 0;
    assertEquals(
      await call("challenge", undefined, "POST", IP),
      unavailable,
      value,
    );
    assert(logs.some((line) => line.includes("APP_CHECK_RATE_LIMIT")), value);
    assertEquals(db.calls, [], value);
  }
});

Deno.test("a body over 32 KiB is 413, read no further, and leaves the challenge unused", async () => {
  const { db, google, call, challenge } = backend();
  const c = challenge();
  google.payload = verdict(c);
  /** A genuine Android request of exactly `size` bytes. */
  const request = (size: number) => {
    const empty = { platform: "android", challenge: c, integrityToken: "" };
    return JSON.stringify({
      ...empty,
      integrityToken: "t".repeat(size - JSON.stringify(empty).length),
    });
  };
  const tooLarge = { status: 413, body: { error: "body_too_large" } };

  assertEquals(await call("exchange", request(32 * 1024 + 1)), tooLarge);

  // No Content-Length, and no end: only what fits under the limit is read.
  let pulled = 0;
  const endless = new ReadableStream({
    pull(controller) {
      pulled++;
      controller.enqueue(new Uint8Array(1024));
    },
  });
  assertEquals(await call("exchange", endless), tooLarge);
  assert(pulled <= 40, `pulled ${pulled} KiB`);

  assert(db.challenges.has(c), "the challenge is not used");
  assertEquals([db.calls, google.calls], [[], 0]);

  // The largest accepted body goes through.
  assertEquals(await call("exchange", request(32 * 1024)), {
    status: 200,
    body: TOKEN(1),
  });
});

// --- metrics --------------------------------------------------------------------

Deno.test("metrics: each exchange is counted once, with platform, app version and verdict", async () => {
  const { db, google, cloudflare, challenge, call } = backend(
    debugEnv(DEBUG_TOKEN),
  );
  // An appVersion the app sends is ignored on Android: Google signs its own.
  const android = (c: string) =>
    call("exchange", {
      platform: "android",
      challenge: c,
      integrityToken: "t",
      appVersion: "999",
    });

  let c = challenge();
  google.payload = verdict(c);
  assertEquals((await android(c)).status, 200);
  c = challenge();
  const virtual = verdict(c);
  virtual.deviceIntegrity.deviceRecognitionVerdict = [
    "MEETS_VIRTUAL_INTEGRITY",
  ];
  google.payload = virtual;
  assertEquals((await android(c)).status, 401);
  c = challenge();
  const unevaluated = verdict(c);
  unevaluated.appIntegrity.appRecognitionVerdict = "UNEVALUATED";
  unevaluated.appIntegrity.versionCode = undefined;
  google.payload = unevaluated;
  assertEquals((await android(c)).status, 401);
  assertEquals((await android("never issued")).status, 401);
  google.status = 503;
  assertEquals((await android(challenge())).status, 503);

  // iOS, web and debug: the app's appVersion, once the request is verified.
  const v = { appVersion: "1.2.3+42" };
  assertEquals(
    (await call("exchange", { ...attestation(challenge(DEV_CHALLENGE)), ...v }))
      .status,
    200,
  );
  assertEquals(
    (await call("exchange", { ...attestation(challenge()), ...v })).status,
    401,
  );
  assertEquals(
    (await call("exchange", { ...debug(DEBUG_TOKEN), ...v })).status,
    200,
  );
  assertEquals(
    (await call("exchange", { ...debug(OTHER_DEBUG_TOKEN), ...v })).status,
    401,
  );
  c = challenge();
  cloudflare.answer = passed(c);
  assertEquals((await call("exchange", { ...web(c), ...v })).status, 200);
  assertEquals(
    (await call("exchange", { ...web(challenge()), ...v })).status,
    401,
  );

  // No platform to count it under.
  assertEquals(
    (await call("exchange", { platform: "macos", ...v })).status,
    400,
  );
  assertEquals((await call("exchange", "x".repeat(32 * 1024 + 1))).status, 413);

  assertEquals(db.metrics, [
    "android 42 verified",
    "android 42 rejected:device_not_trusted",
    "android unknown rejected:app_not_recognized",
    "android unknown rejected:bad_challenge",
    "android unknown unavailable",
    "ios 1.2.3+42 verified",
    "ios unknown rejected:nonce_mismatch",
    "debug 1.2.3+42 debug",
    "debug unknown rejected:unknown_debug_token",
    "web 1.2.3+42 verified",
    "web unknown rejected:challenge_mismatch",
    "unknown unknown rejected:bad_request",
    "unknown unknown rejected:body_too_large",
  ]);
});

Deno.test("metrics: challenges, rate-limited and non-POST requests are not counted", async () => {
  const { db, call } = backend({
    ...debugEnv(DEBUG_TOKEN),
    APP_CHECK_RATE_LIMIT: "2",
  });
  assertEquals((await call("challenge", undefined, "POST", IP)).status, 200);
  const exchange = () => call("exchange", debug(DEBUG_TOKEN), "POST", IP);
  assertEquals((await exchange()).status, 200);
  assertEquals((await exchange()).status, 429);
  assertEquals((await call("exchange", undefined, "GET")).status, 405);
  assertEquals(db.metrics, ["debug unknown debug"]);
});

Deno.test("metrics: a failed or hung write changes no response", async () => {
  let fake = backend(debugEnv(DEBUG_TOKEN));
  fake.db.down.add("app_check_count_exchange");
  logs.length = 0;
  assertEquals(await fake.call("exchange", debug(DEBUG_TOKEN)), {
    status: 200,
    body: TOKEN(1),
  });
  assertEquals(await fake.call("exchange", debug(OTHER_DEBUG_TOKEN)), {
    status: 401,
    body: { error: "unknown_debug_token" },
  });
  assertEquals(
    logs.filter((line) => line.startsWith("app-check: metrics:")).length,
    2,
  );

  // The response does not wait for it: it goes to waitUntil, not await.
  fake = backend(debugEnv(DEBUG_TOKEN));
  fake.db.hung.add("app_check_count_exchange");
  const response = await fake.send("exchange", debug(DEBUG_TOKEN));
  assertEquals([response.status, await response.json()], [200, TOKEN(1)]);
  assertEquals(fake.pending.length, 1);
});

Deno.test("metrics: the app's version is stored only as up to 32 version characters", async () => {
  const { db, call } = backend(debugEnv(DEBUG_TOKEN));
  const long = "1".repeat(32);
  for (
    const appVersion of [
      "1.2.3+42",
      "2.0.0-beta_1",
      long,
      `${long}1`,
      "1.0'; drop table x; --",
      "1.0\n",
      "1.0 ",
      "",
      42,
      ["1.0"],
      null,
    ]
  ) {
    assertEquals(
      (await call("exchange", { ...debug(DEBUG_TOKEN), appVersion })).status,
      200,
      JSON.stringify(appVersion),
    );
  }
  assertEquals(db.metrics, [
    "debug 1.2.3+42 debug",
    "debug 2.0.0-beta_1 debug",
    `debug ${long} debug`,
    ...Array(8).fill("debug unknown debug"),
  ]);
});

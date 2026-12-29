// Run with tool/test_deno.sh.
//
// PostgREST is replaced by a fake fetch that checks the rpc request and
// answers like public.app_check_verified() for a set of valid tokens, and like
// public.app_check_consume() for a set of limited-use ones. The cache lives in
// the module, so every test uses its own random tokens.
import { assert, assertEquals } from "jsr:@std/assert@1.0.19";
import { requireAppCheck } from "./require_app_check.ts";

const SUPABASE_URL = "https://project.supabase.co";
const KEY = "sb_publishable_test";
const T = Date.parse("2026-12-04T12:00:00Z");

const newToken = () => crypto.randomUUID();

function fakePostgres(
  answer?: (token: string) => Response | Promise<Response>,
) {
  const valid = new Set<string>();
  const limited = new Set<string>();
  /** Tokens checked, as "consume <token>" for app_check_consume. */
  const calls: string[] = [];
  const fetch: typeof globalThis.fetch = (input, init) => {
    const consume =
      String(input) === `${SUPABASE_URL}/rest/v1/rpc/app_check_consume`;
    if (!consume) {
      assertEquals(
        String(input),
        `${SUPABASE_URL}/rest/v1/rpc/app_check_verified`,
      );
    }
    assertEquals(init?.method, "POST");
    assertEquals(init?.body, "{}");
    assert(init?.signal instanceof AbortSignal, "a timeout");
    const headers = new Headers(init?.headers);
    // The function's own key, never the client's; a publishable key in
    // apikey only.
    assertEquals(headers.get("apikey"), KEY);
    assertEquals(headers.get("authorization"), null);
    assertEquals(headers.get("content-type"), "application/json");
    // The wrappers are in public, whichever schema the Data API lists first.
    assertEquals(headers.get("content-profile"), "public");
    const token = headers.get(
      consume ? "x-app-check-limited-use" : "x-app-check",
    )!;
    calls.push(consume ? `consume ${token}` : token);
    return Promise.resolve(
      answer
        ? answer(token)
        : Response.json(consume ? limited.delete(token) : valid.has(token)),
    );
  };
  const check = (token?: string, now = T, consume = false) =>
    requireAppCheck(
      new Request(`${SUPABASE_URL}/functions/v1/send-email`, {
        method: "POST",
        headers: {
          apikey: "client-key",
          authorization: "Bearer client-jwt",
          ...(token === undefined
            ? {}
            : { [consume ? "x-app-check-limited-use" : "x-app-check"]: token }),
        },
      }),
      { supabaseUrl: SUPABASE_URL, apiKey: KEY, fetch, now, consume },
    );
  return { valid, limited, calls, check, fetch };
}

async function assertDenied(
  response: Response | null,
  status: number,
  error: string,
) {
  assertEquals(response?.status, status);
  assertEquals(await response!.json(), { error });
}

Deno.test("a valid token passes, checked by app_check_verified", async () => {
  const db = fakePostgres();
  const token = newToken();
  db.valid.add(token);
  assertEquals(await db.check(token), null);
  assertEquals(db.calls, [token]);
});

Deno.test({
  name: "explicit options need no access to the environment",
  permissions: { env: false },
  async fn() {
    const db = fakePostgres();
    const token = newToken();
    db.valid.add(token);
    assertEquals(await db.check(token), null);
  },
});

Deno.test("a missing or empty token is 401 without asking Postgres", async () => {
  const db = fakePostgres();
  await assertDenied(await db.check(), 401, "app_check_required");
  await assertDenied(await db.check(""), 401, "app_check_required");
  assertEquals(db.calls, []);
});

Deno.test("an invalid token is 401, and not cached", async () => {
  const db = fakePostgres();
  const token = newToken();
  await assertDenied(await db.check(token), 401, "app_check_required");
  await assertDenied(await db.check(token), 401, "app_check_required");
  assertEquals(db.calls, [token, token]);
});

Deno.test("a cached token skips the second check", async () => {
  const db = fakePostgres();
  const token = newToken();
  db.valid.add(token);
  assertEquals(await db.check(token), null);
  assertEquals(await db.check(token, T + 1_000), null);
  assertEquals(db.calls, [token]);
});

Deno.test("a revoked token passes for up to a minute, then is 401", async () => {
  const db = fakePostgres();
  const token = newToken();
  db.valid.add(token);
  assertEquals(await db.check(token), null);
  db.valid.delete(token);
  assertEquals(await db.check(token, T + 59_999), null);
  assertEquals(db.calls, [token]);
  await assertDenied(
    await db.check(token, T + 60_000),
    401,
    "app_check_required",
  );
  assertEquals(db.calls, [token, token]);
});

Deno.test("an expired cache entry is checked again and cached again", async () => {
  const db = fakePostgres();
  const token = newToken();
  db.valid.add(token);
  assertEquals(await db.check(token), null);
  assertEquals(await db.check(token, T + 60_000), null);
  assertEquals(await db.check(token, T + 119_999), null);
  assertEquals(db.calls, [token, token]);
});

Deno.test("the cache holds 1000 tokens and drops the oldest", async () => {
  const db = fakePostgres();
  const tokens = Array.from({ length: 1001 }, newToken);
  for (const token of tokens) {
    db.valid.add(token);
    assertEquals(await db.check(token), null);
  }
  assertEquals(db.calls.length, 1001);
  assertEquals(await db.check(tokens[1000]), null);
  assertEquals(await db.check(tokens[1]), null);
  assertEquals(db.calls.length, 1001, "the newest 1000 are cached");
  assertEquals(await db.check(tokens[0]), null);
  assertEquals(db.calls.length, 1002, "the oldest was dropped");
});

Deno.test("a failed check is 503, and not cached", async () => {
  const token = newToken();
  const failures: [string, () => Response | Promise<Response>][] = [
    ["network", () => Promise.reject(new TypeError("connection refused"))],
    [
      "database down",
      () => Response.json({ message: "timeout" }, { status: 503 }),
    ],
    [
      "wrapper not installed",
      () => Response.json({ code: "PGRST202" }, { status: 404 }),
    ],
    [
      "bad key",
      () => Response.json({ message: "Invalid API key" }, { status: 401 }),
    ],
    ["not json", () => new Response("<html>")],
    ["null", () => Response.json(null)],
    ["a string", () => Response.json("true")],
  ];
  for (const [name, fail] of failures) {
    const db = fakePostgres(fail);
    const response = await db.check(token);
    assertEquals(response?.status, 503, name);
    assertEquals(await response!.json(), { error: "app_check_unavailable" });
    assertEquals(db.calls, [token], name);
  }
  const db = fakePostgres();
  db.valid.add(token);
  assertEquals(await db.check(token), null);
  assertEquals(db.calls, [token], "checked again once Postgres answers");
});

Deno.test("no Supabase URL is 503 without a request", async () => {
  let calls = 0;
  const response = await requireAppCheck(
    new Request(SUPABASE_URL, { headers: { "x-app-check": newToken() } }),
    {
      supabaseUrl: "",
      apiKey: KEY,
      fetch: () => Promise.resolve(Response.json(++calls > 0)),
    },
  );
  await assertDenied(response, 503, "app_check_unavailable");
  assertEquals(calls, 0);
});

Deno.test("consume: a limited-use token passes once, asked every time", async () => {
  const db = fakePostgres();
  const token = newToken();
  db.limited.add(token);
  assertEquals(await db.check(token, T, true), null);
  await assertDenied(
    await db.check(token, T + 1_000, true),
    401,
    "limited_use_token_required",
  );
  assertEquals(db.calls, [`consume ${token}`, `consume ${token}`]);
  // Nor did using it up cache it as a normal token.
  await assertDenied(await db.check(token), 401, "app_check_required");
});

Deno.test("consume: a normal token is refused, even one in the cache", async () => {
  const db = fakePostgres();
  const token = newToken();
  db.valid.add(token);
  assertEquals(await db.check(token), null);
  await assertDenied(
    await db.check(token, T, true),
    401,
    "limited_use_token_required",
  );
  await assertDenied(
    await db.check(undefined, T, true),
    401,
    "limited_use_token_required",
  );
  assertEquals(db.calls, [token, `consume ${token}`]);
  assertEquals(await db.check(token), null, "still cached for normal checks");
  assertEquals(db.calls.length, 2);
});

Deno.test("consume: reads x-app-check-limited-use, never x-app-check", async () => {
  const db = fakePostgres();
  const token = newToken();
  db.limited.add(token);
  const response = await requireAppCheck(
    new Request(`${SUPABASE_URL}/functions/v1/pay`, {
      method: "POST",
      headers: { "x-app-check": token },
    }),
    { supabaseUrl: SUPABASE_URL, apiKey: KEY, fetch: db.fetch, consume: true },
  );
  await assertDenied(response, 401, "limited_use_token_required");
  assertEquals(db.calls, []);
});

Deno.test("a legacy JWT key also goes in Authorization: Bearer", async () => {
  const legacy = "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.signature";
  const sent: Headers[] = [];
  for (const apiKey of [KEY, legacy]) {
    await requireAppCheck(
      new Request(`${SUPABASE_URL}/functions/v1/send-email`, {
        headers: { "x-app-check": newToken() },
      }),
      {
        supabaseUrl: SUPABASE_URL,
        apiKey,
        fetch: (_, init) => {
          sent.push(new Headers(init?.headers));
          return Promise.resolve(Response.json(true));
        },
      },
    );
  }
  assertEquals(sent.map((h) => h.get("apikey")), [KEY, legacy]);
  assertEquals(sent.map((h) => h.get("authorization")), [
    null,
    `Bearer ${legacy}`,
  ]);
});

Deno.test("the environment's key: the default publishable key, else SUPABASE_ANON_KEY", async () => {
  const legacy = "legacy-anon-jwt";
  const sent: (string | null)[] = [];
  Deno.env.set("SUPABASE_URL", SUPABASE_URL);
  Deno.env.set("SUPABASE_ANON_KEY", legacy);
  try {
    // A project with no publishable key yet has {} there.
    for (const keys of [`{"default":"${KEY}"}`, "{}", "", undefined]) {
      if (keys === undefined) Deno.env.delete("SUPABASE_PUBLISHABLE_KEYS");
      else Deno.env.set("SUPABASE_PUBLISHABLE_KEYS", keys);
      const response = await requireAppCheck(
        new Request(`${SUPABASE_URL}/functions/v1/send-email`, {
          headers: { "x-app-check": newToken() },
        }),
        {
          fetch: (_, init) => {
            sent.push(new Headers(init?.headers).get("apikey"));
            return Promise.resolve(Response.json(true));
          },
        },
      );
      assertEquals(response, null, `SUPABASE_PUBLISHABLE_KEYS=${keys}`);
    }
  } finally {
    for (
      const name of [
        "SUPABASE_URL",
        "SUPABASE_ANON_KEY",
        "SUPABASE_PUBLISHABLE_KEYS",
      ]
    ) Deno.env.delete(name);
  }
  assertEquals(sent, [KEY, legacy, legacy, legacy]);
});

Deno.test("a browser's preflight gets 204 with the headers, never null, without asking Postgres", async () => {
  const cors = {
    "access-control-allow-origin": "*",
    "access-control-allow-headers": "authorization, apikey, x-app-check",
  };
  const db = fakePostgres();
  for (const consume of [false, true]) {
    const response = await requireAppCheck(
      // A preflight never carries x-app-check: the browser asks first.
      new Request(`${SUPABASE_URL}/functions/v1/send-email`, {
        method: "OPTIONS",
        headers: {
          "access-control-request-method": "POST",
          "access-control-request-headers": "x-app-check",
        },
      }),
      {
        supabaseUrl: SUPABASE_URL,
        apiKey: KEY,
        fetch: db.fetch,
        consume,
        headers: cors,
      },
    );
    assertEquals(response?.status, 204);
    assertEquals(response?.headers.get("access-control-allow-origin"), "*");
    assertEquals(
      response?.headers.get("access-control-allow-headers"),
      cors["access-control-allow-headers"],
    );
  }
  assertEquals(db.calls, []);
});

Deno.test("headers, such as the function's CORS headers, go on every refusal", async () => {
  const cors = { "access-control-allow-origin": "*" };
  const answers = [Response.json(false), new Response("down", { status: 500 })];
  const db = fakePostgres(() => answers.shift()!);
  const check = (token: string, consume: boolean) =>
    requireAppCheck(
      new Request(`${SUPABASE_URL}/functions/v1/send-email`, {
        method: "POST",
        headers: {
          [consume ? "x-app-check-limited-use" : "x-app-check"]: token,
        },
      }),
      {
        supabaseUrl: SUPABASE_URL,
        apiKey: KEY,
        fetch: db.fetch,
        consume,
        headers: cors,
      },
    );
  for (
    const [response, status, error] of [
      [await check("", false), 401, "app_check_required"],
      [await check(newToken(), true), 401, "limited_use_token_required"],
      [await check(newToken(), false), 503, "app_check_unavailable"],
    ] as const
  ) {
    assertEquals(response?.headers.get("access-control-allow-origin"), "*");
    await assertDenied(response, status, error);
  }
});

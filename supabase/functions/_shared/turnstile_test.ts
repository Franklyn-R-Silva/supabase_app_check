// Run with tool/test_deno.sh.
//
// Cloudflare's siteverify is a fake fetch that answers as
// https://developers.cloudflare.com/turnstile/get-started/server-side-validation/
// documents.
import { assert, assertEquals, assertRejects } from "jsr:@std/assert@1.0.19";
import {
  TurnstileError,
  type TurnstileFailure,
  verifyTurnstile,
} from "./turnstile.ts";

const CHALLENGE = "s_134MbeEEZDZKCvOTf-jZgNhpoDwdXZ8cKfTym8FUg";

const passed = (cdata?: string) => ({
  success: true,
  challenge_ts: "2026-12-04T12:00:00.000Z",
  hostname: "app.example.com",
  "error-codes": [],
  action: "",
  cdata,
});

/** siteverify answering `answer`, and the requests it got. */
function fakeCloudflare(
  answer: (init?: RequestInit) => Response | Promise<Response>,
) {
  const requests: URLSearchParams[] = [];
  const fetch: typeof globalThis.fetch = async (input, init) => {
    assertEquals(
      String(input),
      "https://challenges.cloudflare.com/turnstile/v0/siteverify",
    );
    assertEquals(init?.method, "POST");
    assert(init?.signal, "a hung siteverify must time out");
    requests.push(new URLSearchParams(init?.body as URLSearchParams));
    return await answer(init);
  };
  const run = (challenge = CHALLENGE) =>
    verifyTurnstile({
      token: "turnstile-token",
      secret: "s3cr3t",
      challenge,
      fetch,
    });
  return { requests, run };
}

async function assertFails(
  reason: TurnstileFailure,
  run: () => Promise<unknown>,
) {
  const error = await assertRejects(run, TurnstileError);
  assertEquals(error.reason, reason);
}

Deno.test("a token for the challenge passes, and gives the hostname", async () => {
  const cloudflare = fakeCloudflare(() => Response.json(passed(CHALLENGE)));
  assertEquals(await cloudflare.run(), "app.example.com");
  assertEquals(
    cloudflare.requests.map((form) => Object.fromEntries(form)),
    [{ secret: "s3cr3t", response: "turnstile-token" }],
  );
});

Deno.test("a token made for another challenge, or none, is challenge_mismatch", async () => {
  for (const cdata of ["another-challenge", "", undefined]) {
    const cloudflare = fakeCloudflare(() => Response.json(passed(cdata)));
    await assertFails("challenge_mismatch", cloudflare.run);
  }
  // Fail closed: no challenge to compare matches nothing, not a missing cData.
  const cloudflare = fakeCloudflare(() => Response.json(passed()));
  await assertFails("challenge_mismatch", () => cloudflare.run(""));
  const empty = fakeCloudflare(() => Response.json(passed("")));
  await assertFails("challenge_mismatch", () => empty.run(""));
});

Deno.test("a token Cloudflare rejects is bad_token or token_expired", async () => {
  const rejected = (code: string) =>
    fakeCloudflare(() =>
      Response.json({ success: false, "error-codes": [code] })
    );
  await assertFails("bad_token", rejected("invalid-input-response").run);
  await assertFails("token_expired", rejected("timeout-or-duplicate").run);
});

Deno.test("anything else is a plain error, never a pass", async () => {
  for (
    const answer of [
      // A wrong secret is the backend's fault, not the browser's.
      Response.json({
        success: false,
        "error-codes": ["invalid-input-secret"],
      }),
      Response.json({ success: false, "error-codes": ["internal-error"] }),
      Response.json({ success: false }),
      Response.json({ success: "true", cdata: CHALLENGE }),
      Response.json(null),
      new Response("<html>bad gateway</html>", { status: 502 }),
    ]
  ) {
    const error = await assertRejects(fakeCloudflare(() => answer).run, Error);
    assert(!(error instanceof TurnstileError), error.message); // 503, not 401
    assert(!error.message.includes("s3cr3t"), "secret in the error");
  }
});

Deno.test("a siteverify call that hangs is a plain error after 5 s", async () => {
  const timeout = AbortSignal.timeout;
  const delays: number[] = [];
  // Real timers, but 1 ms instead of 5 s so the test does not wait.
  AbortSignal.timeout = (ms) => (delays.push(ms), timeout.call(AbortSignal, 1));
  try {
    // Never answers: only the abort settles it, as with a real fetch.
    const cloudflare = fakeCloudflare(({ signal } = {}) =>
      new Promise<Response>((_, reject) =>
        signal?.addEventListener("abort", () => reject(signal.reason))
      )
    );
    const error = await assertRejects(cloudflare.run, Error);
    assert(!(error instanceof TurnstileError)); // 503, not 401
    assertEquals(delays, [5_000]);
  } finally {
    AbortSignal.timeout = timeout;
  }
});

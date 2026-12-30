# Recipes

RLS policies, App Check in your own Edge Functions, limited-use tokens, the debug provider, and the numbers to read before you enforce. They assume the [setup](../README.md#setup-in-ten-minutes) is done.

- [RLS policies](#rls-policies)
- [Require App Check in your Edge Functions](#require-app-check-in-your-edge-functions)
- [Limited-use tokens for sensitive calls](#limited-use-tokens-for-sensitive-calls)
- [Debug provider](#debug-provider)
- [Before enforcing](#before-enforcing)

## RLS policies

The [setup](../README.md#one-rls-policy) policy combines App Check with the user. A table anyone can read, but only from your app:

```sql
create policy "news needs app check" on public.news
  for select to anon, authenticated
  using ((select app_check.verified()));
```

Permissive policies are OR-ed: a permissive App Check policy next to an existing one lets through whatever the existing one already did. To add App Check on top of the policies a table already has, make it restrictive, which is AND-ed with them (with no `for`, it covers every command, and its `using` also checks inserts and updates):

```sql
create policy "app check" on public.orders as restrictive
  to anon, authenticated
  using ((select app_check.verified()));
```

A `select` policy that requires `verified()`, this one included, hides every insert and update of the table from Realtime Postgres Changes, which checks policies without request headers ([Protected surfaces](security.md#protected-surfaces)). On a table you subscribe to, require App Check on its writes instead, with `for insert`, `for update` and `for delete` policies.

`verified()` accepts any issued, unexpired token of the project, whatever its `app_id` or `platform`, debug tokens included. Revoke tokens with a delete, for example `delete from app_check.tokens where app_id = 'com.example.app';`, or `where platform = 'debug'` for the [debug provider](#debug-provider)'s. RLS refuses them at once; `requireAppCheck()` can keep accepting one for up to 60 seconds. A device keeps sending a revoked token until its next refresh, within the hour: a refusal from RLS does not tell the client to get a new one.

## Require App Check in your Edge Functions

RLS policies only protect requests that reach Postgres. For an Edge Function that never does (sending email, calling a paid API), put [`require_app_check.ts`](../supabase/functions/_shared/require_app_check.ts) in your `supabase/functions/_shared/` folder and call it first:

```ts
import { requireAppCheck } from "../_shared/require_app_check.ts";

Deno.serve(async (req) => {
  const denied = await requireAppCheck(req);
  if (denied) return denied;
  // The request carries a valid App Check token.
  return new Response("sent");
});
```

`requireAppCheck(req)` returns `null` when the `x-app-check` header holds a valid token, and otherwise the response to send:

| Status | Body | When | What the client should do |
| --- | --- | --- | --- |
| 401 | `{"error":"app_check_required"}` | No token, or one that was never issued, has expired or was revoked. | Get a new token. |
| 401 | `{"error":"limited_use_token_required"}` | With `{ consume: true }`: no `x-app-check-limited-use` header, or not an unused, unexpired [limited-use token](#limited-use-tokens-for-sensitive-calls) in it. | Get a new limited-use token. |
| 503 | `{"error":"app_check_unavailable"}` | The token could not be checked: database or network down, `app_check.sql` not installed. | Keep the token and retry later. |
| 204 | None | A browser's CORS preflight (`OPTIONS`), which never carries the token. | Nothing: the browser then sends the call. |

`{ headers }` adds headers to each of these responses, such as your function's CORS headers for [Flutter web](platforms.md#web-cloudflare-turnstile).

The token is checked by `app_check.verified()` itself, through `public.app_check_verified()` over the Data API, with `SUPABASE_URL` and the project's publishable key (`SUPABASE_PUBLISHABLE_KEYS`, or the legacy `SUPABASE_ANON_KEY`), which every Edge Function already has: no database driver and no extra secret.

Valid tokens are cached in each function instance for 60 seconds (by the token's SHA-256, at most 1000 of them), so an instance checks each token in Postgres once a minute instead of on every request. The cost: **a token you revoke, or one that expires, can still pass for up to 60 seconds** in an instance that checked it just before. Invalid tokens are never cached.

## Limited-use tokens for sensitive calls

A normal token works for an hour, so one copied off a genuine device can be replayed until it expires. For a call where that matters (sign-up, a payment, redeeming a coupon), send a **limited-use token**: a new token for that one call, which the backend uses up.

Keep the `SupabaseAppCheck` you pass to `Supabase.initialize`, get a token right before the call, and send it in that call's `x-app-check-limited-use` header. The client adds the normal token in `x-app-check` as usual, so the policies that call `verified()` still let the call through. `rpc(...).setHeader` needs `supabase_flutter` 2.7.0 or later (postgrest 2.2.0):

```dart
final appCheck = SupabaseAppCheck.initialize(
  url: supabaseUrl,
  publishableKey: supabaseKey,
  cloudProjectNumber: 123456789012,
);
await Supabase.initialize(
  url: supabaseUrl,
  publishableKey: supabaseKey,
  httpClient: appCheck,
);

// Later, for the sensitive call:
final token = await appCheck.getLimitedUseToken();
if (token == null) return; // none could be had: the backend would refuse
final redeemed = await Supabase.instance.client
    .rpc('redeem_coupon', params: {'p_code': code})
    .setHeader('x-app-check-limited-use', token);
// Or an Edge Function:
// functions.invoke('pay', headers: {'x-app-check-limited-use': token}, body: ...)
```

In Postgres, the function the app calls uses it up with `app_check.consume()`, and after that reports failure in one scalar return value, never with an error:

```sql
create function public.redeem_coupon(p_code text)
returns boolean
language plpgsql
as $$
begin
  if not app_check.consume() then
    raise exception 'limited-use App Check token required' using errcode = '42501';
  end if;
  -- No error from here on: it would give the token back (see below).
  update public.coupons set redeemed_by = auth.uid()
   where code = p_code and redeemed_by is null;
  return found;
end;
$$;
```

In an Edge Function, pass `consume: true`. If the function also requires a normal token, check that one first: the other way round, a rejected normal token wastes the limited-use one.

```ts
const denied = await requireAppCheck(req, { consume: true });
if (denied) return denied;
```

- **Only where a write is allowed.** `consume()` deletes the token's row, so it works in functions called with POST: `rpc()` as is, and Edge Functions through `requireAppCheck(req, { consume: true })`, which calls `public.app_check_consume()` with POST. It does **not** work in a `select` policy on the Data API, in an `rpc()` with `get: true`, or in a function declared `stable` or `immutable`: PostgREST runs GET requests, and POST calls of such functions, in read-only transactions, where `consume()` fails with `cannot execute DELETE in a read-only transaction` (25006, HTTP 405) instead of answering, and leaves the token as it is. Leave the function you call `volatile`, the default.
- **No error after `consume()`.** PostgREST rolls back an `rpc()` that fails, and `consume()`'s delete with it: a function that raises after `consume()` returned true leaves the token usable again, so one token buys a guess per call (`GUESS1`, `GUESS2`, …) until it expires. Return the failure instead, as exactly one scalar value (`boolean`, a status `text`, `json` or `jsonb`), never as zero rows or a filterable set from a `setof` or `table` function: PostgREST also rolls back a call that has returned when the client asks for a single object (`Accept: application/vnd.pgrst.object+json`) and the result is not one row, or sends `Prefer: handling=strict, max-affected=n`. If the body can fail on its own (a constraint, an RLS `with check`), wrap it in `begin ... exception when others then return false; end;`, which rolls back only the body. That block cannot catch a `statement_timeout` (`query_canceled`) or a failed `assert`, so keep the body after `consume()` short and without `assert`. Nor can it catch deferred constraints and constraint triggers (`initially deferred`): they fire at commit, after the function returned, and a failure there rolls `consume()` back too. Put `set constraints all immediate;` at the end of the `begin ... exception` block to check them there instead. Raising before `consume()`, or when it returns false, is fine: nothing was used up.
- **PostgREST must commit.** All of this needs PostgREST's [`db-tx-end`](https://docs.postgrest.org/en/v14/references/configuration.html#db-tx-end) left at `commit`, its default, which ignores `Prefer: tx=rollback`. With `commit-allow-override` or `rollback-allow-override` (`PGRST_DB_TX_END`, or `pgrst.db_tx_end` in the database), any client can roll back any call and keep its token. Supabase's self-hosted setup leaves the default, and a hosted project was confirmed to ignore `Prefer: tx=rollback` on 2026-12-08 ([#15](https://github.com/Franklyn-R-Silva/supabase_app_check/issues/15#issuecomment-7531708701)).
- **Once.** `consume()` returns true for an unexpired limited-use token in the request's `x-app-check-limited-use` header and deletes it in the same statement, so of two concurrent calls with one token only one gets true. It returns false for anything else, a normal token included, which it leaves as it is. `verified()` and the plain `requireAppCheck(req)` refuse limited-use tokens: there, one could be replayed for as long as it lives.
- **5 minutes.** The exchange issues it after the same attestation as a normal token, with `"limitedUse": true` ([HTTP contract](reference.md#http-contract)). Each one costs an attestation and an exchange: a Play Integrity decode from your daily quota, and two requests against the [rate limit](reference.md#rate-limit-and-the-play-integrity-quota). Ask for one per sensitive call, not per request.
- **Refusals.** `requireAppCheck(req, { consume: true })` asks Postgres every time, never its cache, and answers `401 {"error":"limited_use_token_required"}` for a missing, normal, used, expired or unknown token. The client does not resend that request: get a new limited-use token. A 503 may come after Postgres used the token up, so get a new one before you retry.
- It stops a used token from being replayed, if nothing rolls the call back after `consume()` (above). A token copied before the app uses it still works once.

## Debug provider

Emulators, simulators and CI machines cannot pass Play Integrity or App Attest. For them, the exchange also accepts a **debug token**: a secret you generate, list in the `app-check` function's secrets and pass to the app when you build it.

1. Generate one per developer or CI pipeline, 32 characters or more: `uuidgen`, or `openssl rand -base64 32`.
2. List them, comma-separated: `supabase secrets set APP_CHECK_DEBUG_TOKENS=<token1>,<token2>`. Unset, debug is off: a debug exchange gets `401 unknown_debug_token`, the same answer as for a token not on the list, so nobody learns whether debug is on; the log and the metrics say `debug_disabled`. An entry under 32 characters makes every debug exchange a 503; the log names its position, never its value.
3. Use `DebugProvider` when the app is built with the token:

```dart
const debugToken = String.fromEnvironment('APP_CHECK_DEBUG_TOKEN');

SupabaseAppCheck.initialize(
  url: supabaseUrl,
  publishableKey: supabaseKey,
  cloudProjectNumber: 123456789012,
  provider: debugToken.isEmpty ? null : DebugProvider(debugToken),
);
```

- **Emulator or simulator:** `flutter run --dart-define=APP_CHECK_DEBUG_TOKEN=<token>`.
- **CI:** keep the token in the CI's secrets, never in the repository, and pass it the same way. On GitHub Actions, through `env`, so the value is not pasted into the script:

  ```yaml
  - run: flutter test integration_test --dart-define=APP_CHECK_DEBUG_TOKEN="$APP_CHECK_DEBUG_TOKEN"
    env:
      APP_CHECK_DEBUG_TOKEN: ${{ secrets.APP_CHECK_DEBUG_TOKEN }}
  ```

- **Release builds:** `DebugProvider` throws `UnsupportedError` (profile builds accept it). Do not pass the define to a build you ship anyway: the value is compiled into the app, where anyone can read it.

The exchange takes no challenge for a debug token: a challenge stops a captured attestation from being replayed, and the debug token is itself a secret its holder can send again and again. It is never compared as a string: WebCrypto `verify()` checks it against each entry's HMAC-SHA256 under a key made for the request, in constant time. Debug exchanges are rate-limited like the others. The App Check token it gets is an ordinary one with `platform` and `app_id` both `debug`: RLS policies and `requireAppCheck()` accept it.

A debug token works from any machine, like a password. To revoke one, remove it from `APP_CHECK_DEBUG_TOKENS`, then delete the App Check tokens it already got: `delete from app_check.tokens where platform = 'debug';`. That deletes every debug token's; the devices still listed get new ones at their next refresh, within the hour. Leave `APP_CHECK_DEBUG_TOKENS` unset on projects that do not need it.

## Before enforcing

A policy with `(select app_check.verified())` refuses every request without a token, including every install of a version from before you added `SupabaseAppCheck`. Look at the numbers first.

**What is counted.** The `app-check` function counts every `exchange` it answers, once, in `app_check.exchange_counts`, per hour and:

| Column | Values |
| --- | --- |
| `platform` | `android`, `ios`, `web`, `debug`, or `unknown` for a body without one of them (a 400 or a 413). |
| `app_version` | Android: the `versionCode` from Google's verdict, also when the verdict is rejected; `unknown` when Google was not asked or the verdict is `UNEVALUATED`. iOS, web and debug: the `appVersion` the app sent (see [Flutter client](reference.md#flutter-client)), only once verified, so a rejected client cannot fill the table with values of its choosing; `unknown` otherwise. |
| `verdict` | `verified` (Android, iOS, web), `debug`, `rejected:<reason>` with the 400, 401 or 413 `error` of the [HTTP contract](reference.md#http-contract), or `unavailable` for a 503 (Google, the database or a secret), so outages show up. |

429s are not counted: the rate limit keeps a flood away from the database, and a write per refusal would bring it back. The log still has `app-check: 429 rate_limited`. Challenges are not counted either.

The write goes to `EdgeRuntime.waitUntil` after the response is decided, so it adds no latency, and a failed write is logged as `app-check: metrics:` and changes no response. The cleanup job deletes counts over 90 days old: enough to compare a few releases before and after, at one small row per hour, platform, version and verdict.

**Read it** in Studio's SQL editor. No API role can read the table or the `app_check.exchange_metrics` view, which adds each count's `percent` of its hour and platform:

```sql
select * from app_check.exchange_metrics order by hour desc, platform, exchanges desc;

-- The last 7 days, per platform, version and verdict.
select platform, app_version, verdict, sum(exchanges) as exchanges
  from app_check.exchange_counts
 where hour > now() - interval '7 days'
 group by 1, 2, 3
 order by 1, 2, 4 desc;
```

These are exchanges, not devices: a verified device exchanges about once an hour, and one that keeps failing retries with back-off (30 seconds, doubling up to 32 minutes), so a failing device weighs more than a verified one.

**Requests without a token.** The counts only show apps that call the exchange. Older versions never do, and nothing on the Supabase side counts their requests: RLS cannot log them (GET requests run in read-only transactions), and the API logs cannot either. The API gateway logs (`edge_logs` in the Logs Explorer) keep only a fixed list of request headers, such as `user-agent` and `x-client-info`, and `x-app-check` is not on it ([Log field reference](https://supabase.com/docs/guides/observability/log-field-reference#captured-http-headers)); Edge Function invocation logs keep fewer. So measure old versions where the stores already do: Play Console's statistics and App Store Connect's App Analytics both break active devices down by app version.

**It is safe to enforce when**, over at least a week:

1. The versions without `SupabaseAppCheck` are a share of active devices, in the stores' numbers, that you accept to lock out (or have force-updated).
2. On each platform you ship, `verified` is nearly all exchanges. The rejections left are the ones App Check is for (`device_not_trusted`, `app_not_recognized`), not ones that point at your setup: many `certificate_mismatch`, `package_mismatch` or `app_id_mismatch` usually mean a wrong secret, and `aaguid_mismatch` a wrong `APP_ATTEST_ENVIRONMENT`. If you also ship the app outside Google Play, `app_not_recognized` is your own users until you [accept those builds](platforms.md#apps-installed-outside-google-play); after that, a repackaged copy shows up as `certificate_mismatch`.
3. `unavailable` is close to zero. A steady share means a secret, the Play Integrity quota or the database, and enforcing then locks out users who did nothing wrong.

Then enforce one table or function at a time, starting with what abuse costs you most, and keep the query above open for the first days.

# supabase_app_check

Firebase App Check for Supabase. Your anon (publishable) key ships inside every install of your app, so any script can call your REST API, Storage and Edge Functions as if it were the app. This package makes the app prove that it is your build on a genuine device (Play Integrity on Android, App Attest on iOS), or, on the web, only that it runs in a real browser ([Cloudflare Turnstile](#web-cloudflare-turnstile)), trades that proof for a short-lived App Check token, and sends the token on every Supabase request, so RLS policies and Edge Functions can refuse requests that don't carry one. All of it runs in your own Supabase project: one SQL file, one Edge Function, one Flutter package, no Firebase.

## How it works

```
app                            app-check Edge Function              Postgres (app_check schema)

POST challenge  -------------> issue_challenge()  ----------------> challenges: 5 min, single use
attest the challenge
  Android: Play Integrity token, requestHash = SHA-256(challenge)
  iOS: App Attest attestation (new key) or assertion (later)
POST exchange   -------------> consume the challenge, then verify
                               with Google, or Apple's root CA  --> issue_token(): only its SHA-256 is kept
                <------------- {"token", "expiresAt"}: 1 hour

any request, x-app-check: <token>  -------------------------------> RLS: (select app_check.verified())
                                                                    your functions: requireAppCheck()
```

1. **Challenge.** The app asks the `app-check` Edge Function for a challenge: 43 random characters, valid for 5 minutes and for one exchange.
2. **Attestation.** The app binds the challenge into a platform attestation: a Play Integrity token whose `requestHash` is the challenge's SHA-256, or an App Attest attestation (a new key) or assertion (an attested key) over it. On the web, a Cloudflare Turnstile token whose `cData` is the challenge.
3. **Exchange.** The function consumes the challenge, verifies the attestation (with Google's `decodeIntegrityToken` and the verdict, or Apple's certificate chain and the key's counter) and returns an App Check token valid for one hour.
4. **`x-app-check`.** `SupabaseAppCheck`, the `http.Client` you pass to `Supabase.initialize`, sends the token in the `x-app-check` header and gets a new one 5 minutes before it expires.
5. **RLS.** `app_check.verified()` reads the header from `request.headers`, which PostgREST and Storage set, and looks the token up, so a policy can require it: `using ((select app_check.verified()) and ...)`. [`requireAppCheck()`](#require-app-check-in-your-edge-functions) does the same for Edge Functions. Realtime is the exception: see [Protected surfaces](#protected-surfaces).

Tokens are random strings that Postgres stores as SHA-256 hashes, not signed JWTs: revoking one is a `delete`, nothing needs pgcrypto or Vault, and a leaked row cannot be replayed.

## Setup in ten minutes

You need a Supabase project, the Supabase CLI, and a Flutter app (Flutter 3.44 or later) for Android (minSdk 24), iOS (15 or later) or the web. If your app targets less, raise it: `minSdk = 24` in `android/app/build.gradle.kts` (in place of `flutter.minSdkVersion` if that is lower), and in Xcode the Runner target's Minimum Deployments to 15.0, plus `platform :ios, '15.0'` in `ios/Podfile` if the app has one. Real devices also need the [Google Cloud and Play Console](#google-cloud-and-play-console) or [Apple](#apple) setup, and the web the [Cloudflare](#web-cloudflare-turnstile) one; emulators, simulators and CI use the [debug provider](#debug-provider).

The SQL file and the Edge Function below ship inside the package. Copy them from the version your app depends on, not from `main`, which can be ahead of it: from that version's `vX.Y.Z` [tag](https://github.com/Franklyn-R-Silva/supabase_app_check/tags) on GitHub, or, once you have [added the package](#flutter-the-token-on-every-supabase-request), from `<pub-cache>/hosted/pub.dev/supabase_app_check-<version>/supabase/` (the pub cache is `~/.pub-cache` on macOS and Linux, `%LOCALAPPDATA%\Pub\Cache` on Windows, or `$PUB_CACHE`).

### Database

Enable the pg_cron extension first: the script schedules its hourly cleanup job only where pg_cron is installed. In a migration, put `create extension if not exists pg_cron;` before it. Then run [`supabase/app_check.sql`](supabase/app_check.sql) in the SQL editor or as a migration. It is re-runnable. It creates the `app_check` schema, which stays out of the Data API: the Edge Function reaches it through `service_role`-only wrappers in `public`, so there is nothing to expose. Everything it adds is listed in [SQL objects](#sql-objects).

### Exchange Edge Function

Copy [`supabase/functions/app-check`](supabase/functions/app-check) and `supabase/functions/_shared` into your project's `supabase/functions`, link the CLI to your project, set the secrets of the platforms you ship, then deploy:

```sh
supabase link --project-ref <project-ref>
supabase secrets set PLAY_INTEGRITY_PACKAGE_NAME=com.example.app \
  PLAY_INTEGRITY_CERTIFICATE_DIGEST=<43 characters> \
  PLAY_INTEGRITY_SERVICE_ACCOUNT="$(jq -c . service-account.json)" \
  APP_ATTEST_APP_ID=TEAMID.com.example.app
supabase functions deploy app-check
```

With the new publishable keys, which the gateway's JWT check does not accept, deploy with `--no-verify-jwt`: the routes need no signed-in user. Where each value comes from: [Google Cloud and Play Console](#google-cloud-and-play-console), [Apple](#apple). All secrets: [Secrets](#secrets). After the first deploy, look for `no cf-connecting-ip header, requests are not rate limited` in the function's logs ([why](#rate-limit-and-the-play-integrity-quota)).

### Flutter: the token on every Supabase request

Add the package:

```sh
flutter pub add supabase_app_check
```

Pass a `SupabaseAppCheck` as the `httpClient` of `Supabase.initialize`, with the same URL and key:

```dart
await Supabase.initialize(
  url: supabaseUrl,
  publishableKey: supabaseKey,
  httpClient: SupabaseAppCheck.initialize(
    url: supabaseUrl,
    publishableKey: supabaseKey, // or the legacy anon key
    cloudProjectNumber: 123456789012, // Android
  ),
);
```

PostgREST, Storage, Functions and Auth requests to your project now carry the `x-app-check` header. It uses Play Integrity on Android, which needs `cloudProjectNumber`, App Attest on iOS, and Cloudflare Turnstile on the web when you pass `turnstileSiteKey` ([Web](#web-cloudflare-turnstile)); desktop sends no header. How it gets, refreshes and retries the token: [Flutter client](#flutter-client).

The package depends on `http`, not on `supabase_flutter`, so it does not pin your `supabase_flutter` version (older versions name the key `anonKey`).

The [example app](example) runs this setup against one table.

### One RLS policy

```sql
create policy "orders need app check" on public.orders
  for select to authenticated
  using ((select app_check.verified()) and user_id = (select auth.uid()));
```

Wrap `verified()` in `select` so Postgres runs it once per query instead of once per row. A policy like this refuses every install of a version from before you added `SupabaseAppCheck`: read [Before enforcing](#before-enforcing) before you turn it on for real users. On a table you subscribe to with Realtime Postgres Changes, it also hides every insert and update from subscribers ([Protected surfaces](#protected-surfaces)).

## Google Cloud and Play Console

Google's Play Integrity docs give a daily quota, not a price.

1. **Cloud project.** In the Google Cloud console, create a project or pick one. Linking it in Play Console (next step) enables the Play Integrity API; you can also enable it yourself under APIs and services > Enable APIs and services > Play Integrity API.
2. **Link it in Play Console.** Your app > Protected with Play > Play Integrity API > Link Cloud project. That project's **number**, not its id, is the app's `cloudProjectNumber`.
3. **Service account.** In the same Cloud project, create a service account (IAM and admin > Service accounts; Google's guide names no role to grant), then Keys > Add key > Create new key > JSON. Store the file as `PLAY_INTEGRITY_SERVICE_ACCOUNT`: `supabase secrets set PLAY_INTEGRITY_SERVICE_ACCOUNT="$(jq -c . service-account.json)"`, then delete the file. The function signs its own OAuth requests with the key's `client_email` and `private_key`, with the `playintegrity` scope.
4. **Package and certificate.** `PLAY_INTEGRITY_PACKAGE_NAME` is the app's package name. `PLAY_INTEGRITY_CERTIFICATE_DIGEST` is the SHA-256 of the **app signing key** certificate, on Play Console's Play app signing page, not the upload key's: Google signs what users install. Play Console shows it in hex and the verdict has base64url without padding, so convert it:

   ```sh
   echo -n 'FA:C6:17:...' | tr -d : | xxd -r -p | base64 | tr '+/' '-_' | tr -d =
   ```

5. **Device verdict.** By default a device must have `MEETS_DEVICE_INTEGRITY`. `MEETS_BASIC_INTEGRITY` and `MEETS_STRONG_INTEGRITY` are labels you opt in to in Play Console (Protected with Play > Play Integrity API > Manage > Change responses). A device lists every label it meets, and the function accepts the one in `PLAY_INTEGRITY_DEVICE_VERDICT` or a stronger one, so requiring `MEETS_STRONG_INTEGRITY` without opting in refuses every device.
6. **Test from Google Play.** Only builds that Google Play recognizes pass (`PLAY_RECOGNIZED`): install the app from a testing track. A build from `flutter run` or a sideloaded APK gets `app_not_recognized`; use the [debug provider](#debug-provider) there.
7. **Quota.** The default is 10,000 decodes a day per Cloud project, and every Android exchange with a valid challenge is one. To ask for more, link the project (step 2) and send Google's quota request form, as described in [Increase your daily maximum number of requests](https://developer.android.com/google/play/integrity/setup#increase-daily-max). The app must be on Google Play, and Google can take up to a week. Set a quota alert in the Google Cloud console so you hear about it before your users do: when the quota runs out, every genuine Android device gets 503 until the next day.

## Apple

App Attest needs no server credentials: the function checks attestations against Apple's App Attestation Root CA, which is embedded in [`app_attest.ts`](supabase/functions/_shared/app_attest.ts).

1. **Capability.** In Xcode, add the App Attest capability to the app target (Signing & Capabilities). It adds `com.apple.developer.devicecheck.appattest-environment` with the value `development` to the target's entitlements. The package needs iOS 15 or later, and App Attest a real device.
2. **App ID.** `APP_ATTEST_APP_ID` is `TEAMID.bundle.id`: your Apple Developer Team ID, a dot, and the target's bundle identifier. It is also the `app_id` of the tokens and keys. A wrong value is `app_id_mismatch`.
3. **Environment.** Builds you run from Xcode use Apple's development environment unless the entitlement says `production`. TestFlight, App Store and Enterprise builds always use production, whatever the entitlement says. `APP_ATTEST_ENVIRONMENT` must match the builds that call the project: `production` (the default) for TestFlight and the App Store, `development` for Xcode builds with the default entitlement. A mismatch fails every new key with `aaguid_mismatch`. One function accepts one environment; to run Xcode builds against a production backend, set their entitlement to `production`, which Apple allows.
4. **Switching environments.** Stored keys do not record their environment, and assertions do not carry it, so keys attested under `development` keep getting tokens after you switch the function to `production`. Delete them when you switch:

   ```sql
   delete from app_check.app_attest_keys where app_id = 'TEAMID.com.example.app';
   ```

   Each device's next exchange then gets `401 unknown_key`, and the client attests a new key, which must pass in the new environment. Tokens already issued stay valid until they expire, within the hour.

## Web (Cloudflare Turnstile)

> [!WARNING]
> **On the web, App Check proves a real browser, not your app.** Anyone can open your web app, read its site key and publishable key, and call your API from that browser's console, or have a script drive a real browser. Turnstile keeps out plain scripts and most bots; it does not stop a person, or a service that solves challenges in real browsers. A web token passes every policy and `requireAppCheck()` call that an Android or iOS token passes.

Flutter web cannot use Play Integrity or App Attest. Instead, the app gets a [Cloudflare Turnstile](https://developers.cloudflare.com/turnstile/) token (free, usually without a visible challenge) bound to the challenge, and the exchange checks it with Turnstile's siteverify API.

1. **Widget.** In the Cloudflare dashboard, Turnstile > Add widget. It needs a Cloudflare account, not a domain on Cloudflare.
   - **Hostnames:** the hostnames your web app is served from, such as `app.example.com` (up to 10 on the free plan). Cloudflare runs the widget nowhere else, and the hostname becomes the tokens' `app_id`. Keep `localhost` out of the production widget, as Cloudflare advises; use a second widget for development.
   - **Widget mode:** Managed (recommended by Cloudflare: a checkbox only for visitors it finds suspicious), Non-Interactive or Invisible (never a checkbox).
   - **Region:** Rest of World. The provider loads Cloudflare's script from `challenges.cloudflare.com`, which China-region widgets do not use.
2. **Secret key** to the function, then redeploy it: `supabase secrets set TURNSTILE_SECRET_KEY=<secret key>`. Without it, every web exchange is a 503 whose log names it.
3. **Site key** to the app. It is public:

   ```dart
   SupabaseAppCheck.initialize(
     url: supabaseUrl,
     publishableKey: supabaseKey,
     cloudProjectNumber: 123456789012, // Android
     turnstileSiteKey: '0x4AAAAAAA...', // web
   );
   ```

**What happens.** `TurnstileProvider` loads Cloudflare's `api.js` (unless the page already has), renders a widget with the challenge as its `cData` at the bottom of the page, above the Flutter view, with `appearance: interaction-only`, so it shows only when Cloudflare wants a click, and removes it once it has a token, or after 15 seconds; in that time Turnstile retries a failed run by itself, except after an error Cloudflare marks as not retryable (a wrong or disabled site key, a domain not on the widget, a wrong device clock: codes `110100`, `110110`, `110200`, `200100`, `400020`, `400021`, `400070`), which ends the run at once. `getLimitedUseToken()` works the same way, with a new widget run for each token. A visitor who must click has those 15 seconds; after that the request goes without the header and the client tries again after its [back-off](#flutter-client). The exchange consumes the challenge, asks siteverify about the token (5 seconds at most) and checks that its `cData` is that challenge: a token gets one App Check token, for the exchange it was made for. Web tokens have `platform` `web`; revoke them with `delete from app_check.tokens where platform = 'web';` or `where app_id = 'app.example.com'`.

**Browsers ask first (CORS).** The `app-check` function answers browser preflights itself, and the Data API and Storage allow any request header, `x-app-check` included ([Supabase's gateway CORS](https://supabase.com/docs/guides/self-hosting/self-hosted-envoy), which matches the platform's). Your own Edge Functions decide for themselves: add `x-app-check` to their `Access-Control-Allow-Headers` (and `x-app-check-limited-use` for [limited-use tokens](#limited-use-tokens-for-sensitive-calls)), or browsers never send it, and pass your CORS headers to `requireAppCheck(req, { headers: corsHeaders })` (with `consume: true` too), or the browser hides its 401 from the app.

**Content Security Policy.** If your page sets one, allow `https://challenges.cloudflare.com` in `script-src` and `frame-src` ([Cloudflare's CSP page](https://developers.cloudflare.com/turnstile/reference/content-security-policy/)).

**Testing.** Cloudflare's test keys give a dummy token that siteverify passes without any `cData`, so the exchange refuses it with `challenge_mismatch`. Use the [debug provider](#debug-provider) for local runs and CI, and try Turnstile with a development widget whose hostnames include `localhost`.

## Recipes

### RLS policies

The [setup](#one-rls-policy) policy combines App Check with the user. A table anyone can read, but only from your app:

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

A `select` policy that requires `verified()`, this one included, hides every insert and update of the table from Realtime Postgres Changes, which checks policies without request headers ([Protected surfaces](#protected-surfaces)). On a table you subscribe to, require App Check on its writes instead, with `for insert`, `for update` and `for delete` policies.

`verified()` accepts any issued, unexpired token of the project, whatever its `app_id` or `platform`, debug tokens included. Revoke tokens with a delete, for example `delete from app_check.tokens where app_id = 'com.example.app';`, or `where platform = 'debug'` for the [debug provider](#debug-provider)'s. RLS refuses them at once; `requireAppCheck()` can keep accepting one for up to 60 seconds. A device keeps sending a revoked token until its next refresh, within the hour: a refusal from RLS does not tell the client to get a new one.

### Require App Check in your Edge Functions

RLS policies only protect requests that reach Postgres. For an Edge Function that never does (sending email, calling a paid API), put [`require_app_check.ts`](supabase/functions/_shared/require_app_check.ts) in your `supabase/functions/_shared/` folder and call it first:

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

`{ headers }` adds headers to each of these responses, such as your function's CORS headers for [Flutter web](#web-cloudflare-turnstile).

The token is checked by `app_check.verified()` itself, through `public.app_check_verified()` over the Data API, with `SUPABASE_URL` and the project's publishable key (`SUPABASE_PUBLISHABLE_KEYS`, or the legacy `SUPABASE_ANON_KEY`), which every Edge Function already has: no database driver and no extra secret.

Valid tokens are cached in each function instance for 60 seconds (by the token's SHA-256, at most 1000 of them), so an instance checks each token in Postgres once a minute instead of on every request. The cost: **a token you revoke, or one that expires, can still pass for up to 60 seconds** in an instance that checked it just before. Invalid tokens are never cached.

### Limited-use tokens for sensitive calls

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
- **PostgREST must commit.** All of this needs PostgREST's [`db-tx-end`](https://docs.postgrest.org/en/v14/references/configuration.html#db-tx-end) left at `commit`, its default, which ignores `Prefer: tx=rollback`. With `commit-allow-override` or `rollback-allow-override` (`PGRST_DB_TX_END`, or `pgrst.db_tx_end` in the database), any client can roll back any call and keep its token. Supabase's self-hosted setup leaves the default; no Supabase document says what hosted projects use, which [#15](https://github.com/Franklyn-R-Silva/supabase_app_check/issues/15) checks.
- **Once.** `consume()` returns true for an unexpired limited-use token in the request's `x-app-check-limited-use` header and deletes it in the same statement, so of two concurrent calls with one token only one gets true. It returns false for anything else, a normal token included, which it leaves as it is. `verified()` and the plain `requireAppCheck(req)` refuse limited-use tokens: there, one could be replayed for as long as it lives.
- **5 minutes.** The exchange issues it after the same attestation as a normal token, with `"limitedUse": true` ([HTTP contract](#http-contract)). Each one costs an attestation and an exchange: a Play Integrity decode from your daily quota, and two requests against the [rate limit](#rate-limit-and-the-play-integrity-quota). Ask for one per sensitive call, not per request.
- **Refusals.** `requireAppCheck(req, { consume: true })` asks Postgres every time, never its cache, and answers `401 {"error":"limited_use_token_required"}` for a missing, normal, used, expired or unknown token. The client does not resend that request: get a new limited-use token. A 503 may come after Postgres used the token up, so get a new one before you retry.
- It stops a used token from being replayed, if nothing rolls the call back after `consume()` (above). A token copied before the app uses it still works once.

### Debug provider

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

### Before enforcing

A policy with `(select app_check.verified())` refuses every request without a token, including every install of a version from before you added `SupabaseAppCheck`. Look at the numbers first.

**What is counted.** The `app-check` function counts every `exchange` it answers, once, in `app_check.exchange_counts`, per hour and:

| Column | Values |
| --- | --- |
| `platform` | `android`, `ios`, `web`, `debug`, or `unknown` for a body without one of them (a 400 or a 413). |
| `app_version` | Android: the `versionCode` from Google's verdict, also when the verdict is rejected; `unknown` when Google was not asked or the verdict is `UNEVALUATED`. iOS, web and debug: the `appVersion` the app sent (see [Flutter client](#flutter-client)), only once verified, so a rejected client cannot fill the table with values of its choosing; `unknown` otherwise. |
| `verdict` | `verified` (Android, iOS, web), `debug`, `rejected:<reason>` with the 400, 401 or 413 `error` of the [HTTP contract](#http-contract), or `unavailable` for a 503 (Google, the database or a secret), so outages show up. |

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
2. On each platform you ship, `verified` is nearly all exchanges. The rejections left are the ones App Check is for (`device_not_trusted`, `app_not_recognized`), not ones that point at your setup: many `certificate_mismatch`, `package_mismatch` or `app_id_mismatch` usually mean a wrong secret, and `aaguid_mismatch` a wrong `APP_ATTEST_ENVIRONMENT`.
3. `unavailable` is close to zero. A steady share means a secret, the Play Integrity quota or the database, and enforcing then locks out users who did nothing wrong.

Then enforce one table or function at a time, starting with what abuse costs you most, and keep the query above open for the first days.

## Protected surfaces

`verified()` and `consume()` find the token in `request.headers`, which exists only where the server in front of Postgres sets it. Here is what each one does, read in the source of the versions Supabase's self-hosting setup pins (PostgREST v14.18, Storage v1.98.7, Realtime v2.177.1) and, for PostgREST and Storage, checked against those images locally. On a hosted project this is not confirmed yet ([#15](https://github.com/Franklyn-R-Silva/supabase_app_check/issues/15)). `consume()` reads the [limited-use token](#limited-use-tokens-for-sensitive-calls) from `x-app-check-limited-use`, which every surface below that passes `x-app-check` passes as well: they pass all request headers (Realtime's websocket, all `x-` ones).

| Surface | Does `x-app-check` reach RLS? | Evidence | Workaround |
| --- | --- | --- | --- |
| Data API (`/rest/v1`), GET and HEAD | Yes, with header names lowercased, in a read-only transaction: `consume()` fails with 405 (25006) and leaves the token. | [PreQuery.hs][pgrst-set], [ApiRequest.hs][pgrst-lower], [Plan.hs][pgrst-tx]; local run | Use limited-use tokens with POST. |
| Data API, POST, PATCH, PUT, DELETE and `rpc()` | Yes. Read-only for `rpc()` of a `stable` or `immutable` function, as for a GET. | [Plan.hs][pgrst-tx]; local run | |
| GraphQL (`/graphql/v1`) | Yes: the gateway sends it to PostgREST as `POST /rpc/graphql`, a volatile function. | [Gateway route][gw-graphql], [`graphql_public.graphql`][pg-graphql] | |
| Storage (`/storage/v1`), with the user's key: upload, download, list, move, copy, delete, creating signed URLs | Yes: Storage sets `request.headers` to all request headers, names lowercased, with `request.method` and `request.jwt.claims`. Its transactions are read-write, downloads included: locally, a `select` policy with `consume()` used a limited-use token up on a download (run before the token moved to `x-app-check-limited-use`; Storage passes that header the same way). | [db.ts][st-db], [pg-connection.ts][st-json], [scope.ts][st-set]; local run | |
| Storage public URLs, and downloads or uploads through a signed URL | No policy runs: Storage reads them as its superuser. A signed URL is checked when it is created, not when it is used. | [object/index.ts][st-routes] | Keep buckets private, and signed URLs short-lived. |
| Realtime Broadcast and Presence over the websocket (`realtime.messages` policies) | Not from this package. Realtime keeps only the `x-` headers of the WebSocket upgrade request, not the connect params, read once when the socket connects; `SupabaseAppCheck` never sees the socket, and browsers cannot set WebSocket headers. | [endpoint.ex][rt-xheaders], [user_socket.ex][rt-connect], [authorization.ex][rt-set] | Leave `verified()` out of `realtime.messages` policies. Send through REST broadcast (next row), or an Edge Function with `requireAppCheck()`. |
| Realtime REST broadcast (`/realtime/v1/api/broadcast`, Dart `httpSend()`) | Yes: all request headers. The Dart client sends it through the `httpClient` you gave `Supabase.initialize`. | [broadcast_single_controller.ex][rt-rest], [batch_broadcast.ex][rt-batch] | |
| Realtime Postgres Changes | No: Realtime checks each change against the table's policies with only `role` and `request.jwt.claims` set, so a `select` policy that requires `verified()`, including the restrictive one in [RLS policies](#rls-policies), hides every insert and update from every subscriber (deletes are not checked). | [`realtime.apply_rls`][rt-cdc] | Require App Check on the writes of tables you subscribe to, not on their `select`. |
| Edge Functions (`/functions/v1`) | No RLS: `requireAppCheck()` reads the header in the function (`x-app-check-limited-use` with `consume: true`). The gateway passes headers on and leaves CORS preflights to the function. | [Supabase docs][docs-fn-cors], [gateway route][gw-fn] | |
| Auth (`/auth/v1`) | No: Auth never calls `verified()`. | | Auth's own CAPTCHA. |

[pgrst-set]: https://github.com/PostgREST/postgrest/blob/v14.18/src/PostgREST/Query/PreQuery.hs#L45-L49
[pgrst-lower]: https://github.com/PostgREST/postgrest/blob/v14.18/src/PostgREST/ApiRequest.hs#L108
[pgrst-tx]: https://github.com/PostgREST/postgrest/blob/v14.18/src/PostgREST/Plan.hs#L203-L207
[gw-graphql]: https://github.com/supabase/supabase/blob/9a27a1542c690287bc31d00e608e6609fc1a120a/docker/volumes/api/envoy/lds.template.yaml#L507-L521
[pg-graphql]: https://github.com/supabase/postgres/blob/c90c1930c159f91143725b7112e85dd2bcb58920/migrations/schema-17.sql#L231-L251
[st-db]: https://github.com/supabase/storage/blob/v1.98.7/src/http/plugins/db.ts#L65-L77
[st-json]: https://github.com/supabase/storage/blob/v1.98.7/src/internal/database/pg-connection.ts#L670
[st-set]: https://github.com/supabase/storage/blob/v1.98.7/src/internal/database/postgres/scope.ts#L15-L24
[st-routes]: https://github.com/supabase/storage/blob/v1.98.7/src/http/routes/object/index.ts#L27-L55
[rt-xheaders]: https://github.com/supabase/realtime/blob/v2.177.1/lib/realtime_web/endpoint.ex#L18
[rt-connect]: https://github.com/supabase/realtime/blob/v2.177.1/lib/realtime_web/channels/user_socket.ex#L106-L138
[rt-set]: https://github.com/supabase/realtime/blob/v2.177.1/lib/realtime/tenants/authorization.ex#L404-L417
[rt-rest]: https://github.com/supabase/realtime/blob/v2.177.1/lib/realtime_web/controllers/broadcast_single_controller.ex#L147-L150
[rt-batch]: https://github.com/supabase/realtime/blob/v2.177.1/lib/realtime/tenants/batch_broadcast.ex#L52
[rt-cdc]: https://github.com/supabase/realtime/blob/v2.177.1/lib/realtime/tenants/repo/migrations/20261103130000_filter_on_raw_wal_values.ex#L235-L236
[docs-fn-cors]: https://supabase.com/docs/guides/self-hosting/self-hosted-functions
[gw-fn]: https://github.com/supabase/supabase/blob/9a27a1542c690287bc31d00e608e6609fc1a120a/docker/volumes/api/envoy/lds.template.yaml#L368-L390

Realtime also caches a channel's policy result for the life of its socket or JWT, whichever ends first, so a header read at connect would outlive the token's hour anyway ([realtime_channel.ex](https://github.com/supabase/realtime/blob/v2.177.1/lib/realtime_web/channels/realtime_channel.ex#L1104)).

## Threat model

**What it stops.** A script that has your anon key, and a repackaged copy of your app, but no Play Integrity verdict for your Play-signed app on a device Google trusts, and no App Attest key for your App ID on an Apple device. It gets no token, so policies that require `verified()` and functions that call `requireAppCheck()` refuse it.

**What it does not stop:**

- **A rooted device that passes the device verdict you require.** `MEETS_BASIC_INTEGRITY` admits devices with an unlocked bootloader or no certification, so lowering `PLAY_INTEGRITY_DEVICE_VERDICT` to it lets them in. Google recommends Play Integrity as one signal of an anti-abuse strategy, not the only one.
- **A compromised user account.** App Check says the request comes from your app, not who is using it: the session and your policies on `auth.uid()` still decide what a user can do. Auth's own endpoints (sign-up, sign-in) never call `verified()`, so App Check does not protect them.
- **A token replayed within its lifetime.** A token is a bearer token, valid for 1 hour and bound to neither the device nor the request. Anyone who copies one off a genuine device, or runs a genuine device to hand tokens to scripts, can use it until it expires, and for up to 60 seconds more through `requireAppCheck()`'s cache. Deleting it ends it at once in RLS. For sensitive calls, use [limited-use tokens](#limited-use-tokens-for-sensitive-calls), which the call uses up.
- **A real browser, on the web.** A web token says a browser on one of your hostnames passed Cloudflare Turnstile, nothing about your app: anyone can get one from your web app in a browser, by hand or with a script driving a real browser. See [Web](#web-cloudflare-turnstile).
- **Anyone holding a debug token** mints tokens from any machine, and they pass every policy. See [Debug provider](#debug-provider) for keeping and revoking them.
- **Redirects.** `dart:io` and browsers' `fetch` keep `x-app-check` when they follow a redirect to another origin (they drop only `Authorization`, `Cookie` and similar headers). `dart:io` follows redirects for `GET` and `HEAD`, and a `303` for `POST`; browsers follow them for every method. An Edge Function called through this client that redirects to a third-party URL hands that site a token valid for up to an hour. Do not redirect off-site from functions this client calls; return the URL in the body instead.
- **Rate limiting without `cf-connecting-ip`.** The exchange's rate limit counts per client address, taken from the `cf-connecting-ip` header. No Supabase document says that header reaches Edge Functions; without it, nothing is limited ([details](#rate-limit-and-the-play-integrity-quota)). Even with it, an attacker with many addresses can spend your Play Integrity quota.
- **Realtime, and links that skip policies.** This client does not send the header on Realtime's websocket, Postgres Changes never sees it, and Storage's public and signed URLs run no policy. See [Protected surfaces](#protected-surfaces).

## Comparison with Firebase App Check

| | Firebase App Check | supabase_app_check |
| --- | --- | --- |
| Providers | Play Integrity, App Attest, DeviceCheck, reCAPTCHA Enterprise, custom, debug | Play Integrity (Standard API), App Attest, Cloudflare Turnstile, debug |
| Token | A JWT checked by signature; 1 hour by default, configurable from 30 minutes to 7 days | A random string checked in Postgres by its hash; 1 hour; revoked with a `delete` |
| Limited-use tokens | Yes (replay protection, beta) | Yes: `getLimitedUseToken()`, used up by `app_check.consume()` or `requireAppCheck(req, { consume: true })`, only in calls that can write |
| Web | reCAPTCHA Enterprise | Cloudflare Turnstile: a real browser, not the app ([Web](#web-cloudflare-turnstile)) |
| Enforced in | A switch per Google service (Firestore, Realtime Database, Cloud Storage, Auth in preview, callable Cloud Functions and more), and the Admin SDK or a JWT library in your own backend | RLS policies (`app_check.verified()`) on the Data API, GraphQL and Storage, and `requireAppCheck()` in Edge Functions; not Realtime's websocket ([Protected surfaces](#protected-surfaces)) |

## Reference

### HTTP contract

Both routes of [`supabase/functions/app-check`](supabase/functions/app-check) are `POST` to `https://<project-ref>.supabase.co/functions/v1/app-check/<route>` with JSON bodies and responses. Call them like any Edge Function, with the anon key in `Authorization: Bearer` (see [Exchange Edge Function](#exchange-edge-function) for the new publishable keys). Every answer allows any origin (`Access-Control-Allow-Origin: *`) and exposes `Date`, and an `OPTIONS` preflight gets 204, for Flutter web.

**`challenge`**, no body: `200 {"challenge": "<43 characters of base64url>"}`. It is valid for 5 minutes and for one exchange. Both platforms bind its UTF-8 bytes, never its base64-decoded value: they are the App Attest attestation `challenge` and assertion `clientData` (the app passes their SHA-256 as `clientDataHash`), and the Play Integrity `requestHash` is their SHA-256 in lowercase hex (64 characters), following Google's advice to send a hash of the request. On the web, the challenge string itself is the Turnstile widget's `cData`.

**`exchange`**, one of:

| Platform | Body | The app made it with |
| --- | --- | --- |
| Android | `{"platform": "android", "challenge": "...", "integrityToken": "..."}` | `requestHash` = lowercase hex SHA-256 of the challenge bytes. |
| iOS, new key | `{"platform": "ios", "challenge": "...", "keyId": "...", "attestation": "..."}` | `attestKey` with `clientDataHash` = SHA-256 of the challenge bytes. |
| iOS, attested key | `{"platform": "ios", "challenge": "...", "keyId": "...", "assertion": "..."}` | `generateAssertion` over the challenge bytes as `clientData`. |
| [Web](#web-cloudflare-turnstile) | `{"platform": "web", "challenge": "...", "turnstileToken": "..."}` | A Turnstile widget rendered with `cData` = the challenge. |
| [Debug](#debug-provider) | `{"platform": "debug", "debugToken": "..."}` | Nothing: no challenge, the token is one of `APP_CHECK_DEBUG_TOKENS`. |

Any of them can add `"appVersion": "42"`, the app's build number, for the [metrics](#before-enforcing). It is optional and never refused: anything but 1 to 32 of `0-9A-Za-z._+-` is counted as `unknown`. Android ignores it and counts the `versionCode` from Google's verdict.

Any of them can also add `"limitedUse": true` for a [limited-use token](#limited-use-tokens-for-sensitive-calls): valid 5 minutes, and accepted only by `app_check.consume()`. Anything but `true` gets a normal token.

`keyId`, `attestation` and `assertion` are standard base64 (`+` and `/`, not base64url); `keyId` is the string `generateKey` returns. These are the `PlayIntegrityToken`, `AppAttestAttestation`, `AppAttestAssertion` and `TurnstileToken` of the [Flutter providers](#flutter-client), with the bytes base64-encoded.

| Status | Body | When |
| --- | --- | --- |
| 200 | `{"token": "...", "expiresAt": "2026-12-04T13:00:00.000Z"}` | Verified. Send `token` in the `x-app-check` header until `expiresAt`, an hour later; a limited-use token in `x-app-check-limited-use`, for 5 minutes. |
| 400 | `{"error": "bad_request"}` | Not JSON, a missing or empty field, an unknown `platform`, invalid base64, an iOS body without exactly one of `attestation` and `assertion`, a web body without `turnstileToken`, or a debug body without `debugToken`. The challenge is not used. |
| 401 | `{"error": "<reason>"}` | Not trusted. On Android, iOS and the web, the challenge is used up. `bad_challenge`: unknown, expired or already used. `unknown_key`: an assertion with a key this backend never stored; attest a new key (`AppAttestProvider.deleteKey()`). `counter_replay`: an assertion counter that is not higher than the stored one. Otherwise the verifier's `reason`: Play Integrity (`bad_token`, `request_hash_mismatch`, `device_not_trusted`, ...) or App Attest (`nonce_mismatch`, `bad_signature`, ...). Turnstile: `bad_token` (siteverify's `invalid-input-response`), `token_expired` (`timeout-or-duplicate`: spent, or over 5 minutes old) or `challenge_mismatch` (a `cData` other than the challenge). Debug, which has no challenge: `unknown_debug_token`, also when `APP_CHECK_DEBUG_TOKENS` is not set (the log and the metrics say `debug_disabled` then). |
| 404, 405 | `{"error": "not_found"}`, `{"error": "method_not_allowed"}` | Another path; a method other than `POST`. |
| 413 | `{"error": "body_too_large"}` | A body over 32 KiB. The challenge is not used. |
| 429 | `{"error": "rate_limited"}` | Both routes: too many requests from this address this minute. Retry after the `Retry-After` header's seconds (the rest of the minute); the challenge is not used. |
| 503 | `{"error": "app_check_unavailable"}` | A missing secret, or Google (credentials, quota, outage), Cloudflare (a wrong secret key, an outage) or the database failed or took over 5 seconds. Not the device's fault: retry later with a new challenge, and keep the App Attest key. The same answer as `requireAppCheck()`. |

Every request is first counted against its address ([rate limit](#rate-limit-and-the-play-integrity-quota)). The challenge is consumed before Google, Apple or Cloudflare data is checked, and only once. On iOS, the first exchange with a key stores its public key, counter 0 and the app id in `app_check.app_attest_keys`. Later exchanges verify the assertion with that key and then move the counter forward with a conditional update, so of two concurrent assertions with the same counter only one gets a token. Attesting a key that is already stored also gets a token, and the key keeps its counter.

### Secrets

`SUPABASE_URL` and the project's keys are set in every Edge Function already. The function calls the database with the `default` secret key of `SUPABASE_SECRET_KEYS`, or else the legacy `SUPABASE_SERVICE_ROLE_KEY`, so it works with the legacy keys disabled. Set the secrets of the platforms you ship with `supabase secrets set NAME=value`:

| Secret | Platform | Value |
| --- | --- | --- |
| `PLAY_INTEGRITY_PACKAGE_NAME` | Android | The package name, `com.example.app`. Also the `app_id` of the tokens. |
| `PLAY_INTEGRITY_CERTIFICATE_DIGEST` | Android | SHA-256 of the app signing certificate, base64url without padding (43 characters), as Google writes it in the verdict. See [Google Cloud and Play Console](#google-cloud-and-play-console) for the conversion from Play Console's hex. |
| `PLAY_INTEGRITY_SERVICE_ACCOUNT` | Android | The JSON key of a service account of the Google Cloud project linked to the app in Play Console. |
| `PLAY_INTEGRITY_DEVICE_VERDICT` | Android, optional | The weakest device label accepted: `MEETS_BASIC_INTEGRITY`, `MEETS_DEVICE_INTEGRITY` (default) or `MEETS_STRONG_INTEGRITY`. |
| `APP_ATTEST_APP_ID` | iOS | `TEAMID.bundle.id`. Also the `app_id` of the tokens and keys. |
| `APP_ATTEST_ENVIRONMENT` | iOS, optional | `production` (default; TestFlight and the App Store) or `development` (Xcode builds without the production entitlement). See [Apple](#apple). |
| `TURNSTILE_SECRET_KEY` | Web | The Turnstile widget's secret key. See [Web](#web-cloudflare-turnstile). |
| `APP_CHECK_DEBUG_TOKENS` | Debug, optional | Comma-separated debug tokens, 32 characters or more each. Unset, debug is off. See [Debug provider](#debug-provider). |
| `APP_CHECK_RATE_LIMIT` | All, optional | Requests per minute from one client address, both routes together. Default `60`. See [Rate limit](#rate-limit-and-the-play-integrity-quota). |

A missing or malformed secret is a 503, and the function's log names the secret.

### Rate limit and the Play Integrity quota

Both routes are public by design, and every Android exchange with a valid challenge sends its `integrityToken`, whatever it holds, to Google's `decodeIntegrityToken`, which counts against the app's [daily Play Integrity quota](#google-cloud-and-play-console). When the quota runs out, Google refuses every decode and genuine Android devices get 503 until the next day. So, before it does anything else:

- **The body is read up to 32 KiB.** The largest real body, an iOS attestation, is about 7.5 KB. Past the limit the function stops reading, whatever `Content-Length` says, and answers 413.
- **Requests are counted per client address**, both routes together, at most `APP_CHECK_RATE_LIMIT` a minute (default 60). Past it, 429 with `Retry-After`, before a challenge is issued or consumed and before Google is called. If the count cannot be read, the answer is 503, not a free pass.

> [!IMPORTANT]
> **Where the address comes from.** The function reads `cf-connecting-ip`, which Cloudflare, in front of the Supabase platform, sets to the address the request came from, replacing anything the client sent. Supabase documents that the platform sets it on every request ([Query plans with explain()](https://supabase.com/docs/guides/api/query-plans)), but only for the Data API: **no Supabase document says it reaches Edge Functions.** `x-forwarded-for` is not used: the platform appends the real address to the value the client sent, so its first entry can be forged. Without `cf-connecting-ip` (self-hosted, `supabase functions serve`, or a platform change) the function does not rate-limit at all, verifies as usual, and logs `no cf-connecting-ip header, requests are not rate limited` once per instance: look for that line after you deploy. On a self-hosted project, trust the header only if every request goes through Cloudflare; otherwise a client can set it to anything and pick its own counter.

An IPv6 device can use any address of its /64, so the limit counts the /64. The table stores an HMAC-SHA256 of the address keyed with the function's [secret key](#secrets), never the address itself (a plain hash of an IPv4 address is reversed by trying all 2^32 of them), and the hourly cleanup job deletes past minutes. Rotating it, or a first secret key replacing the legacy one, only starts the current minute's counts again.

**Choosing the limit.** Mobile carriers put many devices behind one IPv4 address (carrier-grade NAT), and the count is per address, not per device. A device needs two requests, a challenge and an exchange, about once an hour (the token's lifetime). The default, 60 requests a minute, is 30 exchanges a minute or 1,800 an hour from one address: the per-IP rate Supabase Auth allows on its token endpoint (150 per 5 minutes, see [Auth rate limits](https://supabase.com/docs/guides/auth/rate-limits)), which your users already refresh their sessions through behind the same NATs. Raise it when the log shows `app-check: 429 rate_limited` for genuine users, for example after a push notification makes many users open the app in the same minute. Lower it if one address floods you.

**What it does not stop.** At the default limit, one address can still spend 30 decodes a minute, 43,200 a day, which is more than the default quota, and an attacker with many addresses spends more. The limit slows one machine down; it does not make the quota safe. There is no limit per device or install id either: before verification, anything that names a device comes from the app, so a script sends a new one with every request.

### SQL objects

[`supabase/app_check.sql`](supabase/app_check.sql) adds:

| Object | What it is |
| --- | --- |
| `app_check` schema | Holds everything below. |
| `app_check.tokens` | Issued tokens: the sha256 of each token, `app_id`, `platform` (`android`, `ios`, `web` or `debug`), `created_at`, `expires_at`, `limited_use`. No access for `anon`, `authenticated` or `service_role`. |
| `app_check.issue_token(p_app_id, p_platform, p_ttl default '1 hour', p_limited_use default false)` | Stores a new token and returns it, the only time it is visible. With `p_limited_use`, a token only `consume()` accepts. `service_role` only, for the Edge Function. |
| `app_check.verified()` | `stable`, returns true when the request's `x-app-check` header holds a token that was issued, has not expired and is not limited-use. `anon` and `authenticated` can call it. |
| `app_check.consume()` | `volatile`, returns true once when the request's `x-app-check-limited-use` header holds an unexpired limited-use token, and deletes it in the same statement; false otherwise, leaving a normal token as it is. A caller that fails after it returned true rolls the delete back. Fails with 25006 in a read-only transaction (GET requests, and `stable` or `immutable` functions called with POST). `anon`, `authenticated` and `service_role` can call it. |
| `app_check.challenges` | Single-use challenges: the sha256 of each one and `expires_at`. No access for `anon`, `authenticated` or `service_role`. |
| `app_check.issue_challenge()` | Stores a new challenge, valid for 5 minutes, and returns it. `service_role` only. |
| `app_check.consume_challenge(p_challenge)` | True the first time for an issued, unexpired challenge, false otherwise; checking and deleting is one statement, so it works once even under concurrent calls. `service_role` only. |
| `app_check.app_attest_keys` | App Attest keys: the raw key id, `app_id`, the public key, the last accepted assertion `counter` and `created_at`. No access for `anon`, `authenticated` or `service_role`. Deleting a row makes that device attest a new key. |
| `app_check.store_app_attest_key(p_key_id, p_app_id, p_public_key)` | Stores an attested key with counter 0. A key that is already stored is left as it is (returns false), so its counter never goes back. `service_role` only. |
| `app_check.app_attest_key(p_key_id)` | The stored `public_key` and `counter`, or no row. `service_role` only. |
| `app_check.update_app_attest_counter(p_key_id, p_counter)` | Sets the counter only if it is higher than the stored one, in one statement: of two concurrent assertions with the same counter, one gets true. `service_role` only. |
| `app_check.request_counts` | Requests per client address and minute, for the exchange's [rate limit](#rate-limit-and-the-play-integrity-quota): a keyed hash of the address (never the address itself), the `minute` and its number of `requests`. No access for `anon`, `authenticated` or `service_role`. |
| `app_check.count_request(p_ip_hash)` | Counts one request in the current minute and returns that minute's count, this one included. Insert or increment in one statement, so concurrent requests each get their own number. `service_role` only. |
| `app_check.exchange_counts` | Exchanges per `hour`, `platform`, `app_version` and `verdict`, for [Before enforcing](#before-enforcing). No access for `anon`, `authenticated` or `service_role`. |
| `app_check.count_exchange(p_platform, p_app_version, p_verdict)` | Counts one exchange in the current hour and returns that hour's count for its labels, in one statement. `service_role` only. |
| `app_check.exchange_metrics` | A view of `exchange_counts` with each count's `percent` of its hour and platform, to read in Studio. `security_invoker`, and no access for `anon`, `authenticated` or `service_role`. |
| `public.app_check_issue_token(p_app_id, p_platform, p_ttl, p_limited_use)`, `public.app_check_issue_challenge()`, `public.app_check_consume_challenge(p_challenge)`, `public.app_check_store_app_attest_key(p_key_id, p_app_id, p_public_key)`, `public.app_check_app_attest_key(p_key_id)`, `public.app_check_update_app_attest_counter(p_key_id, p_counter)`, `public.app_check_count_request(p_ip_hash)`, `public.app_check_count_exchange(p_platform, p_app_version, p_verdict)` | Thin wrappers over the functions above, for the Edge Function. `service_role` only. |
| `public.app_check_verified()` | `verified()` over the Data API, for [`requireAppCheck()`](#require-app-check-in-your-edge-functions). Same grants as `verified()`: it only says whether the token the caller sent is valid. |
| `public.app_check_consume()` | `consume()` over the Data API, for `requireAppCheck(req, { consume: true })`. Same grants as `consume()`: it can only use up the token the caller sent. |
| `app-check-delete-expired` | An hourly pg_cron job that deletes expired tokens and challenges, the request counts of past minutes and exchange counts over 90 days old, scheduled only where pg_cron is enabled. Without pg_cron, `verified()` and `consume_challenge()` still refuse expired rows, but nothing deletes them: run the job's deletes on your own schedule. |

The Edge Function calls the `public` wrappers with its [secret key](#secrets) over PostgREST rpc (`POST /rest/v1/rpc/<name>`, which is also what supabase-js `rpc()` sends), so the `app_check` schema stays out of the Data API. The script revokes them from `anon` and `authenticated` (Supabase grants execute on new `public` functions to both by default), and they run as the caller, so even a grant to `anon` by mistake is refused by the `service_role`-only functions underneath.

### Flutter client

`SupabaseAppCheck.initialize(url:, publishableKey:, cloudProjectNumber:, turnstileSiteKey:, provider:, appVersion:, httpClient:)` returns the `http.Client` to pass to `Supabase.initialize`.

- **Where the header goes:** only to the origin (scheme, host and port) of the `url` you pass, and, for a `<ref>.supabase.co` url, to `<ref>.storage.supabase.co`, where `StorageClientOptions(useNewHostname: true)` sends Storage requests. A third-party API called through the same client never gets the token. Realtime's websocket does not carry it; its REST broadcast does ([Protected surfaces](#protected-surfaces)).
- **Provider:** `PlayIntegrityProvider` on Android (it needs `cloudProjectNumber`), `AppAttestProvider` on iOS, `TurnstileProvider` on the web when `turnstileSiteKey` is given. Desktop, and the web without it, send no header. `provider:` replaces that choice.
- **Token:** on the first request it gets a challenge from the [`app-check` Edge Function](#http-contract), attests it and exchanges the attestation for a token. The token stays in memory and is refreshed in the background 5 minutes before it expires; concurrent requests share one refresh. The lifetime is measured against the response's `Date` header, so a device clock that is off does not matter. A clock set back while the app runs drops the token only when it goes back further than the token's age; after a smaller step the device keeps the token that much past its expiry, until `requireAppCheck()`'s 401 and the resend replace it (RLS refuses it until the next refresh). Neither stretches a back-off past 32 minutes. The two exchange calls go straight to the underlying client, not through the header wrapper. The key goes in `apikey`, and in `Authorization: Bearer` only when it is a legacy JWT key, as `supabase_flutter` does for Edge Functions.
- **Failures never block the app:** if attestation or the exchange fails, or takes longer than 15 seconds, the request goes out without the header and the backend decides. Refreshes then back off (30 seconds, doubling up to 32 minutes), so a device that cannot attest does not spend the Play Integrity quota. A network error before anything is attested, as on a device offline, does not double it. `401 unknown_key` deletes the App Attest key and attests a new one, once; every other failure, including `503 app_check_unavailable`, keeps the key.
- **Rejected token:** a `401 {"error":"app_check_required"}` (what `requireAppCheck` answers) drops the token, gets a new one and sends the request again, once. If the new token is rejected too, refreshes back off as after a failure, so each request does not cost an exchange; requests rejected together count once. Only requests with a buffered body are sent again; a multipart or streamed upload gets the 401. A request with a limited-use token in `x-app-check-limited-use` is sent again the same way, with the same limited-use token and the new normal one: `consume()` uses a token up once at most, so the resend cannot use it twice. A `503 app_check_unavailable` keeps the token and is not sent again.
- `getToken()` returns the current token, or `null`, for your own calls to the same project.
- `getLimitedUseToken()` attests and exchanges for a new [limited-use token](#limited-use-tokens-for-sensitive-calls) on every call and returns it, or `null`. It is never kept or sent by the client, and its failures do not hold back the normal token's refreshes: send it in `x-app-check-limited-use`, and the client adds the normal token in `x-app-check` as for any request. A request that already has an `x-app-check` header goes out as it is and is not sent again on a 401. Exchanges, normal and limited-use, run one at a time, as `AppAttestProvider` needs, each with its own 15 seconds: a refresh queued behind limited-use exchanges waits for them first, so a request can wait longer than 15 seconds. One that times out is no longer waited for, though its attestation may still be running when the next starts.
- **App version:** pass `appVersion:` your build number (`PackageInfo.buildNumber` if the app already uses package_info_plus) to label the [exchange metrics](#before-enforcing) on iOS, web and debug; without it they count as `unknown`. The package does not read it itself, which would take package_info_plus or more platform code. Android's comes from Google's verdict.

An `AppCheckProvider` turns a challenge from the exchange endpoint into a platform attestation. `SupabaseAppCheck` calls it for you; use a provider directly only if you call the exchange endpoint yourself.

```dart
final AppCheckProvider provider = Platform.isAndroid
    ? PlayIntegrityProvider(cloudProjectNumber: 123456789012)
    : const AppAttestProvider();
// The challenge string's UTF-8 bytes, never its base64-decoded value.
final attestation = await provider.attest(utf8.encode(challenge));
```

| Provider | How it attests | Returns |
| --- | --- | --- |
| `PlayIntegrityProvider(cloudProjectNumber:)` | Android, Play Integrity Standard API. `prepare()` warms the token provider up; call it at app start. `attest()` prepares it if needed, and again when Google reports it expired. The `requestHash` is the lowercase hex SHA-256 of the challenge, the value to pass to `verifyVerdict`. | `PlayIntegrityToken(token)` |
| `AppAttestProvider()` | iOS 15+, App Attest. The first call generates a key and attests it with `clientDataHash` = SHA-256(challenge), then keeps the key id in the keychain (this device only). Later calls sign the challenge with that key; the challenge is the assertion's `clientData`. If the device lost the key (reinstall, restore), it attests a new one. Call `deleteKey()` when the backend rejects an assertion. | `AppAttestAttestation(keyId, attestationObject)` the first time, `AppAttestAssertion(keyId, assertion)` after that. `keyId` is Apple's base64 string. |
| `TurnstileProvider(siteKey:)` | Web, Cloudflare Turnstile: a widget rendered with the challenge as its `cData`, shown only if Cloudflare wants a click; see [Web](#web-cloudflare-turnstile). Throws `UnsupportedError` off the web. | `TurnstileToken(token)` |
| `DebugProvider(token)` | Any platform, debug and profile builds; see [Debug provider](#debug-provider). | `DebugToken(token)` |

Failures are `PlatformException`s on Android and iOS; on the web, a `TimeoutException` (with Turnstile's last error code, if any), or an `Exception` when `api.js` cannot load. Emulators and simulators cannot attest; the [debug provider](#debug-provider) covers them.

### Verifiers

[`supabase/functions/_shared/app_attest.ts`](supabase/functions/_shared/app_attest.ts) checks iOS App Attest data the way Apple's [Validating apps that connect to your server](https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server) describes. Two pure functions, no database and no HTTP; the exchange Edge Function calls them and stores the results.

| Function | What it checks | Returns |
| --- | --- | --- |
| `verifyAttestation({ attestationObject, keyId, challenge, appId, production, now? })` | Once per key: the certificate chain up to Apple's App Attestation Root CA (embedded) at `now`, the nonce, the key id, the App ID hash (`appId` is `TEAMID.bundle.id`), a zero counter, the `aaguid` for `production` or development, and the credential id. | `publicKey` (the uncompressed P-256 point, 65 bytes) and `receipt`. |
| `verifyAssertion({ assertion, clientData, publicKey, previousCounter, appId })` | On each token refresh: the signature with the stored key, the App ID hash, and a counter higher than `previousCounter`. | The new `counter`. |

Byte inputs are raw `Uint8Array`s: decode base64 first. A failed check throws `AppAttestError` with a short `reason` such as `nonce_mismatch` or `counter_replay`. The functions do not issue or consume challenges.

[`supabase/functions/_shared/play_integrity.ts`](supabase/functions/_shared/play_integrity.ts) has `decodeIntegrityToken()`, which calls Google with the service account (5 seconds per call), and `verifyVerdict()`, which checks the package name, request hash, a token under 5 minutes old, `PLAY_RECOGNIZED`, the signing certificate and the device label, and throws `PlayIntegrityError` with a `reason`.

[`supabase/functions/_shared/turnstile.ts`](supabase/functions/_shared/turnstile.ts) has `verifyTurnstile({ token, secret, challenge })`, which asks Cloudflare's siteverify (5 seconds), checks that the token passed and that its `cData` is the challenge, returns the hostname the widget ran on, and throws `TurnstileError` with a `reason`; a wrong secret or a Cloudflare failure is a plain `Error`.

### Tests

- `tool/test_sql.sh` runs [`supabase/test/app_check_test.sql`](supabase/test/app_check_test.sql) on a throwaway `postgres:17-alpine` container (needs Docker).
- `tool/test_deno.sh` runs `deno test` on the `supabase/functions` folder in a throwaway `denoland/deno:2.1.4` container, the Deno version the Supabase Edge Runtime is based on (needs Docker and network access for the pinned `npm:`/`jsr:` imports). The handler runs against a fake PostgREST, Google and Cloudflare, with real App Attest attestations.
- `flutter test` runs the Dart side against a fake platform channel.

CI runs all three on every pull request and push to `main`.

## License

[MIT](LICENSE)

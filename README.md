# supabase_app_check

App Check for Supabase: Play Integrity and App Attest tokens verified by an Edge Function and enforced in RLS policies.

> **Status:** planning, not published yet. See the [0.1.0 plan](../../issues/1).

## Database

Run [`supabase/app_check.sql`](supabase/app_check.sql) in the SQL editor or as a migration; it is re-runnable. It adds:

| Object | What it is |
| --- | --- |
| `app_check` schema | Holds everything below. |
| `app_check.tokens` | Issued tokens: the sha256 of each token, `app_id`, `platform` (`android`, `ios` or `debug`), `created_at`, `expires_at`. No access for `anon`, `authenticated` or `service_role`. |
| `app_check.issue_token(app_id, platform, ttl default '1 hour')` | Stores a new token and returns it, the only time it is visible. `service_role` only, for the Edge Function. |
| `app_check.verified()` | `stable`, returns true when the request's `x-app-check` header holds a token that was issued and has not expired. `anon` and `authenticated` can call it. |
| `app_check.challenges` | Single-use challenges: the sha256 of each one and `expires_at`. No access for `anon`, `authenticated` or `service_role`. |
| `app_check.issue_challenge()` | Stores a new challenge, valid for 5 minutes, and returns it. `service_role` only. |
| `app_check.consume_challenge(challenge)` | True the first time for an issued, unexpired challenge, false otherwise; checking and deleting is one statement, so it works once even under concurrent calls. `service_role` only. |
| `app_check.app_attest_keys` | App Attest keys: the raw key id, `app_id`, the public key, the last accepted assertion `counter` and `created_at`. No access for `anon`, `authenticated` or `service_role`. |
| `app_check.store_app_attest_key(key_id, app_id, public_key)` | Stores an attested key with counter 0. A key that is already stored is left as it is (returns false), so its counter never goes back. `service_role` only. |
| `app_check.app_attest_key(key_id)` | The stored `public_key` and `counter`, or no row. `service_role` only. |
| `app_check.update_app_attest_counter(key_id, counter)` | Sets the counter only if it is higher than the stored one, in one statement: of two concurrent assertions with the same counter, one gets true. `service_role` only. |
| `app_check.request_counts` | Requests per client address and minute, for the exchange's [rate limit](#rate-limit-and-the-play-integrity-quota): a keyed hash of the address (never the address itself), the `minute` and its number of `requests`. No access for `anon`, `authenticated` or `service_role`. |
| `app_check.count_request(ip_hash)` | Counts one request in the current minute and returns that minute's count, this one included. Insert or increment in one statement, so concurrent requests each get their own number. `service_role` only. |
| `app_check.exchange_counts` | Exchanges per `hour`, `platform`, `app_version` and `verdict`, for [Before enforcing](#before-enforcing). No access for `anon`, `authenticated` or `service_role`. |
| `app_check.count_exchange(platform, app_version, verdict)` | Counts one exchange in the current hour and returns that hour's count for its labels, in one statement. `service_role` only. |
| `app_check.exchange_metrics` | A view of `exchange_counts` with each count's `percent` of its hour and platform, to read in Studio. `security_invoker`, and no access for `anon`, `authenticated` or `service_role`. |
| `public.app_check_issue_token(p_app_id, p_platform, p_ttl)`, `public.app_check_issue_challenge()`, `public.app_check_consume_challenge(p_challenge)`, `public.app_check_store_app_attest_key(p_key_id, p_app_id, p_public_key)`, `public.app_check_app_attest_key(p_key_id)`, `public.app_check_update_app_attest_counter(p_key_id, p_counter)`, `public.app_check_count_request(p_ip_hash)`, `public.app_check_count_exchange(p_platform, p_app_version, p_verdict)` | Thin wrappers over the functions above, for the Edge Function. `service_role` only. |
| `public.app_check_verified()` | `verified()` over the Data API, for [`requireAppCheck()`](#require-app-check-in-your-edge-functions). Same grants as `verified()`: it only says whether the token the caller sent is valid. |
| `app-check-delete-expired` | An hourly pg_cron job that deletes expired tokens and challenges, the request counts of past minutes and exchange counts over 90 days old, scheduled only where pg_cron is enabled. |

The [exchange Edge Function](#exchange-edge-function) calls the `public` wrappers with the service role key over PostgREST rpc (`POST /rest/v1/rpc/<name>`, which is also what supabase-js `rpc()` sends), so the `app_check` schema stays out of the Data API and there is no extra setup step:

```ts
const { data: token, error } = await supabase.rpc("app_check_issue_token", {
  p_app_id: "com.example.app",
  p_platform: "android",
});
```

The script revokes them from `anon` and `authenticated` (Supabase grants execute on new `public` functions to both by default), and they run as the caller, so even a grant to `anon` by mistake is refused by the `service_role`-only functions underneath.

A challenge is 43 characters of base64url. Both platforms bind the SHA-256 of its UTF-8 bytes (never base64-decoded):

- App Attest: the UTF-8 bytes are the attestation `challenge` and the assertion `clientData`; the app passes their SHA-256 as `clientDataHash`.
- Play Integrity: the `requestHash` is that SHA-256 in lowercase hex (64 characters), following Google's advice to send a hash of the request.

Require it in RLS policies, wrapped in `select` so Postgres runs it once per query instead of once per row:

```sql
create policy "orders need app check" on public.orders
  for select to authenticated
  using ((select app_check.verified()) and user_id = (select auth.uid()));
```

Revoke tokens with a delete, for example `delete from app_check.tokens where app_id = 'com.example.app';`, or `where platform = 'debug'` for the [debug provider](#debug-provider)'s. Deleting a row of `app_check.app_attest_keys` makes that device attest a new key.

Tests: `tool/test_sql.sh` runs [`supabase/test/app_check_test.sql`](supabase/test/app_check_test.sql) on a throwaway `postgres:17-alpine` container (needs Docker).

## Require App Check in your Edge Functions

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
| 503 | `{"error":"app_check_unavailable"}` | The token could not be checked: database or network down, `app_check.sql` not installed. | Keep the token and retry later. |

The token is checked by `app_check.verified()` itself, through `public.app_check_verified()` over the Data API, with `SUPABASE_URL` and the project's publishable key (`SUPABASE_PUBLISHABLE_KEYS`, or the legacy `SUPABASE_ANON_KEY`), which every Edge Function already has: no database driver and no extra secret.

Valid tokens are cached in each function instance for 60 seconds (by the token's SHA-256, at most 1000 of them), so an instance checks each token in Postgres once a minute instead of on every request. The cost: **a token you revoke, or one that expires, can still pass for up to 60 seconds** in an instance that checked it just before. Invalid tokens are never cached.

## App Attest verification

[`supabase/functions/_shared/app_attest.ts`](supabase/functions/_shared/app_attest.ts) checks iOS App Attest data the way Apple's [Validating apps that connect to your server](https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server) describes. Two pure functions, no database and no HTTP; the exchange Edge Function calls them and stores the results.

| Function | What it checks | Returns |
| --- | --- | --- |
| `verifyAttestation({ attestationObject, keyId, challenge, appId, production, now? })` | Once per key: the certificate chain up to Apple's App Attestation Root CA (embedded) at `now`, the nonce, the key id, the App ID hash (`appId` is `TEAMID.bundle.id`), a zero counter, the `aaguid` for `production` or development, and the credential id. | `publicKey` (the uncompressed P-256 point, 65 bytes) and `receipt`. |
| `verifyAssertion({ assertion, clientData, publicKey, previousCounter, appId })` | On each token refresh: the signature with the stored key, the App ID hash, and a counter higher than `previousCounter`. | The new `counter`. |

Byte inputs are raw `Uint8Array`s: decode base64 first. A failed check throws `AppAttestError` with a short `reason` such as `nonce_mismatch` or `counter_replay`. The functions do not issue or consume challenges.

Tests: `tool/test_deno.sh` runs `deno test` on the `supabase/functions` folder in a throwaway `denoland/deno:2.1.4` container, the Deno version the Supabase Edge Runtime is based on (needs Docker and network access for the pinned `npm:`/`jsr:` imports).

## Exchange Edge Function

[`supabase/functions/app-check`](supabase/functions/app-check) hands out challenges and exchanges an attestation bound to one for an App Check token. It verifies with the two modules above and Google's `decodeIntegrityToken`, and calls the `public` wrappers from [Database](#database) with the service role key.

Deploy: copy `supabase/functions/app-check` and `supabase/functions/_shared` into your project's `supabase/functions`, run `supabase/app_check.sql`, set the secrets below with `supabase secrets set NAME=value`, then `supabase functions deploy app-check`.

`SUPABASE_URL` and `SUPABASE_SERVICE_ROLE_KEY` are set in every Edge Function already. Set the secrets of the platforms you ship:

| Secret | Platform | Value |
| --- | --- | --- |
| `PLAY_INTEGRITY_PACKAGE_NAME` | Android | The package name, `com.example.app`. Also the `app_id` of the tokens. |
| `PLAY_INTEGRITY_CERTIFICATE_DIGEST` | Android | SHA-256 of the app signing certificate, base64url without padding (43 characters), as Google writes it in the verdict. Play Console shows it in hex (App integrity > App signing); convert it with `echo -n 'FA:C6:17:...' \| tr -d : \| xxd -r -p \| base64 \| tr '+/' '-_' \| tr -d =`. |
| `PLAY_INTEGRITY_SERVICE_ACCOUNT` | Android | The JSON key of a service account of the Google Cloud project linked to the app in Play Console. |
| `PLAY_INTEGRITY_DEVICE_VERDICT` | Android, optional | The weakest device label accepted: `MEETS_BASIC_INTEGRITY`, `MEETS_DEVICE_INTEGRITY` (default) or `MEETS_STRONG_INTEGRITY`. |
| `APP_ATTEST_APP_ID` | iOS | `TEAMID.bundle.id`. Also the `app_id` of the tokens and keys. |
| `APP_ATTEST_ENVIRONMENT` | iOS, optional | `production` (default; TestFlight and the App Store) or `development` (Xcode builds without the production entitlement). |
| `APP_CHECK_DEBUG_TOKENS` | Debug, optional | Comma-separated debug tokens, 32 characters or more each. Unset, debug is off. See [Debug provider](#debug-provider). |
| `APP_CHECK_RATE_LIMIT` | Both, optional | Requests per minute from one client address, both routes together. Default `60`. See [Rate limit](#rate-limit-and-the-play-integrity-quota). |

A missing or malformed secret is a 503, and the function's log names the secret.

### HTTP contract

Both routes are `POST` to `https://<project-ref>.supabase.co/functions/v1/app-check/<route>` with JSON bodies and responses. Call them like any Edge Function, with the anon key in `Authorization: Bearer`. With the new publishable keys, which the gateway's JWT check does not accept, deploy with `--no-verify-jwt`: the routes need no signed-in user.

**`challenge`**, no body: `200 {"challenge": "<43 characters of base64url>"}`. It is valid for 5 minutes and for one exchange. The app attests the challenge string's UTF-8 bytes, never its base64-decoded value.

**`exchange`**, one of:

| Platform | Body | The app made it with |
| --- | --- | --- |
| Android | `{"platform": "android", "challenge": "...", "integrityToken": "..."}` | `requestHash` = lowercase hex SHA-256 of the challenge bytes. |
| iOS, new key | `{"platform": "ios", "challenge": "...", "keyId": "...", "attestation": "..."}` | `attestKey` with `clientDataHash` = SHA-256 of the challenge bytes. |
| iOS, attested key | `{"platform": "ios", "challenge": "...", "keyId": "...", "assertion": "..."}` | `generateAssertion` over the challenge bytes as `clientData`. |
| [Debug](#debug-provider) | `{"platform": "debug", "debugToken": "..."}` | Nothing: no challenge, the token is one of `APP_CHECK_DEBUG_TOKENS`. |

Any of them can add `"appVersion": "42"`, the app's build number, for the [metrics](#before-enforcing). It is optional and never refused: anything but 1 to 32 of `0-9A-Za-z._+-` is counted as `unknown`. Android ignores it and counts the `versionCode` from Google's verdict.

`keyId`, `attestation` and `assertion` are standard base64 (`+` and `/`, not base64url); `keyId` is the string `generateKey` returns. These are the `PlayIntegrityToken`, `AppAttestAttestation` and `AppAttestAssertion` of the [Flutter providers](#flutter-providers), with the bytes base64-encoded.

| Status | Body | When |
| --- | --- | --- |
| 200 | `{"token": "...", "expiresAt": "2026-12-04T13:00:00.000Z"}` | Verified. Send `token` in the `x-app-check` header until `expiresAt`, an hour later. |
| 400 | `{"error": "bad_request"}` | Not JSON, a missing or empty field, an unknown `platform`, invalid base64, an iOS body without exactly one of `attestation` and `assertion`, or a debug body without `debugToken`. The challenge is not used. |
| 401 | `{"error": "<reason>"}` | Not trusted, and the challenge is used up. `bad_challenge`: unknown, expired or already used. `unknown_key`: an assertion with a key this backend never stored; attest a new key (`AppAttestProvider.deleteKey()`). `counter_replay`: an assertion counter that is not higher than the stored one. Otherwise the verifier's `reason`: Play Integrity (`bad_token`, `request_hash_mismatch`, `device_not_trusted`, ...) or App Attest (`nonce_mismatch`, `bad_signature`, ...). Debug: `debug_disabled` (`APP_CHECK_DEBUG_TOKENS` is not set) or `unknown_debug_token`. |
| 404, 405 | `{"error": "not_found"}`, `{"error": "method_not_allowed"}` | Another path; a method other than `POST`. |
| 413 | `{"error": "body_too_large"}` | A body over 32 KiB. The challenge is not used. |
| 429 | `{"error": "rate_limited"}` | Both routes: too many requests from this address this minute. Retry after the `Retry-After` header's seconds (the rest of the minute); the challenge is not used. |
| 503 | `{"error": "app_check_unavailable"}` | A missing secret, or Google (credentials, quota, outage) or the database failed or took over 5 seconds. Not the device's fault: retry later with a new challenge, and keep the App Attest key. The same answer as `requireAppCheck()`. |

Every request is first counted against its address ([rate limit](#rate-limit-and-the-play-integrity-quota)). The challenge is consumed before Google or Apple data is checked, and only once. On iOS, the first exchange with a key stores its public key, counter 0 and the app id in `app_check.app_attest_keys`. Later exchanges verify the assertion with that key and then move the counter forward with a conditional update, so of two concurrent assertions with the same counter only one gets a token. Attesting a key that is already stored also gets a token, and the key keeps its counter.

### Rate limit and the Play Integrity quota

Both routes are public by design, and every Android exchange with a valid challenge sends its `integrityToken`, whatever it holds, to Google's `decodeIntegrityToken`, which counts against the app's daily Play Integrity quota. When the quota runs out, Google refuses every decode and genuine Android devices get 503 until the next day. So, before it does anything else:

- **The body is read up to 32 KiB.** The largest real body, an iOS attestation, is about 7.5 KB. Past the limit the function stops reading, whatever `Content-Length` says, and answers 413.
- **Requests are counted per client address**, both routes together, at most `APP_CHECK_RATE_LIMIT` a minute (default 60). Past it, 429 with `Retry-After`, before a challenge is issued or consumed and before Google is called. If the count cannot be read, the answer is 503, not a free pass.

> [!IMPORTANT]
> **Where the address comes from.** The function reads `cf-connecting-ip`, which Cloudflare, in front of the Supabase platform, sets to the address the request came from, replacing anything the client sent. Supabase documents that the platform sets it on every request ([Query plans with explain()](https://supabase.com/docs/guides/api/query-plans)), but only for the Data API: **no Supabase document says it reaches Edge Functions.** `x-forwarded-for` is not used: the platform appends the real address to the value the client sent, so its first entry can be forged. Without `cf-connecting-ip` (self-hosted, `supabase functions serve`, or a platform change) the function does not rate-limit at all, verifies as usual, and logs `no cf-connecting-ip header, requests are not rate limited` once per instance: look for that line after you deploy. On a self-hosted project, trust the header only if every request goes through Cloudflare; otherwise a client can set it to anything and pick its own counter.

An IPv6 device can use any address of its /64, so the limit counts the /64. The table stores an HMAC-SHA256 of the address keyed with the service role key, never the address itself (a plain hash of an IPv4 address is reversed by trying all 2^32 of them), and the hourly cleanup job deletes past minutes. Rotating the service role key starts every count again.

**Choosing the limit.** Mobile carriers put many devices behind one IPv4 address (carrier-grade NAT), and the count is per address, not per device. A device needs two requests, a challenge and an exchange, about once an hour (the token's lifetime). The default, 60 requests a minute, is 30 exchanges a minute or 1,800 an hour from one address: the per-IP rate Supabase Auth allows on its token endpoint (150 per 5 minutes, see [Auth rate limits](https://supabase.com/docs/guides/auth/rate-limits)), which your users already refresh their sessions through behind the same NATs. Raise it when the log shows `app-check: 429 rate_limited` for genuine users, for example after a push notification makes many users open the app in the same minute. Lower it if one address floods you.

**What it does not stop.** At the default limit, one address can still spend 30 decodes a minute, 43,200 a day, which is more than the default quota, and an attacker with many addresses spends more. The limit slows one machine down; it does not make the quota safe. There is no limit per device or install id either: before verification, anything that names a device comes from the app, so a script sends a new one with every request.

**Raise the Play Integrity quota.** The default is 10,000 decodes a day per Google Cloud project. To ask for more, link the Cloud project to the app in Play Console and send Google's quota request form, as described in [Increase your daily maximum number of requests](https://developer.android.com/google/play/integrity/setup#increase-daily-max). The app must be on Google Play, and Google can take up to a week. Set a quota alert in Google Cloud Console so you hear about it before your users do.

Tests: `tool/test_deno.sh` runs the handler against a fake PostgREST and Google, with real App Attest attestations.

## Flutter: the token on every Supabase request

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

PostgREST, Storage, Functions and Auth requests then carry the `x-app-check` header. Realtime's websocket does not ([#15](../../issues/15)). The header goes only to the origin (scheme, host and port) of the `url` you pass, and, for a `<ref>.supabase.co` url, to `<ref>.storage.supabase.co`, where `StorageClientOptions(useNewHostname: true)` sends Storage requests. A third-party API called through the same client never gets the token.

> **Redirects.** `dart:io` keeps `x-app-check` when it follows a redirect to another origin (it drops only `Authorization`, `Cookie` and similar headers), and it follows redirects for `GET` and `HEAD`, and a `303` for `POST`. An Edge Function called through this client that redirects to a third-party URL hands that site a token valid for up to an hour. Do not redirect off-site from functions this client calls; return the URL in the body instead.

- **Provider:** `PlayIntegrityProvider` on Android (it needs `cloudProjectNumber`), `AppAttestProvider` on iOS. Web and desktop send no header. `provider:` replaces that choice.
- **Token:** on the first request it gets a challenge from the [`app-check` Edge Function](#exchange-edge-function), attests it and exchanges the attestation for a token. The token stays in memory and is refreshed in the background 5 minutes before it expires; concurrent requests share one refresh. The lifetime is measured against the response's `Date` header, so a device clock that is off does not matter. The two exchange calls go straight to the underlying client, not through the header wrapper. The key goes in `apikey`, and in `Authorization: Bearer` only when it is a legacy JWT key, as `supabase_flutter` does for Edge Functions.
- **Failures never block the app:** if attestation or the exchange fails, or takes longer than 15 seconds, the request goes out without the header and the backend decides. Refreshes then back off (30 seconds, doubling up to 32 minutes), so a device that cannot attest does not spend the Play Integrity quota. `401 unknown_key` deletes the App Attest key and attests a new one, once; every other failure, including `503 app_check_unavailable`, keeps the key.
- **Rejected token:** a `401 {"error":"app_check_required"}` (what `requireAppCheck` answers) drops the token, gets a new one and sends the request again, once. If the new token is rejected too, refreshes back off as after a failure, so each request does not cost an exchange. Only requests with a buffered body are sent again; a multipart or streamed upload gets the 401. A `503 app_check_unavailable` keeps the token and is not sent again.
- `getToken()` returns the current token, or `null`, for your own calls to the same project.
- **App version:** pass `appVersion:` your build number (`PackageInfo.buildNumber` if the app already uses package_info_plus) to label the [exchange metrics](#before-enforcing) on iOS and debug; without it they count as `unknown`. The package does not read it itself, which would take package_info_plus or more platform code. Android's comes from Google's verdict.

The package depends on `http`, not on `supabase_flutter`, so it does not pin your `supabase_flutter` version (older versions name the key `anonKey`).

The [example app](example) runs this setup against one table.

## Flutter providers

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

Failures are `PlatformException`s. Emulators and simulators cannot attest; the [debug provider](#debug-provider) covers them.

Setup: on Android, link the app to a Google Cloud project in Play Console (App integrity) and use that project's number. On iOS, add the App Attest capability to the app target: Xcode builds use Apple's development environment unless the entitlement says `production`; TestFlight and App Store builds always use production, which must match the `production` flag passed to `verifyAttestation`.

Tests: `flutter test` runs the Dart side against a fake platform channel.

## Debug provider

Emulators, simulators and CI machines cannot pass Play Integrity or App Attest. For them, the exchange also accepts a **debug token**: a secret you generate, list in the `app-check` function's secrets and pass to the app when you build it.

1. Generate one per developer or CI pipeline, 32 characters or more: `uuidgen`, or `openssl rand -base64 32`.
2. List them, comma-separated: `supabase secrets set APP_CHECK_DEBUG_TOKENS=<token1>,<token2>`. Unset, debug is off and a debug exchange gets `401 debug_disabled`. An entry under 32 characters makes every debug exchange a 503; the log names its position, never its value.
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

- **Release builds:** `DebugProvider` throws `UnsupportedError`. Do not pass the define to a release build anyway: the value is compiled into the app, where anyone can read it.

The exchange takes no challenge for a debug token: a challenge stops a captured attestation from being replayed, and the debug token is itself a secret its holder can send again and again. It is never compared as a string: WebCrypto `verify()` checks it against each entry's HMAC-SHA256 under a key made for the request, in constant time. Debug exchanges are rate-limited like the others. The App Check token it gets is an ordinary one with `platform` and `app_id` both `debug`: RLS policies and `requireAppCheck()` accept it.

A debug token works from any machine, like a password. To revoke one, remove it from `APP_CHECK_DEBUG_TOKENS`, then delete the App Check tokens it already got: `delete from app_check.tokens where platform = 'debug';`. That deletes every debug token's; the devices still listed get new ones at their next refresh, within the hour. Leave `APP_CHECK_DEBUG_TOKENS` unset on projects that do not need it.

## Before enforcing

A policy with `(select app_check.verified())` refuses every request without a token, including every install of a version from before you added `SupabaseAppCheck`. Look at the numbers first.

**What is counted.** The `app-check` function counts every `exchange` it answers, once, in `app_check.exchange_counts`, per hour and:

| Column | Values |
| --- | --- |
| `platform` | `android`, `ios`, `debug`, or `unknown` for a body without one of them (a 400 or a 413). |
| `app_version` | Android: the `versionCode` from Google's verdict, also when the verdict is rejected; `unknown` when Google was not asked or the verdict is `UNEVALUATED`. iOS and debug: the `appVersion` the app sent (see [Flutter](#flutter-the-token-on-every-supabase-request)), only once verified, so a rejected client cannot fill the table with values of its choosing; `unknown` otherwise. |
| `verdict` | `verified` (Android, iOS), `debug`, `rejected:<reason>` with the 400, 401 or 413 `error` of the [HTTP contract](#http-contract), or `unavailable` for a 503 (Google, the database or a secret), so outages show up. |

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

## License

[MIT](LICENSE)

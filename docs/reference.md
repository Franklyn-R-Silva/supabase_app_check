# Reference

The `app-check` function's HTTP contract, its secrets and rate limit, everything `supabase/app_check.sql` adds, the Flutter client and its providers, and the verifiers behind the exchange.

- [HTTP contract](#http-contract)
- [Secrets](#secrets)
- [Rate limit and the Play Integrity quota](#rate-limit-and-the-play-integrity-quota)
- [SQL objects](#sql-objects)
- [Flutter client](#flutter-client)
- [Verifiers](#verifiers)

## HTTP contract

Both routes of [`supabase/functions/app-check`](../supabase/functions/app-check) are `POST` to `https://<project-ref>.supabase.co/functions/v1/app-check/<route>` with JSON bodies and responses. Call them like any Edge Function, with the anon key in `Authorization: Bearer` (see [Exchange Edge Function](../README.md#exchange-edge-function) for the new publishable keys). Every answer allows any origin (`Access-Control-Allow-Origin: *`) and exposes `Date`, and an `OPTIONS` preflight gets 204, for Flutter web.

**`challenge`**, no body: `200 {"challenge": "<43 characters of base64url>"}`. It is valid for 5 minutes and for one exchange. Both platforms bind its UTF-8 bytes, never its base64-decoded value: they are the App Attest attestation `challenge` and assertion `clientData` (the app passes their SHA-256 as `clientDataHash`), and the Play Integrity `requestHash` is their SHA-256 in lowercase hex (64 characters), following Google's advice to send a hash of the request. On the web, the challenge string itself is the Turnstile widget's `cData`.

**`exchange`**, one of:

| Platform | Body | The app made it with |
| --- | --- | --- |
| Android | `{"platform": "android", "challenge": "...", "integrityToken": "..."}` | `requestHash` = lowercase hex SHA-256 of the challenge bytes. |
| iOS, new key | `{"platform": "ios", "challenge": "...", "keyId": "...", "attestation": "..."}` | `attestKey` with `clientDataHash` = SHA-256 of the challenge bytes. |
| iOS, attested key | `{"platform": "ios", "challenge": "...", "keyId": "...", "assertion": "..."}` | `generateAssertion` over the challenge bytes as `clientData`. |
| [Web](platforms.md#web-cloudflare-turnstile) | `{"platform": "web", "challenge": "...", "turnstileToken": "..."}` | A Turnstile widget rendered with `cData` = the challenge. |
| [Debug](recipes.md#debug-provider) | `{"platform": "debug", "debugToken": "..."}` | Nothing: no challenge, the token is one of `APP_CHECK_DEBUG_TOKENS`. |

Any of them can add `"appVersion": "42"`, the app's build number, for the [metrics](recipes.md#before-enforcing). It is optional and never refused: anything but 1 to 32 of `0-9A-Za-z._+-` is counted as `unknown`. Android ignores it and counts the `versionCode` from Google's verdict.

Any of them can also add `"limitedUse": true` for a [limited-use token](recipes.md#limited-use-tokens-for-sensitive-calls): valid 5 minutes, and accepted only by `app_check.consume()`. Anything but `true` gets a normal token.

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

## Secrets

`SUPABASE_URL` and the project's keys are set in every Edge Function already. The function calls the database with the `default` secret key of `SUPABASE_SECRET_KEYS`, or else the legacy `SUPABASE_SERVICE_ROLE_KEY`, so it works with the legacy keys disabled. Set the secrets of the platforms you ship with `supabase secrets set NAME=value`:

| Secret | Platform | Value |
| --- | --- | --- |
| `PLAY_INTEGRITY_PACKAGE_NAME` | Android | The package name, `com.example.app`. Also the `app_id` of the tokens. |
| `PLAY_INTEGRITY_CERTIFICATE_DIGEST` | Android | SHA-256 of the app signing certificate, base64url without padding (43 characters), as Google writes it in the verdict. See [Google Cloud and Play Console](platforms.md#google-cloud-and-play-console) for the conversion from Play Console's hex, and [Apps installed outside Google Play](platforms.md#apps-installed-outside-google-play) for which certificate an APK has. |
| `PLAY_INTEGRITY_SERVICE_ACCOUNT` | Android | The JSON key of a service account of the app's Google Cloud project, the one `cloudProjectNumber` names. |
| `PLAY_INTEGRITY_DEVICE_VERDICT` | Android, optional | The weakest device label accepted: `MEETS_BASIC_INTEGRITY`, `MEETS_DEVICE_INTEGRITY` (default) or `MEETS_STRONG_INTEGRITY`. |
| `PLAY_INTEGRITY_APP_VERDICT` | Android, optional | The weakest app verdict accepted: `PLAY_RECOGNIZED` (default) or `UNRECOGNIZED_VERSION`, for an app signed by you and installed outside Google Play. The package name and the certificate are checked either way. See [Apps installed outside Google Play](platforms.md#apps-installed-outside-google-play). |
| `APP_ATTEST_APP_ID` | iOS | `TEAMID.bundle.id`. Also the `app_id` of the tokens and keys. |
| `APP_ATTEST_ENVIRONMENT` | iOS, optional | `production` (default; TestFlight and the App Store) or `development` (Xcode builds without the production entitlement). See [Apple](platforms.md#apple). |
| `TURNSTILE_SECRET_KEY` | Web | The Turnstile widget's secret key. See [Web](platforms.md#web-cloudflare-turnstile). |
| `APP_CHECK_DEBUG_TOKENS` | Debug, optional | Comma-separated debug tokens, 32 characters or more each. Unset, debug is off. See [Debug provider](recipes.md#debug-provider). |
| `APP_CHECK_RATE_LIMIT` | All, optional | Requests per minute from one client address, both routes together. Default `60`. See [Rate limit](#rate-limit-and-the-play-integrity-quota). |

A missing or malformed secret is a 503, and the function's log names the secret.

## Rate limit and the Play Integrity quota

Both routes are public by design, and every Android exchange with a valid challenge sends its `integrityToken`, whatever it holds, to Google's `decodeIntegrityToken`, which counts against the app's [daily Play Integrity quota](platforms.md#google-cloud-and-play-console). When the quota runs out, Google refuses every decode and genuine Android devices get 503 until the next day. So, before it does anything else:

- **The body is read up to 32 KiB.** The largest real body, an iOS attestation, is about 7.5 KB. Past the limit the function stops reading, whatever `Content-Length` says, and answers 413.
- **Requests are counted per client address**, both routes together, at most `APP_CHECK_RATE_LIMIT` a minute (default 60). Past it, 429 with `Retry-After`, before a challenge is issued or consumed and before Google is called. If the count cannot be read, the answer is 503, not a free pass.

> [!IMPORTANT]
> **Where the address comes from.** The function reads `cf-connecting-ip`, which Cloudflare, in front of the Supabase platform, sets to the address the request came from, replacing anything the client sent. Supabase documents that the platform sets it on every request ([Query plans with explain()](https://supabase.com/docs/guides/api/query-plans)), but only for the Data API: **no Supabase document says it reaches Edge Functions.** `x-forwarded-for` is not used: the platform appends the real address to the value the client sent, so its first entry can be forged. Without `cf-connecting-ip` (self-hosted, `supabase functions serve`, or a platform change) the function does not rate-limit at all, verifies as usual, and logs `no cf-connecting-ip header, requests are not rate limited` once per instance: look for that line after you deploy. On a self-hosted project, trust the header only if every request goes through Cloudflare; otherwise a client can set it to anything and pick its own counter.

An IPv6 device can use any address of its /64, so the limit counts the /64. The table stores an HMAC-SHA256 of the address keyed with the function's [secret key](#secrets), never the address itself (a plain hash of an IPv4 address is reversed by trying all 2^32 of them), and the hourly cleanup job deletes past minutes. Rotating it, or a first secret key replacing the legacy one, only starts the current minute's counts again.

**Choosing the limit.** Mobile carriers put many devices behind one IPv4 address (carrier-grade NAT), and the count is per address, not per device. A device needs two requests, a challenge and an exchange, about once an hour (the token's lifetime). The default, 60 requests a minute, is 30 exchanges a minute or 1,800 an hour from one address: the per-IP rate Supabase Auth allows on its token endpoint (150 per 5 minutes, see [Auth rate limits](https://supabase.com/docs/guides/auth/rate-limits)), which your users already refresh their sessions through behind the same NATs. Raise it when the log shows `app-check: 429 rate_limited` for genuine users, for example after a push notification makes many users open the app in the same minute. Lower it if one address floods you.

**What it does not stop.** At the default limit, one address can still spend 30 decodes a minute, 43,200 a day, which is more than the default quota, and an attacker with many addresses spends more. The limit slows one machine down; it does not make the quota safe. There is no limit per device or install id either: before verification, anything that names a device comes from the app, so a script sends a new one with every request.

## SQL objects

[`supabase/app_check.sql`](../supabase/app_check.sql) adds:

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
| `app_check.exchange_counts` | Exchanges per `hour`, `platform`, `app_version` and `verdict`, for [Before enforcing](recipes.md#before-enforcing). No access for `anon`, `authenticated` or `service_role`. |
| `app_check.count_exchange(p_platform, p_app_version, p_verdict)` | Counts one exchange in the current hour and returns that hour's count for its labels, in one statement. `service_role` only. |
| `app_check.exchange_metrics` | A view of `exchange_counts` with each count's `percent` of its hour and platform, to read in Studio. `security_invoker`, and no access for `anon`, `authenticated` or `service_role`. |
| `public.app_check_issue_token(p_app_id, p_platform, p_ttl, p_limited_use)`, `public.app_check_issue_challenge()`, `public.app_check_consume_challenge(p_challenge)`, `public.app_check_store_app_attest_key(p_key_id, p_app_id, p_public_key)`, `public.app_check_app_attest_key(p_key_id)`, `public.app_check_update_app_attest_counter(p_key_id, p_counter)`, `public.app_check_count_request(p_ip_hash)`, `public.app_check_count_exchange(p_platform, p_app_version, p_verdict)` | Thin wrappers over the functions above, for the Edge Function. `service_role` only. |
| `public.app_check_verified()` | `verified()` over the Data API, for [`requireAppCheck()`](recipes.md#require-app-check-in-your-edge-functions). Same grants as `verified()`: it only says whether the token the caller sent is valid. |
| `public.app_check_consume()` | `consume()` over the Data API, for `requireAppCheck(req, { consume: true })`. Same grants as `consume()`: it can only use up the token the caller sent. |
| `app-check-delete-expired` | An hourly pg_cron job that deletes expired tokens and challenges, the request counts of past minutes and exchange counts over 90 days old, scheduled only where pg_cron is enabled. Without pg_cron, `verified()` and `consume_challenge()` still refuse expired rows, but nothing deletes them: run the job's deletes on your own schedule. |

The Edge Function calls the `public` wrappers with its [secret key](#secrets) over PostgREST rpc (`POST /rest/v1/rpc/<name>`, which is also what supabase-js `rpc()` sends), so the `app_check` schema stays out of the Data API. It sends `Content-Profile: public`, as `requireAppCheck()` does for `public.app_check_verified()` and `public.app_check_consume()`, so the wrappers are found whichever schema the Data API exposes first; `public` must stay exposed, or every call fails (PGRST106) and both answer 503. The script revokes them from `anon` and `authenticated` (Supabase grants execute on new `public` functions to both by default), and they run as the caller, so even a grant to `anon` by mistake is refused by the `service_role`-only functions underneath.

## Flutter client

`SupabaseAppCheck.initialize(url:, publishableKey:, cloudProjectNumber:, turnstileSiteKey:, provider:, appVersion:, httpClient:)` returns the `http.Client` to pass to `Supabase.initialize`.

- **Where the header goes:** only to the origin (scheme, host and port) of the `url` you pass, and, for a `<ref>.supabase.co` url, to `<ref>.storage.supabase.co`, where `StorageClientOptions(useNewHostname: true)` sends Storage requests. A third-party API called through the same client never gets the token. Realtime's websocket does not carry it; its REST broadcast does ([Protected surfaces](security.md#protected-surfaces)). Auth's requests (`/auth/v1/`) neither carry it nor wait for it, so sign-in and session refreshes never wait for an attestation: Auth never reads it.
- **Provider:** `PlayIntegrityProvider` on Android (it needs `cloudProjectNumber`), `AppAttestProvider` on iOS, `TurnstileProvider` on the web when `turnstileSiteKey` is given. Desktop, and the web without it, send no header. `provider:` replaces that choice.
- **Token:** on the first request it gets a challenge from the [`app-check` Edge Function](#http-contract), attests it and exchanges the attestation for a token. The token stays in memory and is refreshed in the background 5 minutes before it expires; concurrent requests share one refresh. The lifetime is measured against the response's `Date` header, so a device clock that is off does not matter. A clock set back while the app runs drops the token only when it goes back further than the token's age; after a smaller step the device keeps the token that much past its expiry, until `requireAppCheck()`'s 401 and the resend replace it (RLS refuses it until the next refresh). Neither stretches a back-off past 32 minutes. The two exchange calls go straight to the underlying client, not through the header wrapper. The key goes in `apikey`, and in `Authorization: Bearer` only when it is a legacy JWT key, as `supabase_flutter` does for Edge Functions.
- **Failures never block the app:** if attestation or the exchange fails, or takes longer than 15 seconds, the request goes out without the header and the backend decides. Refreshes then back off (30 seconds, doubling up to 32 minutes), so a device that cannot attest does not spend the Play Integrity quota. A network error before anything is attested, as on a device offline, or no challenge within 10 seconds, as on a bad connection, does not double it. A request the caller aborts, such as one past postgrest's `requestTimeout`, stops waiting for the token at once. `401 unknown_key` deletes the App Attest key and attests a new one, once; every other failure, including `503 app_check_unavailable`, keeps the key.
- **Rejected token:** a `401 {"error":"app_check_required"}` (what `requireAppCheck` answers) drops the token, gets a new one and sends the request again, once. If the new token is rejected too, refreshes back off as after a failure, so each request does not cost an exchange; requests rejected together count once. Only requests with a buffered body are sent again; a multipart or streamed upload gets the 401. A request with a limited-use token in `x-app-check-limited-use` is sent again the same way, with the same limited-use token and the new normal one: `consume()` uses a token up once at most, so the resend cannot use it twice. A `503 app_check_unavailable` keeps the token and is not sent again.
- `getToken()` returns the current token, or `null`, for your own calls to the same project.
- `getLimitedUseToken()` attests and exchanges for a new [limited-use token](recipes.md#limited-use-tokens-for-sensitive-calls) on every call and returns it, or `null`. It is never kept or sent by the client, and its failures do not hold back the normal token's refreshes: send it in `x-app-check-limited-use`, and the client adds the normal token in `x-app-check` as for any request. A request that already has an `x-app-check` header goes out as it is and is not sent again on a 401. Exchanges, normal and limited-use, run one at a time, as `AppAttestProvider` needs, each with its own 15 seconds: a refresh queued behind limited-use exchanges waits for them first, so a request can wait longer than 15 seconds. One that times out is no longer waited for, though its attestation may still be running when the next starts.
- **App version:** pass `appVersion:` your build number (`PackageInfo.buildNumber` if the app already uses package_info_plus) to label the [exchange metrics](recipes.md#before-enforcing) on iOS, web and debug; without it they count as `unknown`. The package does not read it itself, which would take package_info_plus or more platform code. Android's comes from Google's verdict.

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
| `PlayIntegrityProvider(cloudProjectNumber:)` | Android, Play Integrity Standard API. `prepare()` warms the token provider up, and gives up after 15 seconds; `SupabaseAppCheck.initialize` calls it when it creates the provider itself, so call it at app start only for one you pass as `provider`. `attest()` prepares it if needed, and again when Google reports it expired. The `requestHash` is the lowercase hex SHA-256 of the challenge, the value to pass to `verifyVerdict`. | `PlayIntegrityToken(token)` |
| `AppAttestProvider()` | iOS 15+, App Attest. The first call generates a key and attests it with `clientDataHash` = SHA-256(challenge), then keeps the key id in the keychain (this device only). Later calls sign the challenge with that key; the challenge is the assertion's `clientData`. If the stored key is dead (Apple's `invalidKey` or `invalidInput`: after a reinstall, a restore or a build from another environment), it attests a new one. Call `deleteKey()` when the backend rejects an assertion. | `AppAttestAttestation(keyId, attestationObject)` the first time, `AppAttestAssertion(keyId, assertion)` after that. `keyId` is Apple's base64 string. |
| `TurnstileProvider(siteKey:)` | Web, Cloudflare Turnstile: a widget rendered with the challenge as its `cData`, shown only if Cloudflare wants a click; see [Web](platforms.md#web-cloudflare-turnstile). Throws `UnsupportedError` off the web. | `TurnstileToken(token)` |
| `DebugProvider(token)` | Any platform, debug and profile builds; see [Debug provider](recipes.md#debug-provider). | `DebugToken(token)` |

Failures are `PlatformException`s on Android and iOS; on the web, a `TimeoutException` (with Turnstile's last error code, if any), or an `Exception` when `api.js` cannot load. Emulators and simulators cannot attest; the [debug provider](recipes.md#debug-provider) covers them.

## Verifiers

[`supabase/functions/_shared/app_attest.ts`](../supabase/functions/_shared/app_attest.ts) checks iOS App Attest data the way Apple's [Validating apps that connect to your server](https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server) describes. Two pure functions, no database and no HTTP; the exchange Edge Function calls them and stores the results.

| Function | What it checks | Returns |
| --- | --- | --- |
| `verifyAttestation({ attestationObject, keyId, challenge, appId, production, now? })` | Once per key: the certificate chain up to Apple's App Attestation Root CA (embedded) at `now`, the nonce, the key id, the App ID hash (`appId` is `TEAMID.bundle.id`), a zero counter, the `aaguid` for `production` or development, and the credential id. | `publicKey` (the uncompressed P-256 point, 65 bytes) and `receipt`. |
| `verifyAssertion({ assertion, clientData, publicKey, previousCounter, appId })` | On each token refresh: the signature with the stored key, the App ID hash, and a counter higher than `previousCounter`. | The new `counter`. |

Byte inputs are raw `Uint8Array`s: decode base64 first. A failed check throws `AppAttestError` with a short `reason` such as `nonce_mismatch` or `counter_replay`. The functions do not issue or consume challenges.

[`supabase/functions/_shared/play_integrity.ts`](../supabase/functions/_shared/play_integrity.ts) has `decodeIntegrityToken()`, which calls Google with the service account (5 seconds per call), and `verifyVerdict()`, which checks the package name, request hash, a token under 5 minutes old, the app verdict (`PLAY_RECOGNIZED` unless `requiredAppVerdict` is `UNRECOGNIZED_VERSION`), the signing certificate and the device label, and throws `PlayIntegrityError` with a `reason`.

[`supabase/functions/_shared/turnstile.ts`](../supabase/functions/_shared/turnstile.ts) has `verifyTurnstile({ token, secret, challenge })`, which asks Cloudflare's siteverify (5 seconds), checks that the token passed and that its `cData` is the challenge, returns the hostname the widget ran on, and throws `TurnstileError` with a `reason`; a wrong secret or a Cloudflare failure is a plain `Error`.

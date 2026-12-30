# Changelog

## 0.2.0

### New features

- **Android apps installed outside Google Play can get tokens.** The new optional secret `PLAY_INTEGRITY_APP_VERDICT=UNRECOGNIZED_VERSION` accepts an app that Google Play does not recognize; the package name, the signing certificate and the device verdict are still checked. Without it nothing changes. Copy the new `supabase/functions/app-check` and `supabase/functions/_shared/play_integrity.ts`, and redeploy `app-check`. See [Apps installed outside Google Play](https://github.com/Franklyn-R-Silva/supabase_app_check/blob/main/docs/platforms.md#apps-installed-outside-google-play). (#80)

## 0.1.2

### Fixes

- **A request's own timeout or abort works while it waits for a token.** The client held an aborted request (postgrest's `requestTimeout` and `abortSignal`, `functions.invoke`'s `abortSignal`) until the attestation finished or gave up, 15 seconds or more. It now stops waiting at once. (#73)
- **A bad connection no longer locks a device out for up to 32 minutes.** A challenge request that hung, or failed its TLS handshake (a captive portal), doubled the back-off as a failed attestation does, though nothing had been attested. It now counts as being offline: the next try is 30 seconds later, every time. The challenge gets 10 of the exchange's 15 seconds. (#74)

### Documentation

- **The example app shows App Check at work**: the same query with and without a token. `tool/demo.sh`, in the repository, runs it on your machine against the real SQL file and Edge Function, with no Supabase project. The example also runs on the web and takes a debug token. (#77)

## 0.1.1

### Fixes

- **`requireAppCheck()` answers a browser's CORS preflight** with 204 and your `headers`, instead of 401. A preflight never carries `x-app-check`, so on Flutter web a function that called `requireAppCheck()` before answering `OPTIONS` itself failed every call. Copy the new `supabase/functions/_shared/require_app_check.ts` and redeploy the functions that use it. (#62)
- **Auth never waits for a token under a `url` with a path**, such as a self-hosted project at `https://example.com/supabase`: the client now skips `<url>/auth/v1/`, where supabase-dart sends Auth's requests, not only `/auth/v1/`. (#63)

## 0.1.0

First release: App Check for Supabase, without Firebase. One Flutter package, one Edge Function and one SQL file, all in your own Supabase project.

- **Flutter client.** `SupabaseAppCheck.initialize(...)` returns the `http.Client` to pass to `Supabase.initialize(httpClient: ...)`. It exchanges an attestation for a one-hour App Check token, keeps it in memory, refreshes it 5 minutes before it expires and sends it in the `x-app-check` header, only to the Supabase `url`'s origin and its Storage host, and not to Auth (`/auth/v1/`), so sign-in never waits for an attestation. A failed or slow attestation never blocks a request: it goes without the header, and refreshes back off from 30 seconds to 32 minutes. A `401 app_check_required` gets a new token and resends the request once.
- **Providers.** `PlayIntegrityProvider` (Android, Play Integrity Standard API, warmed up when the client is created), `AppAttestProvider` (iOS 15+, App Attest, key id in the keychain, a new key when the stored one is dead), `TurnstileProvider` (web, Cloudflare Turnstile: it proves a real browser, not your app) and `DebugProvider` for emulators, simulators and CI, which throws in release builds. The platform code is the package's own, with no Firebase and no third-party attestation plugin.
- **Limited-use tokens.** `getLimitedUseToken()` gets a new 5-minute token for one sensitive call. The app sends it in `x-app-check-limited-use`, next to the normal token in `x-app-check`, and `app_check.consume()` or `requireAppCheck(req, { consume: true })` uses it up. A function that calls `consume()` reports failure as one scalar return value, never as an error, which would roll the delete back and give the token back.
- **`app-check` Edge Function.** A `challenge` route and an `exchange` route that consumes the single-use challenge, verifies the attestation (Google's `decodeIntegrityToken` and verdict, Apple's App Attestation Root CA and the key's counter, Turnstile's siteverify, or a debug token from `APP_CHECK_DEBUG_TOKENS`) and returns a token, with a typed reason when it refuses. It calls the database with the `default` key of `SUPABASE_SECRET_KEYS`, or else the legacy service role key, so it works with the legacy keys disabled. It and `requireAppCheck()` call the `public` wrappers with `Content-Profile: public`: `public` must stay exposed in the Data API, but need not come first. Its browser preflight allows whatever headers the client asks for. Bodies are capped at 32 KiB and both routes are rate-limited per client address (`APP_CHECK_RATE_LIMIT`). Every exchange is counted per hour, platform, app version and verdict, to decide when to enforce.
- **`requireAppCheck(req)`** for your own Edge Functions: 401 without a valid token, 503 when it cannot be checked, valid tokens cached for 60 seconds. It uses the `default` key of `SUPABASE_PUBLISHABLE_KEYS`, or else the legacy `SUPABASE_ANON_KEY`.
- **Web: `x-app-check` in your Edge Functions' CORS.** On the web the client adds `x-app-check` to every `/functions/v1/*` call, so an Edge Function whose `Access-Control-Allow-Headers` lacks it fails the browser's preflight and `functions.invoke` throws, even one that never checks App Check. Add the header to all of them before you ship the web app ([Web](https://github.com/Franklyn-R-Silva/supabase_app_check/blob/main/docs/platforms.md#web-cloudflare-turnstile)).
- **`supabase/app_check.sql`**, re-runnable: the `app_check` schema with hashed tokens, challenges and App Attest keys, `app_check.verified()` for RLS policies, `app_check.consume()` for limited-use tokens, `service_role`-only wrappers in `public` for the Edge Function, the `app_check.exchange_metrics` view, and an hourly pg_cron cleanup.
- **Protected surfaces.** [docs/security.md](https://github.com/Franklyn-R-Silva/supabase_app_check/blob/main/docs/security.md#protected-surfaces) lists where `x-app-check` reaches RLS: the Data API, GraphQL, Storage and Realtime's REST broadcast. Realtime's websocket and Postgres Changes do not see it, and Storage's public and signed URLs run no policy.
- Requires Flutter 3.44 (Dart 3.12), Android 7.0 (API 24) and iOS 15.

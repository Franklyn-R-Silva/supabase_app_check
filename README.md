<h1 align="center">
  <img src="https://raw.githubusercontent.com/Franklyn-R-Silva/supabase_app_check/main/screenshots/banner.png" alt="supabase_app_check: Firebase App Check for Supabase, enforced in your RLS policies" width="860">
</h1>

<p align="center">
  <a href="https://pub.dev/packages/supabase_app_check"><img src="https://img.shields.io/pub/v/supabase_app_check" alt="pub version"></a>
  <a href="https://pub.dev/packages/supabase_app_check/score"><img src="https://img.shields.io/pub/points/supabase_app_check?label=pub%20points&color=brightgreen" alt="pub points"></a>
  <a href="https://pub.dev/packages/supabase_app_check/score"><img src="https://img.shields.io/pub/likes/supabase_app_check" alt="likes"></a>
  <a href="https://flutter.dev"><img src="https://img.shields.io/badge/Flutter-%3E%3D3.44.0-blue" alt="Flutter SDK"></a>
  <a href="https://github.com/Franklyn-R-Silva/supabase_app_check/actions/workflows/ci.yaml"><img src="https://github.com/Franklyn-R-Silva/supabase_app_check/actions/workflows/ci.yaml/badge.svg" alt="CI"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/Franklyn-R-Silva/supabase_app_check"><img src="https://api.scorecard.dev/projects/github.com/Franklyn-R-Silva/supabase_app_check/badge" alt="OpenSSF Scorecard"></a>
  <a href="https://www.bestpractices.dev/projects/17805"><img src="https://www.bestpractices.dev/projects/17805/badge" alt="OpenSSF Best Practices"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License: MIT"></a>
</p>

**Firebase App Check for Supabase: your RLS policies and Edge Functions let
through only your app on a genuine device or, on the web, a real browser.**

```sh
flutter pub add supabase_app_check
```

Your anon (publishable) key ships inside every install of your app, so any script can call your REST API, Storage and Edge Functions as if it were the app. This package makes the app prove that it is your build on a genuine device (Play Integrity on Android, App Attest on iOS), or, on the web, only that it runs in a real browser ([Cloudflare Turnstile](https://github.com/Franklyn-R-Silva/supabase_app_check/blob/main/docs/platforms.md#web-cloudflare-turnstile)), trades that proof for a short-lived App Check token, and sends the token on every Supabase request, so RLS policies and Edge Functions can refuse requests that don't carry one. All of it runs in your own Supabase project: one SQL file, one Edge Function, one Flutter package, no Firebase.

<p align="center">
  <a href="#how-it-works">How it works</a> ·
  <a href="#setup-in-ten-minutes">Setup</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="#comparison-with-firebase-app-check">Compared with Firebase</a> ·
  <a href="https://github.com/Franklyn-R-Silva/supabase_app_check/blob/main/CHANGELOG.md">Changelog</a>
</p>

<p align="center">
  <img src="https://raw.githubusercontent.com/Franklyn-R-Silva/supabase_app_check/main/screenshots/demo.gif" alt="The example app runs the same query twice. With only the anon key it sends no x-app-check header and gets no rows; through SupabaseAppCheck it sends a token and gets the row." width="640">
</p>

The [example app](example), recorded against this repository's SQL file and Edge Function. Run it yourself in one command, with no Supabase project: clone the repository and run [`tool/demo.sh`](https://github.com/Franklyn-R-Silva/supabase_app_check/blob/main/tool/demo.sh) (it needs Docker, Flutter and openssl), then open http://localhost:8000. A browser on localhost cannot attest, so the demo uses the [debug provider](https://github.com/Franklyn-R-Silva/supabase_app_check/blob/main/docs/recipes.md#debug-provider).

## How it works

```
app                            app-check Edge Function              Postgres (app_check schema)

POST challenge  -------------> issue_challenge()  ----------------> challenges: 5 min, single use
attest the challenge
  Android: Play Integrity token, requestHash = SHA-256(challenge)
  iOS: App Attest attestation (new key) or assertion (later)
  web: Turnstile token, cData = challenge
POST exchange   -------------> consume the challenge, then verify
                               with Google, Apple's root CA
                               or Cloudflare  -------------------> issue_token(): only its SHA-256 is kept
                <------------- {"token", "expiresAt"}: 1 hour

any request, x-app-check: <token>  -------------------------------> RLS: (select app_check.verified())
                                                                    your functions: requireAppCheck()
```

1. **Challenge.** The app asks the `app-check` Edge Function for a challenge: 43 random characters, valid for 5 minutes and for one exchange.
2. **Attestation.** The app binds the challenge into a platform attestation: a Play Integrity token whose `requestHash` is the challenge's SHA-256, or an App Attest attestation (a new key) or assertion (an attested key) over it. On the web, a Cloudflare Turnstile token whose `cData` is the challenge.
3. **Exchange.** The function consumes the challenge, verifies the attestation (Google's `decodeIntegrityToken` and the verdict, Apple's certificate chain and the key's counter, or Turnstile's siteverify) and returns an App Check token valid for one hour.
4. **`x-app-check`.** `SupabaseAppCheck`, the `http.Client` you pass to `Supabase.initialize`, sends the token in the `x-app-check` header and gets a new one 5 minutes before it expires.
5. **RLS.** `app_check.verified()` reads the header from `request.headers`, which PostgREST and Storage set, and looks the token up, so a policy can require it: `using ((select app_check.verified()) and ...)`. [`requireAppCheck()`](https://github.com/Franklyn-R-Silva/supabase_app_check/blob/main/docs/recipes.md#require-app-check-in-your-edge-functions) does the same for Edge Functions. Realtime is the exception: see [Protected surfaces](https://github.com/Franklyn-R-Silva/supabase_app_check/blob/main/docs/security.md#protected-surfaces).

Tokens are random strings that Postgres stores as SHA-256 hashes, not signed JWTs: revoking one is a `delete`, nothing needs pgcrypto or Vault, and a leaked row cannot be replayed.

## Setup in ten minutes

You need a Supabase project, the Supabase CLI, and a Flutter app (Flutter 3.44 or later) for Android (minSdk 24), iOS (15 or later) or the web. If your app targets less, raise it: `minSdk = 24` in `android/app/build.gradle.kts` (in place of `flutter.minSdkVersion` if that is lower), and in Xcode the Runner target's Minimum Deployments to 15.0, plus `platform :ios, '15.0'` in `ios/Podfile` if the app has one. Real devices also need the [Google Cloud and Play Console](https://github.com/Franklyn-R-Silva/supabase_app_check/blob/main/docs/platforms.md#google-cloud-and-play-console) or [Apple](https://github.com/Franklyn-R-Silva/supabase_app_check/blob/main/docs/platforms.md#apple) setup, and the web the [Cloudflare](https://github.com/Franklyn-R-Silva/supabase_app_check/blob/main/docs/platforms.md#web-cloudflare-turnstile) one; emulators, simulators and CI use the [debug provider](https://github.com/Franklyn-R-Silva/supabase_app_check/blob/main/docs/recipes.md#debug-provider).

The SQL file and the Edge Function below ship inside the package. Copy them from the version your app depends on, not from `main`, which can be ahead of it: from that version's `vX.Y.Z` [tag](https://github.com/Franklyn-R-Silva/supabase_app_check/tags) on GitHub, or, once you have [added the package](#flutter-the-token-on-every-supabase-request), from `<pub-cache>/hosted/pub.dev/supabase_app_check-<version>/supabase/` (the pub cache is `~/.pub-cache` on macOS and Linux, `%LOCALAPPDATA%\Pub\Cache` on Windows, or `$PUB_CACHE`).

### Database

Enable the pg_cron extension first: the script schedules its hourly cleanup job only where pg_cron is installed. In a migration, put `create extension if not exists pg_cron;` before it. Then run [`supabase/app_check.sql`](supabase/app_check.sql) in the SQL editor or as a migration. It is re-runnable. It creates the `app_check` schema, which stays out of the Data API: the Edge Function reaches it through `service_role`-only wrappers in `public`, so there is nothing to expose. Keep `public` itself among the Data API's exposed schemas, as it is by default; it need not come first. Everything it adds is listed in [SQL objects](https://github.com/Franklyn-R-Silva/supabase_app_check/blob/main/docs/reference.md#sql-objects).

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

With the new publishable keys, which the gateway's JWT check does not accept, deploy with `--no-verify-jwt`: the routes need no signed-in user. Where each value comes from: [Google Cloud and Play Console](https://github.com/Franklyn-R-Silva/supabase_app_check/blob/main/docs/platforms.md#google-cloud-and-play-console), [Apple](https://github.com/Franklyn-R-Silva/supabase_app_check/blob/main/docs/platforms.md#apple). All secrets: [Secrets](https://github.com/Franklyn-R-Silva/supabase_app_check/blob/main/docs/reference.md#secrets). After the first deploy, look for `no cf-connecting-ip header, requests are not rate limited` in the function's logs ([why](https://github.com/Franklyn-R-Silva/supabase_app_check/blob/main/docs/reference.md#rate-limit-and-the-play-integrity-quota)).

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

PostgREST, Storage and Functions requests to your project now carry the `x-app-check` header; Auth's do not, since Auth never reads it. It uses Play Integrity on Android, which needs `cloudProjectNumber`, App Attest on iOS, and Cloudflare Turnstile on the web when you pass `turnstileSiteKey` ([Web](https://github.com/Franklyn-R-Silva/supabase_app_check/blob/main/docs/platforms.md#web-cloudflare-turnstile)); desktop sends no header. How it gets, refreshes and retries the token: [Flutter client](https://github.com/Franklyn-R-Silva/supabase_app_check/blob/main/docs/reference.md#flutter-client).

The package depends on `http`, not on `supabase_flutter`, so it does not pin your `supabase_flutter` version (older versions name the key `anonKey`).

The [example app](example) runs this setup against one table, next to the same query without it.

### One RLS policy

```sql
create policy "orders need app check" on public.orders
  for select to authenticated
  using ((select app_check.verified()) and user_id = (select auth.uid()));
```

Wrap `verified()` in `select` so Postgres runs it once per query instead of once per row. A policy like this refuses every install of a version from before you added `SupabaseAppCheck`: read [Before enforcing](https://github.com/Franklyn-R-Silva/supabase_app_check/blob/main/docs/recipes.md#before-enforcing) before you turn it on for real users. On a table you subscribe to with Realtime Postgres Changes, it also hides every insert and update from subscribers ([Protected surfaces](https://github.com/Franklyn-R-Silva/supabase_app_check/blob/main/docs/security.md#protected-surfaces)).

## Documentation

| | |
|---|---|
| [Platform setup](https://github.com/Franklyn-R-Silva/supabase_app_check/blob/main/docs/platforms.md) | Google Cloud and Play Console for Android, Apple for iOS, Cloudflare Turnstile for the web |
| [Recipes](https://github.com/Franklyn-R-Silva/supabase_app_check/blob/main/docs/recipes.md) | RLS policies, `requireAppCheck()` in your Edge Functions, limited-use tokens, the debug provider, and the numbers to read before enforcing |
| [Security model](https://github.com/Franklyn-R-Silva/supabase_app_check/blob/main/docs/security.md) | Where `x-app-check` reaches RLS (Data API, GraphQL, Storage, Realtime) and the threat model: what App Check stops and what it does not |
| [Reference](https://github.com/Franklyn-R-Silva/supabase_app_check/blob/main/docs/reference.md) | The `app-check` HTTP contract, secrets, the rate limit and the Play Integrity quota, every SQL object, the Flutter client and providers, the verifiers |

**With an AI assistant:** point the agent at
[`llms.txt`](https://github.com/Franklyn-R-Silva/supabase_app_check/blob/main/llms.txt),
an index of these pages, so it answers from the current API instead of
guessing.

## Comparison with Firebase App Check

| | Firebase App Check | supabase_app_check |
| --- | --- | --- |
| Providers | Play Integrity, App Attest, DeviceCheck, reCAPTCHA Enterprise, custom, debug | Play Integrity (Standard API), App Attest, Cloudflare Turnstile, debug |
| Token | A JWT checked by signature; 1 hour by default, configurable from 30 minutes to 7 days | A random string checked in Postgres by its hash; 1 hour; revoked with a `delete` |
| Limited-use tokens | Yes (replay protection, beta) | Yes: `getLimitedUseToken()`, used up by `app_check.consume()` or `requireAppCheck(req, { consume: true })`, only in calls that can write |
| Web | reCAPTCHA Enterprise | Cloudflare Turnstile: a real browser, not the app ([Web](https://github.com/Franklyn-R-Silva/supabase_app_check/blob/main/docs/platforms.md#web-cloudflare-turnstile)) |
| Enforced in | A switch per Google service (Firestore, Realtime Database, Cloud Storage, Auth in preview, callable Cloud Functions and more), and the Admin SDK or a JWT library in your own backend | RLS policies (`app_check.verified()`) on the Data API, GraphQL and Storage, and `requireAppCheck()` in Edge Functions; not Realtime's websocket ([Protected surfaces](https://github.com/Franklyn-R-Silva/supabase_app_check/blob/main/docs/security.md#protected-surfaces)) |

## Contributing

Pull requests are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) for the dev
setup, the Dart, SQL and Deno tests and the commit format. Questions go to
[issues](https://github.com/Franklyn-R-Silva/supabase_app_check/issues/new/choose).
[Code of Conduct](CODE_OF_CONDUCT.md) · [Security Policy](SECURITY.md) ·
[Changelog](CHANGELOG.md)

## License

[MIT](LICENSE) © Franklyn R. Silva

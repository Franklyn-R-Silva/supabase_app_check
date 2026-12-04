# Changelog

## Unreleased

- Add the `app_check` SQL schema: `app_check.issue_token()` stores hashed, short-lived App Check tokens, `app_check.verified()` checks the `x-app-check` header in RLS policies, and a pg_cron job deletes expired tokens.
- Add `verifyAttestation()` and `verifyAssertion()` in `supabase/functions/_shared/app_attest.ts`: App Attest attestation and assertion verification against Apple's App Attestation Root CA, with a typed error reason for each failed check.
- Add `public.app_check_issue_token()`, a `service_role`-only wrapper the Edge Function calls through supabase-js `rpc()` without exposing the `app_check` schema.
- Add single-use challenges: `app_check.challenges` (hashed, 5-minute expiry), `issue_challenge()` and `consume_challenge()`, which checks and deletes in one statement, with `service_role`-only `public` wrappers. The cleanup job deletes expired challenges too.
- Add `decodeIntegrityToken()` and `verifyVerdict()` in `supabase/functions/_shared/play_integrity.ts`: Play Integrity standard-request tokens decoded through Google's API with a service account, then checked for package name, request hash, freshness, app recognition, signing certificate and a configurable minimum device verdict, with a typed error reason for each failed check.
- Add the Flutter package with `AppCheckProvider` and two providers that bind an attestation to SHA-256 of a server challenge: `PlayIntegrityProvider` (Android, Play Integrity Standard API, warmed up once, hex hash as `requestHash`) and `AppAttestProvider` (iOS, App Attest key attested once with its id in the keychain, assertions afterwards). The platform code is our own, with no third-party attestation plugin.
- CI runs the Flutter analyzer and tests, the SQL tests and the Deno tests (with `deno fmt` and `deno lint`) on every pull request and push to `main`. Dependabot proposes pub and GitHub Actions updates once a month, grouped, after a 7-day cooldown.
- Add `requireAppCheck(req)` in `supabase/functions/_shared/require_app_check.ts` for your own Edge Functions: 401 without a valid `x-app-check` token, 503 when it cannot be checked, valid tokens cached per instance for 60 seconds. It asks `app_check.verified()` through the new `public.app_check_verified()` wrapper over the Data API.

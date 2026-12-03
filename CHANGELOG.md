# Changelog

## Unreleased

- Add the `app_check` SQL schema: `app_check.issue_token()` stores hashed, short-lived App Check tokens, `app_check.verified()` checks the `x-app-check` header in RLS policies, and a pg_cron job deletes expired tokens.
- Add `verifyAttestation()` and `verifyAssertion()` in `supabase/functions/_shared/app_attest.ts`: App Attest attestation and assertion verification against Apple's App Attestation Root CA, with a typed error reason for each failed check.
- Add `decodeIntegrityToken()` and `verifyVerdict()` in `supabase/functions/_shared/play_integrity.ts`: Play Integrity standard-request tokens decoded through Google's API with a service account, then checked for package name, request hash, freshness, app recognition, signing certificate and a configurable minimum device verdict, with a typed error reason for each failed check.

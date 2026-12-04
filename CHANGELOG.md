# Changelog

## Unreleased

- Add the `app_check` SQL schema: `app_check.issue_token()` stores hashed, short-lived App Check tokens, `app_check.verified()` checks the `x-app-check` header in RLS policies, and a pg_cron job deletes expired tokens.
- Add `verifyAttestation()` and `verifyAssertion()` in `supabase/functions/_shared/app_attest.ts`: App Attest attestation and assertion verification against Apple's App Attestation Root CA, with a typed error reason for each failed check.

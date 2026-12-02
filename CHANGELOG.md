# Changelog

## Unreleased

- Add the `app_check` SQL schema: `app_check.issue_token()` stores hashed, short-lived App Check tokens, `app_check.verified()` checks the `x-app-check` header in RLS policies, and a pg_cron job deletes expired tokens.

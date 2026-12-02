# supabase_app_check

App Check for Supabase: Play Integrity and App Attest tokens verified by an Edge Function and enforced in RLS policies.

> **Status:** planning, not published yet. See the [0.1.0 plan](../../issues/1).

## Database

Run [`supabase/app_check.sql`](supabase/app_check.sql) in the SQL editor or as a migration; it is re-runnable. It adds:

| Object | What it is |
| --- | --- |
| `app_check` schema | Holds everything below. |
| `app_check.tokens` | Issued tokens: the sha256 of each token, `app_id`, `platform` (`android` or `ios`), `created_at`, `expires_at`. No access for `anon`, `authenticated` or `service_role`. |
| `app_check.issue_token(app_id, platform, ttl default '1 hour')` | Stores a new token and returns it, the only time it is visible. `service_role` only, for the Edge Function. |
| `app_check.verified()` | `stable`, returns true when the request's `x-app-check` header holds a token that was issued and has not expired. `anon` and `authenticated` can call it. |
| `app-check-delete-expired` | An hourly pg_cron job that deletes expired tokens, scheduled only where pg_cron is enabled. |

Require it in RLS policies, wrapped in `select` so Postgres runs it once per query instead of once per row:

```sql
create policy "orders need app check" on public.orders
  for select to authenticated
  using ((select app_check.verified()) and user_id = (select auth.uid()));
```

Revoke tokens with a delete, for example `delete from app_check.tokens where app_id = 'com.example.app';`.

Tests: `tool/test_sql.sh` runs [`supabase/test/app_check_test.sql`](supabase/test/app_check_test.sql) on a throwaway `postgres:17-alpine` container (needs Docker).

## App Attest verification

[`supabase/functions/_shared/app_attest.ts`](supabase/functions/_shared/app_attest.ts) checks iOS App Attest data the way Apple's [Validating apps that connect to your server](https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server) describes. Two pure functions, no database and no HTTP; the exchange Edge Function calls them and stores the results.

| Function | What it checks | Returns |
| --- | --- | --- |
| `verifyAttestation({ attestationObject, keyId, challenge, appId, production, now? })` | Once per key: the certificate chain up to Apple's App Attestation Root CA (embedded) at `now`, the nonce, the key id, the App ID hash (`appId` is `TEAMID.bundle.id`), a zero counter, the `aaguid` for `production` or development, and the credential id. | `publicKey` (the uncompressed P-256 point, 65 bytes) and `receipt`. |
| `verifyAssertion({ assertion, clientData, publicKey, previousCounter, appId })` | On each token refresh: the signature with the stored key, the App ID hash, and a counter higher than `previousCounter`. | The new `counter`. |

Byte inputs are raw `Uint8Array`s: decode base64 first. A failed check throws `AppAttestError` with a short `reason` such as `nonce_mismatch` or `counter_replay`. The functions do not issue or consume challenges.

Tests: `tool/test_deno.sh` runs `deno test` on the `supabase/functions` folder in a throwaway `denoland/deno:2.1.4` container, the Deno version the Supabase Edge Runtime is based on (needs Docker and network access for the pinned `npm:`/`jsr:` imports).

## License

[MIT](LICENSE)

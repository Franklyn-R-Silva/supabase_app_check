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

## License

[MIT](LICENSE)

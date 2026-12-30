# supabase_app_check example

The one-line setup from the [package README](../README.md#flutter-the-token-on-every-supabase-request): `SupabaseAppCheck.initialize(...)` as the `httpClient` of `Supabase.initialize`, then one PostgREST query on a table whose RLS policy requires App Check, next to the same query from a client without it.

To see it without a Supabase project, run [`tool/demo.sh`](https://github.com/Franklyn-R-Silva/supabase_app_check/blob/main/tool/demo.sh) from a clone of the repository and open http://localhost:8000. It needs Docker, Flutter and openssl.

## Backend

1. Set up the [database](../README.md#database) and deploy the [exchange Edge Function](../README.md#exchange-edge-function) with this app's ids: change `applicationId` in `android/app/build.gradle.kts` and the bundle id in Xcode to your own first.
2. Create the table the app reads:

```sql
create table public.notes (id bigint generated always as identity primary key, text text not null);
alter table public.notes enable row level security;
grant select on public.notes to anon;
create policy "notes need app check" on public.notes
  for select to anon
  using ((select app_check.verified()));
insert into public.notes (text) values ('This row needs App Check.');
```

## Run

```sh
flutter run \
  --dart-define=SUPABASE_URL=https://<project>.supabase.co \
  --dart-define=SUPABASE_ANON_KEY=<publishable or anon key> \
  --dart-define=CLOUD_PROJECT_NUMBER=<Google Cloud project number, Android only> \
  --dart-define=TURNSTILE_SITE_KEY=<Turnstile site key, web only>
```

The second card shows the note when its request carried a valid token. The first, which never sends one, always says "rows: none".

- **Android:** by default the function accepts only builds that Google Play recognizes, so install the app from a Play Console testing track, and link the Cloud project there (Protected with Play > Play Integrity API > Link Cloud project).
- **iOS:** `ios/Runner/Runner.entitlements` turns on App Attest in Apple's `development` environment, so set `APP_ATTEST_ENVIRONMENT=development` on the function. Set your team in Xcode; the App ID needs the App Attest capability.

- **Web:** the widget's hostnames must include the one you serve the app from ([Web](https://github.com/Franklyn-R-Silva/supabase_app_check/blob/main/docs/platforms.md#web-cloudflare-turnstile)).

Emulators and simulators cannot attest; for them, add `--dart-define=APP_CHECK_DEBUG_TOKEN=<token>` with a token the function accepts ([debug provider](https://github.com/Franklyn-R-Silva/supabase_app_check/blob/main/docs/recipes.md#debug-provider)).

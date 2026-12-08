# supabase_app_check example

The one-line setup from the [package README](../README.md#flutter-the-token-on-every-supabase-request): `SupabaseAppCheck.initialize(...)` as the `httpClient` of `Supabase.initialize`, then one PostgREST query on a table whose RLS policy requires App Check.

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
  --dart-define=CLOUD_PROJECT_NUMBER=<Google Cloud project number, Android only>
```

The screen shows the note when the request carried a valid token, and "No rows" when it did not.

- **Android:** the function accepts only builds that Google Play recognizes, so install the app from a Play Console testing track, and link the Cloud project there (Protected with Play > Play Integrity API > Link Cloud project).
- **iOS:** `ios/Runner/Runner.entitlements` turns on App Attest in Apple's `development` environment, so set `APP_ATTEST_ENVIRONMENT=development` on the function. Set your team in Xcode; the App ID needs the App Attest capability.

Emulators and simulators cannot attest; for them, use the [debug provider](https://github.com/Franklyn-R-Silva/supabase_app_check/blob/main/docs/recipes.md#debug-provider).

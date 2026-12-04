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
| `app_check.challenges` | Single-use challenges: the sha256 of each one and `expires_at`. No access for `anon`, `authenticated` or `service_role`. |
| `app_check.issue_challenge()` | Stores a new challenge, valid for 5 minutes, and returns it. `service_role` only. |
| `app_check.consume_challenge(challenge)` | True the first time for an issued, unexpired challenge, false otherwise; checking and deleting is one statement, so it works once even under concurrent calls. `service_role` only. |
| `public.app_check_issue_token(p_app_id, p_platform, p_ttl)`, `public.app_check_issue_challenge()`, `public.app_check_consume_challenge(p_challenge)` | Thin wrappers over `issue_token`, `issue_challenge` and `consume_challenge`, for the Edge Function. `service_role` only. |
| `public.app_check_verified()` | `verified()` over the Data API, for [`requireAppCheck()`](#require-app-check-in-your-edge-functions). Same grants as `verified()`: it only says whether the token the caller sent is valid. |
| `app-check-delete-expired` | An hourly pg_cron job that deletes expired tokens and challenges, scheduled only where pg_cron is enabled. |

The Edge Function calls the `public` wrappers with the service role key through supabase-js, so the `app_check` schema stays out of the Data API and there is no extra setup step:

```ts
const { data: token, error } = await supabase.rpc("app_check_issue_token", {
  p_app_id: "com.example.app",
  p_platform: "android",
});
```

The script revokes them from `anon` and `authenticated` (Supabase grants execute on new `public` functions to both by default), and they run as the caller, so even a grant to `anon` by mistake is refused by the `service_role`-only functions underneath.

A challenge is 43 characters of base64url. Both platforms bind the SHA-256 of its UTF-8 bytes (never base64-decoded):

- App Attest: the UTF-8 bytes are the attestation `challenge` and the assertion `clientData`; the app passes their SHA-256 as `clientDataHash`.
- Play Integrity: the `requestHash` is that SHA-256 in lowercase hex (64 characters), following Google's advice to send a hash of the request.

Require it in RLS policies, wrapped in `select` so Postgres runs it once per query instead of once per row:

```sql
create policy "orders need app check" on public.orders
  for select to authenticated
  using ((select app_check.verified()) and user_id = (select auth.uid()));
```

Revoke tokens with a delete, for example `delete from app_check.tokens where app_id = 'com.example.app';`.

Tests: `tool/test_sql.sh` runs [`supabase/test/app_check_test.sql`](supabase/test/app_check_test.sql) on a throwaway `postgres:17-alpine` container (needs Docker).

## Require App Check in your Edge Functions

RLS policies only protect requests that reach Postgres. For an Edge Function that never does (sending email, calling a paid API), put [`require_app_check.ts`](supabase/functions/_shared/require_app_check.ts) in your `supabase/functions/_shared/` folder and call it first:

```ts
import { requireAppCheck } from "../_shared/require_app_check.ts";

Deno.serve(async (req) => {
  const denied = await requireAppCheck(req);
  if (denied) return denied;
  // The request carries a valid App Check token.
  return new Response("sent");
});
```

`requireAppCheck(req)` returns `null` when the `x-app-check` header holds a valid token, and otherwise the response to send:

| Status | Body | When | What the client should do |
| --- | --- | --- | --- |
| 401 | `{"error":"app_check_required"}` | No token, or one that was never issued, has expired or was revoked. | Get a new token. |
| 503 | `{"error":"app_check_unavailable"}` | The token could not be checked: database or network down, `app_check.sql` not installed. | Keep the token and retry later. |

The token is checked by `app_check.verified()` itself, through `public.app_check_verified()` over the Data API, with `SUPABASE_URL` and the project's publishable key (`SUPABASE_PUBLISHABLE_KEYS`, or the legacy `SUPABASE_ANON_KEY`), which every Edge Function already has: no database driver and no extra secret.

Valid tokens are cached in each function instance for 60 seconds (by the token's SHA-256, at most 1000 of them), so an instance checks each token in Postgres once a minute instead of on every request. The cost: **a token you revoke, or one that expires, can still pass for up to 60 seconds** in an instance that checked it just before. Invalid tokens are never cached.

## App Attest verification

[`supabase/functions/_shared/app_attest.ts`](supabase/functions/_shared/app_attest.ts) checks iOS App Attest data the way Apple's [Validating apps that connect to your server](https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server) describes. Two pure functions, no database and no HTTP; the exchange Edge Function calls them and stores the results.

| Function | What it checks | Returns |
| --- | --- | --- |
| `verifyAttestation({ attestationObject, keyId, challenge, appId, production, now? })` | Once per key: the certificate chain up to Apple's App Attestation Root CA (embedded) at `now`, the nonce, the key id, the App ID hash (`appId` is `TEAMID.bundle.id`), a zero counter, the `aaguid` for `production` or development, and the credential id. | `publicKey` (the uncompressed P-256 point, 65 bytes) and `receipt`. |
| `verifyAssertion({ assertion, clientData, publicKey, previousCounter, appId })` | On each token refresh: the signature with the stored key, the App ID hash, and a counter higher than `previousCounter`. | The new `counter`. |

Byte inputs are raw `Uint8Array`s: decode base64 first. A failed check throws `AppAttestError` with a short `reason` such as `nonce_mismatch` or `counter_replay`. The functions do not issue or consume challenges.

Tests: `tool/test_deno.sh` runs `deno test` on the `supabase/functions` folder in a throwaway `denoland/deno:2.1.4` container, the Deno version the Supabase Edge Runtime is based on (needs Docker and network access for the pinned `npm:`/`jsr:` imports).

## Flutter providers

An `AppCheckProvider` turns a challenge from the exchange endpoint into a platform attestation. Getting the challenge, exchanging the attestation for an App Check token and sending the `x-app-check` header come next ([#6](../../issues/6)).

```dart
final AppCheckProvider provider = Platform.isAndroid
    ? PlayIntegrityProvider(cloudProjectNumber: 123456789012)
    : const AppAttestProvider();
// The challenge string's UTF-8 bytes, never its base64-decoded value.
final attestation = await provider.attest(utf8.encode(challenge));
```

| Provider | How it attests | Returns |
| --- | --- | --- |
| `PlayIntegrityProvider(cloudProjectNumber:)` | Android, Play Integrity Standard API. `prepare()` warms the token provider up; call it at app start. `attest()` prepares it if needed, and again when Google reports it expired. The `requestHash` is the lowercase hex SHA-256 of the challenge, the value to pass to `verifyVerdict`. | `PlayIntegrityToken(token)` |
| `AppAttestProvider()` | iOS 15+, App Attest. The first call generates a key and attests it with `clientDataHash` = SHA-256(challenge), then keeps the key id in the keychain (this device only). Later calls sign the challenge with that key; the challenge is the assertion's `clientData`. If the device lost the key (reinstall, restore), it attests a new one. Call `deleteKey()` when the backend rejects an assertion. | `AppAttestAttestation(keyId, attestationObject)` the first time, `AppAttestAssertion(keyId, assertion)` after that. `keyId` is Apple's base64 string. |

Failures are `PlatformException`s. Emulators and simulators cannot attest; the debug provider ([#7](../../issues/7)) covers them.

Setup: on Android, link the app to a Google Cloud project in Play Console (App integrity) and use that project's number. On iOS, add the App Attest capability to the app target: Xcode builds use Apple's development environment unless the entitlement says `production`; TestFlight and App Store builds always use production, which must match the `production` flag passed to `verifyAttestation`.

Tests: `flutter test` runs the Dart side against a fake platform channel.

## License

[MIT](LICENSE)

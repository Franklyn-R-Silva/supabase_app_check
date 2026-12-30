# Security model

Where the `x-app-check` header reaches RLS, and what App Check does and does not stop.

## Protected surfaces

`verified()` and `consume()` find the token in `request.headers`, which exists only where the server in front of Postgres sets it. Here is what each one does, read in the source of the versions Supabase's self-hosting setup pins (PostgREST v14.18, Storage v1.98.7, Realtime v2.177.1) and, for PostgREST and Storage, checked against those images locally. On a hosted project every row was confirmed on 2026-12-08 ([#15](https://github.com/Franklyn-R-Silva/supabase_app_check/issues/15#issuecomment-7531708701)): the hosted gateway also forwards the `x-` headers of a WebSocket upgrade, and the hosted PostgREST ignores `Prefer: tx=rollback`, so a client cannot undo `consume()`. `consume()` reads the [limited-use token](recipes.md#limited-use-tokens-for-sensitive-calls) from `x-app-check-limited-use`, which every surface below that passes `x-app-check` passes as well: they pass all request headers (Realtime's websocket, all `x-` ones).

| Surface | Does `x-app-check` reach RLS? | Evidence | Workaround |
| --- | --- | --- | --- |
| Data API (`/rest/v1`), GET and HEAD | Yes, with header names lowercased, in a read-only transaction: `consume()` fails with 405 (25006) and leaves the token. | [PreQuery.hs][pgrst-set], [ApiRequest.hs][pgrst-lower], [Plan.hs][pgrst-tx]; local run | Use limited-use tokens with POST. |
| Data API, POST, PATCH, PUT, DELETE and `rpc()` | Yes. Read-only for `rpc()` of a `stable` or `immutable` function, as for a GET. | [Plan.hs][pgrst-tx]; local run | |
| GraphQL (`/graphql/v1`) | Yes: the gateway sends it to PostgREST as `POST /rpc/graphql`, a volatile function. | [Gateway route][gw-graphql], [`graphql_public.graphql`][pg-graphql] | |
| Storage (`/storage/v1`), with the user's key: upload, download, list, move, copy, delete, creating signed URLs | Yes: Storage sets `request.headers` to all request headers, names lowercased, with `request.method` and `request.jwt.claims`. Its transactions are read-write, downloads included: locally, a `select` policy with `consume()` used a limited-use token up on a download (run before the token moved to `x-app-check-limited-use`; Storage passes that header the same way). | [db.ts][st-db], [pg-connection.ts][st-json], [scope.ts][st-set]; local run | |
| Storage public URLs, and downloads or uploads through a signed URL | No policy runs: Storage reads them as its superuser. A signed URL is checked when it is created, not when it is used. | [object/index.ts][st-routes] | Keep buckets private, and signed URLs short-lived. |
| Realtime Broadcast and Presence over the websocket (`realtime.messages` policies) | Not from this package. Realtime keeps only the `x-` headers of the WebSocket upgrade request, not the connect params, read once when the socket connects; `SupabaseAppCheck` never sees the socket, and browsers cannot set WebSocket headers. | [endpoint.ex][rt-xheaders], [user_socket.ex][rt-connect], [authorization.ex][rt-set] | Leave `verified()` out of `realtime.messages` policies. Send through REST broadcast (next row), or an Edge Function with `requireAppCheck()`. |
| Realtime REST broadcast (`/realtime/v1/api/broadcast`, Dart `httpSend()`) | Yes: all request headers. The Dart client sends it through the `httpClient` you gave `Supabase.initialize`. | [broadcast_single_controller.ex][rt-rest], [batch_broadcast.ex][rt-batch] | |
| Realtime Postgres Changes | No: Realtime checks each change against the table's policies with only `role` and `request.jwt.claims` set, so a `select` policy that requires `verified()`, including the restrictive one in [RLS policies](recipes.md#rls-policies), hides every insert and update from every subscriber (deletes are not checked). | [`realtime.apply_rls`][rt-cdc] | Require App Check on the writes of tables you subscribe to, not on their `select`. |
| Edge Functions (`/functions/v1`) | No RLS: `requireAppCheck()` reads the header in the function (`x-app-check-limited-use` with `consume: true`). The gateway passes headers on and leaves CORS preflights to the function. | [Supabase docs][docs-fn-cors], [gateway route][gw-fn] | |
| Auth (`/auth/v1`) | No: Auth never calls `verified()`, and the client does not send the header there. | | Auth's own CAPTCHA. |

[pgrst-set]: https://github.com/PostgREST/postgrest/blob/v14.18/src/PostgREST/Query/PreQuery.hs#L45-L49
[pgrst-lower]: https://github.com/PostgREST/postgrest/blob/v14.18/src/PostgREST/ApiRequest.hs#L108
[pgrst-tx]: https://github.com/PostgREST/postgrest/blob/v14.18/src/PostgREST/Plan.hs#L203-L207
[gw-graphql]: https://github.com/supabase/supabase/blob/9a27a1542c690287bc31d00e608e6609fc1a120a/docker/volumes/api/envoy/lds.template.yaml#L507-L521
[pg-graphql]: https://github.com/supabase/postgres/blob/c90c1930c159f91143725b7112e85dd2bcb58920/migrations/schema-17.sql#L231-L251
[st-db]: https://github.com/supabase/storage/blob/v1.98.7/src/http/plugins/db.ts#L65-L77
[st-json]: https://github.com/supabase/storage/blob/v1.98.7/src/internal/database/pg-connection.ts#L670
[st-set]: https://github.com/supabase/storage/blob/v1.98.7/src/internal/database/postgres/scope.ts#L15-L24
[st-routes]: https://github.com/supabase/storage/blob/v1.98.7/src/http/routes/object/index.ts#L27-L55
[rt-xheaders]: https://github.com/supabase/realtime/blob/v2.177.1/lib/realtime_web/endpoint.ex#L18
[rt-connect]: https://github.com/supabase/realtime/blob/v2.177.1/lib/realtime_web/channels/user_socket.ex#L106-L138
[rt-set]: https://github.com/supabase/realtime/blob/v2.177.1/lib/realtime/tenants/authorization.ex#L404-L417
[rt-rest]: https://github.com/supabase/realtime/blob/v2.177.1/lib/realtime_web/controllers/broadcast_single_controller.ex#L147-L150
[rt-batch]: https://github.com/supabase/realtime/blob/v2.177.1/lib/realtime/tenants/batch_broadcast.ex#L52
[rt-cdc]: https://github.com/supabase/realtime/blob/v2.177.1/lib/realtime/tenants/repo/migrations/20261103130000_filter_on_raw_wal_values.ex#L235-L236
[docs-fn-cors]: https://supabase.com/docs/guides/self-hosting/self-hosted-functions
[gw-fn]: https://github.com/supabase/supabase/blob/9a27a1542c690287bc31d00e608e6609fc1a120a/docker/volumes/api/envoy/lds.template.yaml#L368-L390

Realtime also caches a channel's policy result for the life of its socket or JWT, whichever ends first, so a header read at connect would outlive the token's hour anyway ([realtime_channel.ex](https://github.com/supabase/realtime/blob/v2.177.1/lib/realtime_web/channels/realtime_channel.ex#L1104)).

## Threat model

**What it stops.** A script that has your anon key, and a repackaged copy of your app, but no Play Integrity verdict for your app, signed with your certificate, on a device Google trusts, and no App Attest key for your App ID on an Apple device. It gets no token, so policies that require `verified()` and functions that call `requireAppCheck()` refuse it.

**What it does not stop:**

- **A rooted device that passes the device verdict you require.** `MEETS_BASIC_INTEGRITY` admits devices with an unlocked bootloader or no certification, so lowering `PLAY_INTEGRITY_DEVICE_VERDICT` to it lets them in. Google recommends Play Integrity as one signal of an anti-abuse strategy, not the only one.
- **Any APK signed with your key, if you accept apps from outside Google Play.** With `PLAY_INTEGRITY_APP_VERDICT=UNRECOGNIZED_VERSION`, Google no longer vouches that the build is one it distributed: the certificate is the only proof that the app is yours. Old versions, and debug builds signed with that key, get tokens too, and so does anything signed by whoever gets hold of the key. A copy signed with another key is still refused (`certificate_mismatch`). See [Apps installed outside Google Play](platforms.md#apps-installed-outside-google-play).
- **A compromised user account.** App Check says the request comes from your app, not who is using it: the session and your policies on `auth.uid()` still decide what a user can do. Auth's own endpoints (sign-up, sign-in) never call `verified()`, so App Check does not protect them.
- **A token replayed within its lifetime.** A token is a bearer token, valid for 1 hour and bound to neither the device nor the request. Anyone who copies one off a genuine device, or runs a genuine device to hand tokens to scripts, can use it until it expires, and for up to 60 seconds more through `requireAppCheck()`'s cache. Deleting it ends it at once in RLS. For sensitive calls, use [limited-use tokens](recipes.md#limited-use-tokens-for-sensitive-calls), which the call uses up.
- **A real browser, on the web.** A web token says a browser on one of your hostnames passed Cloudflare Turnstile, nothing about your app: anyone can get one from your web app in a browser, by hand or with a script driving a real browser. See [Web](platforms.md#web-cloudflare-turnstile).
- **Anyone holding a debug token** mints tokens from any machine, and they pass every policy. See [Debug provider](recipes.md#debug-provider) for keeping and revoking them.
- **Redirects.** `dart:io` and browsers' `fetch` keep `x-app-check` when they follow a redirect to another origin (they drop only `Authorization`, `Cookie` and similar headers). `dart:io` follows redirects for `GET` and `HEAD`, and a `303` for `POST`; browsers follow them for every method. An Edge Function called through this client that redirects to a third-party URL hands that site a token valid for up to an hour. Do not redirect off-site from functions this client calls; return the URL in the body instead.
- **Rate limiting without `cf-connecting-ip`.** The exchange's rate limit counts per client address, taken from the `cf-connecting-ip` header. No Supabase document says that header reaches Edge Functions; without it, nothing is limited ([details](reference.md#rate-limit-and-the-play-integrity-quota)). Even with it, an attacker with many addresses can spend your Play Integrity quota.
- **Realtime, and links that skip policies.** This client does not send the header on Realtime's websocket, Postgres Changes never sees it, and Storage's public and signed URLs run no policy. See [Protected surfaces](#protected-surfaces).

Report a vulnerability privately, as [SECURITY.md](../SECURITY.md) explains, not in a public issue.

# Platform setup

What each platform needs before real devices and browsers get tokens: the Google Cloud and Play Console side for Android, Apple's for iOS, and Cloudflare's for the web. Emulators, simulators and CI skip all of it with the [debug provider](recipes.md#debug-provider).

- [Google Cloud and Play Console](#google-cloud-and-play-console)
  - [Apps installed outside Google Play](#apps-installed-outside-google-play)
- [Apple](#apple)
- [Web (Cloudflare Turnstile)](#web-cloudflare-turnstile)

## Google Cloud and Play Console

Google's Play Integrity docs give a daily quota, not a price.

1. **Cloud project.** In the Google Cloud console, create a project or pick one. Linking it in Play Console (next step) enables the Play Integrity API; you can also enable it yourself under APIs and services > Enable APIs and services > Play Integrity API.
2. **Link it in Play Console.** Your app > Protected with Play > Play Integrity API > Link Cloud project. That project's **number**, not its id, is the app's `cloudProjectNumber`.
3. **Service account.** In the same Cloud project, create a service account (IAM and admin > Service accounts; Google's guide names no role to grant), then Keys > Add key > Create new key > JSON. Store the file as `PLAY_INTEGRITY_SERVICE_ACCOUNT`: `supabase secrets set PLAY_INTEGRITY_SERVICE_ACCOUNT="$(jq -c . service-account.json)"`, then delete the file. The function signs its own OAuth requests with the key's `client_email` and `private_key`, with the `playintegrity` scope.
4. **Package and certificate.** `PLAY_INTEGRITY_PACKAGE_NAME` is the app's package name. `PLAY_INTEGRITY_CERTIFICATE_DIGEST` is the SHA-256 of the **app signing key** certificate, on Play Console's Play app signing page, not the upload key's: Google signs what users install. Play Console shows it in hex and the verdict has base64url without padding, so convert it:

   ```sh
   echo -n 'FA:C6:17:...' | tr -d : | xxd -r -p | base64 | tr '+/' '-_' | tr -d =
   ```

5. **Device verdict.** By default a device must have `MEETS_DEVICE_INTEGRITY`. `MEETS_BASIC_INTEGRITY` and `MEETS_STRONG_INTEGRITY` are labels you opt in to in Play Console (Protected with Play > Play Integrity API > Manage > Change responses). A device lists every label it meets, and the function accepts the one in `PLAY_INTEGRITY_DEVICE_VERDICT` or a stronger one, so requiring `MEETS_STRONG_INTEGRITY` without opting in refuses every device.
6. **Test from Google Play.** Only builds that Google Play recognizes pass (`PLAY_RECOGNIZED`): install the app from a testing track. A build from `flutter run` or a sideloaded APK gets `app_not_recognized`; use the [debug provider](recipes.md#debug-provider) there. If you ship the app outside Google Play, see [below](#apps-installed-outside-google-play).
7. **Quota.** The default is 10,000 decodes a day per Cloud project, and every Android exchange with a valid challenge is one. To ask for more, link the project (step 2) and send Google's quota request form, as described in [Increase your daily maximum number of requests](https://developer.android.com/google/play/integrity/setup#increase-daily-max). The app must be on Google Play, and Google can take up to a week. Set a quota alert in the Google Cloud console so you hear about it before your users do: when the quota runs out, every genuine Android device gets 503 until the next day.

### Apps installed outside Google Play

For an app you sign and distribute yourself (a company APK, an app with its own updater, another store), Google's verdict is `UNRECOGNIZED_VERSION`, but it still brings the package name, the signing certificate and the device verdict. Accept it with:

```sh
supabase secrets set PLAY_INTEGRITY_APP_VERDICT=UNRECOGNIZED_VERSION
```

This needs the `app-check` function of version 0.2.0 or newer: an older copy ignores the secret and keeps answering `app_not_recognized`, so copy `supabase/functions/app-check` and `supabase/functions/_shared` again and redeploy.

The package name, the certificate and the device verdict are checked as before, and `PLAY_RECOGNIZED` builds keep passing. Nothing changes in the Flutter client. What differs from the steps above:

- **No Play Console.** Enable the Play Integrity API in the Cloud project (step 1), skip step 2, and pass that project's number as `cloudProjectNumber`. Steps 3 and 4 are the same, apart from the certificate.
- **Device verdict.** Keep the default. On Android 13 and newer, Google returns `MEETS_BASIC_INTEGRITY` and `MEETS_STRONG_INTEGRITY` [only to apps that Google Play installed or updated](https://developer.android.com/google/play/integrity/verdicts#optional-device-labels), even with the opt-in of step 5. So `PLAY_INTEGRITY_DEVICE_VERDICT=MEETS_STRONG_INTEGRITY` refuses every APK install there with `device_not_trusted`, and `MEETS_BASIC_INTEGRITY` lets no more devices in.
- **Certificate.** `PLAY_INTEGRITY_CERTIFICATE_DIGEST` is the SHA-256 of the key that signs the APK, not Play Console's app signing key. This prints it in hex, for the conversion in step 4:

  ```sh
  apksigner verify --print-certs app-release.apk
  ```

  The secret takes one digest. An app that ships both on Google Play and as an APK usually has two certificates, Google's app signing key and yours, and only the builds signed with the one you set pass.
- **Quota.** Google raises the 10,000 decodes a day only for apps on Google Play. A device exchanges about once an hour while the app runs, and once more each time the app starts again, because the token is kept only in memory. One that runs 8 hours a day without a restart spends about 8, so the default covers 1,200 devices at best. [Limited-use tokens](recipes.md#limited-use-tokens-for-sensitive-calls) spend one more each.
- **Google Play services and the Play Store** must still be on the device: Play Integrity needs both.

Any APK signed with that key passes, old versions and debug builds signed with it included: see the [threat model](security.md#threat-model).

## Apple

App Attest needs no server credentials: the function checks attestations against Apple's App Attestation Root CA, which is embedded in [`app_attest.ts`](../supabase/functions/_shared/app_attest.ts).

1. **Capability.** In Xcode, add the App Attest capability to the app target (Signing & Capabilities). It adds `com.apple.developer.devicecheck.appattest-environment` with the value `development` to the target's entitlements. The package needs iOS 15 or later, and App Attest a real device.
2. **App ID.** `APP_ATTEST_APP_ID` is `TEAMID.bundle.id`: your Apple Developer Team ID, a dot, and the target's bundle identifier. It is also the `app_id` of the tokens and keys. A wrong value is `app_id_mismatch`.
3. **Environment.** Builds you run from Xcode use Apple's development environment unless the entitlement says `production`. TestFlight, App Store and Enterprise builds always use production, whatever the entitlement says. `APP_ATTEST_ENVIRONMENT` must match the builds that call the project: `production` (the default) for TestFlight and the App Store, `development` for Xcode builds with the default entitlement. A mismatch fails every new key with `aaguid_mismatch`. One function accepts one environment; to run Xcode builds against a production backend, set their entitlement to `production`, which Apple allows.
4. **Switching environments.** Stored keys do not record their environment, and assertions do not carry it, so keys attested under `development` keep getting tokens after you switch the function to `production`. Delete them when you switch:

   ```sql
   delete from app_check.app_attest_keys where app_id = 'TEAMID.com.example.app';
   ```

   Each device's next exchange then gets `401 unknown_key`, and the client attests a new key, which must pass in the new environment. Tokens already issued stay valid until they expire, within the hour.

## Web (Cloudflare Turnstile)

> [!WARNING]
> **On the web, App Check proves a real browser, not your app.** Anyone can open your web app, read its site key and publishable key, and call your API from that browser's console, or have a script drive a real browser. Turnstile keeps out plain scripts and most bots; it does not stop a person, or a service that solves challenges in real browsers. A web token passes every policy and `requireAppCheck()` call that an Android or iOS token passes.

Flutter web cannot use Play Integrity or App Attest. Instead, the app gets a [Cloudflare Turnstile](https://developers.cloudflare.com/turnstile/) token (free, usually without a visible challenge) bound to the challenge, and the exchange checks it with Turnstile's siteverify API.

1. **Widget.** In the Cloudflare dashboard, Turnstile > Add widget. It needs a Cloudflare account, not a domain on Cloudflare.
   - **Hostnames:** the hostnames your web app is served from, such as `app.example.com` (up to 10 on the free plan). Cloudflare runs the widget nowhere else, and the hostname becomes the tokens' `app_id`. Keep `localhost` out of the production widget, as Cloudflare advises; use a second widget for development.
   - **Widget mode:** Managed (recommended by Cloudflare: a checkbox only for visitors it finds suspicious), Non-Interactive or Invisible (never a checkbox).
   - **Region:** Rest of World. The provider loads Cloudflare's script from `challenges.cloudflare.com`, which China-region widgets do not use.
2. **Secret key** to the function, then redeploy it: `supabase secrets set TURNSTILE_SECRET_KEY=<secret key>`. Without it, every web exchange is a 503 whose log names it.
3. **Site key** to the app. It is public:

   ```dart
   SupabaseAppCheck.initialize(
     url: supabaseUrl,
     publishableKey: supabaseKey,
     cloudProjectNumber: 123456789012, // Android
     turnstileSiteKey: '0x4AAAAAAA...', // web
   );
   ```

4. **`x-app-check` in every Edge Function's CORS.** On the web the client adds `x-app-check` to every `/functions/v1/*` call, so each of your Edge Functions must list it in `Access-Control-Allow-Headers` (and `x-app-check-limited-use` where you use [limited-use tokens](recipes.md#limited-use-tokens-for-sensitive-calls)) before you ship the web app. A function that does not fails the browser's preflight, and `functions.invoke` throws, even if it never checks App Check.

**What happens.** `TurnstileProvider` loads Cloudflare's `api.js` (unless the page already has), renders a widget with the challenge as its `cData` at the bottom of the page, above the Flutter view, with `appearance: interaction-only`, so it shows only when Cloudflare wants a click, and removes it once it has a token, or after 15 seconds; in that time Turnstile retries a failed run by itself, except after an error Cloudflare marks as not retryable (a wrong or disabled site key, a domain not on the widget, a wrong device clock: codes `110100`, `110110`, `110200`, `200100`, `400020`, `400021`, `400070`), which ends the run at once. `getLimitedUseToken()` works the same way, with a new widget run for each token. The client's own 15 seconds cover the whole exchange, though (the challenge request, loading `api.js`, the widget and the exchange call), so a visitor who must click has less than 15 seconds, and less still while `api.js` first loads. When they run out, the request goes without the header and the client tries again after its [back-off](reference.md#flutter-client); the widget stays until its own 15 seconds are up, a click on it then is wasted, and a `getLimitedUseToken()` call in that time renders a second widget over it. The exchange consumes the challenge, asks siteverify about the token (5 seconds at most) and checks that its `cData` is that challenge: a token gets one App Check token, for the exchange it was made for. Web tokens have `platform` `web`; revoke them with `delete from app_check.tokens where platform = 'web';` or `where app_id = 'app.example.com'`.

**Browsers ask first (CORS).** The `app-check` function answers browser preflights itself, allowing whatever headers the client asks for (such as a tracing client's `sentry-trace`), and the Data API and Storage allow any request header, `x-app-check` included ([Supabase's gateway CORS](https://supabase.com/docs/guides/self-hosting/self-hosted-envoy), which matches the platform's). Your own Edge Functions decide for themselves: list `x-app-check` as in step 4, or their calls fail, and pass your CORS headers to `requireAppCheck(req, { headers: corsHeaders })` (with `consume: true` too), or the browser hides its 401 from the app.

**Content Security Policy.** If your page sets one, allow `https://challenges.cloudflare.com` in `script-src` and `frame-src` ([Cloudflare's CSP page](https://developers.cloudflare.com/turnstile/reference/content-security-policy/)).

**Testing.** Cloudflare's test keys give a dummy token that siteverify passes without any `cData`, so the exchange refuses it with `challenge_mismatch`. Use the [debug provider](recipes.md#debug-provider) for local runs and CI, and try Turnstile with a development widget whose hostnames include `localhost`.

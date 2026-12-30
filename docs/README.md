# supabase_app_check documentation

The [README](../README.md) is the tour: how it works and the setup. These pages
are the reference: every platform step, recipe, secret, SQL object and error,
and the reasoning behind the defaults.

| Page | What it covers |
|---|---|
| [Platform setup](platforms.md) | Google Cloud and Play Console for Android (the service account, the certificate digest, the device verdict, the quota, apps installed outside Google Play), Apple for iOS (the capability, the App ID, development and production), Cloudflare Turnstile for the web (the widget, its keys, CORS, CSP) |
| [Recipes](recipes.md) | RLS policies, `requireAppCheck()` in your Edge Functions, limited-use tokens with `consume()`, the debug provider for emulators and CI, and the exchange metrics to read before enforcing |
| [Security model](security.md) | Where `x-app-check` reaches RLS, surface by surface (Data API, GraphQL, Storage, Realtime, Edge Functions, Auth), and the threat model: what App Check stops and what it does not |
| [Reference](reference.md) | The `app-check` HTTP contract and its errors, the secrets, the rate limit and the Play Integrity quota, every object `supabase/app_check.sql` adds, the Flutter client and its providers, the App Attest, Play Integrity and Turnstile verifiers |

Something missing or wrong? [Open an issue](https://github.com/Franklyn-R-Silva/supabase_app_check/issues)
— a page that says the wrong thing is a bug like any other.

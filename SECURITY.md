# Security Policy

## Supported Versions

Security fixes go to the latest release. Please upgrade before reporting.

| Version | Supported |
|---------|-----------|
| Latest release | ✅ |
| Older releases | ❌ |

## What is sensitive here

`supabase_app_check` decides whether a request comes from your genuine app. A flaw that lets a script obtain or forge an App Check token without a valid Play Integrity or App Attest attestation, a Cloudflare Turnstile token that siteverify passed for that challenge, or a debug token listed in `APP_CHECK_DEBUG_TOKENS`, use a limited-use token more than once, reuse a token after it expired or was revoked, read the stored tokens or the debug tokens, or turn on the debug provider in a release build, is a vulnerability. That a web token proves a real browser and not your app is documented, not a vulnerability. So is anything in how this repository builds and publishes the package.

## Reporting a Vulnerability

**Preferred:** GitHub's
[private vulnerability reporting](https://github.com/Franklyn-R-Silva/supabase_app_check/security/advisories/new)
("Report a vulnerability" under the Security tab).

**Or** email the maintainer at franklyn.dev.mobile@gmail.com. Either way, include:

- A description of the vulnerability and its impact
- Steps to reproduce (a minimal sample is ideal)
- The `supabase_app_check`, Flutter and Supabase versions affected

Please do not open a public issue for a vulnerability.

## Response Expectations

- **Acknowledgement:** within 5 business days
- **Assessment & fix timeline:** communicated after triage
- **Disclosure:** coordinated. Reporters are credited unless they prefer to
  stay anonymous.

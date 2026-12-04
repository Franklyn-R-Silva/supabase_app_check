// TurnstileProvider off the web; turnstile_web.dart has the real one.

/// Throws: Turnstile needs a browser.
Future<String> turnstileToken(String siteKey, String cData) =>
    throw UnsupportedError('TurnstileProvider runs only on the web');

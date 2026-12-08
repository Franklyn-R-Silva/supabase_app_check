// Cloudflare Turnstile in the page, for TurnstileProvider on the web:
// https://developers.cloudflare.com/turnstile/get-started/client-side-rendering/
import 'dart:async';
import 'dart:js_interop';
import 'dart:js_interop_unsafe';

// Explicit rendering: the script renders nothing until asked.
const _api =
    'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';

// For the script, then again for the widget. The client's 15 s cover the
// whole exchange, so the widget can outlive it.
const _timeout = Duration(seconds: 15);

// The errors Cloudflare marks "Retry: No": waiting cannot help.
// https://developers.cloudflare.com/turnstile/troubleshooting/client-side-errors/error-codes/
const _noRetry = {
  '110100',
  '110110',
  '110200',
  '200100',
  '400020',
  '400021',
  '400070',
};

@JS('turnstile')
external _Turnstile? get _turnstile;

@JS('document')
external _Document get _document;

extension type _Turnstile._(JSObject _) implements JSObject {
  external String? render(_Element container, JSObject params);
  external void remove(String widgetId);
}

extension type _Document._(JSObject _) implements JSObject {
  external _Element createElement(String tagName);
  external _Element get head;
  external _Element get body;
}

extension type _Element._(JSObject _) implements JSObject {
  external void append(_Element child);
  external void remove();
  external void setAttribute(String name, String value);
}

Future<void>? _loaded;

/// A token from a Turnstile widget rendered with [cData], which shows itself
/// only when Cloudflare wants the visitor to interact.
Future<String> turnstileToken(String siteKey, String cData) async {
  // A stalled load stays pending for the next call, which a second <script>
  // would not help: if both loaded, api.js would run twice.
  await (_loaded ??= _load()).timeout(_timeout);
  final token = Completer<String>();
  JSAny? error;
  // Above the Flutter view, for the interactive challenge.
  final container = _document.createElement('div')
    ..setAttribute(
      'style',
      'position:fixed;bottom:16px;left:50%;transform:translateX(-50%);'
          'z-index:2147483647',
    );
  _document.body.append(container);
  String? widgetId;
  try {
    widgetId = _turnstile!.render(
      container,
      JSObject()
        ..['sitekey'] = siteKey.toJS
        ..['cData'] = cData.toJS
        ..['appearance'] = 'interaction-only'.toJS
        ..['callback'] = ((JSString value) {
          if (!token.isCompleted) token.complete(value.toDart);
        }).toJS
        // Turnstile retries by itself (retry: auto) and calls this on every
        // failure; returning nothing leaves the error to it, so only the
        // timeout or an error it does not retry ends the attempt.
        ..['error-callback'] = ((JSAny? code) {
          error = code;
          if (_noRetry.contains('$code') && !token.isCompleted) {
            token.completeError(Exception('Turnstile error $code'));
          }
        }).toJS,
    );
    return await token.future.timeout(
      _timeout,
      onTimeout: () => throw TimeoutException(
        error == null
            ? 'No Turnstile token'
            : 'No Turnstile token, last error $error',
      ),
    );
  } finally {
    // Cleanup must neither lose the token nor leave the container behind.
    try {
      if (widgetId != null) _turnstile!.remove(widgetId);
    } catch (_) {
      // The widget goes with its container.
    }
    container.remove();
  }
}

Future<void> _load() {
  if (_turnstile != null) return Future.value(); // the page loads it itself
  final loaded = Completer<void>();
  final script = _document.createElement('script')..setAttribute('src', _api);
  script['onload'] = (() => loaded.complete()).toJS;
  script['onerror'] = ((JSAny? _) {
    script.remove();
    _loaded = null; // let the next call try again
    loaded.completeError(Exception('Turnstile could not load $_api'));
  }).toJS;
  _document.head.append(script);
  return loaded.future;
}

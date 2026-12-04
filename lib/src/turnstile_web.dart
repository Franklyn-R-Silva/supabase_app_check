// Cloudflare Turnstile in the page, for TurnstileProvider on the web:
// https://developers.cloudflare.com/turnstile/get-started/client-side-rendering/
import 'dart:async';
import 'dart:js_interop';
import 'dart:js_interop_unsafe';

// Explicit rendering: the script renders nothing until asked.
const _api =
    'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';

// The client gives up on the exchange after 15 s; the widget goes with it.
const _timeout = Duration(seconds: 15);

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
  try {
    await (_loaded ??= _load()).timeout(_timeout);
  } catch (_) {
    _loaded = null; // failed or stalled: let the next call try again
    rethrow;
  }
  final token = Completer<String>();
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
        ..['callback'] = ((JSString value) => token.complete(value.toDart)).toJS
        ..['error-callback'] = ((JSAny? code) {
          token.completeError(Exception('Turnstile error $code'));
        }).toJS,
    );
    return await token.future.timeout(_timeout);
  } finally {
    if (widgetId != null) _turnstile!.remove(widgetId);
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
    loaded.completeError(Exception('Turnstile could not load $_api'));
  }).toJS;
  _document.head.append(script);
  return loaded.future;
}

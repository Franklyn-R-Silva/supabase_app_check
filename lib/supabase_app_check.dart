/// App Check for Supabase: the device side.
///
/// [SupabaseAppCheck] is the `http.Client` to pass to `Supabase.initialize`:
/// it keeps an App Check token and sends it in the `x-app-check` header.
///
/// An [AppCheckProvider] turns a server challenge into a platform
/// attestation: [PlayIntegrityProvider] on Android, [AppAttestProvider] on
/// iOS. Both bind the attestation to SHA-256(challenge), which is what the
/// exchange Edge Function checks. [TurnstileProvider] binds a Cloudflare
/// Turnstile token to the challenge on the web. [DebugProvider] stands in for
/// them on emulators, simulators and CI.
library;

import 'dart:convert';
import 'dart:developer' as developer;
import 'dart:math';

import 'package:clock/clock.dart';
import 'package:crypto/crypto.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;
import 'package:http_parser/http_parser.dart';

import 'src/turnstile_stub.dart'
    if (dart.library.js_interop) 'src/turnstile_web.dart';

const _channel = MethodChannel('supabase_app_check');

/// Produces an attestation for a challenge issued by the exchange endpoint.
///
/// Errors from the platform are [PlatformException]s: the caller sends no
/// App Check header and lets the backend decide.
abstract interface class AppCheckProvider {
  /// Attests this app instance for [challenge].
  ///
  /// [challenge] is `utf8.encode(challenge)` of the 43-character base64url
  /// string the exchange endpoint returns, not its base64-decoded value.
  Future<AppCheckAttestation> attest(Uint8List challenge);
}

/// What a provider returns, to be sent to the exchange endpoint with the
/// challenge.
sealed class AppCheckAttestation {
  const AppCheckAttestation();
}

/// A Play Integrity Standard API token. Its `requestHash` is the lowercase
/// hex SHA-256 of the challenge.
final class PlayIntegrityToken extends AppCheckAttestation {
  /// Creates a token result.
  const PlayIntegrityToken(this.token);

  /// The encrypted token, for `decodeIntegrityToken` on the server.
  final String token;
}

/// The one-time App Attest attestation of a new key. Its `clientDataHash` is
/// SHA-256(challenge).
final class AppAttestAttestation extends AppCheckAttestation {
  /// Creates an attestation result.
  const AppAttestAttestation(this.keyId, this.attestationObject);

  /// The key identifier, as Apple returns it (base64).
  final String keyId;

  /// The CBOR attestation object.
  final Uint8List attestationObject;
}

/// An App Attest assertion with an already attested key. The signed client
/// data is the challenge itself.
final class AppAttestAssertion extends AppCheckAttestation {
  /// Creates an assertion result.
  const AppAttestAssertion(this.keyId, this.assertion);

  /// The key identifier, as Apple returns it (base64).
  final String keyId;

  /// The CBOR assertion.
  final Uint8List assertion;
}

/// Android: the Play Integrity Standard API.
class PlayIntegrityProvider implements AppCheckProvider {
  /// Creates a provider for the app's Google Cloud project, the one with the
  /// Play Integrity API enabled. An app on Google Play also links it in Play
  /// Console.
  PlayIntegrityProvider({required this.cloudProjectNumber});

  /// The Google Cloud project number (not the project id).
  final int cloudProjectNumber;

  Future<void>? _prepared;

  /// Warms up the token provider. [SupabaseAppCheck] calls it when it creates
  /// the provider itself; call it at app start for one you pass as its
  /// `provider`. [attest] calls it if it has not run yet, and again when
  /// Google reports the provider expired. Gives up after 15 seconds.
  Future<void> prepare() => _prepared ??= _prepare();

  Future<void> _prepare() async {
    try {
      await _channel
          .invokeMethod<void>('prepareIntegrityToken', {
            'cloudProjectNumber': cloudProjectNumber,
          })
          .timeout(_timeout);
    } catch (_) {
      _prepared = null; // let the next call try again
      rethrow;
    }
  }

  @override
  Future<PlayIntegrityToken> attest(Uint8List challenge) async {
    final requestHash = sha256.convert(challenge).toString();
    final prepared = prepare();
    await prepared;
    try {
      return await _request(requestHash);
    } on PlatformException catch (e) {
      if (e.code != _integrityTokenProviderInvalid) rethrow;
      // Only the first caller to see this provider expire prepares again; the
      // others share that prepare (Google allows 5 per minute per app instance).
      if (identical(_prepared, prepared)) _prepared = null;
      await prepare();
      return _request(requestHash);
    }
  }

  Future<PlayIntegrityToken> _request(String requestHash) async =>
      PlayIntegrityToken(
        (await _channel.invokeMethod<String>('requestIntegrityToken', {
          'requestHash': requestHash,
        }))!,
      );
}

// StandardIntegrityErrorCode.INTEGRITY_TOKEN_PROVIDER_INVALID
const _integrityTokenProviderInvalid = '-19';

/// iOS: App Attest. The first call generates and attests a key and keeps its
/// id in the keychain; later calls return assertions signed with that key.
///
/// Calls must not overlap: the caller runs one at a time, unless one takes
/// longer than its 15 seconds.
class AppAttestProvider implements AppCheckProvider {
  /// Creates the provider.
  const AppAttestProvider();

  @override
  Future<AppCheckAttestation> attest(Uint8List challenge) async {
    final clientDataHash = Uint8List.fromList(sha256.convert(challenge).bytes);
    final keyId = await _channel.invokeMethod<String>('readKeyId');
    if (keyId != null) {
      try {
        final assertion = await _channel.invokeMethod<Uint8List>(
          'generateAssertion',
          {'keyId': keyId, 'clientDataHash': clientDataHash},
        );
        return AppAttestAssertion(keyId, assertion!);
      } on PlatformException catch (e) {
        // The key is gone or unusable (app reinstalled, device restored, build
        // from another environment): attest a new one.
        if (!_deadKey.contains(e.code) ||
            e.details != _deviceCheckErrorDomain) {
          rethrow;
        }
      }
    }
    final newKeyId = (await _channel.invokeMethod<String>('generateKey'))!;
    // shortcut: a key whose attestation fails (even serverUnavailable) is
    // dropped and the next call generates another; keep and retry it if
    // Apple's risk metric shows key churn.
    final attestationObject = await _channel.invokeMethod<Uint8List>(
      'attestKey',
      {'keyId': newKeyId, 'clientDataHash': clientDataHash},
    );
    await _channel.invokeMethod<void>('writeKeyId', {'keyId': newKeyId});
    return AppAttestAttestation(newKeyId, attestationObject!);
  }

  /// Forgets the attested key, so the next [attest] attests a new one. Call it
  /// when the backend rejects an assertion, for example because the exchange
  /// that carried the attestation never reached it.
  Future<void> deleteKey() => _channel.invokeMethod<void>('deleteKeyId');
}

// DCError.Code invalidInput (2) and invalidKey (3), only in DCErrorDomain, which
// the plugin sends as the error details. clientDataHash is always 32 bytes, so
// invalidInput on a stored key can only mean the key.
const _deadKey = {'2', '3'};
const _deviceCheckErrorDomain = 'com.apple.devicecheck.error';

/// What [DebugProvider] returns: its debug token, bound to no challenge.
final class DebugToken extends AppCheckAttestation {
  /// Creates a debug token result.
  const DebugToken(this.token);

  /// One of the backend's `APP_CHECK_DEBUG_TOKENS`.
  final String token;
}

/// Emulators, simulators and CI, which cannot attest: sends a debug token
/// listed in the backend's `APP_CHECK_DEBUG_TOKENS` instead. Give it the
/// token from a `--dart-define`:
///
/// ```dart
/// const debugToken = String.fromEnvironment('APP_CHECK_DEBUG_TOKEN');
/// // ...
/// provider: debugToken.isEmpty ? null : DebugProvider(debugToken),
/// ```
///
/// Throws [UnsupportedError] in a release build.
class DebugProvider implements AppCheckProvider {
  /// Creates the provider for [token].
  DebugProvider(this.token) {
    if (kReleaseMode || debugTreatAsRelease) {
      throw UnsupportedError('DebugProvider does not run in release builds');
    }
  }

  /// Makes [DebugProvider] refuse as in a release build, for tests. It can
  /// only add the refusal: a release build refuses whatever it says.
  @visibleForTesting
  static bool debugTreatAsRelease = false;

  /// The debug token.
  final String token;

  /// Returns [token]. A debug token binds no challenge: [challenge] is unused.
  @override
  Future<DebugToken> attest(Uint8List challenge) async => DebugToken(token);
}

/// What [TurnstileProvider] returns: a Cloudflare Turnstile token whose
/// `cData` is the challenge.
final class TurnstileToken extends AppCheckAttestation {
  /// Creates a token result.
  const TurnstileToken(this.token);

  /// The token, for Turnstile's siteverify on the server.
  final String token;
}

/// Web: Cloudflare Turnstile. Renders a Turnstile widget with the challenge as
/// its `cData`, above the app; it shows itself only when Cloudflare wants the
/// visitor to interact, and is removed once it has a token or 15 seconds have
/// passed. Turnstile retries a failed run by itself in that time, except after
/// an error Cloudflare does not retry (such as a wrong site key or domain, or
/// a wrong device clock), which fails at once.
///
/// It proves a real browser on one of the widget's hostnames, not your app.
///
/// Throws [UnsupportedError] off the web.
class TurnstileProvider implements AppCheckProvider {
  /// Creates the provider for the widget's [siteKey].
  const TurnstileProvider({required this.siteKey});

  /// The widget's site key, from the Cloudflare dashboard. It is public.
  final String siteKey;

  @override
  Future<TurnstileToken> attest(Uint8List challenge) async =>
      TurnstileToken(await turnstileToken(siteKey, utf8.decode(challenge)));
}

/// An `http.Client` that adds an App Check token in the `x-app-check` header
/// to every request for the Supabase project's origin (scheme, host and
/// port of `url`) and its dedicated Storage host; requests to other hosts, and
/// Auth's (`/auth/v1/`), which never reads it, go out unchanged and without
/// waiting for a token. Pass it to `Supabase.initialize(httpClient: ...)`.
///
/// The token is fetched on the first request, kept in memory and refreshed
/// five minutes before it expires. Concurrent requests share one refresh.
/// When no token can be had (attestation or exchange failed, or took longer
/// than 15 seconds), the request goes out without the header and the backend
/// decides; refreshes then back off from 30 seconds up to 32 minutes, though
/// a network error before attesting, or no challenge within 10 seconds, does
/// not lengthen it. They also back off
/// when the backend rejects a fresh token too. Exchanges run one at a time, so
/// a refresh queued behind [getLimitedUseToken] exchanges waits for them
/// first; one that times out after 15 seconds is no longer waited for, though
/// its attestation may still be running. A request that already has an
/// `x-app-check` header goes out as it is.
class SupabaseAppCheck extends http.BaseClient {
  /// Creates the client for the Supabase project at [url], with the same
  /// [publishableKey] (or legacy anon key) given to `Supabase.initialize`.
  ///
  /// The provider is [PlayIntegrityProvider] on Android, which needs
  /// [cloudProjectNumber], [AppAttestProvider] on iOS, and [TurnstileProvider]
  /// on the web when [turnstileSiteKey] is given. Other platforms, and the web
  /// without it, get no token. [provider] replaces that choice. [httpClient]
  /// sends both the app's requests and the exchange calls.
  ///
  /// [appVersion] labels the backend's exchange metrics on iOS, web and debug
  /// (Android's comes from Google's verdict): the build number, as in
  /// package_info_plus's `buildNumber`, up to 32 of `0-9A-Za-z._+-`.
  SupabaseAppCheck.initialize({
    required String url,
    required String publishableKey,
    int? cloudProjectNumber,
    String? turnstileSiteKey,
    AppCheckProvider? provider,
    this._appVersion,
    http.Client? httpClient,
  }) : _url = Uri.parse(url),
       _key = publishableKey,
       _provider =
           provider ?? _platformProvider(cloudProjectNumber, turnstileSiteKey),
       _inner = httpClient ?? http.Client();

  final Uri _url;
  final String _key;
  final String? _appVersion;

  // StorageClientOptions(useNewHostname: true) sends Storage requests to
  // <ref>.storage.supabase.co (storage_client's _transformStorageUrl). Only
  // for a <ref>.supabase.* url: a custom domain has no such host.
  late final _storageHost =
      RegExp(r'^[^.]+\.supabase\.(co|in|red)$').hasMatch(_url.host)
      ? _url.host.replaceFirst('.supabase.', '.storage.supabase.')
      : null;

  final AppCheckProvider? _provider;

  // The exchange calls use it directly: through send() they would wait for
  // the refresh they are part of.
  final http.Client _inner;

  _Token? _token;
  Future<String?>? _refreshing;
  DateTime? _retryAt;
  var _failures = 0;

  // Fresh tokens the backend rejected in a row. Not reset by a successful
  // exchange, or the backoff would never grow past 30 seconds.
  var _rejections = 0;

  // Every exchange, refresh or limited-use, waits for the one before it, or
  // its timeout: provider calls must not overlap (AppAttestProvider), but a
  // hung one must not hold back every later exchange.
  Future<void> _lastExchange = Future.value();

  /// The current App Check token, or `null` when none could be obtained.
  ///
  /// Starts a refresh when the token is about to expire; a caller waits for
  /// it only once the token has expired.
  Future<String?> getToken() async {
    if (_provider == null) return null;
    final now = clock.now();
    var token = _token;
    // A device clock moved back since the token came makes it look younger.
    if (token != null && now.isBefore(token.receivedAt)) token = null;
    if (token != null && now.isBefore(token.refreshAt)) return token.value;
    final valid = token != null && now.isBefore(token.expiresAt)
        ? token.value
        : null;
    if (_refreshing == null && _backingOff) return valid;
    final refreshing = _refreshing ??= _refresh();
    return valid ?? await refreshing;
  }

  /// A new limited-use token, or `null` when none could be obtained.
  ///
  /// It is for one call to a backend that uses it up: an RPC that calls
  /// `app_check.consume()`, or an Edge Function that calls
  /// `requireAppCheck(req, { consume: true })`. Send it yourself, in the
  /// `x-app-check-limited-use` header of that call; this client adds the
  /// normal token in `x-app-check` as usual, for the RLS policies that call
  /// `app_check.verified()`. Each call attests and exchanges again, so call it
  /// only for those calls: the token is never kept, and [getToken] never
  /// returns it.
  Future<String?> getLimitedUseToken() async {
    final provider = _provider;
    if (provider == null) return null;
    try {
      return (await _serially(
        () => _exchange(provider, limitedUse: true),
      )).value;
    } catch (error) {
      developer.log(
        'App Check limited-use token failed',
        name: 'supabase_app_check',
        error: error,
      );
      return null;
    }
  }

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    // The caller's own x-app-check token: neither replaced nor resent with
    // another. A limited-use token goes in x-app-check-limited-use instead,
    // and gets the normal token added next to it.
    if (request.headers.containsKey(_header)) return _inner.send(request);
    final url = request.url;
    // A token sent to another host could be replayed against this project.
    // shortcut: dart:io and browsers' fetch keep x-app-check when they follow
    // a redirect to another origin (they strip only auth and cookie headers),
    // so a function that redirects off-site leaks a token valid for up to 1 h;
    // revisit if a function must redirect off-site: follow redirects here (on
    // the web, with redirect: manual), drop the header.
    // Auth never reads the token: sign-in must not wait for an attestation.
    // Under url's path, as supabase-dart builds '$url/auth/v1'.
    final token =
        url.scheme == _url.scheme &&
            (url.host == _url.host &&
                    !url.path.startsWith('${_url.path}/auth/v1/') ||
                url.host == _storageHost) &&
            url.port == _url.port
        ? await _tokenFor(request)
        : null;
    final (response, rejected) = await _send(request, token);
    if (!rejected) return response;
    // A concurrent request may have replaced the token already.
    if (_token?.value == token) _token = null;
    final retryToken = await _tokenFor(request);
    if (retryToken == null) return response;
    final (retried, rejectedAgain) = await _send(
      _copy(request as http.Request),
      retryToken,
    );
    if (!rejectedAgain) {
      _rejections = 0;
    } else if (!_backingOff) {
      // Exchanging again per request would drain the attestation quota. One
      // step however many requests were rejected at once.
      _backOff(_rejections++);
    }
    return retried;
  }

  /// [getToken], or `null` as soon as the caller aborts [request]: the client
  /// it then goes to fails it as aborted.
  Future<String?> _tokenFor(http.BaseRequest request) => switch (request) {
    http.Abortable(:final abortTrigger?) => Future.any([
      getToken(),
      abortTrigger.then((_) => null),
    ]),
    _ => getToken(),
  };

  /// Sends [request] with [token], and whether the backend answered
  /// `401 app_check_required` to a request that can be sent again.
  Future<(http.StreamedResponse, bool)> _send(
    http.BaseRequest request,
    String? token,
  ) async {
    if (token != null) request.headers[_header] = token;
    final response = await _inner.send(request);
    // Only a buffered body can be sent again (not uploads or streams).
    if (token == null ||
        response.statusCode != 401 ||
        request is! http.Request) {
      return (response, false);
    }
    final body = await response.stream.toBytes();
    return (
      http.StreamedResponse(
        http.ByteStream.fromBytes(body),
        response.statusCode,
        contentLength: body.length,
        request: response.request,
        headers: response.headers,
        isRedirect: response.isRedirect,
        persistentConnection: response.persistentConnection,
        reasonPhrase: response.reasonPhrase,
      ),
      _isAppCheckRequired(body),
    );
  }

  @override
  void close() => _inner.close();

  void _backOff(int failures) =>
      _retryAt = clock.now().add(Duration(seconds: 30 << min(failures, 6)));

  // A _retryAt further ahead than the longest backoff was set before the
  // device clock moved back.
  bool get _backingOff {
    final now = clock.now();
    final retryAt = _retryAt;
    return retryAt != null &&
        now.isBefore(retryAt) &&
        !retryAt.isAfter(now.add(_maxBackOff));
  }

  Future<String?> _refresh() async {
    try {
      final token = _token = await _serially(() => _exchange(_provider!));
      _failures = 0;
      return token.value;
    } catch (error) {
      // Backing off keeps a broken device from spending Play Integrity quota,
      // which is per app. A device offline before attesting spent none: its
      // backoff does not grow.
      _backOff(error is _Offline ? _failures : _failures++);
      developer.log(
        'App Check token refresh failed',
        name: 'supabase_app_check',
        error: error,
      );
      return null;
    } finally {
      _refreshing = null;
    }
  }

  Future<_Token> _serially(Future<_Token> Function() exchange) {
    final result = _lastExchange.then((_) => exchange().timeout(_timeout));
    _lastExchange = result.then((_) {}, onError: (_) {});
    return result;
  }

  Future<_Token> _exchange(
    AppCheckProvider provider, {
    bool keyDeleted = false,
    bool limitedUse = false,
  }) async {
    String? challenge;
    // A debug token is bound to no challenge, so none is asked for.
    if (provider is! DebugProvider) {
      try {
        final response = await _post('challenge').timeout(_challengeTimeout);
        challenge = response.json['challenge'] as String;
      } on Exception catch (e) {
        // An answer, even an unusable one, is the backend's.
        if (e is _Rejected || e is FormatException) rethrow;
        // Not only ClientException: a hang, or dart:io's HandshakeException.
        throw _Offline(e);
      }
    }
    final attestation = await provider.attest(utf8.encode(challenge ?? ''));
    final _Response response;
    try {
      response = await _post('exchange', {
        'challenge': ?challenge,
        'appVersion': ?_appVersion,
        if (limitedUse) 'limitedUse': true,
        ...switch (attestation) {
          PlayIntegrityToken(:final token) => {
            'platform': 'android',
            'integrityToken': token,
          },
          AppAttestAttestation(:final keyId, :final attestationObject) => {
            'platform': 'ios',
            'keyId': keyId,
            'attestation': base64.encode(attestationObject),
          },
          AppAttestAssertion(:final keyId, :final assertion) => {
            'platform': 'ios',
            'keyId': keyId,
            'assertion': base64.encode(assertion),
          },
          TurnstileToken(:final token) => {
            'platform': 'web',
            'turnstileToken': token,
          },
          DebugToken(:final token) => {
            'platform': 'debug',
            'debugToken': token,
          },
        },
      });
    } on _Rejected catch (e) {
      // A proxy's 5xx can carry any JSON: only the function's 401 counts.
      if (e.status != 401 ||
          e.error != 'unknown_key' ||
          keyDeleted ||
          provider is! AppAttestProvider) {
        rethrow;
      }
      // The backend never stored this key: attest a new one, once.
      await provider.deleteKey();
      return _exchange(provider, keyDeleted: true, limitedUse: limitedUse);
    }

    // The lifetime is measured on the server's clock, so a device clock that
    // is off by hours neither keeps an expired token nor refreshes each time.
    final now = clock.now();
    var serverNow = now;
    final date = response.headers['date'];
    if (date != null) {
      try {
        serverNow = parseHttpDate(date);
      } on FormatException {
        // Keep the device clock.
      }
    }
    final lifetime = DateTime.parse(
      response.json['expiresAt'] as String,
    ).difference(serverNow);
    if (lifetime <= Duration.zero) {
      // Not the whole response: it holds the token, and the error is logged.
      throw FormatException(
        'expiresAt is in the past',
        response.json['expiresAt'],
      );
    }
    final early = lifetime < _refreshEarly * 2 ? lifetime ~/ 2 : _refreshEarly;
    return (
      value: response.json['token'] as String,
      receivedAt: now,
      refreshAt: now.add(lifetime - early),
      expiresAt: now.add(lifetime),
    );
  }

  Future<_Response> _post(String route, [Map<String, Object>? body]) async {
    final response = await _inner.post(
      Uri.parse('$_url/functions/v1/app-check/$route'),
      headers: {
        'apikey': _key,
        // Like supabase-dart: the new sb_ keys are not JWTs, so no Bearer.
        if (!_key.startsWith('sb_')) 'Authorization': 'Bearer $_key',
        'Content-Type': 'application/json',
      },
      body: body == null ? null : jsonEncode(body),
    );
    final json = jsonDecode(response.body);
    if (json is! Map<String, Object?>) {
      throw FormatException('not a JSON object', response.body);
    }
    if (response.statusCode != 200) {
      throw _Rejected(response.statusCode, json['error']);
    }
    return (json: json, headers: response.headers);
  }
}

const _header = 'x-app-check';
const _refreshEarly = Duration(minutes: 5);
const _timeout = Duration(seconds: 15);
// Under _timeout, which cannot tell a hung network from a hung attestation.
const _challengeTimeout = Duration(seconds: 10);
const _maxBackOff = Duration(seconds: 30 << 6);

typedef _Token = ({
  String value,
  DateTime receivedAt,
  DateTime refreshAt,
  DateTime expiresAt,
});
typedef _Response = ({Map<String, Object?> json, Map<String, String> headers});

/// A network error on the challenge call, before any attestation was spent.
final class _Offline implements Exception {
  _Offline(this.error);

  final Exception error;

  @override
  String toString() => '$error';
}

/// A non-200 answer from the exchange function.
final class _Rejected implements Exception {
  _Rejected(this.status, this.error);

  final int status;
  final Object? error;

  @override
  String toString() => 'App Check exchange failed: HTTP $status $error';
}

AppCheckProvider? _platformProvider(
  int? cloudProjectNumber,
  String? turnstileSiteKey,
) {
  if (kIsWeb) {
    return turnstileSiteKey == null
        ? null
        : TurnstileProvider(siteKey: turnstileSiteKey);
  }
  return switch (defaultTargetPlatform) {
    // Warmed up now, so the first request does not pay for it; attest()
    // prepares again if this fails.
    TargetPlatform.android => PlayIntegrityProvider(
      cloudProjectNumber:
          cloudProjectNumber ??
          (throw ArgumentError.notNull('cloudProjectNumber')),
    )..prepare().ignore(),
    TargetPlatform.iOS => const AppAttestProvider(),
    _ => null,
  };
}

/// Whether [body] is `{"error": "app_check_required"}`, the 401 that
/// requireAppCheck answers for a token it does not accept.
bool _isAppCheckRequired(List<int> body) {
  try {
    return switch (jsonDecode(utf8.decode(body))) {
      {'error': 'app_check_required'} => true,
      _ => false,
    };
  } on FormatException {
    return false;
  }
}

/// A copy of [request] that can be sent again, and aborted as it could
/// (functions_client sends [http.AbortableRequest]s).
http.Request _copy(http.Request request) =>
    http.AbortableRequest(
        request.method,
        request.url,
        abortTrigger: switch (request) {
          http.Abortable(:final abortTrigger) => abortTrigger,
          _ => null,
        },
      )
      ..headers.addAll(request.headers)
      ..bodyBytes = request.bodyBytes
      ..followRedirects = request.followRedirects
      ..maxRedirects = request.maxRedirects
      ..persistentConnection = request.persistentConnection;

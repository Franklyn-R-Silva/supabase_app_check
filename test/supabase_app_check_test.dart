import 'dart:async';
import 'dart:convert';
import 'dart:io' show HandshakeException;

import 'package:clock/clock.dart';
import 'package:fake_async/fake_async.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:http_parser/http_parser.dart';
import 'package:supabase_app_check/supabase_app_check.dart';

const channel = MethodChannel('supabase_app_check');

// SHA-256("abc"), the FIPS 180-2 test vector.
const abcSha256 =
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
final challenge = Uint8List.fromList(utf8.encode('abc'));
final bytes = Uint8List.fromList([1, 2, 3]);

late List<MethodCall> calls;

/// Fakes the native side: [handler] answers each call, or throws a
/// [PlatformException] as the plugin would.
void mockPlatform(Object? Function(MethodCall call) handler) {
  calls = [];
  TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
      .setMockMethodCallHandler(channel, (call) async {
        calls.add(call);
        return handler(call);
      });
}

List<String> get methods => [for (final call in calls) call.method];

String hex(Object? data) => [
  for (final byte in data! as Uint8List) byte.toRadixString(16).padLeft(2, '0'),
].join();

PlatformException platformError(String code, [Object? details]) =>
    PlatformException(code: code, details: details);

// DCErrorDomain, which the iOS plugin sends as the error details.
const deviceCheckDomain = 'com.apple.devicecheck.error';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('PlayIntegrityProvider', () {
    test('prepares once and binds the request hash to the challenge', () async {
      mockPlatform(
        (call) => call.method == 'requestIntegrityToken' ? 'token' : null,
      );
      final provider = PlayIntegrityProvider(cloudProjectNumber: 123456789012);

      final first = await provider.attest(challenge);
      await provider.attest(challenge);

      expect(first.token, 'token');
      expect(methods, [
        'prepareIntegrityToken',
        'requestIntegrityToken',
        'requestIntegrityToken',
      ]);
      expect(calls[0].arguments, {'cloudProjectNumber': 123456789012});
      expect(calls[1].arguments, {'requestHash': abcSha256});
    });

    test('prepares again and retries once when the provider expired', () async {
      var requests = 0;
      mockPlatform((call) {
        if (call.method != 'requestIntegrityToken') return null;
        if (requests++ == 0) throw platformError('-19');
        return 'token';
      });

      final token = await PlayIntegrityProvider(
        cloudProjectNumber: 1,
      ).attest(challenge);

      expect(token.token, 'token');
      expect(methods, [
        'prepareIntegrityToken',
        'requestIntegrityToken',
        'prepareIntegrityToken',
        'requestIntegrityToken',
      ]);
    });

    test('gives up when the new provider is invalid too', () async {
      mockPlatform((call) {
        if (call.method == 'requestIntegrityToken') throw platformError('-19');
        return null;
      });

      await expectLater(
        PlayIntegrityProvider(cloudProjectNumber: 1).attest(challenge),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', '-19')),
      );
      expect(methods, hasLength(4));
    });

    test('does not retry other errors', () async {
      mockPlatform((call) {
        if (call.method == 'requestIntegrityToken') throw platformError('-3');
        return null;
      });

      await expectLater(
        PlayIntegrityProvider(cloudProjectNumber: 1).attest(challenge),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', '-3')),
      );
      expect(methods, ['prepareIntegrityToken', 'requestIntegrityToken']);
    });

    test('concurrent calls on an expired provider share one prepare', () async {
      var prepares = 0;
      mockPlatform((call) {
        if (call.method == 'prepareIntegrityToken') {
          prepares++;
          return null;
        }
        if (prepares == 1) throw platformError('-19');
        return 'token';
      });
      final provider = PlayIntegrityProvider(cloudProjectNumber: 1);

      final tokens = await Future.wait([
        provider.attest(challenge),
        provider.attest(challenge),
      ]);

      expect([for (final t in tokens) t.token], ['token', 'token']);
      expect(prepares, 2);
    });

    test('a failed warm-up runs again on the next call', () async {
      var prepares = 0;
      mockPlatform((call) {
        if (call.method == 'requestIntegrityToken') return 'token';
        if (prepares++ == 0) throw platformError('-2');
        return null;
      });
      final provider = PlayIntegrityProvider(cloudProjectNumber: 1);

      await expectLater(provider.prepare(), throwsA(isA<PlatformException>()));
      final token = await provider.attest(challenge);

      expect(token.token, 'token');
      expect(methods, [
        'prepareIntegrityToken',
        'prepareIntegrityToken',
        'requestIntegrityToken',
      ]);
    });

    test('a warm-up that never completes gives up after 15 s', () {
      fakeAsync((async) {
        var prepares = 0;
        mockPlatform((call) {
          if (call.method == 'requestIntegrityToken') return 'token';
          if (prepares++ == 0) return Completer<Object?>().future;
          return null;
        });
        final provider = PlayIntegrityProvider(cloudProjectNumber: 1);
        Object? error;
        provider.prepare().catchError((Object e) => error = e);

        async.elapse(const Duration(seconds: 15));
        expect(error, isA<TimeoutException>());
        PlayIntegrityToken? token;
        provider.attest(challenge).then((t) => token = t);
        async.flushMicrotasks();

        expect(token?.token, 'token');
        expect(methods, [
          'prepareIntegrityToken',
          'prepareIntegrityToken',
          'requestIntegrityToken',
        ]);
      });
    });
  });

  group('AppAttestProvider', () {
    test(
      'without a key: generates one, attests it, then stores its id',
      () async {
        mockPlatform(
          (call) => switch (call.method) {
            'generateKey' => 'key-1',
            'attestKey' => bytes,
            _ => null,
          },
        );

        final result = await const AppAttestProvider().attest(challenge);

        expect(result, isA<AppAttestAttestation>());
        result as AppAttestAttestation;
        expect(result.keyId, 'key-1');
        expect(result.attestationObject, bytes);
        expect(methods, [
          'readKeyId',
          'generateKey',
          'attestKey',
          'writeKeyId',
        ]);
        expect(calls[2].arguments['keyId'], 'key-1');
        expect(hex(calls[2].arguments['clientDataHash']), abcSha256);
        expect(calls[3].arguments, {'keyId': 'key-1'});
      },
    );

    test(
      'with a stored key: returns an assertion over the challenge',
      () async {
        mockPlatform(
          (call) => switch (call.method) {
            'readKeyId' => 'key-1',
            'generateAssertion' => bytes,
            _ => null,
          },
        );

        final result = await const AppAttestProvider().attest(challenge);

        expect(result, isA<AppAttestAssertion>());
        result as AppAttestAssertion;
        expect(result.keyId, 'key-1');
        expect(result.assertion, bytes);
        expect(methods, ['readKeyId', 'generateAssertion']);
        expect(calls[1].arguments['keyId'], 'key-1');
        expect(hex(calls[1].arguments['clientDataHash']), abcSha256);
      },
    );

    for (final (code, name) in [('2', 'invalidInput'), ('3', 'invalidKey')]) {
      test('a dead key ($name) is replaced by a new one', () async {
        mockPlatform(
          (call) => switch (call.method) {
            'readKeyId' => 'old-key',
            'generateAssertion' => throw platformError(code, deviceCheckDomain),
            'generateKey' => 'key-2',
            'attestKey' => bytes,
            _ => null,
          },
        );

        final result = await const AppAttestProvider().attest(challenge);

        expect(result, isA<AppAttestAttestation>());
        expect((result as AppAttestAttestation).keyId, 'key-2');
        expect(methods, [
          'readKeyId',
          'generateAssertion',
          'generateKey',
          'attestKey',
          'writeKeyId',
        ]);
        expect(calls.last.arguments, {'keyId': 'key-2'});
      });
    }

    test('serverUnavailable keeps the key and reaches the caller', () async {
      mockPlatform(
        (call) => switch (call.method) {
          'readKeyId' => 'key-1',
          'generateAssertion' => throw platformError('4', deviceCheckDomain),
          _ => null,
        },
      );

      await expectLater(
        const AppAttestProvider().attest(challenge),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', '4')),
      );
      expect(methods, ['readKeyId', 'generateAssertion']);
    });

    test('other assertion errors keep the key and reach the caller', () async {
      mockPlatform(
        (call) => switch (call.method) {
          'readKeyId' => 'key-1',
          'generateAssertion' => throw platformError('0'),
          _ => null,
        },
      );

      await expectLater(
        const AppAttestProvider().attest(challenge),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', '0')),
      );
      expect(methods, ['readKeyId', 'generateAssertion']);
    });

    test('code 3 from another error domain keeps the key', () async {
      mockPlatform(
        (call) => switch (call.method) {
          'readKeyId' => 'key-1',
          'generateAssertion' => throw platformError('3', 'NSCocoaErrorDomain'),
          _ => null,
        },
      );

      await expectLater(
        const AppAttestProvider().attest(challenge),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', '3')),
      );
      expect(methods, ['readKeyId', 'generateAssertion']);
    });

    test('a failed attestation stores no key id', () async {
      mockPlatform(
        (call) => switch (call.method) {
          'generateKey' => 'key-1',
          'attestKey' => throw platformError('4'),
          _ => null,
        },
      );

      await expectLater(
        const AppAttestProvider().attest(challenge),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', '4')),
      );
      expect(methods, isNot(contains('writeKeyId')));
    });

    test('deleteKey forgets the stored key id', () async {
      mockPlatform((call) => null);

      await const AppAttestProvider().deleteKey();

      expect(methods, ['deleteKeyId']);
    });
  });

  group('DebugProvider', () {
    tearDown(() => DebugProvider.debugTreatAsRelease = false);

    clockTest('exchanges the debug token, without a challenge', () async {
      final backend = FakeBackend();

      await appCheck(backend, DebugProvider('debug-token')).get(todos);

      expect(backend.challenges, isEmpty);
      expect(jsonDecode(backend.exchanges.single.body), {
        'platform': 'debug',
        'debugToken': 'debug-token',
      });
      expect(headers(backend.appRequests), ['token-1']);
    });

    clockTest('sends the appVersion it is given, for the metrics', () async {
      final backend = FakeBackend();

      await appCheck(
        backend,
        DebugProvider('debug-token'),
        appVersion: '42',
      ).get(todos);

      expect(jsonDecode(backend.exchanges.single.body), {
        'appVersion': '42',
        'platform': 'debug',
        'debugToken': 'debug-token',
      });
    });

    test('refuses to run in a release build', () {
      DebugProvider.debugTreatAsRelease = true;

      expect(() => DebugProvider('debug-token'), throwsUnsupportedError);
    });
  });

  group('TurnstileProvider', () {
    clockTest('exchanges the Turnstile token with its challenge', () async {
      final backend = FakeBackend();
      final provider = FakeProvider([const TurnstileToken('turnstile')]);

      await appCheck(backend, provider, appVersion: '42').get(todos);

      expect(provider.challenges, ['challenge-1']);
      expect(jsonDecode(backend.exchanges.single.body), {
        'challenge': 'challenge-1',
        'appVersion': '42',
        'platform': 'web',
        'turnstileToken': 'turnstile',
      });
      expect(headers(backend.appRequests), ['token-1']);
    });

    clockTest('a limited-use token is a web exchange too', () async {
      final backend = FakeBackend();
      final provider = FakeProvider([const TurnstileToken('turnstile')]);

      expect(await appCheck(backend, provider).getLimitedUseToken(), 'token-1');

      expect(jsonDecode(backend.exchanges.single.body), {
        'challenge': 'challenge-1',
        'limitedUse': true,
        'platform': 'web',
        'turnstileToken': 'turnstile',
      });
    });

    test('needs a browser', () {
      expect(
        const TurnstileProvider(siteKey: 'site-key').attest(challenge),
        throwsUnsupportedError,
      );
    });
  });

  group('SupabaseAppCheck', () {
    setUp(() => now = DateTime.utc(2026, 12, 4, 12));

    clockTest('adds the token to every request, exchanged once', () async {
      final backend = FakeBackend();
      final provider = FakeProvider();
      final client = appCheck(backend, provider);

      await client.get(todos);
      await client.post(sendEmail, body: '{}');

      expect(provider.challenges, ['challenge-1']);
      expect(jsonDecode(backend.exchanges.single.body), {
        'challenge': 'challenge-1',
        'platform': 'android',
        'integrityToken': 'integrity',
      });
      for (final call in [...backend.challenges, ...backend.exchanges]) {
        expect(call.method, 'POST');
        expect(call.headers, containsPair('apikey', anonKey));
        expect(call.headers, containsPair('Authorization', 'Bearer $anonKey'));
        // Not sent through the wrapper, which would wait for this refresh.
        expect(call.headers, isNot(contains('x-app-check')));
      }
      expect(headers(backend.appRequests), ['token-1', 'token-1']);
    });

    clockTest('sends the token only to the Supabase origin', () async {
      final backend = FakeBackend();
      final client = appCheck(backend, FakeProvider());

      for (final url in [
        'https://api.example.com/v1/charge',
        'https://ref.supabase.co.example.com/rest/v1/todos',
        'http://ref.supabase.co/rest/v1/todos',
        'http://ref.supabase.co:443/rest/v1/todos',
        'https://ref.supabase.co:8443/rest/v1/todos',
      ]) {
        await client.get(Uri.parse(url));
      }
      expect(backend.exchanges, isEmpty);
      await client.get(Uri.parse('https://REF.supabase.co:443/rest/v1/todos'));

      expect(headers(backend.appRequests), [
        ...List.filled(5, null),
        'token-1',
      ]);
    });

    clockTest('Auth requests neither wait for nor carry the token', () async {
      final backend = FakeBackend();
      final client = appCheck(backend, FakeProvider());

      await client.post(
        Uri.parse('$projectUrl/auth/v1/token?grant_type=password'),
        body: '{}',
      );
      await client.get(Uri.parse('$projectUrl/auth/v1/user'));
      expect(backend.exchanges, isEmpty);
      await client.get(todos);

      expect(headers(backend.appRequests), [null, null, 'token-1']);
    });

    clockTest('Auth under a url with a path does not wait either', () async {
      final backend = FakeBackend();
      final client = SupabaseAppCheck.initialize(
        url: 'https://example.com/supabase',
        publishableKey: anonKey,
        provider: FakeProvider(),
        httpClient: backend.client,
      );

      await client.get(Uri.parse('https://example.com/supabase/auth/v1/user'));

      // No challenge or exchange call before it.
      expect(backend.requests.map((r) => r.url.path), [
        '/supabase/auth/v1/user',
      ]);
      expect(headers(backend.requests), [null]);
    });

    clockTest(
      'sends the token to the project dedicated storage host',
      () async {
        final backend = FakeBackend();
        final client = appCheck(backend, FakeProvider());
        // storage_client would rewrite this custom domain to the project
        // "mystorage": its requests must not carry our token.
        final customDomain = SupabaseAppCheck.initialize(
          url: 'https://mysupabase.co',
          publishableKey: anonKey,
          provider: FakeProvider(),
          httpClient: backend.client,
        );

        for (final url in [
          'https://other.storage.supabase.co/v1/object/b/a.png',
          'https://ref.storage.supabase.in/v1/object/b/a.png',
          'http://ref.storage.supabase.co/v1/object/b/a.png',
          'https://ref.storage.supabase.co:8443/v1/object/b/a.png',
        ]) {
          await client.get(Uri.parse(url));
        }
        await customDomain.get(
          Uri.parse('https://mystorage.supabase.co/v1/object/b/a.png'),
        );
        expect(backend.exchanges, isEmpty);
        // Where StorageClientOptions(useNewHostname: true) sends Storage.
        await client.get(
          Uri.parse('https://ref.storage.supabase.co/v1/object/b/a.png'),
        );

        expect(headers(backend.appRequests), [
          ...List.filled(5, null),
          'token-1',
        ]);
      },
    );

    clockTest(
      'sends a new sb_ key as apikey only, like supabase-dart',
      () async {
        final backend = FakeBackend();

        await appCheck(
          backend,
          FakeProvider(),
          key: 'sb_publishable_x',
        ).get(todos);

        final challengeCall = backend.challenges.single;
        expect(
          challengeCall.headers,
          containsPair('apikey', 'sb_publishable_x'),
        );
        expect(challengeCall.headers, isNot(contains('Authorization')));
      },
    );

    clockTest('concurrent requests share one refresh', () async {
      final backend = FakeBackend();
      final client = appCheck(backend, FakeProvider());

      await Future.wait([
        client.get(todos),
        client.get(todos),
        client.get(todos),
      ]);

      expect(backend.challenges, hasLength(1));
      expect(backend.exchanges, hasLength(1));
      expect(headers(backend.appRequests), ['token-1', 'token-1', 'token-1']);
    });

    clockTest('refreshes 5 minutes ahead of expiry without waiting', () async {
      final backend = FakeBackend();
      final client = appCheck(backend, FakeProvider());
      await client.get(todos); // token-1, valid for an hour

      now = now.add(const Duration(minutes: 54, seconds: 59));
      await client.get(todos);
      expect(backend.exchanges, hasLength(1));

      now = now.add(const Duration(seconds: 2));
      await client.get(todos); // still token-1; the refresh runs meanwhile
      await pumpEventQueue();
      expect(backend.exchanges, hasLength(2));
      await client.get(todos);

      now = now.add(const Duration(hours: 2)); // token-2 expired: wait
      await client.get(todos);

      expect(headers(backend.appRequests), [
        'token-1',
        'token-1',
        'token-1',
        'token-2',
        'token-3',
      ]);
    });

    clockTest('measures the token lifetime on the server clock', () async {
      // The device clock is two hours ahead of the server's.
      final serverNow = now.subtract(const Duration(hours: 2));
      final backend = FakeBackend()
        ..exchangeAnswers.add(
          jsonResponse(
            {
              'token': 'token-1',
              'expiresAt': serverNow
                  .add(const Duration(hours: 1))
                  .toIso8601String(),
            },
            headers: {'date': formatHttpDate(serverNow)},
          ),
        );
      final client = appCheck(backend, FakeProvider());

      await client.get(todos);
      now = now.add(const Duration(minutes: 50));
      await client.get(todos);

      expect(backend.exchanges, hasLength(1));
      expect(headers(backend.appRequests), ['token-1', 'token-1']);
    });

    clockTest('a malformed Date header leaves the device clock', () async {
      final backend = FakeBackend()
        ..exchangeAnswers.add(
          jsonResponse(
            {
              'token': 'token-1',
              'expiresAt': now.add(const Duration(hours: 1)).toIso8601String(),
            },
            headers: {'date': 'yesterday'},
          ),
        );
      final client = appCheck(backend, FakeProvider());

      await client.get(todos);
      now = now.add(const Duration(minutes: 54, seconds: 59));
      await client.get(todos);
      expect(backend.exchanges, hasLength(1));

      now = now.add(const Duration(seconds: 2));
      await client.get(todos); // still token-1; the refresh runs meanwhile
      await pumpEventQueue();

      expect(backend.exchanges, hasLength(2));
      expect(headers(backend.appRequests), ['token-1', 'token-1', 'token-1']);
    });

    clockTest('a device clock moved back drops the token', () async {
      final backend = FakeBackend();
      final client = appCheck(backend, FakeProvider());
      await client.get(todos); // token-1, until 13:00 on both clocks

      // At 13:10 the clock reads 11:10: it was set back two hours.
      now = now.subtract(const Duration(minutes: 50));
      await client.get(todos);

      expect(headers(backend.appRequests), ['token-1', 'token-2']);
    });

    clockTest('a device clock moved back ends the backoff', () async {
      final backend = FakeBackend();
      final client = appCheck(backend, FakeProvider([platformError('-2')]));
      now = now.add(const Duration(days: 1)); // the clock is a day ahead
      await client.get(todos); // fails: next try in 30 s, on that clock

      now = now.subtract(const Duration(days: 1)); // and is set right
      await client.get(todos);

      expect(headers(backend.appRequests), [null, 'token-1']);
    });

    clockTest('offline: backs off 30 s each time, without growing', () async {
      final backend = FakeBackend()..offline = (_) => true;
      final client = appCheck(backend, FakeProvider());
      for (var i = 0; i < 7; i++) {
        for (var j = 0; j < 2; j++) {
          await expectLater(
            client.get(todos),
            throwsA(isA<http.ClientException>()),
          );
        }
        now = now.add(const Duration(seconds: 30));
      }

      backend.offline = (_) => false;
      await client.get(todos);

      // One challenge per 30 s: the second request of each pair backs off.
      expect(backend.challenges, hasLength(8));
      expect(headers(backend.appRequests).last, 'token-1');
    });

    clockTest('a failed TLS handshake is offline too', () async {
      // http wraps socket errors in a ClientException, but not dart:io's
      // HandshakeException: a captive portal, for example.
      final backend = FakeBackend()
        ..onChallenge = () => throw const HandshakeException();
      final client = appCheck(backend, FakeProvider());
      for (var i = 0; i < 7; i++) {
        expect(await client.getToken(), isNull);
        now = now.add(const Duration(seconds: 30));
      }

      expect(backend.challenges, hasLength(7));
    });

    test('a challenge that hangs is offline too', () {
      fakeAsync((async) {
        final backend = FakeBackend()
          ..onChallenge = () => Completer<void>().future;
        final client = appCheck(backend, FakeProvider());
        for (var i = 0; i < 7; i++) {
          unawaited(client.getToken());
          async.elapse(const Duration(seconds: 10 + 30));
        }

        backend.onChallenge = () {};
        String? token;
        unawaited(client.getToken().then((t) => token = t));
        async.flushMicrotasks();

        expect(backend.challenges, hasLength(8));
        expect(token, 'token-1');
      });
    });

    clockTest('a network error after attesting grows the backoff', () async {
      // The challenge goes through; the exchange, once attested, does not.
      final backend = FakeBackend()
        ..offline = (r) => r.url.path.endsWith('/app-check/exchange');
      final provider = FakeProvider();
      final client = appCheck(backend, provider);

      expect(await client.getToken(), isNull); // next try in 30 s
      now = now.add(const Duration(seconds: 30));
      expect(await client.getToken(), isNull); // next try in 60 s
      now = now.add(const Duration(seconds: 59));
      expect(await client.getToken(), isNull);

      expect(provider.challenges, hasLength(2));
    });

    clockTest('a failed attestation sends no header and backs off', () async {
      final backend = FakeBackend();
      final provider = FakeProvider([platformError('-2'), platformError('-2')]);
      final client = appCheck(backend, provider);

      await client.get(todos); // fails: next try in 30 s
      now = now.add(const Duration(seconds: 29));
      await client.get(todos);
      expect(provider.challenges, hasLength(1));
      now = now.add(const Duration(seconds: 1));
      await client.get(todos); // fails again: next try in 60 s
      now = now.add(const Duration(seconds: 59));
      await client.get(todos);
      expect(provider.challenges, hasLength(2));
      now = now.add(const Duration(seconds: 1));
      await client.get(todos);

      expect(headers(backend.appRequests), [null, null, null, null, 'token-1']);
    });

    clockTest('a new token starts the backoff over', () async {
      final provider = FakeProvider([
        platformError('-2'),
        platformError('-2'),
        const PlayIntegrityToken('integrity'),
        platformError('-2'),
      ]);
      final client = appCheck(FakeBackend(), provider);
      expect(await client.getToken(), isNull); // next try in 30 s
      now = now.add(const Duration(seconds: 30));
      expect(await client.getToken(), isNull); // next try in 60 s
      now = now.add(const Duration(seconds: 60));
      expect(await client.getToken(), 'token-1');

      now = now.add(const Duration(hours: 2));
      expect(await client.getToken(), isNull); // 30 s again, not 2 min
      now = now.add(const Duration(seconds: 30));

      expect(await client.getToken(), 'token-2');
    });

    clockTest('a short-lived token refreshes halfway, not each time', () async {
      final backend = FakeBackend()
        ..exchangeAnswers.add(
          jsonResponse({
            'token': 'short',
            'expiresAt': now.add(const Duration(minutes: 4)).toIso8601String(),
          }),
        );
      final client = appCheck(backend, FakeProvider());

      await client.getToken();
      now = now.add(const Duration(seconds: 119));
      await client.getToken();
      await pumpEventQueue();
      expect(backend.exchanges, hasLength(1));
      now = now.add(const Duration(seconds: 1));
      expect(await client.getToken(), 'short');
      await pumpEventQueue();

      expect(backend.exchanges, hasLength(2));
    });

    clockTest('unavailable, another 401 or a 5xx keeps the key', () async {
      for (final answer in [
        jsonResponse({'error': 'app_check_unavailable'}, status: 503),
        jsonResponse({'error': 'counter_replay'}, status: 401),
        // A proxy's JSON error page, not the exchange function.
        jsonResponse({'error': 'unknown_key'}, status: 502),
      ]) {
        final backend = FakeBackend()..exchangeAnswers.add(answer);
        final provider = FakeProvider([AppAttestAssertion('key-1', bytes)]);
        final client = appCheck(backend, provider);

        await client.get(todos);
        await client.get(todos); // backing off: no new exchange

        expect(provider.deletes, 0);
        expect(backend.exchanges, hasLength(1));
        expect(headers(backend.appRequests), [null, null]);
      }
    });

    clockTest('a non-JSON 504 keeps the key and the cached token', () async {
      final backend = FakeBackend();
      final provider = FakeProvider([
        AppAttestAttestation('key-1', bytes),
        AppAttestAssertion('key-1', bytes),
        AppAttestAssertion('key-1', bytes),
      ]);
      final client = appCheck(backend, provider);
      await client.get(todos); // token-1, valid for an hour

      backend.exchangeAnswers.add(
        http.Response(
          '<html>504 Gateway Time-out</html>',
          504,
          headers: {'content-type': 'text/html'},
        ),
      );
      now = now.add(const Duration(minutes: 56));
      await client.get(todos); // token-1; the background refresh gets the 504
      await pumpEventQueue();
      now = now.add(const Duration(seconds: 29));
      await client.get(todos); // backing off: token-1, no new exchange
      expect(backend.exchanges, hasLength(2));

      now = now.add(const Duration(seconds: 1));
      await client.get(todos); // token-1; this refresh succeeds
      await pumpEventQueue();
      await client.get(todos);

      expect(provider.deletes, 0);
      expect(headers(backend.appRequests), [
        'token-1',
        'token-1',
        'token-1',
        'token-1',
        'token-2',
      ]);
    });

    clockTest('an answer with no usable token sends none, backs off', () async {
      for (final answer in [
        // A 200 from something other than the function.
        jsonResponse(['token-1']),
        jsonResponse(
          {
            'token': 'expired',
            'expiresAt': now
                .subtract(const Duration(minutes: 1))
                .toIso8601String(),
          },
          headers: {'date': formatHttpDate(now)},
        ),
      ]) {
        final backend = FakeBackend()..exchangeAnswers.add(answer);
        final client = appCheck(backend, FakeProvider());

        await client.get(todos);
        await client.get(todos); // backing off: no new exchange

        expect(backend.exchanges, hasLength(1));
        expect(headers(backend.appRequests), [null, null]);
      }
    });

    clockTest('unknown_key: deletes the key and attests a new one', () async {
      final backend = FakeBackend()..exchangeAnswers.add(unknownKey);
      final provider = FakeProvider([
        AppAttestAssertion('old-key', plusSlash),
        AppAttestAttestation('new-key', plusSlash),
      ]);

      await appCheck(backend, provider).get(todos);

      expect(provider.deletes, 1);
      expect(provider.challenges, ['challenge-1', 'challenge-2']);
      expect(
        [for (final call in backend.exchanges) jsonDecode(call.body)],
        [
          {
            'challenge': 'challenge-1',
            'platform': 'ios',
            'keyId': 'old-key',
            'assertion': '+/8=',
          },
          {
            'challenge': 'challenge-2',
            'platform': 'ios',
            'keyId': 'new-key',
            'attestation': '+/8=',
          },
        ],
      );
      expect(headers(backend.appRequests), ['token-1']);
    });

    clockTest('unknown_key: the second try is limited-use as well', () async {
      final backend = FakeBackend()..exchangeAnswers.add(unknownKey);
      final provider = FakeProvider([
        AppAttestAssertion('old-key', bytes),
        AppAttestAttestation('new-key', bytes),
      ]);

      expect(await appCheck(backend, provider).getLimitedUseToken(), 'token-1');

      expect(
        [
          for (final call in backend.exchanges)
            jsonDecode(call.body)['limitedUse'],
        ],
        [true, true],
      );
    });

    clockTest('unknown_key for the new key too: gives up, no loop', () async {
      final backend = FakeBackend()
        ..exchangeAnswers.addAll([unknownKey, unknownKey]);
      final provider = FakeProvider([
        AppAttestAssertion('old-key', bytes),
        AppAttestAttestation('new-key', bytes),
      ]);

      await appCheck(backend, provider).get(todos);

      expect(provider.deletes, 1);
      expect(backend.exchanges, hasLength(2));
      expect(headers(backend.appRequests), [null]);
    });

    clockTest('app_check_required: refreshes and resends once', () async {
      final backend = FakeBackend();
      var calls = 0;
      backend.app = (_) => calls++ == 0
          ? jsonResponse({'error': 'app_check_required'}, status: 401)
          : jsonResponse({'sent': true});
      final client = appCheck(backend, FakeProvider());

      final response = await client.post(
        sendEmail,
        headers: {'content-type': 'application/json'},
        body: '{"to":"a@example.com"}',
      );

      expect(response.statusCode, 200);
      expect(backend.exchanges, hasLength(2));
      final [first, resent] = backend.appRequests;
      expect(headers([first, resent]), ['token-1', 'token-2']);
      expect(resent.method, 'POST');
      expect(resent.url, sendEmail);
      expect(resent.body, '{"to":"a@example.com"}');
      expect(resent.headers['content-type'], first.headers['content-type']);
    });

    clockTest('resends at most once, and only on app_check_required', () async {
      final backend = FakeBackend()
        ..app = (_) =>
            jsonResponse({'error': 'app_check_required'}, status: 401);
      final client = appCheck(backend, FakeProvider());

      final rejected = await client.post(sendEmail, body: '{}');
      expect(rejected.statusCode, 401);
      expect(jsonDecode(rejected.body), {'error': 'app_check_required'});
      expect(backend.appRequests, hasLength(2));

      backend.app = (_) =>
          jsonResponse({'message': 'JWT expired'}, status: 401);
      final other = await client.get(todos);
      expect(other.statusCode, 401);
      expect(other.body, '{"message":"JWT expired"}');

      // requireAppCheck could not check the token: keep it, do not resend.
      backend.app = (_) =>
          jsonResponse({'error': 'app_check_unavailable'}, status: 503);
      final unavailable = await client.get(todos);
      expect(unavailable.statusCode, 503);
      await client.get(todos);

      expect(headers(backend.appRequests), [
        'token-1',
        'token-2',
        'token-2',
        'token-2',
        'token-2',
      ]);
      expect(backend.exchanges, hasLength(2));
    });

    clockTest('a 401 that is not JSON goes back as it is, unsent', () async {
      final backend = FakeBackend()
        ..app = (_) => http.Response('Unauthorized', 401);
      final client = appCheck(backend, FakeProvider());

      final response = await client.get(todos);

      expect(response.statusCode, 401);
      expect(response.body, 'Unauthorized');
      expect(headers(backend.appRequests), ['token-1']);
      expect(backend.exchanges, hasLength(1));
    });

    clockTest('a rejected resend backs off instead of exchanging', () async {
      // Tokens from another environment: the backend rejects every one.
      final backend = FakeBackend()
        ..app = (_) =>
            jsonResponse({'error': 'app_check_required'}, status: 401);
      final client = appCheck(backend, FakeProvider());

      await client.get(todos); // token-1, token-2 rejected: 30 s backoff
      await client.get(todos); // token-2 again, rejected: no resend
      await client.get(todos); // no token
      expect(backend.exchanges, hasLength(2));

      now = now.add(const Duration(seconds: 30));
      await client.get(todos); // token-3, token-4 rejected: 60 s backoff
      now = now.add(const Duration(seconds: 59));
      await client.get(todos);

      expect(backend.exchanges, hasLength(4));
      expect(headers(backend.appRequests), [
        'token-1',
        'token-2',
        'token-2',
        null,
        'token-3',
        'token-4',
        'token-4',
      ]);
    });

    clockTest('requests rejected together step the backoff once', () async {
      final backend = FakeBackend()
        ..app = (_) =>
            jsonResponse({'error': 'app_check_required'}, status: 401);
      final client = appCheck(backend, FakeProvider());

      await Future.wait([for (var i = 0; i < 7; i++) client.get(todos)]);
      expect(backend.exchanges, hasLength(2));
      now = now.add(const Duration(seconds: 30));
      await client.get(todos); // token-2 rejected; the 30 s backoff is over

      expect(backend.exchanges, hasLength(3));
      expect(headers(backend.appRequests).skip(14), ['token-2', 'token-3']);
    });

    clockTest('an accepted resend starts that backoff over', () async {
      final rejected = {'token-1', 'token-2', 'token-4'};
      final backend = FakeBackend()
        ..app = (r) => rejected.contains(r.headers['x-app-check'])
            ? jsonResponse({'error': 'app_check_required'}, status: 401)
            : jsonResponse({'sent': true});
      final client = appCheck(backend, FakeProvider());

      await client.get(todos); // token-1, token-2 rejected: 30 s backoff
      now = now.add(const Duration(seconds: 30));
      await client.get(todos); // token-2 rejected, token-3 accepted
      rejected.add('token-3');
      await client.get(todos); // token-3, token-4 rejected: 30 s again
      now = now.add(const Duration(seconds: 30));
      final response = await client.get(todos);

      expect(response.statusCode, 200);
      expect(headers(backend.appRequests).last, 'token-5');
    });

    clockTest('a late rejection keeps the token that replaced it', () async {
      final gate = Completer<void>();
      final backend = FakeBackend();
      backend.app = (r) async {
        if (r.url == sendEmail) await gate.future;
        return r.headers['x-app-check'] == 'token-1'
            ? jsonResponse({'error': 'app_check_required'}, status: 401)
            : jsonResponse({'sent': true});
      };
      final client = appCheck(backend, FakeProvider());

      final slow = client.post(sendEmail, body: '{}');
      await client.get(todos); // token-1 rejected, token-2 accepted
      gate.complete();

      expect((await slow).statusCode, 200);
      expect(backend.exchanges, hasLength(2));
    });

    clockTest('an abort does not wait for the token', () async {
      final abort = Completer<void>();
      final request = http.AbortableRequest(
        'GET',
        todos,
        abortTrigger: abort.future,
      );
      final sent = RecordingClient(FakeBackend().client);
      final client = SupabaseAppCheck.initialize(
        url: projectUrl,
        publishableKey: anonKey,
        provider: HungProvider(),
        httpClient: sent,
      );
      unawaited(client.send(request));
      await pumpEventQueue();
      expect(sent.requests, isNot(contains(request)));

      abort.complete();
      await pumpEventQueue();

      // The client it goes to fails it as aborted.
      expect(sent.requests, contains(request));
    });

    clockTest('the resend keeps the caller abort trigger', () async {
      final backend = FakeBackend();
      var calls = 0;
      backend.app = (_) => calls++ == 0
          ? jsonResponse({'error': 'app_check_required'}, status: 401)
          : jsonResponse({'sent': true});
      final sent = RecordingClient(backend.client);
      final abort = Completer<void>().future;

      await SupabaseAppCheck.initialize(
        url: projectUrl,
        publishableKey: anonKey,
        provider: FakeProvider(),
        httpClient: sent,
      ).send(
        http.AbortableRequest('POST', sendEmail, abortTrigger: abort)
          ..followRedirects = false
          ..maxRedirects = 1
          ..persistentConnection = false,
      );

      final [_, resent] = [
        for (final r in sent.requests)
          if (r.url == sendEmail) r,
      ];
      expect(
        resent,
        isA<http.Abortable>().having(
          (r) => r.abortTrigger,
          'trigger',
          same(abort),
        ),
      );
      expect(resent.followRedirects, isFalse);
      expect(resent.maxRedirects, 1);
      expect(resent.persistentConnection, isFalse);
    });

    clockTest('does not resend an upload, whose body is a stream', () async {
      final backend = FakeBackend()
        ..app = (_) =>
            jsonResponse({'error': 'app_check_required'}, status: 401);
      final upload = http.MultipartRequest(
        'POST',
        Uri.parse('$projectUrl/storage/v1/object/bucket/file.txt'),
      )..fields['name'] = 'file.txt';

      final response = await appCheck(backend, FakeProvider()).send(upload);

      expect(response.statusCode, 401);
      expect(backend.appRequests, hasLength(1));
      expect(backend.exchanges, hasLength(1));
    });

    clockTest(
      'getLimitedUseToken: a new token each call, never kept or sent',
      () async {
        final backend = FakeBackend();
        final client = appCheck(backend, FakeProvider());
        await client.get(todos); // token-1, the normal one

        expect(await client.getLimitedUseToken(), 'token-2');
        expect(await client.getLimitedUseToken(), 'token-3');
        await client.get(todos);

        expect(await client.getToken(), 'token-1');
        expect(headers(backend.appRequests), ['token-1', 'token-1']);
        expect(backend.challenges, hasLength(3));
        expect(
          [
            for (final call in backend.exchanges)
              jsonDecode(call.body)['limitedUse'],
          ],
          [null, true, true],
        );
      },
    );

    clockTest(
      'getLimitedUseToken: a failure is null, with no backoff',
      () async {
        final backend = FakeBackend();
        final client = appCheck(backend, FakeProvider([platformError('-2')]));

        expect(await client.getLimitedUseToken(), isNull);
        await client.get(todos); // not held back by that failure

        expect(headers(backend.appRequests), ['token-1']);
      },
    );

    clockTest(
      'a limited-use exchange waits for the refresh in flight',
      () async {
        final backend = FakeBackend();
        final provider = GatedProvider();
        final client = appCheck(backend, provider);

        final token = client.getToken();
        final limited = client.getLimitedUseToken();
        await pumpEventQueue();
        expect(provider.gates, hasLength(1)); // the second has not started
        provider.gates.single.complete();
        await pumpEventQueue();
        expect(provider.gates, hasLength(2));
        provider.gates.last.complete();

        expect(await token, 'token-1');
        expect(await limited, 'token-2');
      },
    );

    clockTest(
      'a request with its own x-app-check goes out as it is, never resent',
      () async {
        final backend = FakeBackend()
          ..app = (_) =>
              jsonResponse({'error': 'app_check_required'}, status: 401);
        final client = appCheck(backend, FakeProvider());

        final response = await client.post(
          sendEmail,
          headers: {'X-App-Check': 'own-1'},
          body: '{}',
        );

        expect(response.statusCode, 401);
        expect(headers(backend.appRequests), ['own-1']);
        expect(backend.exchanges, isEmpty);
      },
    );

    clockTest('a limited-use request is resent once on app_check_required, '
        'with the same limited-use token and a new normal one', () async {
      final backend = FakeBackend()
        ..app = (_) =>
            jsonResponse({'error': 'app_check_required'}, status: 401);
      final client = appCheck(backend, FakeProvider());

      final response = await client.post(
        sendEmail,
        headers: {'x-app-check-limited-use': 'limited-1'},
        body: '{}',
      );

      expect(response.statusCode, 401);
      expect(headers(backend.appRequests), ['token-1', 'token-2']);
      expect(
        [
          for (final r in backend.appRequests)
            r.headers['x-app-check-limited-use'],
        ],
        ['limited-1', 'limited-1'],
      );
    });

    clockTest(
      'a request with a limited-use token gets the normal token too',
      () async {
        final backend = FakeBackend();
        final client = appCheck(backend, FakeProvider());

        await client.post(
          sendEmail,
          headers: {'x-app-check-limited-use': 'limited-1'},
          body: '{}',
        );

        final request = backend.appRequests.single;
        expect(request.headers['x-app-check'], 'token-1');
        expect(request.headers['x-app-check-limited-use'], 'limited-1');
      },
    );

    test('a hung attestation gives up after 15 s; the request still goes', () {
      fakeAsync((async) {
        final backend = FakeBackend();
        http.Response? response;
        unawaited(
          appCheck(
            backend,
            HungProvider(),
          ).get(todos).then((r) => response = r),
        );

        async.elapse(const Duration(seconds: 14));
        expect(response, isNull);
        async.elapse(const Duration(seconds: 1));

        expect(response?.statusCode, 200);
        expect(headers(backend.appRequests), [null]);
      });
    });

    test('close closes the client it sends through', () {
      final inner = RecordingClient(FakeBackend().client);

      SupabaseAppCheck.initialize(
        url: projectUrl,
        publishableKey: anonKey,
        provider: FakeProvider(),
        httpClient: inner,
      ).close();

      expect(inner.closed, isTrue);
    });

    group('picks the provider for the platform', () {
      tearDown(() => debugDefaultTargetPlatformOverride = null);

      test('Android needs the cloud project number', () {
        debugDefaultTargetPlatformOverride = TargetPlatform.android;

        expect(
          () => SupabaseAppCheck.initialize(
            url: projectUrl,
            publishableKey: anonKey,
          ),
          throwsArgumentError,
        );
      });

      clockTest('Android: Play Integrity', () async {
        debugDefaultTargetPlatformOverride = TargetPlatform.android;
        mockPlatform(
          (call) => call.method == 'requestIntegrityToken' ? 'integrity' : null,
        );
        final backend = FakeBackend();

        await SupabaseAppCheck.initialize(
          url: projectUrl,
          publishableKey: anonKey,
          cloudProjectNumber: 1,
          httpClient: backend.client,
        ).get(todos);

        expect(methods, ['prepareIntegrityToken', 'requestIntegrityToken']);
        expect(headers(backend.appRequests), ['token-1']);
      });

      test(
        'Android: warms Play Integrity up at once, errors ignored',
        () async {
          debugDefaultTargetPlatformOverride = TargetPlatform.android;
          mockPlatform((call) => throw platformError('-2'));

          SupabaseAppCheck.initialize(
            url: projectUrl,
            publishableKey: anonKey,
            cloudProjectNumber: 1,
            httpClient: FakeBackend().client,
          );
          await pumpEventQueue();

          expect(methods, ['prepareIntegrityToken']);
        },
      );

      clockTest('iOS: App Attest', () async {
        debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
        mockPlatform(
          (call) => switch (call.method) {
            'generateKey' => 'key-1',
            'attestKey' => bytes,
            _ => null,
          },
        );
        final backend = FakeBackend();

        await SupabaseAppCheck.initialize(
          url: projectUrl,
          publishableKey: anonKey,
          httpClient: backend.client,
        ).get(todos);

        expect(methods, [
          'readKeyId',
          'generateKey',
          'attestKey',
          'writeKeyId',
        ]);
        expect(headers(backend.appRequests), ['token-1']);
      });

      clockTest('other platforms: no exchange, no header', () async {
        debugDefaultTargetPlatformOverride = TargetPlatform.linux;
        final backend = FakeBackend();

        await SupabaseAppCheck.initialize(
          url: projectUrl,
          publishableKey: anonKey,
          httpClient: backend.client,
        ).get(todos);

        expect(backend.requests, hasLength(1));
        expect(headers(backend.requests), [null]);
      });
    });
  });
}

const projectUrl = 'https://ref.supabase.co';
const anonKey = 'anon-key';
final todos = Uri.parse('$projectUrl/rest/v1/todos');
final sendEmail = Uri.parse('$projectUrl/functions/v1/send-email');

// Standard base64 "+/8=", base64url "-_8=".
final plusSlash = Uint8List.fromList([0xfb, 0xff]);

/// The device clock in [clockTest]s.
var now = DateTime.utc(2026, 12, 4, 12);

void clockTest(String description, Future<void> Function() body) =>
    test(description, () => withClock(Clock(() => now), body));

SupabaseAppCheck appCheck(
  FakeBackend backend,
  AppCheckProvider provider, {
  String key = anonKey,
  String? appVersion,
}) => SupabaseAppCheck.initialize(
  url: projectUrl,
  publishableKey: key,
  provider: provider,
  appVersion: appVersion,
  httpClient: backend.client,
);

List<String?> headers(Iterable<http.Request> requests) => [
  for (final request in requests) request.headers['x-app-check'],
];

http.Response jsonResponse(
  Object body, {
  int status = 200,
  Map<String, String> headers = const {},
}) => http.Response(
  jsonEncode(body),
  status,
  headers: {'content-type': 'application/json', ...headers},
);

final unknownKey = jsonResponse({'error': 'unknown_key'}, status: 401);

/// The exchange Edge Function, and [app] for the app's own requests.
class FakeBackend {
  final requests = <http.Request>[];

  /// Answers to `exchange`, in order. Then a new token, valid for an hour.
  final exchangeAnswers = <http.Response>[];

  FutureOr<http.Response> Function(http.Request request) app = (_) =>
      jsonResponse(<Object>[]);

  /// Runs before each challenge is answered: may hang, or throw.
  FutureOr<void> Function() onChallenge = () {};

  /// Which calls fail as on a device with no network.
  bool Function(http.Request request) offline = (_) => false;

  var _tokens = 0;

  late final client = MockClient((request) async {
    requests.add(request);
    if (offline(request)) throw http.ClientException('offline', request.url);
    if (request.url.path.endsWith('/app-check/challenge')) await onChallenge();
    return switch (request.url.path) {
      '/functions/v1/app-check/challenge' => jsonResponse({
        'challenge': 'challenge-${challenges.length}',
      }),
      '/functions/v1/app-check/exchange' =>
        exchangeAnswers.isNotEmpty
            ? exchangeAnswers.removeAt(0)
            : jsonResponse(
                {
                  'token': 'token-${++_tokens}',
                  'expiresAt': now
                      .add(const Duration(hours: 1))
                      .toIso8601String(),
                },
                headers: {'date': formatHttpDate(now)},
              ),
      _ => app(request),
    };
  });

  List<http.Request> get challenges => _to('challenge');
  List<http.Request> get exchanges => _to('exchange');
  List<http.Request> get appRequests => [
    for (final r in requests)
      if (!r.url.path.startsWith('/functions/v1/app-check/')) r,
  ];

  List<http.Request> _to(String route) => [
    for (final r in requests)
      if (r.url.path == '/functions/v1/app-check/$route') r,
  ];
}

/// Answers with [results] in order (an attestation, or a [PlatformException]
/// to throw), then with a Play Integrity token.
class FakeProvider implements AppAttestProvider {
  FakeProvider([List<Object>? results]) : results = results ?? [];

  final List<Object> results;
  final challenges = <String>[];
  var deletes = 0;

  @override
  Future<AppCheckAttestation> attest(Uint8List challenge) async {
    challenges.add(utf8.decode(challenge));
    final result = results.isEmpty
        ? const PlayIntegrityToken('integrity')
        : results.removeAt(0);
    if (result is PlatformException) throw result;
    return result as AppCheckAttestation;
  }

  @override
  Future<void> deleteKey() async => deletes++;
}

/// Sends through [inner] and keeps each request as the caller built it, which
/// [MockClient] does not (it hands its handler a copy), and whether it was
/// closed.
class RecordingClient extends http.BaseClient {
  RecordingClient(this.inner);

  final http.Client inner;
  final requests = <http.BaseRequest>[];
  var closed = false;

  @override
  void close() => closed = true;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) {
    requests.add(request);
    return inner.send(request);
  }
}

/// Attests once the test completes the call's gate, one gate per call.
class GatedProvider implements AppCheckProvider {
  final gates = <Completer<void>>[];

  @override
  Future<AppCheckAttestation> attest(Uint8List challenge) async {
    final gate = Completer<void>();
    gates.add(gate);
    await gate.future;
    return const PlayIntegrityToken('integrity');
  }
}

class HungProvider implements AppCheckProvider {
  @override
  Future<AppCheckAttestation> attest(Uint8List challenge) =>
      Completer<AppCheckAttestation>().future;
}

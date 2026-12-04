import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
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

    test(
      'a key the device lost (invalidKey) is replaced by a new one',
      () async {
        mockPlatform(
          (call) => switch (call.method) {
            'readKeyId' => 'old-key',
            'generateAssertion' => throw platformError('3', deviceCheckDomain),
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
      },
    );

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
}

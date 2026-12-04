/// App Check for Supabase: the device side.
///
/// An [AppCheckProvider] turns a server challenge into a platform
/// attestation: [PlayIntegrityProvider] on Android, [AppAttestProvider] on
/// iOS. Both bind the attestation to SHA-256(challenge), which is what the
/// exchange Edge Function checks.
library;

import 'package:crypto/crypto.dart';
import 'package:flutter/services.dart';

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
  /// Creates a provider for the Google Cloud project linked to the app in
  /// Play Console.
  PlayIntegrityProvider({required this.cloudProjectNumber});

  /// The Google Cloud project number (not the project id).
  final int cloudProjectNumber;

  Future<void>? _prepared;

  /// Warms up the token provider. Call it at app start; [attest] calls it if
  /// it has not run yet, and again when Google reports the provider expired.
  Future<void> prepare() => _prepared ??= _prepare();

  Future<void> _prepare() async {
    try {
      await _channel.invokeMethod<void>('prepareIntegrityToken', {
        'cloudProjectNumber': cloudProjectNumber,
      });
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
/// Calls must not overlap: the caller refreshes one token at a time.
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
        // The key is gone (app reinstalled, device restored): attest a new one.
        if (e.code != _invalidKey || e.details != _deviceCheckErrorDomain) {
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

// DCError.Code.invalidKey. Code 3 means invalidKey only in DCErrorDomain, which
// the plugin sends as the error details.
const _invalidKey = '3';
const _deviceCheckErrorDomain = 'com.apple.devicecheck.error';

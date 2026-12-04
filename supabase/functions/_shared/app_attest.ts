// App Attest verification for the exchange Edge Function. Pure functions: no
// database, no HTTP. Follows Apple's "Validating apps that connect to your
// server":
// https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server
//
// ECDSA runs in JavaScript (noble), not WebCrypto: the Edge Runtime's WebCrypto
// (Deno 2.1) throws NotSupportedError for P-384 with SHA-256, which is how
// Apple's intermediate signs every credential certificate.
import { AsnConvert } from "npm:@peculiar/asn1-schema@3.0.0";
import { Certificate } from "npm:@peculiar/asn1-x509@3.0.0";
import { p256, p384 } from "npm:@noble/curves@2.4.0/nist.js";
import { sha256, sha384 } from "npm:@noble/hashes@2.4.0/sha2.js";
import { decodeCbor } from "jsr:@std/cbor@0.1.10";
import { concat, equals } from "jsr:@std/bytes@1.0.6";

// Apple App Attestation Root CA, from
// https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem
// SHA-256 fingerprint (DER):
// 1C:B9:82:3B:A2:8B:A6:AD:2D:33:A0:06:94:1D:E2:AE:4F:51:3E:F1:D4:E8:31:B9:F7:E0:FA:7B:62:42:C9:32
const APPLE_ROOT_PEM = `-----BEGIN CERTIFICATE-----
MIICITCCAaegAwIBAgIQC/O+DvHN0uD7jG5yH2IXmDAKBggqhkjOPQQDAzBSMSYw
JAYDVQQDDB1BcHBsZSBBcHAgQXR0ZXN0YXRpb24gUm9vdCBDQTETMBEGA1UECgwK
QXBwbGUgSW5jLjETMBEGA1UECAwKQ2FsaWZvcm5pYTAeFw0yMDAzMTgxODMyNTNa
Fw00NTAzMTUwMDAwMDBaMFIxJjAkBgNVBAMMHUFwcGxlIEFwcCBBdHRlc3RhdGlv
biBSb290IENBMRMwEQYDVQQKDApBcHBsZSBJbmMuMRMwEQYDVQQIDApDYWxpZm9y
bmlhMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAERTHhmLW07ATaFQIEVwTtT4dyctdh
NbJhFs/Ii2FdCgAHGbpphY3+d8qjuDngIN3WVhQUBHAoMeQ/cLiP1sOUtgjqK9au
Yen1mMEvRq9Sk3Jm5X8U62H+xTD3FE9TgS41o0IwQDAPBgNVHRMBAf8EBTADAQH/
MB0GA1UdDgQWBBSskRBTM72+aEH/pwyp5frq5eWKoTAOBgNVHQ8BAf8EBAMCAQYw
CgYIKoZIzj0EAwMDaAAwZQIwQgFGnByvsiVbpTKwSga0kP0e8EeDS4+sQmTvb7vn
53O5+FRXgeLhpJ06ysC5PrOyAjEAp5U4xDgEgllF7En3VcE3iexZZtKeYnpqtijV
oyFraWVIyd/dganmrduC1bmTBGwD
-----END CERTIFICATE-----`;
const APPLE_ROOT = AsnConvert.parse(
  Uint8Array.from(
    atob(APPLE_ROOT_PEM.replace(/-----[A-Z ]+-----|\s/g, "")),
    (c) => c.charCodeAt(0),
  ),
  Certificate,
);

const NONCE_OID = "1.2.840.113635.100.8.2";
// DER is canonical, so SEQUENCE { [1] { OCTET STRING (32 bytes) } } has
// exactly this header: comparing whole bytes is decode-and-extract, stricter.
const NONCE_DER_HEADER = new Uint8Array([0x30, 0x24, 0xa1, 0x22, 0x04, 0x20]);
const AAGUID_PRODUCTION = new TextEncoder().encode("appattest\0\0\0\0\0\0\0");
const AAGUID_DEVELOPMENT = new TextEncoder().encode("appattestdevelop");
const SIGNATURE_HASHES: Record<string, (data: Uint8Array) => Uint8Array> = {
  "1.2.840.10045.4.3.2": sha256, // ecdsa-with-SHA256
  "1.2.840.10045.4.3.3": sha384, // ecdsa-with-SHA384
};
// noble v2 defaults to lowS and prehash; X.509 and App Attest use neither.
const ECDSA_DER = { prehash: false, lowS: false, format: "der" } as const;

/** Machine-readable reason a check failed, for the exchange endpoint's logs. */
export type AppAttestFailure =
  | "bad_format"
  | "chain_invalid"
  | "cert_expired"
  | "nonce_mismatch"
  | "key_id_mismatch"
  | "app_id_mismatch"
  | "counter_not_zero"
  | "aaguid_mismatch"
  | "credential_id_mismatch"
  | "bad_signature"
  | "counter_replay";

export class AppAttestError extends Error {
  readonly reason: AppAttestFailure;

  constructor(reason: AppAttestFailure) {
    super(`App Attest verification failed: ${reason}`);
    this.name = "AppAttestError";
    this.reason = reason;
  }
}

function check(ok: unknown, reason: AppAttestFailure): asserts ok {
  if (!ok) throw new AppAttestError(reason);
}

function decode(data: Uint8Array): Record<string, unknown> {
  try {
    return (decodeCbor(data) ?? {}) as Record<string, unknown>;
  } catch {
    throw new AppAttestError("bad_format");
  }
}

const isBytes = (value: unknown): value is Uint8Array =>
  value instanceof Uint8Array;

const rpIdMatches = (authData: Uint8Array, appId: string) =>
  equals(authData.subarray(0, 32), sha256(new TextEncoder().encode(appId)));

const counterOf = (authData: Uint8Array) =>
  new DataView(authData.buffer, authData.byteOffset).getUint32(33);

// shortcut: issuers are assumed P-384 (Apple's root and "App Attestation CA 1"
// both are); an intermediate on another curve fails closed as chain_invalid.
function signedBy(cert: Certificate, issuer: Certificate): boolean {
  const hash = SIGNATURE_HASHES[cert.signatureAlgorithm.algorithm];
  try {
    return !!hash && !!cert.tbsCertificateRaw && p384.verify(
      new Uint8Array(cert.signatureValue),
      hash(new Uint8Array(cert.tbsCertificateRaw)),
      new Uint8Array(
        issuer.tbsCertificate.subjectPublicKeyInfo.subjectPublicKey,
      ),
      ECDSA_DER,
    );
  } catch {
    return false;
  }
}

export interface AttestationInput {
  /** Raw CBOR attestation object from `DCAppAttestService.attestKey`. */
  attestationObject: Uint8Array;
  /** Key identifier from `generateKey`, base64-decoded. */
  keyId: Uint8Array;
  /** The server challenge the app hashed into `clientDataHash`. */
  challenge: Uint8Array;
  /** "TEAMID.bundle.id". */
  appId: string;
  /** true: only accept the production aaguid; false: only the development one. */
  production: boolean;
  /** Time the certificates must be valid at. Defaults to now. */
  now?: Date;
}

export interface AttestationResult {
  /** The attested P-256 key, uncompressed point (65 bytes): store it for `verifyAssertion`. */
  publicKey: Uint8Array;
  /** App Attest receipt, for Apple's fraud metric (not used here). */
  receipt: Uint8Array;
}

/** Verifies an attestation, once per key. Throws `AppAttestError`. */
export function verifyAttestation(
  { attestationObject, keyId, challenge, appId, production, now = new Date() }:
    AttestationInput,
): AttestationResult {
  const { fmt, attStmt, authData } = decode(attestationObject);
  const { x5c, receipt } = (attStmt ?? {}) as Record<string, unknown>;
  check(
    fmt === "apple-appattest" && isBytes(authData) && authData.length >= 55 &&
      isBytes(receipt) && Array.isArray(x5c) && x5c.length === 2 &&
      x5c.every(isBytes),
    "bad_format",
  );
  let credCert: Certificate, caCert: Certificate;
  try {
    [credCert, caCert] = x5c.map((der) => AsnConvert.parse(der, Certificate));
  } catch {
    throw new AppAttestError("bad_format");
  }

  // 1. credCert <- intermediate <- Apple root, all valid at `now`.
  check(
    signedBy(credCert, caCert) && signedBy(caCert, APPLE_ROOT),
    "chain_invalid",
  );
  check(
    [credCert, caCert, APPLE_ROOT].every(({ tbsCertificate: { validity } }) =>
      validity.notBefore.getTime() <= now && now <= validity.notAfter.getTime()
    ),
    "cert_expired",
  );

  // 2-4. nonce = SHA256(authData || SHA256(challenge)) is in credCert.
  const nonce = sha256(concat([authData, sha256(challenge)]));
  const extension = credCert.tbsCertificate.extensions?.find((e) =>
    e.extnID === NONCE_OID
  );
  check(
    extension &&
      equals(
        new Uint8Array(extension.extnValue.buffer),
        concat([NONCE_DER_HEADER, nonce]),
      ),
    "nonce_mismatch",
  );

  // 5. SHA256 of credCert's public key (uncompressed EC point) is the key id.
  const publicKey = new Uint8Array(
    credCert.tbsCertificate.subjectPublicKeyInfo.subjectPublicKey,
  );
  check(equals(sha256(publicKey), keyId), "key_id_mismatch");

  // 6-9. RP ID hash, counter, aaguid, credentialId.
  check(rpIdMatches(authData, appId), "app_id_mismatch");
  check(counterOf(authData) === 0, "counter_not_zero");
  check(
    equals(
      authData.subarray(37, 53),
      production ? AAGUID_PRODUCTION : AAGUID_DEVELOPMENT,
    ),
    "aaguid_mismatch",
  );
  const idLength = (authData[53] << 8) | authData[54];
  check(
    equals(authData.subarray(55, 55 + idLength), keyId),
    "credential_id_mismatch",
  );

  return { publicKey, receipt };
}

export interface AssertionInput {
  /** Raw CBOR assertion from `DCAppAttestService.generateAssertion`. */
  assertion: Uint8Array;
  /** The exact bytes the app hashed into `clientDataHash`. */
  clientData: Uint8Array;
  /** `AttestationResult.publicKey`. */
  publicKey: Uint8Array;
  /** Stored counter: 0 right after the attestation. */
  previousCounter: number;
  /** "TEAMID.bundle.id". */
  appId: string;
}

/** Verifies an assertion and returns the counter to store. Throws `AppAttestError`. */
export function verifyAssertion(
  { assertion, clientData, publicKey, previousCounter, appId }: AssertionInput,
): { counter: number } {
  const { signature, authenticatorData } = decode(assertion);
  check(
    isBytes(signature) && isBytes(authenticatorData) &&
      authenticatorData.length >= 37,
    "bad_format",
  );

  // 1-3. ECDSA-SHA256 signature over nonce = SHA256(authenticatorData || SHA256(clientData)).
  const nonce = sha256(concat([authenticatorData, sha256(clientData)]));
  let valid = false;
  try {
    valid = p256.verify(signature, sha256(nonce), publicKey, ECDSA_DER);
  } catch {
    // Malformed DER signature or key.
  }
  check(valid, "bad_signature");

  // 4-5. RP ID hash, counter strictly increasing.
  check(rpIdMatches(authenticatorData, appId), "app_id_mismatch");
  const counter = counterOf(authenticatorData);
  check(counter > previousCounter, "counter_replay");
  return { counter };
}

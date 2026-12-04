// Run with tool/test_deno.sh. Fixtures: app_attest_fixtures.ts.
import { assertEquals, assertThrows } from "jsr:@std/assert@1.0.19";
import { decodeCbor, encodeCbor } from "jsr:@std/cbor@0.1.10";
import {
  AppAttestError,
  type AppAttestFailure,
  verifyAssertion,
  verifyAttestation,
} from "./app_attest.ts";
import { APP_ID, ASSERTION, DEV, NOW, PROD } from "./app_attest_fixtures.ts";

const utf8 = (s: string) => new TextEncoder().encode(s);

function throws(fn: () => unknown, reason: AppAttestFailure) {
  assertEquals(assertThrows(fn, AppAttestError).reason, reason);
}

const dev = {
  ...DEV,
  attestationObject: DEV.attestation,
  appId: APP_ID,
  production: false,
  now: NOW,
};
const prod = {
  ...PROD,
  attestationObject: PROD.attestation,
  appId: APP_ID,
  production: true,
  now: NOW,
};

// Re-encodes the development attestation after `edit` changes it.
// deno-lint-ignore no-explicit-any
function mutated(edit: (o: any) => void): Uint8Array {
  // decodeCbor returns views into its input: decode a copy.
  // deno-lint-ignore no-explicit-any
  const o = decodeCbor(DEV.attestation.slice()) as any;
  edit(o);
  return encodeCbor(o);
}

Deno.test("development attestation verifies", () => {
  const { publicKey, receipt } = verifyAttestation(dev);
  assertEquals(publicKey.length, 65); // uncompressed P-256 point
  assertEquals(receipt.length > 0, true);
});

Deno.test("production attestation verifies", () => {
  assertEquals(verifyAttestation(prod).publicKey.length, 65);
});

Deno.test("re-encoding the attestation unchanged still verifies", () => {
  verifyAttestation({ ...dev, attestationObject: mutated(() => {}) });
});

Deno.test("garbage is bad_format", () => {
  for (const bytes of [[], [0xa0], [0xff], [0x01]]) {
    throws(
      () =>
        verifyAttestation({ ...dev, attestationObject: new Uint8Array(bytes) }),
      "bad_format",
    );
  }
  const notACert = mutated((o) => {
    o.attStmt.x5c[0] = new Uint8Array([1, 2, 3]);
  });
  throws(
    () => verifyAttestation({ ...dev, attestationObject: notACert }),
    "bad_format",
  );
});

Deno.test("wrong challenge", () => {
  throws(
    () => verifyAttestation({ ...dev, challenge: utf8("other") }),
    "nonce_mismatch",
  );
});

Deno.test("wrong appId", () => {
  throws(
    () => verifyAttestation({ ...dev, appId: "V8H6LQ9448.com.example.other" }),
    "app_id_mismatch",
  );
});

Deno.test("wrong keyId", () => {
  throws(
    () => verifyAttestation({ ...dev, keyId: PROD.keyId }),
    "key_id_mismatch",
  );
});

Deno.test("wrong environment", () => {
  throws(
    () => verifyAttestation({ ...dev, production: true }),
    "aaguid_mismatch",
  );
  throws(
    () => verifyAttestation({ ...prod, production: false }),
    "aaguid_mismatch",
  );
});

Deno.test("tampered authData", () => {
  const attestationObject = mutated((o) => {
    o.authData[36] = 1; // counter 0 -> 1
  });
  throws(
    () => verifyAttestation({ ...dev, attestationObject }),
    "nonce_mismatch",
  );
});

Deno.test("broken chain", () => {
  const badSignature = mutated((o) => {
    o.attStmt.x5c[0][o.attStmt.x5c[0].length - 1] ^= 1;
  });
  throws(
    () => verifyAttestation({ ...dev, attestationObject: badSignature }),
    "chain_invalid",
  );
  const swapped = mutated((o) => o.attStmt.x5c.reverse());
  throws(
    () => verifyAttestation({ ...dev, attestationObject: swapped }),
    "chain_invalid",
  );
});

Deno.test("expired chain", () => {
  // The development credential certificate expired on 2025-01-08.
  throws(
    () => verifyAttestation({ ...dev, now: new Date("2025-02-01T00:00:00Z") }),
    "cert_expired",
  );
});

Deno.test("assertion verifies and returns the counter", () => {
  assertEquals(verifyAssertion(ASSERTION), { counter: 1 });
});

Deno.test("assertion counter replay", () => {
  throws(
    () => verifyAssertion({ ...ASSERTION, previousCounter: 1 }),
    "counter_replay",
  );
});

Deno.test("assertion bad signature", () => {
  throws(
    () => verifyAssertion({ ...ASSERTION, clientData: utf8("{}") }),
    "bad_signature",
  );
  const otherKey = verifyAttestation(dev).publicKey;
  throws(
    () => verifyAssertion({ ...ASSERTION, publicKey: otherKey }),
    "bad_signature",
  );
});

Deno.test("assertion wrong appId", () => {
  throws(
    () =>
      verifyAssertion({ ...ASSERTION, appId: "V8H6LQ9448.com.example.other" }),
    "app_id_mismatch",
  );
});

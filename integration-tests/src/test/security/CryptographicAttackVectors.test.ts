// This file is part of midnight-ledger.
// Copyright (C) Midnight Foundation
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 (the "License");
// You may not use this file except in compliance with the License.
// You may obtain a copy of the License at
// http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

import {
  sampleSigningKey,
  signatureVerifyingKey,
  signData,
  signingKeyFromBip340,
  verifySignature
} from '@midnightntwrk/ledger';
import { SignatureKindMarker } from '@/test/utils/Markers';

describe('Cryptographic Attack Vector Tests', () => {
  /**
   * Both Schnorr and ECDSA produce 64-byte raw signatures. The only thing
   * distinguishing them on the wire is the `tag` field, so a naive
   * implementation that ignored `tag` and tried "either decode" could be
   * tricked into accepting a relabelled signature.
   *
   * @given a real ECDSA signature
   * @when its `tag` is flipped to `'schnorr'` and verified against the
   *       *real* (ECDSA) verifying key
   * @then verification must fail (or throw if the bytes are not a valid
   *       Schnorr signature for the given key)
   */
  test('rejects an ECDSA signature relabelled as schnorr', () => {
    const sk = sampleSigningKey(SignatureKindMarker.ecdsa);
    const vk = signatureVerifyingKey(sk);
    const data = new TextEncoder().encode('label flip');
    const real = signData(sk, data);
    const spoofed = { tag: SignatureKindMarker.schnorr, value: real.value };
    const result = verifySignature(vk, data, spoofed);

    expect(result).toBe(false);
  });

  /**
   * ECDSA's RFC-6979 deterministic nonces mean signing the same message
   * twice produces identical bytes. That's intentional, not a flaw - but
   * an attacker should not be able to use that determinism to forge a
   * signature for a *different* message. This pins that property.
   *
   * @given the same ECDSA key used to sign two different messages
   * @when one signature is held against the other message
   * @then verification of the cross combination must fail
   */
  test('ECDSA determinism is not a cross-message forgery vector', () => {
    const sk = sampleSigningKey(SignatureKindMarker.ecdsa);
    const vk = signatureVerifyingKey(sk);
    const msgA = new TextEncoder().encode('Transfer 100 to Alice');
    const msgB = new TextEncoder().encode('Transfer 100 to Bob');
    const sigA = signData(sk, msgA);

    expect(signData(sk, msgA)).toEqual(sigA);
    expect(verifySignature(vk, msgB, sigA)).toBe(false);
  });

  /**
   * Plain ECDSA is malleable: for any valid `(r, s)`, the pair `(r, n-s)`
   * is also a valid signature for the same message. If the verifier
   * accepted the high-s form, an observer could mutate any signed
   * transaction and produce a second one with a different hash, enabling
   * replay/double-spend attacks against systems that key off the
   * transaction hash. Underlying k256 enforces low-s on verify; pin that
   * here.
   *
   * @given a valid ECDSA signature `(r, s)`
   * @when `s` is replaced with `n - s`
   * @then verification must reject the mutated signature
   */
  test('ECDSA signatures are non-malleable: high-s form is rejected', () => {
    // secp256k1 group order n
    const N = BigInt('0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141');
    const sk = sampleSigningKey(SignatureKindMarker.ecdsa);
    const vk = signatureVerifyingKey(sk);
    const msg = new TextEncoder().encode('non-malleability');
    const sig = signData(sk, msg);
    expect(verifySignature(vk, msg, sig)).toBe(true);

    const rHex = sig.value.slice(0, 64);
    const sHex = sig.value.slice(64);
    const sFlipped = N - BigInt(`0x${sHex}`);
    const flippedHex = sFlipped.toString(16).padStart(64, '0');
    const flipped = { tag: SignatureKindMarker.ecdsa, value: rHex + flippedHex };

    const result = verifySignature(vk, msg, flipped);
    expect(result).toBe(false);
  });

  /**
   * signingKeyFromBip340 emits a Schnorr secret key; the BIP-340 spec
   * requires `1 <= sk < n`. Pin that the implementation rejects the
   * obvious bad inputs (all-zero, and `n` itself) so a regression here
   * surfaces as a test failure.
   */
  test('signingKeyFromBip340 rejects out-of-range scalars', () => {
    // Zero scalar.
    expect(() => signingKeyFromBip340(new Uint8Array(32))).toThrow(/signature/i);
    // Scalar == n (curve order). Big-endian.
    const nBytes = new Uint8Array(32);
    const N = BigInt('0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141');
    let v = N;
    for (let i = 31; i >= 0; i--) {
      // eslint-disable-next-line no-bitwise
      nBytes[i] = Number(v & 0xffn);
      // eslint-disable-next-line no-bitwise
      v >>= 8n;
    }
    expect(() => signingKeyFromBip340(nBytes)).toThrow(/signature/i);
  });
});

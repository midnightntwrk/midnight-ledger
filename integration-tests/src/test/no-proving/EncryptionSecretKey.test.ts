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
  EncryptionSecretKey,
  ZswapSecretKeys,
  ZswapOffer,
  ZswapOutput,
  createShieldedCoinInfo,
  sampleCoinPublicKey,
  sampleEncryptionPublicKey
} from '@midnightntwrk/ledger';
import { ESK_CLEAR_MESSAGE } from '@/test-constants';
import { Random } from '@/test-objects';

describe('Ledger API - EncryptionSecretKey', () => {
  /**
   * @given An encryption secret key
   * @when Serializing and deserializing it
   * @then Should yield the same key
   */
  test('should serialize and deserialize correctly', () => {
    const { encryptionSecretKey } = ZswapSecretKeys.fromSeed(new Uint8Array(32).fill(1));
    const serialized = encryptionSecretKey.yesIKnowTheSecurityImplicationsOfThis_serialize();
    const deserialized = EncryptionSecretKey.deserialize(serialized);

    expect(deserialized.yesIKnowTheSecurityImplicationsOfThis_serialize()).toEqual(serialized);
  });

  /**
   * @given A truncated serialized encryption secret key
   * @when Deserializing it
   * @then Should throw
   */
  test('should fail to deserialize a truncated key', () => {
    const { encryptionSecretKey } = ZswapSecretKeys.fromSeed(new Uint8Array(32).fill(1));
    const serialized = encryptionSecretKey.yesIKnowTheSecurityImplicationsOfThis_serialize();

    expect(() => EncryptionSecretKey.deserialize(serialized.slice(0, 10))).toThrow(
      'Unable to deserialize EncryptionSecretKey'
    );
  });

  /**
   * @given An offer with an output encrypted to one recipient
   * @when Testing it with the recipient's key and with another key
   * @then Should be recognised by the recipient only
   */
  test('should recognise only offers encrypted to it', () => {
    const recipient = ZswapSecretKeys.fromSeed(new Uint8Array(32).fill(1));
    const stranger = ZswapSecretKeys.fromSeed(new Uint8Array(32).fill(2));
    const coin = createShieldedCoinInfo(Random.shieldedTokenType().raw, 10_000n);
    const output = ZswapOutput.new(coin, 0, recipient.coinPublicKey, recipient.encryptionPublicKey);
    const offer = ZswapOffer.fromOutput(output, coin.type, coin.value);

    expect(recipient.encryptionSecretKey.test(offer)).toBe(true);
    expect(stranger.encryptionSecretKey.test(offer)).toBe(false);
  });

  /**
   * Test clearing functionality.
   *
   * @given An encryption secret key and a ZswapOffer
   * @when Clearing the key
   * @then Should throw an error on testing the offer or trying to serialize the key
   */
  test('should be unusable after clear', () => {
    const secretKeys = ZswapSecretKeys.fromSeed(new Uint8Array(32).fill(1));
    const { encryptionSecretKey } = secretKeys;
    const unprovenOffer = ZswapOffer.fromOutput(
      ZswapOutput.new(
        createShieldedCoinInfo(Random.shieldedTokenType().raw, 10_000n),
        0,
        sampleCoinPublicKey(),
        sampleEncryptionPublicKey()
      ),
      Random.shieldedTokenType().raw,
      10_000n
    );

    encryptionSecretKey.clear();

    expect(() => encryptionSecretKey.test(unprovenOffer)).toThrow(ESK_CLEAR_MESSAGE);
    expect(() => encryptionSecretKey.yesIKnowTheSecurityImplicationsOfThis_serialize()).toThrow(ESK_CLEAR_MESSAGE);
  });
});

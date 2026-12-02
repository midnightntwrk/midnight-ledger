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

import { ContractOperation, ContractState } from '@midnightntwrk/ledger';
import { TestResource } from '@/test-objects';
import { assertSerializationSuccess } from '@/test-utils';

describe('Ledger API - ContractOperation', () => {
  /**
   * Test toString method output.
   *
   * @given A new ContractOperation instance
   * @when Calling toString method
   * @then Should return '<verifier key>' string
   */
  test('should print out verifier key string', () => {
    const contractOperation = new ContractOperation();
    expect(contractOperation.toString()).toEqual('<verifier key>');
  });

  /**
   * Test serialization and deserialization process.
   *
   * @given A ContractOperation instance
   * @when Serializing and then deserializing with same NetworkId
   * @then Should maintain object integrity and string representation
   */
  it('should serialize and deserialize', () => {
    const contractOperation = new ContractOperation();
    const array = contractOperation.serialize();

    expect(ContractOperation.deserialize(array).toString()).toEqual(contractOperation.toString());
  });

  /**
   * Test validation of verifier key updates.
   *
   * @given A ContractOperation instance
   * @when Setting verifier key to invalid data (1024 byte array), then to a key with an unknown tag
   * @then Should throw error about unsupported version, naming the unknown tag
   */
  test('should fail on invalid verifier key update', () => {
    const contractOperation = new ContractOperation();

    expect(() => {
      contractOperation.verifierKey = new Uint8Array(1024);
    }).toThrow(/tagged data does not begin with/);
    expect(() => {
      contractOperation.verifierKey = TestResource.taggedVerifierKey(9 as never);
    }).toThrow("unknown verifier key tag: 'verifier-key[v9]'");
  });

  /**
   * Test that a verifier key of every version is taken.
   *
   * @given A ContractOperation instance
   * @when Setting a verifier key of each version, oldest first
   * @then Should return the newest key held, byte for byte
   */
  test('should take a verifier key of each version and return the newest', () => {
    const contractOperation = new ContractOperation();

    ([6, 7, 8] as const).forEach((keyVersion) => {
      const key = TestResource.taggedVerifierKey(keyVersion);
      contractOperation.verifierKey = key;
      expect(contractOperation.verifierKey).toEqual(key);
    });
  });

  /**
   * Test serialization of operation within contract state.
   *
   * @given A ContractState with a named operation
   * @when Serializing the operation
   * @then Should complete successfully without errors
   */
  test('should serialize operation within contract state', () => {
    const OPERATION_NAME = 'abcdef';
    const contractState = new ContractState();
    const contractOperation = new ContractOperation();
    contractState.setOperation(OPERATION_NAME, contractOperation);
    const operation = contractState.operation(OPERATION_NAME);

    assertSerializationSuccess(operation!);
  });

  describe('with real verifier keys of every version', () => {
    const KEY_VERSIONS = [6, 7, 8] as const;
    const ORDERS = [
      [6, 7, 8],
      [8, 7, 6],
      [7, 8, 6],
      [8, 6, 7]
    ] as const;

    /**
     * @given The verifier key of a circuit keyed with each supported key version
     * @when Setting it as the operation verifier key
     * @then Should read back the same bytes, also after a serialization round trip
     */
    test.each(KEY_VERSIONS)('should hold a real verifier-key[v%i] through a round trip', (keyVersion) => {
      const key = TestResource.realVerifierKey(keyVersion);
      const contractOperation = new ContractOperation();
      contractOperation.verifierKey = key;

      const deserialized = ContractOperation.deserialize(contractOperation.serialize());

      expect(contractOperation.verifierKey).toEqual(key);
      expect(deserialized.verifierKey).toEqual(key);
      expect(deserialized.toString()).toEqual(contractOperation.toString());
    });

    /**
     * @given An operation given a key of every version, in different orders
     * @when Reading its verifier key, also after a serialization round trip
     * @then Should expose the verifier-key[v8], whatever the order
     */
    test.each(ORDERS)('should expose the newest key when set in order v%i, v%i, v%i', (...order) => {
      const contractOperation = new ContractOperation();
      order.forEach((keyVersion) => {
        contractOperation.verifierKey = TestResource.realVerifierKey(keyVersion);
      });

      expect(contractOperation.verifierKey).toEqual(TestResource.realVerifierKey(8));
      expect(ContractOperation.deserialize(contractOperation.serialize()).verifierKey).toEqual(
        TestResource.realVerifierKey(8)
      );
    });

    /**
     * @given An operation holding a key of one version
     * @when Setting a key of an older version
     * @then Should keep exposing the newer key
     */
    test('should not let an older key replace a newer one', () => {
      const contractOperation = new ContractOperation();
      contractOperation.verifierKey = TestResource.realVerifierKey(7);
      contractOperation.verifierKey = TestResource.realVerifierKey(6);

      expect(contractOperation.verifierKey).toEqual(TestResource.realVerifierKey(7));
    });

    /**
     * @given An operation holding a key of one version
     * @when Setting a different key of the same version
     * @then Should expose the key set last
     */
    test('should replace a key by another of the same version', () => {
      const contractOperation = new ContractOperation();
      contractOperation.verifierKey = TestResource.realVerifierKey(8);
      contractOperation.verifierKey = TestResource.operationVerifierKey();

      expect(contractOperation.verifierKey).toEqual(TestResource.operationVerifierKey());
    });
  });
});

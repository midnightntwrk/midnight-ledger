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

  describe('verifier key versions', () => {
    const v6Key = TestResource.operationVerifierKey();
    const v8Key = TestResource.circuit('noop').verifierKey;

    const V6_TAG = 'midnight:verifier-key[v6]:';
    const retagged = (key: Uint8Array, tag: string): Uint8Array =>
      Buffer.concat([Buffer.from(`midnight:${tag}:`, 'latin1'), key.subarray(V6_TAG.length)]);

    /**
     * @given A verifier-key[v8] from a zkir-v3 circuit
     * @when Setting it as the operation verifier key
     * @then Should read back the same bytes
     */
    test('should accept a verifier-key[v8] and expose it unchanged', () => {
      const contractOperation = new ContractOperation();
      contractOperation.verifierKey = v8Key;

      expect(contractOperation.verifierKey).toEqual(v8Key);
    });

    /**
     * @given An operation given a v6 and a v8 key, in either order
     * @when Reading its verifier key
     * @then Should expose the v8 key as the latest version
     */
    test.each([
      ['v8 then v6', () => [v8Key, v6Key]],
      ['v6 then v8', () => [v6Key, v8Key]]
    ])('should expose the v8 key over a v6 one when set %s', (_, keys) => {
      const contractOperation = new ContractOperation();
      keys().forEach((key) => {
        contractOperation.verifierKey = key;
      });

      expect(contractOperation.verifierKey).toEqual(v8Key);
    });

    /**
     * @given An operation holding a v8 key
     * @when Serializing and deserializing it
     * @then Should keep the key and string representation
     */
    test('should serialize and deserialize with a v8 key', () => {
      const contractOperation = new ContractOperation();
      contractOperation.verifierKey = v8Key;

      const deserialized = ContractOperation.deserialize(contractOperation.serialize());

      expect(deserialized.verifierKey).toEqual(v8Key);
      expect(deserialized.toString()).toEqual(contractOperation.toString());
    });

    /**
     * @given A key retagged as verifier-key[v7]
     * @when Setting it as the operation verifier key
     * @then Should throw an error naming the rejected tag
     */
    test('should reject the retired verifier-key[v7], naming the tag', () => {
      const contractOperation = new ContractOperation();

      expect(() => {
        contractOperation.verifierKey = retagged(v6Key, 'verifier-key[v7]');
      }).toThrow("unknown verifier key tag: 'verifier-key[v7]'");
    });
  });
});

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
  type ContractAddress,
  ContractOperation,
  ContractOperationVersion,
  ContractOperationVersionedVerifierKey,
  MaintenanceUpdate,
  sampleContractAddress,
  sampleSigningKey,
  signData,
  type SigningKey,
  type SingleUpdate,
  VerifierKeyInsert,
  VerifierKeyRemove
} from '@midnightntwrk/ledger';
import { Random, TestResource } from '@/test-objects';
import { applyMaintenanceUpdate, deployOperation } from '@/test/utils/contracts';
import { SignatureKindMarker } from '@/test/utils/Markers';
import { TestState } from '@/test/utils/TestState';

describe('Ledger API - MaintenanceUpdate', () => {
  /**
   * Test removal of verifier key.
   *
   * @given A contract address and a VerifierKeyRemove operation
   * @when Creating a MaintenanceUpdate
   * @then Should successfully create the update object
   */
  test('should remove verifier key', () => {
    const maintenanceUpdate = new MaintenanceUpdate(
      Random.contractAddress(),
      [new VerifierKeyRemove('operation', new ContractOperationVersion('v3'))],
      0n
    );

    expect(maintenanceUpdate).not.toBeNull();
  });

  /**
   * Test string representation of MaintenanceUpdate.
   *
   * @given A MaintenanceUpdate with a VerifierKeyRemove operation
   * @when Calling toString method
   * @then Should return a string matching the MaintenanceUpdate pattern
   */
  test('should return a string representation', () => {
    const maintenanceUpdate = new MaintenanceUpdate(
      Random.contractAddress(),
      [new VerifierKeyRemove('operation', new ContractOperationVersion('v3'))],
      0n
    );

    expect(maintenanceUpdate.toString()).toMatch(/MaintenanceUpdate .*/);
  });

  /**
   * Test adding multiple signatures to MaintenanceUpdate.
   *
   * @given A MaintenanceUpdate and multiple signed data
   * @when Adding signatures with different indices
   * @then Should store signatures correctly and maintain update properties
   */
  test('should add multiple signatures', () => {
    const contractAddress = Random.contractAddress();
    const operation = 'test_operation';
    const sk1 = signData(sampleSigningKey(), new Uint8Array(32));
    const sk2 = signData(sampleSigningKey(), new Uint8Array(64));
    let maintenanceUpdate = new MaintenanceUpdate(
      contractAddress,
      [new VerifierKeyRemove(operation, new ContractOperationVersion('v3'))],
      0n
    );
    maintenanceUpdate = maintenanceUpdate.addSignature(0n, sk1);
    maintenanceUpdate = maintenanceUpdate.addSignature(1n, sk2);

    expect(maintenanceUpdate.signatures).toHaveLength(2);
    expect(maintenanceUpdate.signatures[0]?.at(1)).toEqual(sk1);
    expect(maintenanceUpdate.signatures[1]?.at(1)).toEqual(sk2);
    expect(maintenanceUpdate.address).toEqual(contractAddress);
    expect(maintenanceUpdate.counter).toEqual(0n);
    expect(maintenanceUpdate.dataToSign.length).toBeGreaterThan(0);
    expect(maintenanceUpdate.updates.toString()).toEqual(operation);
  });

  /**
   * Test failure on empty verifier key insertion.
   *
   * @given A contract address and VerifierKeyInsert with empty verifier key
   * @when Creating a MaintenanceUpdate
   * @then Should throw invalid input data error with version information
   */
  test('should fail on empty verifier key insertion', () => {
    expect(
      () =>
        new MaintenanceUpdate(
          Random.contractAddress(),
          [new VerifierKeyInsert('operation', new ContractOperationVersionedVerifierKey('v3', new Uint8Array(1024)))],
          0n
        )
    ).toThrow(/expected header tag 'midnight:verifier-key/);
  });

  /**
   * Test failure on verifier key with invalid length.
   *
   * @given A contract address and VerifierKeyInsert with zero-length verifier key
   * @when Creating a MaintenanceUpdate
   * @then Should throw 'Unexpected length of input' error
   */
  test('should fail on insert verifier key of invalid length', () => {
    expect(
      () =>
        new MaintenanceUpdate(
          Random.contractAddress(),
          [new VerifierKeyInsert('operation', new ContractOperationVersionedVerifierKey('v3', new Uint8Array(0)))],
          0n
        )
    ).toThrow(/expected header tag 'midnight:verifier-key/);
  });

  /**
   * Test creation with multiple operations.
   *
   * @given A contract address and multiple VerifierKeyRemove operations
   * @when Creating a MaintenanceUpdate
   * @then Should successfully create the update with all operations
   */
  test('should create MaintenanceUpdate with multiple operations', () => {
    const maintenanceUpdate = new MaintenanceUpdate(
      Random.contractAddress(),
      [
        new VerifierKeyRemove('operation1', new ContractOperationVersion('v3')),
        new VerifierKeyRemove('operation2', new ContractOperationVersion('v3')),
        new VerifierKeyRemove('operation3', new ContractOperationVersion('v3'))
      ],
      0n
    );

    expect(maintenanceUpdate).not.toBeNull();
  });

  describe('ECDSA signature kind', () => {
    /**
     * Test addSignature with an ECDSA signature.
     *
     * @given A MaintenanceUpdate and an ECDSA signature
     * @when Calling addSignature with the ECDSA signature at index 0
     * @then The getter should report the ECDSA signature with tag intact
     */
    test('addSignature accepts an ECDSA-tagged signature and round-trips through the getter', () => {
      const contractAddress = Random.contractAddress();
      const ecdsaSig = signData(sampleSigningKey(SignatureKindMarker.ecdsa), new Uint8Array(32));

      let update = new MaintenanceUpdate(
        contractAddress,
        [new VerifierKeyRemove('op', new ContractOperationVersion('v3'))],
        0n
      );
      update = update.addSignature(0n, ecdsaSig);

      expect(update.signatures).toHaveLength(1);
      expect(update.signatures[0]?.at(1)).toEqual(ecdsaSig);
      expect((update.signatures[0]?.at(1) as { tag: string }).tag).toEqual(SignatureKindMarker.ecdsa);
    });

    /**
     * Pin: signature kinds at different indices are independent of each
     * other; mixing them is allowed.
     *
     * @given A MaintenanceUpdate with a schnorr sig at index 0 and an ecdsa sig at index 1
     * @when Reading the signatures back via the getter
     * @then Each index must report its original tag
     */
    test('preserves mixed schnorr/ecdsa signatures across indices', () => {
      const contractAddress = sampleContractAddress();
      const schnorrSig = signData(sampleSigningKey(SignatureKindMarker.schnorr), new Uint8Array(32));
      const ecdsaSig = signData(sampleSigningKey(SignatureKindMarker.ecdsa), new Uint8Array(32));

      let update = new MaintenanceUpdate(
        contractAddress,
        [new VerifierKeyRemove('op', new ContractOperationVersion('v3'))],
        0n
      );
      update = update.addSignature(0n, schnorrSig);
      update = update.addSignature(1n, ecdsaSig);

      expect(update.signatures).toHaveLength(2);
      expect((update.signatures[0]?.at(1) as { tag: string }).tag).toEqual(SignatureKindMarker.schnorr);
      expect((update.signatures[1]?.at(1) as { tag: string }).tag).toEqual(SignatureKindMarker.ecdsa);
    });

    /**
     * MaintenanceUpdate has no direct serialize() - use toString as a structural-equality proxy.
     *
     * @given Two MaintenanceUpdates built identically with the same mixed schnorr+ecdsa signatures at the same indices
     * @when Comparing their toString outputs
     * @then They must be byte-equal
     */
    test('toString stable for a maintenance update carrying both signature kinds', () => {
      const contractAddress = sampleContractAddress();
      const schnorrSig = signData(sampleSigningKey(SignatureKindMarker.schnorr), new Uint8Array(32));
      const ecdsaSig = signData(sampleSigningKey(SignatureKindMarker.ecdsa), new Uint8Array(32));

      let update = new MaintenanceUpdate(
        contractAddress,
        [new VerifierKeyRemove('op', new ContractOperationVersion('v3'))],
        0n
      );
      update = update.addSignature(0n, schnorrSig);
      update = update.addSignature(1n, ecdsaSig);

      let rebuilt = new MaintenanceUpdate(
        contractAddress,
        [new VerifierKeyRemove('op', new ContractOperationVersion('v3'))],
        0n
      );
      rebuilt = rebuilt.addSignature(0n, schnorrSig);
      rebuilt = rebuilt.addSignature(1n, ecdsaSig);

      expect(rebuilt.toString()).toEqual(update.toString());
    });
  });

  describe('applied to an operation holding a verifier-key[v6]', () => {
    const OPERATION = 'op';
    const VERSION_OF_KEY = { 6: 'v3', 7: 'v4', 8: 'v5' } as const;
    type KeyVersion = keyof typeof VERSION_OF_KEY;
    const opVersion = (keyVersion: KeyVersion) => VERSION_OF_KEY[keyVersion].toUpperCase();

    const insert = (keyVersion: KeyVersion) =>
      new VerifierKeyInsert(
        OPERATION,
        new ContractOperationVersionedVerifierKey(VERSION_OF_KEY[keyVersion], TestResource.realVerifierKey(keyVersion))
      );
    const remove = (keyVersion: KeyVersion) =>
      new VerifierKeyRemove(OPERATION, new ContractOperationVersion(VERSION_OF_KEY[keyVersion]));

    let state: TestState;
    let maintainer: SigningKey;
    let address: ContractAddress;
    const contract = () => state.ledger.index(address)!;
    const newestKey = () => contract().operation(OPERATION)?.verifierKey;

    const expectApplied = (...updates: SingleUpdate[]) =>
      expect(applyMaintenanceUpdate(state, address, updates, maintainer).type).toEqual('success');

    const expectRefused = (update: SingleUpdate, error: string) => {
      const before = contract().serialize();

      const result = applyMaintenanceUpdate(state, address, [update], maintainer);

      expect(result.type).toEqual('partialSuccess');
      expect(result.error).toEqual(error);
      expect(contract().serialize()).toEqual(before);
    };

    beforeEach(() => {
      state = TestState.new();
      maintainer = sampleSigningKey();
      const op = new ContractOperation();
      op.verifierKey = TestResource.realVerifierKey(6);
      address = deployOperation(state, OPERATION, op, maintainer);
    });

    /**
     * @given A deployed operation holding a verifier-key[v6]
     * @when Inserting a verifier-key[v7], then a verifier-key[v8]
     * @then Should expose each as the operation's newest key in turn
     */
    test('should add a key of each newer version', () => {
      expectApplied(insert(7));
      expect(newestKey()).toEqual(TestResource.realVerifierKey(7));

      expectApplied(insert(8));
      expect(newestKey()).toEqual(TestResource.realVerifierKey(8));
    });

    /**
     * @given An operation holding a key of every version
     * @when Removing them newest first
     * @then Should fall back to the next newest key each time, and drop the operation with its last key
     */
    test('should fall back to the next newest key as each version is removed', () => {
      expectApplied(insert(7), insert(8));

      expectApplied(remove(8));
      expect(newestKey()).toEqual(TestResource.realVerifierKey(7));

      expectApplied(remove(7));
      expect(newestKey()).toEqual(TestResource.realVerifierKey(6));

      expectApplied(remove(6));
      expect(contract().operations()).toEqual([]);
    });

    /**
     * @given An operation holding a verifier-key[v6] and a verifier-key[v8]
     * @when Removing the older one
     * @then Should keep exposing the newer one
     */
    test('should keep a newer key when an older one is removed', () => {
      expectApplied(insert(8), remove(6));

      expect(newestKey()).toEqual(TestResource.realVerifierKey(8));
    });

    /**
     * @given An operation that already holds a key of a version
     * @when Inserting another key of that version
     * @then Should fail the update and leave the contract as it was
     */
    test.each([6, 8] as const)('should refuse a second verifier-key[v%i]', (keyVersion) => {
      expectApplied(insert(8));

      expectRefused(insert(keyVersion), `the verifier key for op version ${opVersion(keyVersion)} was already present`);
    });

    /**
     * @given An operation holding no key of a version
     * @when Removing the key of that version
     * @then Should fail the update and leave the contract as it was
     */
    test.each([7, 8] as const)('should refuse to remove a verifier-key[v%i] it does not hold', (keyVersion) => {
      expectRefused(remove(keyVersion), `the verifier key for op version ${opVersion(keyVersion)} was not present`);
    });
  });
});

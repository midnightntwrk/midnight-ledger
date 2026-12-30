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

import { ContractDeploy, ContractOperation, ContractState, LedgerState, Transaction } from '@midnightntwrk/ledger';
import { LOCAL_TEST_NETWORK_ID, TestResource } from '@/test-objects';
import { assertSerializationSuccess, testIntents } from '@/test-utils';
import { unbalancedStrictness } from '@/test/utils/contracts';

describe('Ledger API - ContractDeploy', () => {
  /**
   * Test creation of ContractDeploy with basic contract state.
   *
   * @given A basic ContractState
   * @when Creating a ContractDeploy
   * @then Should generate valid address and maintain state integrity
   */
  test('should create contract deploy', () => {
    const contractState = new ContractState();
    const contractDeploy = new ContractDeploy(contractState);

    expect(contractDeploy.address).toMatch(/[a-fA-F0-9]{64}/);
    // Nb. This is *not* pointer-equal, but *is* semantically equal.
    expect(contractDeploy.initialState).not.toEqual(contractState);
    expect(contractDeploy.initialState.serialize()).toEqual(contractState.serialize());
    expect(contractState.toString().length).toBeGreaterThan(0);
    expect(contractDeploy.toString().length).toBeGreaterThan(0);
    assertSerializationSuccess(contractState);
  });

  /**
   * Test creation of ContractDeploy with multiple operations.
   *
   * @given A ContractState with three operations (op1, op2, op3)
   * @when Creating a ContractDeploy
   * @then Should generate valid address and properly serialize state with all operations
   */
  test('should create contract deploy with state with 3 operations', () => {
    const contractState = new ContractState();
    contractState.setOperation('op1', new ContractOperation());
    contractState.setOperation('op2', new ContractOperation());
    contractState.setOperation('op3', new ContractOperation());
    const contractDeploy = new ContractDeploy(contractState);

    expect(contractDeploy.address).toMatch(/[a-fA-F0-9]{64}/);
    // Nb. This is *not* pointer-equal, but *is* semantically equal.
    expect(contractDeploy.initialState).not.toEqual(contractState);
    expect(contractDeploy.initialState.serialize()).toEqual(contractState.serialize());
    expect(contractState.toString().length).toBeGreaterThan(0);
    expect(contractDeploy.toString().length).toBeGreaterThan(0);
    assertSerializationSuccess(contractState);
  });

  /**
   * @given One contract state
   * @when Deploying it twice
   * @then Should yield different addresses
   */
  test('should give each deploy of the same state its own address', () => {
    const contractState = new ContractState();

    expect(new ContractDeploy(contractState).address).not.toEqual(new ContractDeploy(contractState).address);
  });

  /**
   * @given A contract deploy
   * @when Changing the contract state it was created from
   * @then Should keep the state it was created with
   */
  test('should not be affected by later changes to the contract state', () => {
    const contractState = new ContractState();
    contractState.setOperation('op', new ContractOperation());
    const original = contractState.serialize();
    const contractDeploy = new ContractDeploy(contractState);

    contractState.setOperation('added later', new ContractOperation());

    expect(contractDeploy.initialState.serialize()).toEqual(original);
    expect(contractState.serialize()).not.toEqual(original);
  });

  /**
   * @given Contract states with the maximum number of operations and with one more
   * @when Checking transactions that deploy them
   * @then Should refuse only the one above the limit
   */
  test('should be refused by wellFormed above 256 operations', () => {
    const unlimitedStrictness = unbalancedStrictness();
    unlimitedStrictness.enforceLimits = false;
    const checkDeployWith = (operations: number) => () => {
      const contractState = new ContractState();
      for (let i = 0; i < operations; i++) {
        const operation = new ContractOperation();
        operation.verifierKey = TestResource.operationVerifierKey();
        contractState.setOperation(`op${i}`, operation);
      }
      const intent = testIntents([], [], [new ContractDeploy(contractState)], new Date(0));
      return Transaction.fromParts(LOCAL_TEST_NETWORK_ID, undefined, undefined, intent).wellFormed(
        LedgerState.blank(LOCAL_TEST_NETWORK_ID),
        unlimitedStrictness,
        new Date(0)
      );
    };

    expect(checkDeployWith(256)).not.toThrow();
    expect(checkDeployWith(257)).toThrow('TooManyOperations { operations: 257, limit: 256 }');
  });
});

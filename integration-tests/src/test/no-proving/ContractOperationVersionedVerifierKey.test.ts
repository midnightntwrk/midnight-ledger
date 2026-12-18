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

import { ContractOperationVersionedVerifierKey } from '@midnightntwrk/ledger';
import { TestResource } from '@/test-objects';

describe('Ledger API - ContractOperationVersionedVerifierKey', () => {
  /**
   * Test constructor functionality.
   *
   * @given A version string and a verifier key carrying that version's tag
   * @when Creating a ContractOperationVersionedVerifierKey
   * @then Should store version and verifier key correctly and format string representation
   */
  test.each([
    ['v3', 6],
    ['v4', 7],
    ['v5', 8]
  ] as const)('should construct with version %s and a verifier-key[v%i] key', (version, keyVersion) => {
    const key = TestResource.taggedVerifierKey(keyVersion);
    const contractOperationVersionedVerifierKey = new ContractOperationVersionedVerifierKey(version, key);

    expect(contractOperationVersionedVerifierKey.version).toEqual(version);
    // rawVk is the key without its tag
    expect(contractOperationVersionedVerifierKey.rawVk).toEqual(key.slice(-5));
    expect(contractOperationVersionedVerifierKey.toString(true)).toMatch(
      new RegExp(`^${version.toUpperCase()}\\(VerifierKey\\b`)
    );
  });

  /**
   * @given A version string and the real verifier key of a circuit keyed with that version
   * @when Creating a ContractOperationVersionedVerifierKey
   * @then Should store the version, and the key without its tag
   */
  test.each([
    ['v3', 6],
    ['v4', 7],
    ['v5', 8]
  ] as const)('should construct with version %s and a real verifier-key[v%i]', (version, keyVersion) => {
    const key = TestResource.realVerifierKey(keyVersion);
    const versionedKey = new ContractOperationVersionedVerifierKey(version, key);

    expect(versionedKey.version).toEqual(version);
    expect(versionedKey.rawVk).toEqual(key.slice(`midnight:verifier-key[v${keyVersion}]:`.length));
  });

  /**
   * @given A version string and a verifier key of another version
   * @when Creating a ContractOperationVersionedVerifierKey
   * @then Should throw naming the tag the version expects
   */
  test.each([
    ['v3', 6, 7],
    ['v3', 6, 8],
    ['v4', 7, 6],
    ['v4', 7, 8],
    ['v5', 8, 6],
    ['v5', 8, 7]
  ] as const)('should reject as %s, which takes verifier-key[v%i], a verifier-key[v%i]', (version, expected, given) => {
    expect(() => new ContractOperationVersionedVerifierKey(version, TestResource.realVerifierKey(given))).toThrow(
      `expected header tag 'midnight:verifier-key[v${expected}]:'`
    );
  });

  /**
   * @given A version string the ledger does not know
   * @when Creating a ContractOperationVersionedVerifierKey
   * @then Should throw naming the version
   */
  test.each(['v2', 'v6'])('should reject the unknown version %s', (version) => {
    expect(
      () => new ContractOperationVersionedVerifierKey(version as never, TestResource.operationVerifierKey())
    ).toThrow(/contract operation version/);
  });
});

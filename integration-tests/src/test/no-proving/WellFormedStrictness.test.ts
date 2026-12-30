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
  type Bindingish,
  type ContractDeploy,
  ContractOperation,
  ContractOperationVersion,
  DustActions,
  DustRegistration,
  Intent,
  LedgerState,
  MaintenanceUpdate,
  type PreProof,
  type Proofish,
  sampleDustSecretKey,
  sampleIntentHash,
  sampleSigningKey,
  type Signature,
  SignatureEnabled,
  type Signaturish,
  signatureVerifyingKey,
  signData,
  Transaction,
  UnshieldedOffer,
  VerifierKeyRemove,
  WellFormedStrictness,
  ZswapChainState
} from '@midnightntwrk/ledger';
import { DEFAULT_TOKEN_TYPE, LOCAL_TEST_NETWORK_ID, Static, TestResource } from '@/test-objects';
import { corruptSignature, plus1Hour, testIntents } from '@/test-utils';
import { deployOperation, largeDeploy, unbalancedStrictness } from '@/test/utils/contracts';
import { ProofMarker, SignatureMarker } from '@/test/utils/Markers';
import { TestState } from '@/test/utils/TestState';

const strictnessWith = (flags: Partial<WellFormedStrictness>): WellFormedStrictness =>
  Object.assign(unbalancedStrictness(), flags);

const deployTx = (deploy: ContractDeploy, time: Date) =>
  Transaction.fromParts(LOCAL_TEST_NETWORK_ID, undefined, undefined, testIntents([], [], [deploy], time));

describe('Ledger API - WellFormedStrictness', () => {
  const time = new Date(0);
  const blankLedger = new LedgerState(LOCAL_TEST_NETWORK_ID, new ZswapChainState());

  const check =
    (
      tx: Transaction<Signaturish, Proofish, Bindingish>,
      strictness: WellFormedStrictness,
      ledger: LedgerState = blankLedger,
      at: Date = time
    ) =>
    () =>
      tx.wellFormed(ledger, strictness, at);

  /**
   * @given A new WellFormedStrictness
   * @when Reading its flags
   * @then Every check should be on
   */
  test('should enable every check by default', () => {
    const strictness = new WellFormedStrictness();

    expect(strictness.enforceBalancing).toBe(true);
    expect(strictness.verifyNativeProofs).toBe(true);
    expect(strictness.verifyContractProofs).toBe(true);
    expect(strictness.enforceLimits).toBe(true);
    expect(strictness.verifySignatures).toBe(true);
  });

  describe('enforceBalancing', () => {
    /**
     * @given A transaction with an output and no input
     * @when Checking it with enforceBalancing on and off
     * @then Should be refused only when the flag is on
     */
    test('should decide whether an unbalanced transaction is refused', () => {
      const tx = Transaction.fromParts(LOCAL_TEST_NETWORK_ID, Static.unprovenOfferFromOutput());

      expect(check(tx, strictnessWith({ enforceBalancing: true }))).toThrow(
        /invalid balance -\d+ for token .* in segment 0; balance must be positive/
      );
      expect(check(tx, strictnessWith({ enforceBalancing: false }))).not.toThrow();
    });
  });

  describe('enforceLimits', () => {
    /**
     * @given A transaction above the transaction byte limit
     * @when Checking it with enforceLimits on and off
     * @then Should be refused only when the flag is on
     */
    test('should decide whether an oversized transaction is refused', () => {
      const tx = deployTx(largeDeploy(), time);

      expect(check(tx, strictnessWith({ enforceLimits: true }))).toThrow(
        /transaction too large \(size: \d+, limit: \d+\)/
      );
      expect(check(tx, strictnessWith({ enforceLimits: false }))).not.toThrow();
    });
  });

  describe('verifySignatures', () => {
    /**
     * @given A deployed contract and a maintenance update with a good or a corrupted committee signature
     * @when Checking it with verifySignatures on and off
     * @then Only the corrupted signature should be refused, and only when the flag is on
     */
    test('should decide whether a bad maintenance update signature is refused', () => {
      const state = TestState.new();
      const maintainer = sampleSigningKey();
      const op = new ContractOperation();
      op.verifierKey = TestResource.operationVerifierKey();
      const address = deployOperation(state, 'op', op, maintainer);
      const unsigned = new MaintenanceUpdate(
        address,
        [new VerifierKeyRemove('op', new ContractOperationVersion('v3'))],
        state.ledger.index(address)!.maintenanceAuthority.counter
      );
      const signature = signData(maintainer, unsigned.dataToSign);
      const checkSignedWith = (used: Signature, verifySignatures: boolean) =>
        check(
          Transaction.fromParts(
            LOCAL_TEST_NETWORK_ID,
            undefined,
            undefined,
            testIntents([], [unsigned.addSignature(0n, used)], [], state.time)
          ),
          strictnessWith({ verifySignatures }),
          state.ledger,
          state.time
        );

      expect(checkSignedWith(signature, true)).not.toThrow();
      expect(checkSignedWith(corruptSignature(signature), true)).toThrow(/signature for key id 0 invalid for contract/);
      expect(checkSignedWith(corruptSignature(signature), false)).not.toThrow();
    });

    /**
     * @given A Dust registration with a good or a corrupted signature
     * @when Checking it with verifySignatures on and off
     * @then Only the corrupted signature should be refused, and only when the flag is on
     */
    test('should decide whether a bad Dust registration signature is refused', () => {
      const nightKey = sampleSigningKey();
      const dustAddress = sampleDustSecretKey().publicKey;
      const intent = Intent.new(plus1Hour(time));
      const register = (signature?: Signature) => {
        intent.dustActions = new DustActions<SignatureEnabled, PreProof>(
          SignatureMarker.signature,
          ProofMarker.preProof,
          time,
          [],
          [
            new DustRegistration(
              SignatureMarker.signature,
              signatureVerifyingKey(nightKey),
              dustAddress,
              0n,
              signature && new SignatureEnabled(signature)
            )
          ]
        );
      };
      register();
      const signature = signData(nightKey, intent.signatureData(1));
      const checkSignedWith = (used: Signature, verifySignatures: boolean) => {
        register(used);
        return check(
          Transaction.fromParts(LOCAL_TEST_NETWORK_ID, undefined, undefined, intent),
          strictnessWith({ verifySignatures })
        );
      };

      expect(checkSignedWith(signature, true)).not.toThrow();
      expect(checkSignedWith(corruptSignature(signature), true)).toThrow(
        'failed to verify signature of dust registration'
      );
      expect(checkSignedWith(corruptSignature(signature), false)).not.toThrow();
    });

    describe('on an unshielded offer', () => {
      const ownerKey = sampleSigningKey();
      const owner = signatureVerifyingKey(ownerKey);
      const spend = (sign: (signatureData: Uint8Array) => Signature[]) => {
        const intent = Intent.new(plus1Hour(time));
        intent.guaranteedUnshieldedOffer = UnshieldedOffer.new(
          [{ value: 100n, owner, type: DEFAULT_TOKEN_TYPE, intentHash: sampleIntentHash(), outputNo: 0 }],
          [],
          []
        );
        const signatures = sign(intent.signatureData(1)).map((signature) => new SignatureEnabled(signature));
        intent.guaranteedUnshieldedOffer = intent.guaranteedUnshieldedOffer!.addSignatures(signatures);
        return Transaction.fromParts(LOCAL_TEST_NETWORK_ID, undefined, undefined, intent);
      };

      /**
       * @given A bound spend signed by the owner of its input
       * @when Checking it
       * @then Should be accepted
       */
      test('should accept a bound spend signed by its owner', () => {
        const tx = spend((data) => [signData(ownerKey, data)]);

        expect(check(tx.bind(), strictnessWith({}))).not.toThrow();
      });

      /**
       * @given A spend that is corruptly signed, signed for other data, signed by another key or not signed
       * @when Checking it bound, with verifySignatures on and off, and unbound
       * @then Should be refused once bound whatever the flag says, and not before
       */
      test.each<[string, (data: Uint8Array) => Signature[], string]>([
        [
          'a corrupted signature',
          (data) => [corruptSignature(signData(ownerKey, data))],
          'signature verification failed for supplied intent'
        ],
        [
          'a signature of other data',
          () => [signData(ownerKey, new Uint8Array(32))],
          'signature verification failed for supplied intent'
        ],
        [
          'a signature by another key',
          (data) => [signData(sampleSigningKey(), data)],
          'signature verification failed for supplied intent'
        ],
        ['no signature', () => [], 'mismatch between number of inputs (1) and signatures (0)']
      ])('should refuse a bound spend with %s regardless of the flag', (_, sign, error) => {
        const tx = spend(sign);

        expect(check(tx.bind(), strictnessWith({ verifySignatures: true }))).toThrow(error);
        expect(check(tx.bind(), strictnessWith({ verifySignatures: false }))).toThrow(error);
        expect(check(tx, strictnessWith({ verifySignatures: true }))).not.toThrow();
      });
    });
  });
});

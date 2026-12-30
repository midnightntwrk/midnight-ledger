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

import '@/setup-proving';
import {
  type ContractAddress,
  ContractOperation,
  ContractOperationVersionedVerifierKey,
  sampleSigningKey,
  Transaction,
  VerifierKeyInsert
} from '@midnightntwrk/ledger';
import { useWasmProving } from '@/config';
import { prove } from '@/proof-provider';
import { TestResource } from '@/test-objects';
import { TestState } from '@/test/utils/TestState';
import {
  applyMaintenanceUpdate,
  deployOperation,
  firstCall,
  noopCallTx,
  unbalancedStrictness
} from '@/test/utils/contracts';

/**
 * Proves a one-`noop` call against each circuit in `resources/circuits`. The WASM ledger has no
 * `proof-verifying`, so applying checks a proof's shape only; `proving_versions.rs` verifies the same calls.
 */
describe('Ledger API - ContractCalls [@slow][@proving]', () => {
  // The WASM prover is zkir-v4 alone; older IR is only proven by the proof server.
  const circuits = TestResource.circuits().filter(({ proofVersion }) => !useWasmProving || proofVersion === 'V4');
  const PROOF_SHAPE = {
    V2: /^V2\(Proof\(\[[^\]]+\]\)\)$/,
    V3: /^V3\(Proof\(\[[^\]]+\]\)\)$/,
    V4: /^V4\(Proof \{ bytes: \[[^\]]+\], accumulators: \[\] \}\)$/
  };

  describe.each(circuits)('against the $name circuit, keyed with a verifier-key[v$verifierKeyVersion]', (circuit) => {
    let state: TestState;
    let op: ContractOperation;
    let addr: ContractAddress;

    beforeEach(() => {
      state = TestState.new();
      op = new ContractOperation();
      op.verifierKey = TestResource.circuit(circuit.name).verifierKey;
      addr = deployOperation(state, circuit.name, op);
    });

    /**
     * @given A deployed operation keyed with a verifier key of this version and an unproven noop call
     * @when Proving it and applying it
     * @then Should yield a proof of the version that goes with the key, and succeed
     */
    test(`should prove a call as a ${circuit.proofVersion} proof and apply it`, async () => {
      const proven = await prove(noopCallTx(state, addr, circuit.name, op, circuit.name));

      expect(firstCall(proven).proof.toString(true)).toMatch(PROOF_SHAPE[circuit.proofVersion]);
      state.assertApply(proven, unbalancedStrictness());
    });

    /**
     * @given A proven call
     * @when Serializing and deserializing it
     * @then Should keep its string representation and still apply
     */
    test('should survive a serialization round trip', async () => {
      const proven = await prove(noopCallTx(state, addr, circuit.name, op, circuit.name));

      const deserialized = Transaction.deserialize('signature', 'proof', 'pre-binding', proven.serialize());

      expect(deserialized.toString()).toEqual(proven.toString());
      state.assertApply(deserialized, unbalancedStrictness());
    });

    /**
     * @given An unproven call
     * @when Proving and binding it
     * @then Should cost no more in fees than the unproven call was estimated at
     */
    test('should cost no more in fees once proven than estimated before proving', async () => {
      const unproven = noopCallTx(state, addr, circuit.name, op, circuit.name);

      const proven = await prove(unproven);

      expect(proven.bind().fees(state.ledger.parameters)).toBeLessThanOrEqual(unproven.fees(state.ledger.parameters));
    });
  });

  /**
   * @given A contract deployed with a verifier-key[v7], then given a verifier-key[v8] by a maintenance update
   * @when Proving a call against the circuit of each key
   * @then Should yield a V3 and a V4 proof, and apply both
   */
  test.skipIf(useWasmProving)('should prove a call against either circuit of an upgraded operation', async () => {
    const [OLD, NEW] = ['ir-3.1', 'ir-4.0'] as const;
    const ENTRY_POINT = 'op';
    const state = TestState.new();
    const maintainer = sampleSigningKey();
    const deployed = new ContractOperation();
    deployed.verifierKey = TestResource.circuit(OLD).verifierKey;
    const addr = deployOperation(state, ENTRY_POINT, deployed, maintainer);

    const newKey = new ContractOperationVersionedVerifierKey('v5', TestResource.circuit(NEW).verifierKey);
    const update = applyMaintenanceUpdate(state, addr, [new VerifierKeyInsert(ENTRY_POINT, newKey)], maintainer);
    expect(update.type).toEqual('success');
    const upgraded = state.ledger.index(addr)!.operation(ENTRY_POINT)!;

    const viaOld = await prove(noopCallTx(state, addr, ENTRY_POINT, upgraded, OLD));
    expect(firstCall(viaOld).proof.toString(true)).toMatch(PROOF_SHAPE.V3);
    state.assertApply(viaOld, unbalancedStrictness());

    const viaNew = await prove(noopCallTx(state, addr, ENTRY_POINT, upgraded, NEW));
    expect(firstCall(viaNew).proof.toString(true)).toMatch(PROOF_SHAPE.V4);
    state.assertApply(viaNew, unbalancedStrictness());
  });

  /**
   * @given An unproven call to the IR 4.0 circuit, carrying an inner proof the circuit does not read
   * @when Proving it
   * @then Should be rejected by the prover for the unconsumed witness
   */
  test('should refuse to prove a call whose inner proofs the circuit does not consume', async () => {
    const CIRCUIT = 'ir-4.0';
    const state = TestState.new();
    const op = new ContractOperation();
    op.verifierKey = TestResource.circuit(CIRCUIT).verifierKey;
    const addr = deployOperation(state, CIRCUIT, op);
    const withInnerProof = noopCallTx(state, addr, CIRCUIT, op, CIRCUIT, [new Uint8Array([1, 2, 3])]);

    await expect(prove(withInnerProof)).rejects.toThrow(/Expected 0 proof witnesses .*received 1/);
  });
});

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
import { type ContractAddress, ContractOperation, Transaction } from '@midnightntwrk/ledger';
import { useWasmProving } from '@/config';
import { prove } from '@/proof-provider';
import { TestResource } from '@/test-objects';
import { TestState } from '@/test/utils/TestState';
import { deployOperation, firstCall, noopCallTx, unbalancedStrictness } from '@/test/utils/contracts';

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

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
  type Bindingish,
  DustActions,
  type DustSpend,
  Intent,
  type PreBinding,
  type PreProof,
  type Proofish,
  type SignatureEnabled,
  Transaction,
  updatedValue,
  WellFormedStrictness
} from '@midnightntwrk/ledger';
import { prove } from '@/proof-provider';
import { INITIAL_NIGHT_AMOUNT, initialParameters, LOCAL_TEST_NETWORK_ID } from '@/test-objects';
import { plus1Hour } from '@/test-utils';
import { generateSampleDust } from '@/test/utils/dust';
import { ProofMarker, SignatureMarker } from '@/test/utils/Markers';
import { type TestState } from '@/test/utils/TestState';

describe('Ledger API - DustSpend [@slow][@proving]', () => {
  const PROOF_SHAPE = /^V4\(Proof \{ bytes: \[[^\]]+\], accumulators: \[\] \}\)$/;

  let state: TestState;
  let unproven: Transaction<SignatureEnabled, PreProof, PreBinding>;

  const spendOf = <P extends Proofish, B extends Bindingish>(tx: Transaction<SignatureEnabled, P, B>): DustSpend<P> =>
    [...tx.intents!.values()][0].dustActions!.spends[0];

  beforeEach(() => {
    state = generateSampleDust(INITIAL_NIGHT_AMOUNT);
    const utxo = state.dust.utxos[0];
    const value = updatedValue(
      utxo.ctime,
      utxo.initialValue,
      state.dust.generationInfo(utxo)!,
      state.time,
      initialParameters
    );
    const [dust, spend] = state.dust.spend(state.dustKey.secretKey, utxo, value, state.time);
    state.dust = dust;
    const intent = Intent.new(plus1Hour(state.time));
    intent.dustActions = new DustActions(SignatureMarker.signature, ProofMarker.preProof, state.time, [spend], []);
    unproven = Transaction.fromPartsRandomized(LOCAL_TEST_NETWORK_ID, undefined, undefined, intent);
  });

  /**
   * @given An unproven transaction whose one Dust spend pays its fees
   * @when Proving it and applying it with balancing enforced
   * @then Should yield a V4 proof without accumulators around the same spend, and succeed
   */
  test('should prove a spend paying its own fees and apply it', async () => {
    const proven = await prove(unproven);

    expect(spendOf(proven).proof.toString(true)).toMatch(PROOF_SHAPE);
    expect(spendOf(proven).vFee).toEqual(spendOf(unproven).vFee);
    expect(spendOf(proven).oldNullifier).toEqual(spendOf(unproven).oldNullifier);
    expect(spendOf(proven).newCommitment).toEqual(spendOf(unproven).newCommitment);
    state.assertApply(proven, new WellFormedStrictness());
  });

  /**
   * @given A proven Dust spend
   * @when Serializing and deserializing its transaction
   * @then Should keep its string representation and still apply
   */
  test('should survive a serialization round trip', async () => {
    const proven = await prove(unproven);

    const deserialized = Transaction.deserialize('signature', 'proof', 'pre-binding', proven.serialize());

    expect(deserialized.toString()).toEqual(proven.toString());
    state.assertApply(deserialized, new WellFormedStrictness());
  });

  /**
   * @given An unproven Dust spend
   * @when Proving and binding it
   * @then Should cost no more in fees than mock proving it says
   */
  test('should cost no more in fees than its mock proof', async () => {
    const proven = await prove(unproven);

    const fees = proven.bind().fees(state.ledger.parameters);

    expect(fees).toBeLessThanOrEqual(unproven.mockProve().fees(state.ledger.parameters));
  });
});

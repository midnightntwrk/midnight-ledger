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

import { prove } from '@/proof-provider';
import { Static } from '@/test-objects';
import '@/setup-proving';
import { assertSerializationSuccess } from '@/test-utils';
import { BindingMarker, ProofMarker, SignatureMarker } from '@/test/utils/Markers';

describe('Ledger API - ProofErasedTransaction [@slow][@proving]', () => {
  /**
   * @given A transaction with guaranteed and fallible offers and contract deploys
   * @when Erasing its proofs before and after proving
   * @then Should yield the same proof-erased transaction
   */
  test('should erase to the same transaction before and after proving', async () => {
    const unproven = Static.unprovenTransactionGuaranteedAndFallibleAndContractCalls();
    const proven = await prove(unproven);
    const erased = proven.eraseProofs();

    expect(erased.serialize()).toEqual(unproven.eraseProofs().serialize());
    expect(erased.serialize().length).toBeLessThan(proven.serialize().length);
    expect(erased.identifiers()).toEqual(proven.identifiers());
    assertSerializationSuccess(erased, SignatureMarker.signature, ProofMarker.noProof, BindingMarker.noBinding);
  });
});

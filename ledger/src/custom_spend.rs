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

//! The ledger's custom spend logic rules on contract calls: which shielded
//! mints it accepts, and which shielded types a public balance takes.

use crate::error::MalformedTransaction;
use crate::structure::{ContractCall, ProofKind};
use coin_structure::coin::TokenType;
use storage::db::DB;

/// Refuses a shielded mint whose descriptor the ledger does not define:
/// anything but mode 1, version 1, with a canonical payload.
pub(crate) fn check_mints<'a, P: ProofKind<D> + 'a, D: DB>(
    calls: impl IntoIterator<Item = &'a ContractCall<P, D>>,
) -> Result<(), MalformedTransaction<D>> {
    for call in calls {
        for transcript in call
            .guaranteed_transcript
            .iter()
            .chain(call.fallible_transcript.iter())
        {
            for (mint_key, _) in transcript.effects.shielded_mints.clone() {
                if let Some(descriptor) = mint_key.descriptor()
                    && !descriptor.is_defined()
                {
                    return Err(MalformedTransaction::UndefinedSpendRule(*descriptor));
                }
            }
        }
    }
    Ok(())
}

/// Refuses a call that moves a shielded type into or out of a public
/// balance, in either transcript, unless the call carries a preimage that
/// derives the type, with no descriptor. A guarded type (mode 1) or one of
/// an unknown mode never enters or leaves a public balance.
pub(crate) fn check_public_balances<P: ProofKind<D>, D: DB>(
    call: &ContractCall<P, D>,
) -> Result<(), MalformedTransaction<D>> {
    for transcript in call
        .guaranteed_transcript
        .iter()
        .chain(call.fallible_transcript.iter())
    {
        for (token_type, _) in transcript
            .effects
            .unshielded_inputs
            .clone()
            .into_iter()
            .chain(transcript.effects.unshielded_outputs.clone())
        {
            let TokenType::Shielded(token_type) = token_type else {
                continue;
            };
            let preimage = call.shielded_token_type_preimages.get(&token_type).ok_or(
                MalformedTransaction::MissingShieldedTokenTypePreimage {
                    address: call.address,
                    token_type,
                },
            )?;
            if preimage.token_type() != token_type {
                return Err(MalformedTransaction::ShieldedTokenTypePreimageMismatch(
                    token_type,
                ));
            }
            if preimage.descriptor.is_some() {
                return Err(MalformedTransaction::GuardedTypeInPublicBalance(token_type));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::structure::{Intent, StandardTransaction, Transaction};
    use crate::verify::WellFormedStrictness;
    use base_crypto::cost_model::RunningCost;
    use base_crypto::hash::HashOutput;
    use base_crypto::time::Timestamp;
    use coin_structure::coin::{ShieldedTokenType, TokenType};
    use coin_structure::contract::ContractAddress;
    use coin_structure::custom_spend::{ShieldedTokenTypePreimage, SpendRuleDescriptor};
    use onchain_runtime::context::{Effects, ShieldedMintKey};
    use onchain_runtime::transcript::Transcript;
    use rand::{Rng, SeedableRng, rngs::StdRng};
    use storage::arena::Sp;
    use storage::db::InMemoryDB;
    use storage::storage::{HashMap, Map};
    use transient_crypto::commitment::Pedersen;

    type D = InMemoryDB;
    type Call = ContractCall<(), D>;

    fn transcript(effects: Effects<D>) -> Sp<Transcript<D>, D> {
        Sp::new(Transcript {
            gas: RunningCost::ZERO,
            effects,
            program: storage::storage::Array::new(),
            version: None,
        })
    }

    /// A call at `address` with `effects` in its fallible transcript (or its
    /// guaranteed one, if `guaranteed`), carrying `preimages`.
    fn call(
        rng: &mut StdRng,
        address: ContractAddress,
        effects: Effects<D>,
        guaranteed: bool,
        preimages: &[ShieldedTokenTypePreimage],
    ) -> Call {
        let t = Some(transcript(effects));
        ContractCall {
            address,
            entry_point: rng.r#gen(),
            guaranteed_transcript: if guaranteed { t.clone() } else { None },
            fallible_transcript: if guaranteed { None } else { t },
            communication_commitment: rng.r#gen(),
            proof: (),
            shielded_token_type_preimages: preimages
                .iter()
                .fold(Map::new(), |m, p| m.insert(p.token_type(), *p)),
        }
    }

    fn minting(descriptor: Option<SpendRuleDescriptor>, domain_sep: HashOutput) -> Effects<D> {
        Effects {
            shielded_mints: HashMap::new().insert(ShieldedMintKey(domain_sep, descriptor), 100),
            ..Default::default()
        }
    }

    /// Moves `token_type` into the balance (an `unshielded_inputs` effect),
    /// or out of it.
    fn moving(token_type: ShieldedTokenType, into: bool) -> Effects<D> {
        let effect = HashMap::new().insert(TokenType::Shielded(token_type), 5);
        if into {
            Effects {
                unshielded_inputs: effect,
                ..Default::default()
            }
        } else {
            Effects {
                unshielded_outputs: effect,
                ..Default::default()
            }
        }
    }

    fn descriptor(mode: u8, version: u8, payload: [u8; 32]) -> SpendRuleDescriptor {
        SpendRuleDescriptor {
            mode,
            version,
            payload: HashOutput(payload),
        }
    }

    fn preimage(
        rng: &mut StdRng,
        descriptor: Option<SpendRuleDescriptor>,
    ) -> ShieldedTokenTypePreimage {
        ShieldedTokenTypePreimage {
            contract_address: ContractAddress(HashOutput(rng.r#gen())),
            domain_sep: HashOutput(rng.r#gen()),
            descriptor,
        }
    }

    #[test]
    fn only_defined_descriptors_are_minted() {
        let mut rng = StdRng::seed_from_u64(0x31);
        let address = rng.r#gen();
        for d in [
            None,
            Some(SpendRuleDescriptor::guard(HashOutput([1u8; 32]))),
        ] {
            let effects = minting(d, rng.r#gen());
            let calls = [call(&mut rng, address, effects, false, &[])];
            assert!(check_mints::<_, D>(&calls).is_ok(), "{d:?}");
        }
        let undefined = [
            // Mode 2, a contract call, is not enabled.
            descriptor(2, 1, [1u8; 32]),
            // Mode 1 has no version 2.
            descriptor(1, 2, [1u8; 32]),
            descriptor(0, 0, [0u8; 32]),
            // No key hash is above the field modulus.
            descriptor(1, 1, [0xff; 32]),
        ];
        for d in undefined {
            let effects = minting(Some(d), rng.r#gen());
            let calls = [
                call(&mut rng, address, Effects::default(), false, &[]),
                call(&mut rng, address, effects, true, &[]),
            ];
            assert!(
                matches!(
                    check_mints(&calls),
                    Err(MalformedTransaction::UndefinedSpendRule(r)) if r == d
                ),
                "{d:?}"
            );
        }
    }

    /// Every shielded type a call moves into or out of a public balance needs
    /// a preimage that derives it, and only an unguarded type may move.
    #[test]
    fn public_balances_take_only_unguarded_types_with_preimages() {
        let mut rng = StdRng::seed_from_u64(0x33);
        let address: ContractAddress = rng.r#gen();
        let unguarded = preimage(&mut rng, None);
        let guarded = preimage(
            &mut rng,
            Some(SpendRuleDescriptor::guard(HashOutput([1u8; 32]))),
        );
        let unknown = preimage(&mut rng, Some(descriptor(2, 1, [1u8; 32])));

        for into in [true, false] {
            for guaranteed in [true, false] {
                let ok = call(
                    &mut rng,
                    address,
                    moving(unguarded.token_type(), into),
                    guaranteed,
                    &[unguarded],
                );
                assert!(check_public_balances::<_, D>(&ok).is_ok());

                let missing = call(
                    &mut rng,
                    address,
                    moving(unguarded.token_type(), into),
                    guaranteed,
                    &[],
                );
                assert!(matches!(
                    check_public_balances(&missing),
                    Err(MalformedTransaction::MissingShieldedTokenTypePreimage { token_type, .. })
                        if token_type == unguarded.token_type()
                ));

                for p in [guarded, unknown] {
                    let refused = call(
                        &mut rng,
                        address,
                        moving(p.token_type(), into),
                        guaranteed,
                        &[p],
                    );
                    assert!(matches!(
                        check_public_balances(&refused),
                        Err(MalformedTransaction::GuardedTypeInPublicBalance(t))
                            if t == p.token_type()
                    ));
                }
            }
        }

        // A preimage must derive the type it is keyed by.
        let mut mismatched = call(
            &mut rng,
            address,
            moving(guarded.token_type(), true),
            false,
            &[],
        );
        mismatched.shielded_token_type_preimages =
            Map::new().insert(guarded.token_type(), unguarded);
        assert!(matches!(
            check_public_balances(&mismatched),
            Err(MalformedTransaction::ShieldedTokenTypePreimageMismatch(t))
                if t == guarded.token_type()
        ));
    }

    /// The balancing check enforces the preimages, whenever balancing is
    /// enforced.
    #[test]
    fn balancing_enforces_public_balance_preimages() {
        let mut rng = StdRng::seed_from_u64(0x34);
        let guarded = preimage(
            &mut rng,
            Some(SpendRuleDescriptor::guard(HashOutput([1u8; 32]))),
        );
        let address = rng.r#gen();
        let deposit = call(
            &mut rng,
            address,
            moving(guarded.token_type(), true),
            false,
            &[guarded],
        );
        let intent = Intent {
            guaranteed_unshielded_offer: None,
            fallible_unshielded_offer: None,
            actions: vec![crate::structure::ContractAction::Call(Sp::new(deposit))].into(),
            dust_actions: None,
            ttl: Timestamp::from_secs(0),
            binding_commitment: Default::default(),
        };
        let stx: StandardTransaction<(), (), Pedersen, D> = StandardTransaction {
            network_id: "local-test".into(),
            intents: HashMap::new().insert(1, intent),
            guaranteed_coins: None,
            fallible_coins: HashMap::new(),
            binding_randomness: Default::default(),
        };
        let _ = Transaction::Standard(stx.clone());
        let enforced = WellFormedStrictness::default();
        assert!(matches!(
            stx.balancing_check(enforced, 0),
            Err(MalformedTransaction::GuardedTypeInPublicBalance(t)) if t == guarded.token_type()
        ));
        let unenforced = WellFormedStrictness {
            enforce_balancing: false,
            ..Default::default()
        };
        assert!(stx.balancing_check(unenforced, 0).is_ok());
    }
}

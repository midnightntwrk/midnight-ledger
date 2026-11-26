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
//! mints it accepts, which types they make guarded, and that no public
//! balance takes a guarded type.

use crate::error::{MalformedTransaction, TransactionInvalid};
use crate::structure::{ContractAction, ContractCall, ProofKind, SignatureKind, StandardTransaction};
use coin_structure::coin::{ShieldedTokenType, TokenType};
use coin_structure::contract::ContractAddress;
use coin_structure::custom_spend::SpendRule;
use onchain_runtime::context::Effects;
use std::collections::HashSet;
use storage::Storable;
use storage::dag_memo::DagMemo;
use storage::db::DB;

/// What the custom spend logic rules need from a transaction's contract
/// calls, gathered from each distinct call and transcript once.
#[derive(Default)]
pub(crate) struct CallRules {
    /// The rule of a shielded mint the ledger does not define, if any.
    pub undefined: Option<SpendRule>,
    /// The guarded types the calls mint.
    pub minted: HashSet<ShieldedTokenType>,
    /// The shielded types the calls move in or out of a public balance.
    pub public: Vec<ShieldedTokenType>,
}

impl CallRules {
    fn add<D: DB>(&mut self, address: ContractAddress, effects: &Effects<D>) {
        for (mint_key, _) in effects.shielded_mints.clone() {
            if self.undefined.is_none() && !mint_key.rule().is_defined() {
                self.undefined = Some(*mint_key.rule());
            }
        }
        self.minted.extend(guarded_mints(address, effects));
        for (token_type, _) in effects
            .unshielded_inputs
            .clone()
            .into_iter()
            .chain(effects.unshielded_outputs.clone())
        {
            if let TokenType::Shielded(token_type) = token_type {
                self.public.push(token_type);
            }
        }
    }

    fn add_call<P: ProofKind<D>, D: DB>(
        &mut self,
        seen: &mut HashSet<(ContractAddress, storage::arena::ArenaHash<D::Hasher>)>,
        call: &ContractCall<P, D>,
    ) {
        for transcript in call
            .guaranteed_transcript
            .iter()
            .chain(call.fallible_transcript.iter())
        {
            // A transcript carries no address, and what a mint issues depends
            // on the caller's, so each is gathered once per address.
            if seen.insert((call.address, transcript.hash())) {
                self.add(call.address, &transcript.effects);
            }
        }
    }

    /// Gathers the rules' inputs from `stx`'s calls.
    pub(crate) fn of<S: SignatureKind<D>, P: ProofKind<D>, B: Storable<D>, D: DB>(
        stx: &StandardTransaction<S, P, B, D>,
    ) -> Self {
        let mut rules = CallRules::default();
        let mut seen = HashSet::new();
        stx.fold_intents(
            &mut DagMemo::<(), D>::new(),
            |_| (),
            |_, action| {
                if let ContractAction::Call(call) = action {
                    rules.add_call(&mut seen, call);
                }
            },
        );
        rules
    }

    /// Gathers the rules' inputs from `calls`.
    #[cfg(test)]
    fn of_calls<'a, P: ProofKind<D> + 'a, D: DB>(
        calls: impl IntoIterator<Item = &'a ContractCall<P, D>>,
    ) -> Self {
        let mut rules = CallRules::default();
        let mut seen = HashSet::new();
        for call in calls {
            rules.add_call(&mut seen, call);
        }
        rules
    }

    /// Refuses a shielded mint whose descriptor the ledger does not define
    /// (anything but mode 2, version 1, with a canonical payload).
    pub(crate) fn check_mints<D: DB>(&self) -> Result<(), MalformedTransaction<D>> {
        match self.undefined {
            Some(rule) => Err(MalformedTransaction::UndefinedSpendRule(rule)),
            None => Ok(()),
        }
    }

    /// Refuses the calls if any of their public-balance effects name a
    /// guarded shielded type, in any segment, fallible or not: a type `zswap`
    /// records as guarded, or one the calls themselves mint with a
    /// descriptor.
    pub(crate) fn check_public_balances<D: DB>(
        &self,
        zswap: &zswap::ledger::State<D>,
    ) -> Result<(), TransactionInvalid<D>> {
        match self
            .public
            .iter()
            .find(|t| self.minted.contains(t) || zswap.is_guarded_type(t))
        {
            Some(t) => Err(TransactionInvalid::GuardedTypeInPublicBalance(*t)),
            None => Ok(()),
        }
    }
}

/// The guarded types a call at `address` mints: those of its shielded mints
/// with a descriptor.
pub(crate) fn guarded_mints<D: DB>(
    address: ContractAddress,
    effects: &Effects<D>,
) -> Vec<ShieldedTokenType> {
    effects
        .shielded_mints
        .clone()
        .into_iter()
        .filter(|(key, _)| key.rule().descriptor().is_some())
        .map(|(key, _)| address.custom_shielded_token_type(key.domain_sep(), key.rule()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use base_crypto::cost_model::RunningCost;
    use base_crypto::hash::HashOutput;
    use coin_structure::contract::ContractAddress;
    use coin_structure::custom_spend::{Descriptor, SpendRule};
    use onchain_runtime::context::ShieldedMintKey;
    use onchain_runtime::transcript::Transcript;
    use rand::{Rng, SeedableRng, rngs::StdRng};
    use storage::arena::Sp;
    use storage::db::InMemoryDB;

    type Call = ContractCall<(), InMemoryDB>;

    fn call(rng: &mut StdRng, address: ContractAddress, effects: Effects<InMemoryDB>) -> Call {
        ContractCall {
            address,
            entry_point: rng.r#gen(),
            guaranteed_transcript: None,
            fallible_transcript: Some(Sp::new(Transcript {
                gas: RunningCost::ZERO,
                effects,
                program: storage::storage::Array::new(),
                version: None,
            })),
            communication_commitment: rng.r#gen(),
            proof: (),
        }
    }

    fn minting(rule: SpendRule, domain_sep: HashOutput) -> Effects<InMemoryDB> {
        Effects {
            shielded_mints: storage::storage::HashMap::new()
                .insert(ShieldedMintKey(domain_sep, rule), 100),
            ..Default::default()
        }
    }

    fn moving_into_balance(token_type: ShieldedTokenType) -> Effects<InMemoryDB> {
        Effects {
            unshielded_inputs: storage::storage::HashMap::new()
                .insert(TokenType::Shielded(token_type), 5),
            ..Default::default()
        }
    }

    #[test]
    fn only_defined_rules_are_minted() {
        let mut rng = StdRng::seed_from_u64(0x31);
        let address = rng.r#gen();
        let defined = [SpendRule::Empty, SpendRule::guard(HashOutput([1u8; 32]))];
        for rule in defined {
            let effects = minting(rule, rng.r#gen());
            let calls = [call(&mut rng, address, effects)];
            assert!(CallRules::of_calls(&calls).check_mints::<InMemoryDB>().is_ok(), "{rule:?}");
        }
        let undefined = [
            // Mode 3 is reserved.
            SpendRule::Descriptor(Descriptor {
                mode: Descriptor::MODE_CONTRACT_CALL,
                version: 1,
                payload: HashOutput([1u8; 32]),
            }),
            // Mode 2 has no version 2.
            SpendRule::Descriptor(Descriptor {
                mode: Descriptor::MODE_GUARD,
                version: 2,
                payload: HashOutput([1u8; 32]),
            }),
            // No key hash is above the field modulus.
            SpendRule::guard(HashOutput([0xff; 32])),
        ];
        for rule in undefined {
            let effects = minting(rule, rng.r#gen());
            let calls = [
                call(&mut rng, address, Effects::default()),
                call(&mut rng, address, effects),
            ];
            assert!(
                matches!(
                    CallRules::of_calls(&calls).check_mints::<InMemoryDB>(),
                    Err(MalformedTransaction::UndefinedSpendRule(r)) if r == rule
                ),
                "{rule:?}"
            );
        }
    }

    #[test]
    fn guarded_mints_derive_the_minted_type() {
        let mut rng = StdRng::seed_from_u64(0x32);
        let address: ContractAddress = rng.r#gen();
        let domain_sep = rng.r#gen();
        let rule = SpendRule::guard(HashOutput([1u8; 32]));
        assert_eq!(
            guarded_mints(address, &minting(rule, domain_sep)),
            vec![address.custom_shielded_token_type(domain_sep, &rule)]
        );
        // An unguarded mint makes no type guarded.
        assert!(guarded_mints(address, &minting(SpendRule::Empty, domain_sep)).is_empty());
    }

    #[test]
    fn no_public_balance_takes_a_guarded_type() {
        let mut rng = StdRng::seed_from_u64(0x33);
        let address: ContractAddress = rng.r#gen();
        let domain_sep = rng.r#gen();
        let rule = SpendRule::guard(HashOutput([1u8; 32]));
        let guarded = address.custom_shielded_token_type(domain_sep, &rule);
        let unguarded = address.custom_shielded_token_type(domain_sep, &SpendRule::Empty);
        let blank = zswap::ledger::State::<InMemoryDB>::new();
        let recorded = blank.add_guarded_type(guarded);

        // Unguarded types move freely, whatever is recorded.
        let calls = [call(&mut rng, address, moving_into_balance(unguarded))];
        assert!(CallRules::of_calls(&calls).check_public_balances(&recorded).is_ok());

        // A recorded guarded type is refused, in or out of a balance.
        let calls = [call(&mut rng, address, moving_into_balance(guarded))];
        assert!(CallRules::of_calls(&calls).check_public_balances(&blank).is_ok());
        assert!(matches!(
            CallRules::of_calls(&calls).check_public_balances(&recorded),
            Err(TransactionInvalid::GuardedTypeInPublicBalance(t)) if t == guarded
        ));
        let out = Effects {
            unshielded_outputs: storage::storage::HashMap::new()
                .insert(TokenType::Shielded(guarded), 5),
            ..Default::default()
        };
        let calls = [call(&mut rng, address, out)];
        assert!(CallRules::of_calls(&calls).check_public_balances(&recorded).is_err());

        // So is a type the same transaction first mints, even by another call.
        let other = rng.r#gen();
        let calls = [
            call(&mut rng, address, minting(rule, domain_sep)),
            call(&mut rng, other, moving_into_balance(guarded)),
        ];
        assert!(matches!(
            CallRules::of_calls(&calls).check_public_balances(&blank),
            Err(TransactionInvalid::GuardedTypeInPublicBalance(t)) if t == guarded
        ));

        // Two contracts with identical transcripts mint different types: the
        // second's is guarded too, though its transcript is the first's.
        let second: ContractAddress = rng.r#gen();
        let second_type = second.custom_shielded_token_type(domain_sep, &rule);
        let effects: Effects<InMemoryDB> = Effects {
            shielded_mints: storage::storage::HashMap::new()
                .insert(ShieldedMintKey(domain_sep, rule), 100),
            unshielded_inputs: storage::storage::HashMap::new()
                .insert(TokenType::Shielded(second_type), 5),
            ..Default::default()
        };
        let transcript = Sp::new(Transcript {
            gas: RunningCost::ZERO,
            effects,
            program: storage::storage::Array::new(),
            version: None,
        });
        let calls: [Call; 2] = [address, second].map(|address| ContractCall {
            address,
            entry_point: onchain_runtime::state::EntryPointBuf(b"mint".to_vec()),
            guaranteed_transcript: None,
            fallible_transcript: Some(transcript.clone()),
            communication_commitment: Default::default(),
            proof: (),
        });
        let rules = CallRules::of_calls(&calls);
        assert!(rules.minted.contains(&second_type));
        assert!(matches!(
            rules.check_public_balances(&blank),
            Err(TransactionInvalid::GuardedTypeInPublicBalance(t)) if t == second_type
        ));
    }
}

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

#[cfg(feature = "proof-verifying")]
use crate::ciphertext_to_field;
#[cfg(any(feature = "proof-verifying", test))]
use crate::compact_slots::*;
use crate::error::MalformedOffer;
#[cfg(any(feature = "proof-verifying", test))]
use crate::filter_invalid;
use crate::structure::*;
#[cfg(feature = "proof-verifying")]
use base_crypto::fab::AlignedValue;
#[cfg(test)]
use coin_structure::contract::ContractAddress;
#[cfg(feature = "proof-verifying")]
use serialize::Deserializable;
#[cfg(feature = "proof-verifying")]
use serialize::tagged_deserialize;
use storage::db::DB;
use storage::db::InMemoryDB;
use storage::{Storable, arena::Sp};
use transient_crypto::commitment::Pedersen;
use transient_crypto::curve::{EmbeddedFr, EmbeddedGroupAffine};
#[cfg(feature = "proof-verifying")]
use transient_crypto::hash::transient_commit;
use transient_crypto::proofs::PARAMS_VERIFIER;
#[cfg(feature = "proof-verifying")]
use transient_crypto::proofs::{ParamsVerifier, VerifierKey};
use transient_crypto::proofs::{Proof, ProofPreimage};
#[cfg(any(feature = "proof-verifying", test))]
use transient_crypto::repr::FieldRepr;
// On nightly this becomes a noop
#[allow(unused_imports)]
use is_sorted::IsSorted;
#[cfg(any(feature = "proof-verifying", test))]
use midnight_onchain_runtime::ops::{Key, Op};
#[cfg(any(feature = "proof-verifying", test))]
use midnight_onchain_runtime::program_fragments::*;
#[cfg(feature = "proof-verifying")]
use midnight_onchain_runtime::result_mode::{ResultModeGather, ResultModeVerify};
#[cfg(any(feature = "proof-verifying", test))]
use midnight_onchain_runtime::state::StateValue;
use std::ops::Add;
use std::ops::Deref;
#[cfg(any(feature = "proof-verifying", test))]
use std::sync::Arc;

#[cfg(feature = "proof-verifying")]
const OUTPUT_VK_RAW: &[u8] = include_bytes!("../static/output.verifier");
#[cfg(feature = "proof-verifying")]
const SPEND_VK_RAW: &[u8] = include_bytes!("../static/spend.verifier");
#[cfg(feature = "proof-verifying")]
const SIGN_VK_RAW: &[u8] = include_bytes!("../static/sign.verifier");

#[cfg(feature = "proof-verifying")]
lazy_static! {
    pub static ref OUTPUT_VK: transient_crypto_2::proofs::VerifierKey =
        serialize::tagged_deserialize(&mut OUTPUT_VK_RAW.to_vec().as_slice())
            .expect("Zswap Output VK should be valid");
    pub static ref SPEND_VK: transient_crypto_2::proofs::VerifierKey =
        serialize::tagged_deserialize(&mut SPEND_VK_RAW.to_vec().as_slice())
            .expect("Zswap Spend VK should be valid");
    pub static ref SIGN_VK: transient_crypto_2::proofs::VerifierKey =
        serialize::tagged_deserialize(&mut SIGN_VK_RAW.to_vec().as_slice())
            .expect("Zswap Sign VK should be valid");
}

#[cfg(feature = "proof-verifying")]
pub fn with_outputs<
    'a,
    A: Iterator<Item = Op<ResultModeGather, D>> + 'a,
    B: Iterator<Item = AlignedValue> + 'a,
    D: DB,
>(
    prog: A,
    mut values: B,
) -> impl Iterator<Item = Op<ResultModeVerify, D>> + 'a {
    filter_invalid(prog).map(move |op| {
        op.translate(|()| {
            values
                .next()
                .expect("must have sufficient values to annotate operations")
        })
    })
}

/// Field-repr length of a `Cell_write` of a [`ContractAddress`] to
/// [`ZSWAP_IDX_CONTRACT_ADDR`], used as `Op::Noop` padding when an input or output
/// is not contract-owned. Depends on the encoding of that slot index, so it is
/// pinned by `test_caddr_op` below.
#[cfg(any(test, feature = "proof-verifying"))]
const CADDR_OP_LEN: u32 = 12;

#[cfg(test)]
#[test]
fn test_caddr_op() {
    let mut repr = Vec::new();
    for op in filter_invalid::<
        ResultModeVerify,
        std::array::IntoIter<Op<ResultModeVerify, InMemoryDB>, 5>,
        InMemoryDB,
    >(
        Cell_write!(
            [Key::Value(ZSWAP_IDX_CONTRACT_ADDR.into())],
            false,
            ContractAddress,
            ContractAddress::default()
        )
        .into_iter(),
    ) {
        op.field_repr(&mut repr);
    }
    assert_eq!(repr.len(), CADDR_OP_LEN as usize);
}

/// The zswap circuits predate inner proofs, so their proofs carry no
/// accumulators. Any present were added after proving, and would otherwise
/// ride along unchecked.
#[cfg(feature = "proof-verifying")]
fn legacy_proof(proof: &Proof) -> Result<transient_crypto_2::proofs::Proof, MalformedOffer> {
    if !proof.accumulators.is_empty() {
        return Err(MalformedOffer::InvalidProof(anyhow::anyhow!(
            "zswap proof carries deferred accumulators"
        )));
    }
    Ok(transient_crypto_2::proofs::Proof(proof.bytes.clone()))
}

impl AuthorizedClaim<Proof> {
    #[cfg(not(feature = "proof-verifying"))]
    pub fn well_formed(&self) -> Result<(), MalformedOffer> {
        Ok(())
    }

    #[cfg(feature = "proof-verifying")]
    pub fn well_formed(&self) -> Result<(), MalformedOffer> {
        use storage::db::InMemoryDB;

        let prog: [Op<ResultModeVerify, InMemoryDB>; 5] = Cell_write!(
            [Key::Value(ZSWAP_IDX_PUBLIC_KEY.into())],
            false,
            CoinPublicKey,
            self.recipient
        );
        let mut statement = vec![transient_commit(&self.coin, 0u8.into())];
        for op in filter_invalid(prog.iter().cloned()) {
            op.field_repr(&mut statement);
        }
        SIGN_VK
            .verify(
                &transient_crypto_2::proofs::PARAMS_VERIFIER,
                &legacy_proof(&self.proof)?,
                statement.into_iter().map(|f| {
                    transient_crypto_2::curve::Fr::from_le_bytes(&f.as_le_bytes())
                        .expect("Fr round-trip")
                }),
            )
            .map_err(|e| MalformedOffer::InvalidProof(anyhow::anyhow!("{e}")))
    }
}

impl<D: DB> Input<Proof, D> {
    #[cfg(not(feature = "proof-verifying"))]
    pub fn well_formed(&self, _segment: u16) -> Result<(), MalformedOffer> {
        Ok(())
    }

    #[instrument]
    #[cfg(feature = "proof-verifying")]
    pub fn well_formed(&self, segment: u16) -> Result<(), MalformedOffer> {
        // The proof's accumulator count says which spend circuit proved it:
        // none for the plain circuit, one for the guarded circuit.
        let guarded = match &self.proof.accumulators[..] {
            [] => false,
            [acc] => {
                if bool::from(group::prime::PrimeCurveAffine::is_identity(&acc.lhs)) {
                    return Err(MalformedOffer::InvalidProof(anyhow::anyhow!(
                        "a guarded spend's accumulator must not be the identity"
                    )));
                }
                true
            }
            _ => {
                return Err(MalformedOffer::InvalidProof(anyhow::anyhow!(
                    "a spend proof carries at most one accumulator"
                )));
            }
        };
        if !guarded && self.named_output.is_some() {
            return Err(MalformedOffer::InvalidProof(anyhow::anyhow!(
                "a plain spend names no output"
            )));
        }
        crate::spend_ir::spend_vk(guarded)
            .verify(
                &PARAMS_VERIFIER,
                &self.proof,
                self.spend_statement(segment, guarded).into_iter(),
            )
            .map_err(MalformedOffer::InvalidProof)
    }
}

impl<P: Storable<D>, D: DB> Input<P, D> {
    #[cfg(feature = "proof-verifying")]
    pub(crate) fn spend_statement(
        &self,
        segment: u16,
        guarded: bool,
    ) -> Vec<transient_crypto::curve::Fr> {
        let mut prog = Vec::new();
        prog.extend::<[Op<ResultModeGather, InMemoryDB>; 6]>(HistoricMerkleTree_check_root!(
            [Key::Value(ZSWAP_IDX_MERKLE_TREE.into())],
            false,
            32,
            [u8; 32],
            self.merkle_tree_root
        ));
        prog.extend(Set_insert!(
            [Key::Value(ZSWAP_IDX_NULLIFIERS.into())],
            false,
            [u8; 32],
            self.nullifier
        ));
        match &self.contract_address {
            Some(addr) => prog.extend(Cell_write!(
                [Key::Value(ZSWAP_IDX_CONTRACT_ADDR.into())],
                false,
                ContractAddress,
                *addr.deref()
            )),
            None => prog.push(Op::Noop { n: CADDR_OP_LEN }),
        }
        let mut outputs = vec![true.into()];
        if guarded {
            prog.extend(Cell_read!(
                [Key::Value(crate::construct::ZSWAP_IDX_RESERVED.into())],
                false,
                (Fr, Fr, Fr, Fr)
            ));
            outputs.push(crate::construct::reserved_value());
        }
        let mut statement = vec![0.into()];
        for op in with_outputs(prog.into_iter(), outputs.into_iter()) {
            op.field_repr(&mut statement);
        }
        if guarded {
            statement.extend(crate::construct::named_output_fields(
                self.named_output.as_deref(),
            ));
        }
        let mut tail: Vec<Op<ResultModeGather, InMemoryDB>> = Vec::new();
        tail.extend(Cell_read!(
            [Key::Value(ZSWAP_IDX_SEGMENT.into())],
            false,
            u16
        ));
        tail.extend(Cell_write!(
            [Key::Value(ZSWAP_IDX_VALUE_COM.into())],
            false,
            (Fr, Fr),
            self.value_commitment.0
        ));
        for op in with_outputs(tail.into_iter(), [segment.into()].into_iter()) {
            op.field_repr(&mut statement);
        }
        statement
    }
}

impl<D: DB> Input<(), D> {
    #[instrument]
    pub fn well_formed(&self, _segment: u16) -> Result<(), MalformedOffer> {
        Ok(())
    }
}

impl<D: DB> Output<Proof, D> {
    #[cfg(not(feature = "proof-verifying"))]
    pub fn well_formed(&self, _segment: u16) -> Result<(), MalformedOffer> {
        if let (Some(address), Some(ciphertext)) = (self.contract_address.clone(), &self.ciphertext)
        {
            return Err(MalformedOffer::ContractSentCiphertext {
                address: *address.deref(),
                ciphertext: Box::new(ciphertext.deref().clone()),
            });
        }
        Ok(())
    }

    #[instrument]
    #[cfg(feature = "proof-verifying")]
    pub fn well_formed(&self, segment: u16) -> Result<(), MalformedOffer> {
        if let (Some(address), Some(ciphertext)) = (self.contract_address.clone(), &self.ciphertext)
        {
            return Err(MalformedOffer::ContractSentCiphertext {
                address: *address.deref(),
                ciphertext: Box::new(ciphertext.deref().clone()),
            });
        }
        let mut prog = Vec::new();
        prog.extend::<[Op<_, InMemoryDB>; 17]>(HistoricMerkleTree_insert_hash!(
            [Key::Value(ZSWAP_IDX_MERKLE_TREE.into())],
            false,
            32,
            [u8; 32],
            self.coin_com
        ));
        match &self.contract_address {
            Some(addr) => prog.extend(Cell_write!(
                [Key::Value(ZSWAP_IDX_CONTRACT_ADDR.into())],
                false,
                ContractAddress,
                addr.deref()
            )),
            None => prog.push(Op::Noop { n: CADDR_OP_LEN }),
        }
        prog.extend(Cell_read!(
            [Key::Value(ZSWAP_IDX_SEGMENT.into())],
            false,
            u16
        ));
        prog.extend(Cell_write!(
            [Key::Value(ZSWAP_IDX_VALUE_COM.into())],
            false,
            (Fr, Fr),
            self.value_commitment.0
        ));
        let msg = match &self.ciphertext {
            Some(ciph) => ciphertext_to_field(ciph),
            None => 0.into(),
        };
        let mut statement = vec![msg];
        for op in with_outputs(prog.into_iter(), [segment.into()].into_iter()) {
            op.field_repr(&mut statement);
        }
        OUTPUT_VK
            .verify(
                &transient_crypto_2::proofs::PARAMS_VERIFIER,
                &legacy_proof(&self.proof)?,
                statement.into_iter().map(|f| {
                    transient_crypto_2::curve::Fr::from_le_bytes(&f.as_le_bytes())
                        .expect("Fr round-trip")
                }),
            )
            .map_err(|e| MalformedOffer::InvalidProof(anyhow::anyhow!("{e}")))
    }
}

impl<D: DB> Output<(), D> {
    #[instrument]
    pub fn well_formed(&self, _segment: u16) -> Result<(), MalformedOffer> {
        if let (Some(address), Some(ciphertext)) = (self.contract_address.clone(), &self.ciphertext)
        {
            return Err(MalformedOffer::ContractSentCiphertext {
                address: *address.deref(),
                ciphertext: Box::new(ciphertext.deref().clone()),
            });
        }
        Ok(())
    }
}

impl<D: DB> Transient<Proof, D> {
    pub fn well_formed(&self, segment: u16) -> Result<(), MalformedOffer> {
        self.as_input().well_formed(segment)?;
        self.as_output().well_formed(segment)?;
        Ok(())
    }
}

impl<D: DB> Transient<(), D> {
    pub fn well_formed(&self, segment: u16) -> Result<(), MalformedOffer> {
        self.as_input().well_formed(segment)?;
        self.as_output().well_formed(segment)?;
        Ok(())
    }
}

/// Each named output is an output or transient of the offer, named by no
/// other input or transient. Linear in the offer's distinct nodes, as an
/// offer can repeat one input many times over.
fn named_outputs_check<P: Storable<D>, D: DB>(offer: &Offer<P, D>) -> Result<(), MalformedOffer> {
    let named: Vec<(coin_structure::coin::Commitment, u128)> = offer
        .inputs
        .distinct_values()
        .into_iter()
        .filter_map(|(i, n)| i.named_output.as_deref().map(|com| (*com, n)))
        .chain(
            offer
                .transient
                .distinct_values()
                .into_iter()
                .filter_map(|(t, n)| t.named_output.as_deref().map(|com| (*com, n))),
        )
        .collect();
    if named.is_empty() {
        return Ok(());
    }
    let outputs: std::collections::HashSet<coin_structure::coin::Commitment> = offer
        .outputs
        .distinct_values()
        .into_iter()
        .map(|(o, _)| o.coin_com)
        .chain(
            offer
                .transient
                .distinct_values()
                .into_iter()
                .map(|(t, _)| t.coin_com),
        )
        .collect();
    let mut seen = std::collections::HashSet::new();
    for (com, n) in named {
        if !outputs.contains(&com) {
            return Err(MalformedOffer::NamedOutputNotInOffer(com));
        }
        if n > 1 || !seen.insert(com) {
            return Err(MalformedOffer::NamedOutputNamedTwice(com));
        }
    }
    Ok(())
}

#[allow(unstable_name_collisions)] // is_sorted method by the same name works the same.
fn offer_well_formed_common<P: Ord + Storable<D>, D: DB>(
    offer: &Offer<P, D>,
    segment: u16,
) -> Result<Pedersen, MalformedOffer> {
    if !offer.inputs.iter().is_sorted()
        || !offer.outputs.iter().is_sorted()
        || !offer.transient.iter().is_sorted()
        || !Vec::from(&offer.deltas)
            .windows(2)
            .all(|slice| slice[0].token_type < slice[1].token_type)
        || !offer.deltas.iter().all(|d| d.value != 0)
    {
        warn!("Zswap offer not in normal form");
        return Err(MalformedOffer::NotNormalized);
    }
    named_outputs_check(offer)?;
    let com_unit: Pedersen = Pedersen(EmbeddedGroupAffine::identity());
    let io_com = offer
        .inputs
        .iter()
        .map(|inp| inp.value_commitment)
        .chain(offer.outputs.iter().map(|inp| -inp.value_commitment))
        .chain(
            offer
                .transient
                .iter()
                .map(|io| io.value_commitment_input - io.value_commitment_output),
        )
        .fold(com_unit, Add::add);
    let deltas_com = offer
        .deltas
        .iter()
        .map(|delta| {
            Pedersen::commit(
                &(delta.token_type, segment),
                &<EmbeddedFr as From<i128>>::from(delta.value),
                &0u64.into(),
            )
        })
        .fold(com_unit, Add::add);
    Ok(io_com - deltas_com)
}

impl<D: DB> Offer<Proof, D> {
    #[instrument(skip(self))]
    pub fn well_formed(&self, segment: u16) -> Result<Pedersen, MalformedOffer> {
        // Repeats share proof and statement, so each distinct entry is verified once.
        self.inputs
            .distinct_values()
            .iter()
            .try_for_each(|(i, _)| i.well_formed(segment))?;
        self.outputs
            .distinct_values()
            .iter()
            .try_for_each(|(o, _)| o.well_formed(segment))?;
        self.transient
            .distinct_values()
            .iter()
            .try_for_each(|(t, _)| t.well_formed(segment))?;
        offer_well_formed_common(self, segment)
    }
}

impl<D: DB> Offer<(), D> {
    #[instrument(skip(self))]
    pub fn well_formed(&self, segment: u16) -> Result<Pedersen, MalformedOffer> {
        offer_well_formed_common(self, segment)
    }
}

impl<D: DB> Offer<ProofPreimage, D> {
    #[instrument(skip(self))]
    pub fn well_formed(&self, segment: u16) -> Result<Pedersen, MalformedOffer> {
        offer_well_formed_common(self, segment)
    }
}

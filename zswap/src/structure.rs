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

use crate::ZSWAP_TREE_HEIGHT;
use crate::error::MalformedOffer;
use coin_structure::coin::{
    Commitment, Info as CoinInfo, Nullifier, PublicKey as CoinPublicKey, ShieldedTokenType,
    TokenType, UnshieldedTokenType,
};
use coin_structure::contract::ContractAddress;
use coin_structure::transfer::Recipient;
use derive_where::derive_where;
use itertools::Itertools;
use rand::{CryptoRng, Rng};
use serde::Serialize;
use serialize::{Deserializable, Serializable, Tagged, tag_enforcement_test};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Debug, Formatter};
use std::ops::{Add, Sub};
use std::sync::Arc;
use storage::Storable;
use storage::arena::Sp;
use storage::arena::{ArenaHash, ArenaKey};
use storage::db::DB;
#[cfg(test)]
use storage::db::InMemoryDB;
use storage::storable::Loader;
use storage::storage::Array;
use transient_crypto::commitment::{Pedersen, PedersenRandomness};
use transient_crypto::curve::{EmbeddedGroupAffine, Fr};
use transient_crypto::encryption;
use transient_crypto::merkle_tree::{MerkleTree, MerkleTreeDigest};
use transient_crypto::proofs::{InnerProofWitness, InnerVkWitness, Proof, ProofPreimage};
use transient_crypto::repr::{FieldRepr, FromFieldRepr};

macro_rules! exptfile {
    ($name:literal, $desc:literal) => {
        (
            concat!("zswap/", midnight_ledger_static::version!(), "/", $name),
            base_crypto::data_provider::hexhash(
                &include_bytes!(concat!("../static/", $name, ".sha256"))
                    .split_at(64)
                    .0,
            ),
            $desc,
        )
    };
}

/// Files provided by Midnight's data provider for Zswap.
pub const ZSWAP_EXPECTED_FILES: &[(&str, [u8; 32], &str)] = &[
    exptfile!(
        "spend.prover",
        "zero-knowledge proving key for Zswap inputs"
    ),
    exptfile!(
        "spend.verifier",
        "zero-knowledge verifying key for Zswap inputs"
    ),
    exptfile!("spend.bzkir", "ZKIR source for Zswap inputs"),
    exptfile!(
        "output.prover",
        "zero-knowledge proving key for Zswap outputs"
    ),
    exptfile!(
        "output.verifier",
        "zero-knowledge verifying key for Zswap outputs"
    ),
    exptfile!("output.bzkir", "ZKIR source for Zswap outputs"),
    exptfile!(
        "sign.prover",
        "zero-knowledge proving key for Zswap signing operations"
    ),
    exptfile!(
        "sign.verifier",
        "zero-knowledge verifying key for Zswap signing operations"
    ),
    exptfile!("sign.bzkir", "ZKIR source for Zswap signing operations"),
];

pub(crate) const COIN_CIPHERTEXT_LEN: usize = 6;
#[derive(Debug, Clone, Hash, PartialEq, Eq, PartialOrd, Ord, Serialize, Storable)]
#[storable(base)]
pub struct CoinCiphertext {
    pub c: EmbeddedGroupAffine,
    pub ciph: [Fr; COIN_CIPHERTEXT_LEN],
}

impl Tagged for CoinCiphertext {
    fn tag() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("zswap-coin-ciphertext[v1]")
    }
    fn tag_unique_factor() -> String {
        format!("(embedded-group-affine[v1],array(fr-bls,{COIN_CIPHERTEXT_LEN}))")
    }
}
tag_enforcement_test!(CoinCiphertext);

impl Serializable for CoinCiphertext {
    fn serialize(&self, writer: &mut impl std::io::Write) -> Result<(), std::io::Error> {
        <EmbeddedGroupAffine as Serializable>::serialize(&self.c, writer)?;
        // Because this is unversioned we need not send COIN_CIPHERTEXT_LEN
        for elem in self.ciph {
            <Fr as Serializable>::serialize(&elem, writer)?;
        }
        Ok(())
    }

    fn serialized_size(&self) -> usize {
        EmbeddedGroupAffine::serialized_size(&self.c)
            + self
                .ciph
                .iter()
                .map(Serializable::serialized_size)
                .sum::<usize>()
    }
}

impl Deserializable for CoinCiphertext {
    fn deserialize(
        reader: &mut impl std::io::Read,
        recursive_depth: u32,
    ) -> Result<Self, std::io::Error> {
        let c = EmbeddedGroupAffine::deserialize(reader, recursive_depth)?;
        // See note in `transient_crypto::encryption::SecretKey::decrypt` for why the identity
        // element is excluded.
        if c.is_identity() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "ciphertext challenge may not be the point at infinity",
            ));
        };
        let ciph = {
            let mut res = [Fr::default(); COIN_CIPHERTEXT_LEN];
            for byte in res.iter_mut() {
                *byte = Fr::deserialize(reader, recursive_depth)?;
            }
            res
        };
        Ok(Self { c, ciph })
    }
}

impl CoinCiphertext {
    pub fn new<R: Rng + CryptoRng + ?Sized>(
        rng: &mut R,
        coin: &CoinInfo,
        pk: encryption::PublicKey,
    ) -> CoinCiphertext {
        pk.encrypt(rng, coin)
            .try_into()
            .expect("ciphertext should have ciphertext length")
    }
}

impl TryFrom<encryption::Ciphertext> for CoinCiphertext {
    type Error = ();

    fn try_from(ciph: encryption::Ciphertext) -> Result<Self, ()> {
        if ciph.ciph.len() != COIN_CIPHERTEXT_LEN {
            return Err(());
        }
        let mut arr = [0.into(); COIN_CIPHERTEXT_LEN];
        arr.copy_from_slice(&ciph.ciph);
        Ok(CoinCiphertext {
            c: ciph.c,
            ciph: arr,
        })
    }
}

impl From<CoinCiphertext> for encryption::Ciphertext {
    fn from(ciph: CoinCiphertext) -> encryption::Ciphertext {
        encryption::Ciphertext {
            c: ciph.c,
            ciph: ciph.ciph.to_vec(),
        }
    }
}

// The accessors below decode the `ProofPreimage`s built in `construct.rs`. Inputs and
// outputs share the same trailing preimage layout -- the spent/created `CoinInfo`
// followed by the binding randomness `rc` as the final element -- so the decoding lives
// here once rather than being repeated per type.
//
// NOTE: These are tied to the implementation in construct.rs.

/// The coin encoded in the preimage's inputs, immediately before the binding randomness.
fn preimage_coin(proof: &ProofPreimage) -> CoinInfo {
    let inputs = &proof.inputs;
    CoinInfo::from_field_repr(&inputs[inputs.len() - 1 - CoinInfo::FIELD_SIZE..inputs.len() - 1])
        .expect("coin info must be correct encoded in input preimage")
}

/// The value the preimage moves, as a positive delta. Callers spending value negate it.
fn preimage_delta(proof: &ProofPreimage) -> Delta {
    let coin = preimage_coin(proof);
    Delta {
        token_type: coin.type_,
        value: coin.value.try_into().unwrap_or(i128::MAX),
    }
}

/// The binding randomness `rc`, the last preimage input and a single Fr element.
///
/// If retrieval fails, we return default – this is incorrect, but this should not happen
/// during honest usage, and the alternative is largely to panic.
fn preimage_binding_randomness(proof: &ProofPreimage) -> PedersenRandomness {
    proof
        .inputs
        .last()
        .and_then(|inp| (*inp).try_into().ok())
        .unwrap_or_default()
}

/// The segment the preimage is bound to, written last to the public transcript.
fn preimage_segment(proof: &ProofPreimage) -> Option<u16> {
    proof
        .public_transcript_outputs
        .iter()
        .copied()
        .last()
        .map(TryInto::<u16>::try_into)
        .transpose()
        .unwrap_or(None)
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Serializable, Serialize)]
#[tag = "zswap-authorized-claim[v3]"]
/// A claim to a specific public key, authorized by the user's private key.
pub struct AuthorizedClaim<P> {
    pub coin: CoinInfo,
    pub recipient: CoinPublicKey,
    pub proof: Arc<P>,
}
tag_enforcement_test!(AuthorizedClaim<()>);

impl<P> AuthorizedClaim<P> {
    pub fn erase_proof(&self) -> AuthorizedClaim<()> {
        AuthorizedClaim {
            coin: self.coin,
            recipient: self.recipient,
            proof: Arc::new(()),
        }
    }
}

#[derive(Storable, Serialize)]
#[derive_where(PartialEq, Eq, PartialOrd, Ord, Hash, Clone; P)]
#[tag = "zswap-input[v3]"]
#[storable(db = D)]
pub struct Input<P: Storable<D>, D: DB> {
    pub nullifier: Nullifier,
    pub value_commitment: Pedersen,
    pub contract_address: Option<Sp<ContractAddress, D>>,
    pub merkle_tree_root: MerkleTreeDigest,
    /// The commitment of the spend's named output, which the guarded spend
    /// circuit discloses. It must be an output or transient of the same
    /// offer, named by no other input or transient.
    pub named_output: Option<Sp<Commitment, D>>,
    pub proof: Arc<P>,
}
tag_enforcement_test!(Input<(), InMemoryDB>);

/// Which spend circuit a spend's proof, or proof preimage, is for.
pub trait SpendProof {
    /// Whether the guarded spend circuit proves (or proved) the spend.
    fn is_guarded_spend(&self) -> bool;
}

impl SpendProof for ProofPreimage {
    fn is_guarded_spend(&self) -> bool {
        self.key_location.0 == GUARDED_SPEND_KEY_LOCATION
    }
}

impl SpendProof for Proof {
    /// A guarded spend's proof carries its accumulator; a plain one's none.
    fn is_guarded_spend(&self) -> bool {
        !self.accumulators.is_empty()
    }
}

impl SpendProof for () {
    /// A proof-erased spend counts as plain.
    fn is_guarded_spend(&self) -> bool {
        false
    }
}

/// A guard proof and its guard's verifying key. The guard is a ZKIR inner
/// circuit of size `2^GUARD_K`, so its proofs are over a Poseidon transcript.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardProof {
    /// The guard's key, as [`VerifierKey::original_bytes`] returns it.
    pub verifier_key: Vec<u8>,
    /// The proof's bytes.
    pub proof: Vec<u8>,
}

impl GuardProof {
    /// The guard proof, as a spend's proof preimage carries it.
    pub fn inner_proof(&self) -> InnerProofWitness {
        InnerProofWitness::Direct(self.proof.clone())
    }

    /// The guard's key, as a spend's proof preimage carries it.
    pub fn inner_vk(&self) -> InnerVkWitness {
        InnerVkWitness::Direct(self.verifier_key.clone())
    }
}

/// The payee a spend declares to its guard: a shielded address, or a
/// contract. Change and other self-transfers declare the sender's own
/// address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpendRecipient {
    User {
        coin_key: CoinPublicKey,
        encryption_key: encryption::PublicKey,
    },
    Contract(ContractAddress),
}

impl SpendRecipient {
    /// The recipient a coin commitment names.
    pub fn as_recipient(&self) -> Recipient {
        match self {
            SpendRecipient::User { coin_key, .. } => Recipient::User(*coin_key),
            SpendRecipient::Contract(addr) => Recipient::Contract(*addr),
        }
    }
}

/// What a spend through the guarded circuit needs beyond the coin and its
/// type's preimage.
#[derive(Clone, Debug)]
pub struct GuardedSpend {
    /// The payee the spend declares.
    pub recipient: SpendRecipient,
    /// The named output: a coin paid to `recipient` by an output or transient
    /// of the same offer.
    pub output: Option<CoinInfo>,
    /// The guard proof the coin's type requires. `None` for a coin without a
    /// rule, which the guarded circuit spends with the published accept-all
    /// proof.
    pub guard: Option<GuardProof>,
}

impl<P> Debug for AuthorizedClaim<P> {
    fn fmt(&self, formatter: &mut Formatter) -> fmt::Result {
        write!(
            formatter,
            "<claim of {} of token {:?} for recipient {:?}>",
            self.coin.value, self.coin.type_, self.recipient
        )
    }
}

impl<P: Storable<D>, D: DB> Input<P, D> {
    pub fn erase_proof(&self) -> Input<(), D> {
        Input {
            nullifier: self.nullifier,
            value_commitment: self.value_commitment,
            contract_address: self.contract_address.clone(),
            merkle_tree_root: self.merkle_tree_root,
            named_output: self.named_output.clone(),
            proof: Arc::new(()),
        }
    }
}

impl<D: DB> Input<ProofPreimage, D> {
    pub fn delta(&self) -> Delta {
        preimage_delta(&self.proof)
    }

    pub fn binding_randomness(&self) -> PedersenRandomness {
        preimage_binding_randomness(&self.proof)
    }
}

impl<P: Storable<D>, D: DB> Debug for Input<P, D> {
    fn fmt(&self, formatter: &mut Formatter) -> fmt::Result {
        match &self.contract_address {
            Some(addr) => write!(
                formatter,
                "<shielded input {:?} for: {:?}>",
                self.nullifier, addr
            ),
            None => write!(formatter, "<shielded input {:?}>", self.nullifier),
        }
    }
}

impl<D: DB> Input<ProofPreimage, D> {
    pub fn segment(&self) -> Option<u16> {
        preimage_segment(&self.proof)
    }
}

#[derive(Storable, Serialize)]
#[derive_where(PartialEq, Eq, PartialOrd, Ord, Hash, Clone; P)]
#[tag = "zswap-output[v2]"]
#[storable(db = D)]
pub struct Output<P: Storable<D>, D: DB> {
    pub coin_com: Commitment,
    pub value_commitment: Pedersen,
    pub contract_address: Option<Sp<ContractAddress, D>>,
    pub ciphertext: Option<Sp<CoinCiphertext, D>>,
    pub proof: Arc<P>,
}
tag_enforcement_test!(Output<(), InMemoryDB>);

impl<P: Storable<D>, D: DB> Output<P, D> {
    pub fn erase_proof(&self) -> Output<(), D> {
        Output {
            coin_com: self.coin_com,
            value_commitment: self.value_commitment,
            contract_address: self.contract_address.clone(),
            ciphertext: self.ciphertext.clone(),
            proof: Arc::new(()),
        }
    }
}

impl<D: DB> Output<ProofPreimage, D> {
    pub fn delta(&self) -> Delta {
        // NOTE: negated because outputs remove value from the offer.
        let delta = preimage_delta(&self.proof);
        Delta {
            value: delta.value.saturating_neg(),
            ..delta
        }
    }

    pub fn binding_randomness(&self) -> PedersenRandomness {
        // NOTE: rc negated because output commitments are subtracted
        -preimage_binding_randomness(&self.proof)
    }
    pub fn segment(&self) -> Option<u16> {
        preimage_segment(&self.proof)
    }
}

impl<P: Storable<D>, D: DB> Debug for Output<P, D> {
    fn fmt(&self, formatter: &mut Formatter) -> fmt::Result {
        match &self.contract_address {
            Some(addr) => write!(
                formatter,
                "<shielded output {:?} for: {:?}>",
                self.coin_com, addr
            ),
            None => write!(formatter, "<shielded output {:?}>", self.coin_com),
        }
    }
}

#[derive(Storable, Serialize)]
#[derive_where(PartialOrd, Ord, PartialEq, Eq, Clone; P)]
#[tag = "zswap-transient[v3]"]
#[storable(db = D)]
pub struct Transient<P: Storable<D>, D: DB> {
    pub nullifier: Nullifier,
    pub coin_com: Commitment,
    pub value_commitment_input: Pedersen,
    pub value_commitment_output: Pedersen,
    pub contract_address: Option<Sp<ContractAddress, D>>,
    pub ciphertext: Option<Sp<CoinCiphertext, D>>,
    /// The named output of the transient's spend; see [`Input::named_output`].
    pub named_output: Option<Sp<Commitment, D>>,
    pub proof_input: Arc<P>,
    pub proof_output: Arc<P>,
}
tag_enforcement_test!(Transient<(), InMemoryDB>);

impl<P: Storable<D>, D: DB> Transient<P, D> {
    pub fn erase_proof(&self) -> Transient<(), D> {
        Transient {
            nullifier: self.nullifier,
            coin_com: self.coin_com,
            value_commitment_input: self.value_commitment_input,
            value_commitment_output: self.value_commitment_output,
            contract_address: self.contract_address.clone(),
            ciphertext: self.ciphertext.clone(),
            named_output: self.named_output.clone(),
            proof_input: Arc::new(()),
            proof_output: Arc::new(()),
        }
    }
}

impl<D: DB> Transient<ProofPreimage, D> {
    pub fn binding_randomness(&self) -> PedersenRandomness {
        self.as_input().binding_randomness() + self.as_output().binding_randomness()
    }
    pub fn segment(&self) -> Option<u16> {
        self.as_input().segment()
    }
}

impl<P: Clone + Storable<D>, D: DB> Transient<P, D> {
    /// Recombines an input and an output into a transient: the inverse of
    /// [`Transient::as_input`] and [`Transient::as_output`], and kept beside them so that a
    /// change to the field set has to be made in one place.
    ///
    /// The coin commitment, contract address and ciphertext come from the output and the
    /// nullifier from the input; each side keeps its own value commitment and proof.
    ///
    /// Only the transient's storage-independent fields are taken from the input, so the
    /// input may be backed by a different database than the output — callers that build one
    /// against a scratch tree do exactly that.
    pub(crate) fn from_parts<DIn: DB>(input: Input<P, DIn>, output: Output<P, D>) -> Self
    where
        P: Storable<DIn>,
    {
        Transient {
            nullifier: input.nullifier,
            coin_com: output.coin_com,
            value_commitment_input: input.value_commitment,
            value_commitment_output: output.value_commitment,
            contract_address: output.contract_address,
            ciphertext: output.ciphertext,
            named_output: input.named_output.map(|com| Sp::new(*com)),
            proof_input: input.proof,
            proof_output: output.proof,
        }
    }

    pub fn as_input(&self) -> Input<P, D> {
        Input {
            nullifier: self.nullifier,
            value_commitment: self.value_commitment_input,
            contract_address: self.contract_address.clone(),
            merkle_tree_root: MerkleTree::<_>::blank(ZSWAP_TREE_HEIGHT)
                .try_update_hash(0, self.coin_com.0, ())
                .expect("updating hash on non-collapsed tree should always succeed")
                .rehash()
                .root()
                .expect("rehashed tree must have root"),
            named_output: self.named_output.clone(),
            proof: self.proof_input.clone(),
        }
    }

    pub fn as_output(&self) -> Output<P, D> {
        Output {
            coin_com: self.coin_com,
            value_commitment: self.value_commitment_output,
            contract_address: self.contract_address.clone(),
            ciphertext: self.ciphertext.clone(),
            proof: self.proof_output.clone(),
        }
    }
}

impl<P: Storable<D>, D: DB> Debug for Transient<P, D> {
    fn fmt(&self, formatter: &mut Formatter) -> fmt::Result {
        match self.contract_address.clone() {
            Some(addr) => {
                write!(
                    formatter,
                    "<shielded transient coin {:?} {:?} for: {:?}>",
                    self.coin_com, self.nullifier, addr
                )
            }
            None => write!(
                formatter,
                "<shielded transient coin {:?} {:?}>",
                self.coin_com, self.nullifier
            ),
        }
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Serializable, Serialize, Storable)]
#[storable(base)]
#[tag = "zswap-delta"]
pub struct Delta {
    pub token_type: ShieldedTokenType,
    pub value: i128,
}
tag_enforcement_test!(Delta);

#[derive(Storable)]
#[derive_where(PartialEq, Eq, PartialOrd, Ord, Clone; P)]
#[tag = "zswap-offer[v6]"]
#[storable(db = D)]
/// A Zswap offer consists of a potentially unbalanced set of Zswap
/// inputs/outputs.
///
/// All vectors must be sorted to be valid, and `deltas` must be key-unique
/// (i.e. not contain tuples sharing their first element `(a, b)` and `(a, c)`).
/// This is to have a canonical representation while operating on sets and maps.
pub struct Offer<P: Storable<D>, D: DB> {
    /// A set of Inputs
    pub inputs: Array<Input<P, D>, D>,
    /// A set of Outputs
    pub outputs: Array<Output<P, D>, D>,
    /// A set of "transient" Zswap coins: Coins that are created and spent in
    /// the same transaction
    pub transient: Array<Transient<P, D>, D>,
    /// A map from types (coin colors) to the offer value in this type.
    /// A positive value means more coins have been spent, a negative value
    /// means more coins were created.
    pub deltas: Array<Delta, D>,
}
tag_enforcement_test!(Offer<(), InMemoryDB>);

impl<D: DB> Offer<ProofPreimage, D> {
    pub fn binding_randomness(&self) -> PedersenRandomness {
        self.inputs
            .iter()
            .map(|i| i.binding_randomness())
            .chain(self.outputs.iter().map(|o| o.binding_randomness()))
            .chain(self.transient.iter().map(|t| t.binding_randomness()))
            .fold(0.into(), |a, b| a + b)
    }
}

impl<P: Storable<D>, D: DB> Offer<P, D> {
    pub fn erase_proofs(&self) -> Offer<(), D> {
        Offer {
            inputs: self.inputs.iter_deref().map(Input::erase_proof).collect(),
            outputs: self.outputs.iter_deref().map(Output::erase_proof).collect(),
            transient: self
                .transient
                .iter_deref()
                .map(Transient::erase_proof)
                .collect(),
            deltas: self.deltas.clone(),
        }
    }
}

impl<P: SpendProof + Storable<D>, D: DB> Offer<P, D> {
    /// The offer's spends (inputs and transients), as `(plain, guarded)`
    /// counts by the circuit proving them. Linear in the offer's distinct
    /// nodes, as an offer can repeat one input many times over.
    pub fn spend_counts(&self) -> (usize, usize) {
        let count = |n: u128| usize::try_from(n).unwrap_or(usize::MAX);
        let guarded = self
            .inputs
            .distinct_values()
            .into_iter()
            .filter(|(i, _)| i.proof.is_guarded_spend())
            .map(|(_, n)| count(n))
            .chain(
                self.transient
                    .distinct_values()
                    .into_iter()
                    .filter(|(t, _)| t.proof_input.is_guarded_spend())
                    .map(|(_, n)| count(n)),
            )
            .fold(0usize, usize::saturating_add);
        let spends = self.inputs.len().saturating_add(self.transient.len());
        (spends.saturating_sub(guarded), guarded)
    }
}

impl<P: Storable<D>, D: DB> Debug for Offer<P, D> {
    fn fmt(&self, formatter: &mut Formatter) -> fmt::Result {
        formatter
            .debug_map()
            .entry(&Symbol("inputs"), &self.inputs)
            .entry(&Symbol("outputs"), &self.outputs)
            .entry(&Symbol("transient"), &self.transient)
            .entry(
                &Symbol("deltas"),
                &self
                    .deltas
                    .iter_deref()
                    .cloned()
                    .map(DebugDelta)
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

struct DebugDelta(Delta);

impl Debug for DebugDelta {
    fn fmt(&self, formatter: &mut Formatter) -> fmt::Result {
        write!(formatter, "{:?} -> {:?}", self.0.token_type, self.0.value)
    }
}

pub fn normalize_deltas<T: Ord, I: Iterator<Item = (T, i128)>>(deltas: I) -> Vec<(T, i128)> {
    let mut new_deltas: Vec<_> = deltas
        .fold(BTreeMap::new(), |mut map, (k, v)| {
            let entry: &mut i128 = map.entry(k).or_insert(0);
            *entry = entry.saturating_add(v);
            map
        })
        .into_iter()
        .collect();
    new_deltas.retain(|(_, v)| *v != 0);
    new_deltas.sort();
    new_deltas
}

impl<P: Clone + Ord + Storable<D>, D: DB> Offer<P, D> {
    pub fn normalize(&mut self) {
        self.inputs = self.inputs.iter_deref().sorted().cloned().collect();
        self.outputs = self.outputs.iter_deref().sorted().cloned().collect();
        self.transient = self.transient.iter_deref().sorted().cloned().collect();
        self.deltas = normalize_deltas(
            self.deltas
                .iter_deref()
                .map(|delta| (delta.token_type, delta.value)),
        )
        .into_iter()
        .map(|(token_type, value)| Delta { token_type, value })
        .collect();
    }

    #[instrument(skip(self, other))]
    pub fn merge(&self, other: &Self) -> Result<Self, MalformedOffer> {
        #[allow(clippy::mutable_key_type)]
        let inputs1: BTreeSet<_> = self.inputs.iter_deref().cloned().collect();
        #[allow(clippy::mutable_key_type)]
        let inputs2: BTreeSet<_> = other.inputs.iter_deref().cloned().collect();
        #[allow(clippy::mutable_key_type)]
        let outputs1: BTreeSet<_> = self.outputs.iter_deref().cloned().collect();
        #[allow(clippy::mutable_key_type)]
        let outputs2: BTreeSet<_> = other.outputs.iter_deref().cloned().collect();
        #[allow(clippy::mutable_key_type)]
        let transient1: BTreeSet<_> = self.transient.iter_deref().cloned().collect();
        #[allow(clippy::mutable_key_type)]
        let transient2: BTreeSet<_> = other.transient.iter_deref().cloned().collect();
        if inputs1.is_disjoint(&inputs2)
            && outputs1.is_disjoint(&outputs2)
            && transient1.is_disjoint(&transient2)
        {
            let mut res = Offer {
                inputs: inputs1.into_iter().chain(inputs2.into_iter()).collect(),
                outputs: outputs1.into_iter().chain(outputs2.into_iter()).collect(),
                transient: transient1
                    .iter()
                    .chain(transient2.iter())
                    .cloned()
                    .collect(),
                deltas: self
                    .deltas
                    .iter_deref()
                    .chain(other.deltas.iter_deref())
                    .cloned()
                    .collect(),
            };
            res.normalize();
            Ok(res)
        } else {
            warn!("overlap in coins attempted to merge");
            Err(MalformedOffer::NonDisjointCoinMerge)
        }
    }
}

struct Symbol(&'static str);

impl Debug for Symbol {
    fn fmt(&self, formatter: &mut Formatter) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

/// The key location of the plain spend circuit, which re-derives the coin's
/// type with an empty descriptor.
pub const PLAIN_SPEND_KEY_LOCATION: &str = "midnight/zswap/plain-spend[v1]";
/// The key location of the guarded spend circuit, which also enforces the
/// coin's spend rule.
pub const GUARDED_SPEND_KEY_LOCATION: &str = "midnight/zswap/guarded-spend[v1]";

/// The public inputs of the plain spend circuit (those of today's spend).
pub const PLAIN_INPUT_PIS: usize = 68;
/// The public inputs of the guarded spend circuit, its accumulator included.
pub const GUARDED_INPUT_PIS: usize = 98;
/// The serialized size of a plain spend proof.
pub const PLAIN_INPUT_PROOF_SIZE: usize = 4_519;
/// The serialized size of a guarded spend proof, its accumulator included.
pub const GUARDED_INPUT_PROOF_SIZE: usize = 6_455;
pub const OUTPUT_PIS: usize = 77;
pub const OUTPUT_PROOF_SIZE: usize = 4_835;
pub const AUTHORIZED_CLAIM_PIS: usize = 13;

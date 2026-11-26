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

//! The zswap spend circuits of the custom spend logic MIP, in ZKIR v4.
//!
//! Every `Input` carries a proof from one of two spend circuits, both built
//! from today's spend (`spend.v4.zkir`):
//!
//! - the *plain circuit*, which also re-derives the coin's type from its
//!   preimage with the empty descriptor, and
//! - the *guarded circuit*, which re-derives the type with the descriptor the
//!   coin's type has, if any, and verifies a guard proof on the spend's
//!   arguments: the coin's guard, under a private key bound to the
//!   descriptor's payload, or the published `ACCEPT_ALL` proof for a coin
//!   without a rule. It exposes the guard's accumulator, randomised, and
//!   discloses the spend's named output.
//!
//! A guard is a ZKIR inner circuit of size `2^GUARD_K`. Its public inputs are
//! its binding input, which is zero, then the [`GUARD_ARGS_LEN`] arguments
//! [`guard_args`](crate::guard_args) computes. A descriptor's payload is the
//! guard's `vk_id`, little-endian.

use crate::construct::{GUARD_ARGS_LEN, RESERVED_LEN, ZSWAP_IDX_RESERVED};
use crate::structure::{GUARDED_SPEND_KEY_LOCATION, GuardProof, PLAIN_SPEND_KEY_LOCATION};
use crate::verify::with_outputs;
use base_crypto::fab::AlignedValue;
use base_crypto::hash::HashOutput;
use coin_structure::custom_spend::Descriptor;
use midnight_onchain_runtime::ops::{Key, Op};
use midnight_onchain_runtime::program_fragments::*;
use midnight_onchain_runtime::result_mode::ResultModeGather;
use rand::{CryptoRng, Rng};
use serde_json::{Value, json};
use std::sync::OnceLock;
use storage::db::InMemoryDB;
use transient_crypto::curve::Fr;
use transient_crypto::proofs::{
    KeyLocation, PARAMS_VERIFIER, ParamsProverProvider, Proof, ProofPreimage, ProverKey,
    ProvingError, ProvingKeyMaterial, VerifierKey, Zkir,
};
use transient_crypto::repr::FieldRepr;
use zkir_v4::{InnerShape, IrSource};

/// The log2 size of every guard: version 1 fixes it.
pub const GUARD_K: u8 = 14;

/// The number of public inputs of a guard: its binding input, then its
/// arguments.
pub const GUARD_PIS: usize = 1 + GUARD_ARGS_LEN;

/// The inner domain separator of shielded token type derivation.
const DERIVE_TOKEN_DOMAIN_SEP: &[u8; 32] = b"midnight:derive_token\0\0\0\0\0\0\0\0\0\0\0";
/// Domain separator for coin commitments.
const CC_DOMAIN_SEP: &[u8; 21] = b"midnight:zswap-cc[v1]";

const SPEND_V4: &str = include_str!("../spend.v4.zkir");
const PLAIN_SPEND_VK_RAW: &[u8] = include_bytes!("../static/plain-spend.v4.verifier");
const GUARDED_SPEND_VK_RAW: &[u8] = include_bytes!("../static/guarded-spend.v4.verifier");
const ACCEPT_ALL_VK_RAW: &[u8] = include_bytes!("../static/accept-all.v4.verifier");
const ACCEPT_ALL_PROOF_RAW: &[u8] = include_bytes!("../static/accept-all.v4.proof");

/// `2^n`.
fn two_pow(n: u32) -> Fr {
    (0..n).fold(Fr::from(1u64), |acc, _| acc + acc)
}

/// An immediate operand: the little-endian hex of `x`.
fn imm(x: Fr) -> String {
    let mut repr = x.as_le_bytes();
    while repr.len() > 1 && repr.last() == Some(&0) {
        repr.pop();
    }
    format!("0x{}", hex::encode(&repr))
}

/// The two operands of a 32-byte value, as `FieldRepr` splits it.
fn imm32(bytes: &[u8; 32]) -> [String; 2] {
    let mut fields = Vec::new();
    HashOutput(*bytes).field_repr(&mut fields);
    [imm(fields[0]), imm(fields[1])]
}

fn bytes_alignment(lengths: &[u32]) -> Value {
    Value::Array(
        lengths
            .iter()
            .map(|n| json!({"tag": "atom", "value": {"tag": "bytes", "length": n}}))
            .collect(),
    )
}

/// The instructions a circuit section adds, and its new inputs.
#[derive(Default)]
struct Section {
    inputs: Vec<String>,
    instructions: Vec<Value>,
}

impl Section {
    fn input(&mut self, name: &str) {
        self.inputs.push(name.into());
    }

    fn op(&mut self, op: Value) {
        self.instructions.push(op);
    }

    fn bits(&mut self, val: &str, bits: u32) {
        self.op(json!({"op": "constrain_bits", "val": val, "bits": bits}));
    }

    fn boolean(&mut self, val: &str) {
        self.op(json!({"op": "constrain_to_boolean", "val": val}));
    }

    /// A 32-byte value input pair, range checked.
    fn input32(&mut self, name: &str) {
        let (hi, lo) = (format!("{name}_hi"), format!("{name}_lo"));
        self.input(&hi);
        self.input(&lo);
        self.bits(&hi, 8);
        self.bits(&lo, 248);
    }

    fn select(&mut self, bit: &str, a: &str, b: &str, output: &str) {
        self.op(json!({"op": "cond_select", "bit": bit, "a": a, "b": b, "output": output}));
    }

    fn mul(&mut self, a: &str, b: &str, output: &str) {
        self.op(json!({"op": "mul", "a": a, "b": b, "output": output}));
    }

    fn add(&mut self, a: &str, b: &str, output: &str) {
        self.op(json!({"op": "add", "a": a, "b": b, "output": output}));
    }

    /// `SHA256` over byte atoms of `lengths`, split into `{output}_hi` and
    /// `{output}_lo`.
    fn persistent_hash(&mut self, lengths: &[u32], inputs: &[String], output: &str) {
        self.op(json!({
            "op": "persistent_hash",
            "alignment": bytes_alignment(lengths),
            "inputs": inputs,
            "output": output,
        }));
        self.op(json!({
            "op": "bytes_into_natives",
            "bytes": output,
            "outputs": [format!("{output}_lo"), format!("{output}_hi")],
        }));
    }

    fn impact(&mut self, inputs: Vec<String>) {
        self.op(json!({"op": "impact", "guard": "0x01", "inputs": inputs}));
    }
}

/// The type re-derivation both circuits share: the type's preimage inputs,
/// and the plain type `%plain_type_{hi,lo}`, derived with the empty
/// descriptor.
fn type_preimage(s: &mut Section) {
    s.input32("%ds");
    s.input32("%ca");
    let [in_hi, in_lo] = imm32(DERIVE_TOKEN_DOMAIN_SEP);
    s.persistent_hash(
        &[32, 32, 32],
        &[in_hi, in_lo, "%ds_hi".into(), "%ds_lo".into(), "%ca_hi".into(), "%ca_lo".into()],
        "%plain_type",
    );
}

/// The plain circuit's section: the coin's type is the plain type.
fn plain_section() -> Section {
    let mut s = Section::default();
    type_preimage(&mut s);
    for half in ["hi", "lo"] {
        s.op(json!({"op": "constrain_eq", "a": format!("%plain_type_{half}"), "b": format!("%color_{half}")}));
    }
    s
}

/// The guard's arguments, in [`guard_args`](crate::guard_args) order, as
/// the guarded circuit computes them from its own witnesses. Each is zero
/// for a coin without a rule, whose guard is `ACCEPT_ALL`.
fn guard_arguments(s: &mut Section) -> Vec<String> {
    // The coin's tree index: bit `i` is set iff the path turns right there.
    let mut index = "0x00".to_string();
    for i in 0..crate::ZSWAP_TREE_HEIGHT as usize {
        s.op(json!({"op": "not", "a": format!("%goes_left_{i}"), "output": format!("%turn_{i}")}));
        s.mul(&format!("%turn_{i}"), &imm(Fr::from(1u64 << i)), &format!("%turn_w_{i}"));
        s.add(&index, &format!("%turn_w_{i}"), &format!("%mt_index_{i}"));
        index = format!("%mt_index_{i}");
    }
    s.op(json!({"op": "not", "a": "%rec_is_left", "output": "%rec_is_right"}));
    let gate = |s: &mut Section, bit: &str, x: &str| {
        let out = format!("{x}_if_{}", &bit[1..]);
        s.mul(bit, x, &out);
        out
    };
    let mut args = vec![
        "%nonce_hi".to_string(),
        "%nonce_lo".into(),
        "%color_hi".into(),
        "%color_lo".into(),
        "%value".into(),
        index,
        "%nullifier_hi".into(),
        "%nullifier_lo".into(),
        "%sk_is_left".into(),
    ];
    args.push(gate(s, "%sk_is_left", "%pk_hi"));
    args.push(gate(s, "%sk_is_left", "%pk_lo"));
    args.push(gate(s, "%sk_is_right", "%sk_right_hi"));
    args.push(gate(s, "%sk_is_right", "%sk_right_lo"));
    args.push("%rec_is_left".into());
    args.push(gate(s, "%rec_is_left", "%rec_ck_hi"));
    args.push(gate(s, "%rec_is_left", "%rec_ck_lo"));
    s.select("%rec_is_left", "%rec_ex", "0x00", "%rec_ex_sel");
    s.select("%rec_is_left", "%rec_ey", "0x01", "%rec_ey_sel");
    args.extend(["%rec_ex_sel".into(), "%rec_ey_sel".into()]);
    args.push(gate(s, "%rec_is_right", "%rec_ca_hi"));
    args.push(gate(s, "%rec_is_right", "%rec_ca_lo"));
    args.push("%out_is_some".into());
    for field in ["%out_nonce_hi", "%out_nonce_lo", "%out_color_hi", "%out_color_lo", "%out_value"] {
        args.push(gate(s, "%out_is_some", field));
    }
    args.extend((0..RESERVED_LEN).map(|i| format!("%reserved_{i}")));
    debug_assert_eq!(args.len(), GUARD_ARGS_LEN);
    args.iter()
        .map(|arg| {
            if arg.starts_with('%') {
                gate(s, "%guarded", arg)
            } else {
                arg.clone()
            }
        })
        .collect()
}

/// The fields of the guarded circuit's reserved read, with `%reserved_i` in
/// place of the values read.
fn reserved_read_fields() -> Vec<String> {
    let encode = |base: u64| {
        let ops: Vec<Op<ResultModeGather, InMemoryDB>> = Cell_read!(
            [Key::Value(ZSWAP_IDX_RESERVED.into())],
            false,
            (Fr, Fr, Fr, Fr)
        )
        .into_iter()
        .collect();
        let values: AlignedValue = (
            Fr::from(base),
            Fr::from(base + 1),
            Fr::from(base + 2),
            Fr::from(base + 3),
        )
        .into();
        let mut fields = Vec::new();
        for op in with_outputs(ops.into_iter(), [values].into_iter()) {
            op.field_repr(&mut fields);
        }
        fields
    };
    let base = 0x5eed_0000_0000u64;
    let (a, b) = (encode(base), encode(base + 0x100));
    a.iter()
        .zip(&b)
        .map(|(x, y)| {
            if x == y {
                imm(*x)
            } else {
                let i = (0..RESERVED_LEN as u64)
                    .find(|i| *x == Fr::from(base + i))
                    .expect("a varying field is a reserved value");
                format!("%reserved_{i}")
            }
        })
        .collect()
}

/// The guard's `vk_id` the payload `%payload_{hi,lo}` encodes, as
/// `%payload_vk_id`. The payload must be its canonical encoding, below the
/// field modulus, as the ledger requires of a defined descriptor: otherwise
/// two payloads, `v` and `v + r`, would name one guard under two types.
fn payload_vk_id(s: &mut Section) {
    s.mul("%payload_hi", &imm(two_pow(248)), "%payload_hi_shifted");
    s.add("%payload_hi_shifted", "%payload_lo", "%payload_vk_id");
    s.op(json!({"op": "to_bytes", "input": "%payload_vk_id", "output": "%payload_canonical"}));
    s.op(json!({
        "op": "bytes_into_natives",
        "bytes": "%payload_canonical",
        "outputs": ["%payload_canonical_lo", "%payload_canonical_hi"],
    }));
    for half in ["hi", "lo"] {
        s.op(json!({"op": "constrain_eq", "a": format!("%payload_{half}"), "b": format!("%payload_canonical_{half}")}));
    }
}

/// The guarded circuit's section: the type's descriptor, the guard's
/// verification, the reserved read and the named output's disclosure.
fn guarded_section(accept_all_vk_id: Fr) -> Section {
    let mut s = Section::default();
    type_preimage(&mut s);

    s.input("%guarded");
    s.boolean("%guarded");
    s.input32("%payload");
    // The type with the descriptor, mode 2, version 1, whose payload is the
    // guard's `vk_id`; the plain type without one. One flag decides both
    // which type the coin has and which guard is verified.
    let [in_hi, in_lo] = imm32(DERIVE_TOKEN_DOMAIN_SEP);
    s.persistent_hash(
        &[32, 32, 32, 1, 1, 32],
        &[
            in_hi,
            in_lo,
            "%ds_hi".into(),
            "%ds_lo".into(),
            "%ca_hi".into(),
            "%ca_lo".into(),
            imm(Fr::from(Descriptor::MODE_GUARD as u64)),
            imm(Fr::from(Descriptor::VERSION_1 as u64)),
            "%payload_hi".into(),
            "%payload_lo".into(),
        ],
        "%guarded_type",
    );
    for half in ["hi", "lo"] {
        s.select(
            "%guarded",
            &format!("%guarded_type_{half}"),
            &format!("%plain_type_{half}"),
            &format!("%type_{half}"),
        );
        s.op(json!({"op": "constrain_eq", "a": format!("%type_{half}"), "b": format!("%color_{half}")}));
    }
    payload_vk_id(&mut s);
    s.select("%guarded", "%payload_vk_id", &imm(accept_all_vk_id), "%guard_vk_id");

    // `recipient: Either<ShieldedAddress, ContractAddress>`.
    s.input("%rec_is_left");
    s.boolean("%rec_is_left");
    s.input32("%rec_ck");
    s.input("%rec_ex");
    s.input("%rec_ey");
    s.input32("%rec_ca");
    // `output: Maybe<ShieldedCoinInfo>`.
    s.input("%out_is_some");
    s.boolean("%out_is_some");
    s.input32("%out_nonce");
    s.input32("%out_color");
    s.input("%out_value");
    s.bits("%out_value", 128);
    s.input("%factor");

    // The reserved inputs, which the ledger supplies.
    for i in 0..RESERVED_LEN {
        s.op(json!({"op": "public_input", "guard": null, "type": "Scalar<BLS12-381>", "output": format!("%reserved_{i}")}));
    }
    s.impact(reserved_read_fields());

    // The guard, verified under a private key bound to the payload, or
    // `ACCEPT_ALL`'s key, on the spend's arguments.
    let args = guard_arguments(&mut s);
    let mut instance = vec![imm(Fr::from(0u64))];
    instance.extend(args);
    s.op(json!({"op": "inner_proof", "guard": "0x01", "output": "%guard_proof"}));
    s.op(json!({"op": "assign_unbound_vk", "guard": "0x01", "k": GUARD_K, "nb_public_inputs": GUARD_PIS, "output": "%guard_vk"}));
    s.op(json!({"op": "bind_vk", "guard": "0x01", "vk": "%guard_vk", "hash": "%guard_vk_id", "output": "%guard_key"}));
    s.op(json!({"op": "prepare_verification", "guard": "0x01", "vk": {"bound": "%guard_key"}, "instance": instance, "proof": "%guard_proof", "output": "%guard_acc"}));
    s.op(json!({"op": "randomize_accumulator", "input": "%guard_acc", "factor": "%factor", "output": "%spend_acc"}));
    s.op(json!({"op": "verify_accumulator", "input": "%spend_acc"}));

    // The named output pays the recipient; its commitment is disclosed.
    for half in ["hi", "lo"] {
        s.select(
            "%rec_is_left",
            &format!("%rec_ck_{half}"),
            &format!("%rec_ca_{half}"),
            &format!("%rec_target_{half}"),
        );
    }
    s.persistent_hash(
        &[21, 32, 32, 16, 1, 32],
        &[
            format!("0x{}", hex::encode(CC_DOMAIN_SEP)),
            "%out_nonce_hi".into(),
            "%out_nonce_lo".into(),
            "%out_color_hi".into(),
            "%out_color_lo".into(),
            "%out_value".into(),
            "%rec_is_left".into(),
            "%rec_target_hi".into(),
            "%rec_target_lo".into(),
        ],
        "%out_com",
    );
    s.mul("%out_is_some", "%out_com_hi", "%out_com_hi_disclosed");
    s.mul("%out_is_some", "%out_com_lo", "%out_com_lo_disclosed");
    s.impact(vec![
        "%out_is_some".into(),
        "%out_com_hi_disclosed".into(),
        "%out_com_lo_disclosed".into(),
    ]);
    s
}

/// Today's spend, with `section` spliced in: its inputs before the coin, and
/// its instructions before the segment read, after the contract address
/// write.
fn spliced(section: Section) -> IrSource {
    let mut ir: Value = serde_json::from_str(SPEND_V4).expect("spend.v4.zkir is JSON");
    let inputs = ir["inputs"].as_array_mut().expect("inputs");
    let at = inputs
        .iter()
        .position(|i| i["name"] == "%nonce_hi")
        .expect("the coin follows the path");
    for (k, name) in section.inputs.iter().enumerate() {
        inputs.insert(at + k, json!({"name": name, "type": "Scalar<BLS12-381>"}));
    }
    let instructions = ir["instructions"].as_array_mut().expect("instructions");
    let segment_idx = instructions
        .iter()
        .position(|i| i["op"] == "impact" && i["inputs"] == json!(["0x50", "0x01", "0x01", "0x05"]))
        .expect("the spend reads the segment");
    // The segment read starts with the `dup` before its `idx`.
    let at = segment_idx - 1;
    for (k, op) in section.instructions.into_iter().enumerate() {
        instructions.insert(at + k, op);
    }
    IrSource::load(serde_json::to_vec(&ir).expect("JSON").as_slice())
        .expect("the spliced spend circuit parses")
}

/// `ACCEPT_ALL`: a guard accepting everything, which exposes its arguments.
pub fn accept_all_ir() -> IrSource {
    let inputs: Vec<Value> = (0..GUARD_ARGS_LEN)
        .map(|i| json!({"name": format!("%arg_{i}"), "type": "Scalar<BLS12-381>"}))
        .collect();
    let args: Vec<String> = (0..GUARD_ARGS_LEN).map(|i| format!("%arg_{i}")).collect();
    let ir = json!({
        "version": {"major": 4, "minor": 0},
        "inputs": inputs,
        "outputs": [],
        "do_communications_commitment": false,
        "instructions": [{"op": "impact", "guard": "0x01", "inputs": args}],
        "inner": {"k": GUARD_K},
    });
    IrSource::load(serde_json::to_vec(&ir).expect("JSON").as_slice()).expect("ACCEPT_ALL parses")
}

/// An example guard, for tests: it exposes its arguments, as every guard
/// does, and proves knowledge of a secret `sk` with `transient_hash(sk) =
/// pk`, for the `pk` fixed in the circuit. Its inputs are the arguments,
/// then `sk`.
#[doc(hidden)]
pub fn secret_key_guard_ir(pk: Fr) -> IrSource {
    let mut inputs: Vec<Value> = (0..GUARD_ARGS_LEN)
        .map(|i| json!({"name": format!("%arg_{i}"), "type": "Scalar<BLS12-381>"}))
        .collect();
    inputs.push(json!({"name": "%sk", "type": "Scalar<BLS12-381>"}));
    let args: Vec<String> = (0..GUARD_ARGS_LEN).map(|i| format!("%arg_{i}")).collect();
    let ir = json!({
        "version": {"major": 4, "minor": 0},
        "inputs": inputs,
        "outputs": [],
        "do_communications_commitment": false,
        "instructions": [
            {"op": "impact", "guard": "0x01", "inputs": args},
            {"op": "transient_hash", "inputs": ["%sk"], "output": "%pk"},
            {"op": "constrain_eq", "a": "%pk", "b": imm(pk)},
        ],
        "inner": {"k": GUARD_K},
    });
    IrSource::load(serde_json::to_vec(&ir).expect("JSON").as_slice()).expect("the guard parses")
}

/// Keys a guard, and proves it on `args` with the extra `witnesses` its
/// inputs take after them. Fails if the guard does not accept them.
pub async fn prove_guard(
    rng: impl Rng + CryptoRng,
    params: &impl ParamsProverProvider,
    guard: &IrSource,
    args: &[Fr],
    witnesses: &[Fr],
) -> anyhow::Result<(GuardProof, VerifierKey)> {
    let (pk, vk) = guard.keygen(params).await?;
    let inputs = args.iter().chain(witnesses).copied().collect();
    let (proof, _, _) = guard
        .prove(rng, params, pk, &guard_preimage(args, inputs, vec![]))
        .await?;
    Ok((
        GuardProof {
            verifier_key: vk.original_bytes(),
            proof: proof.bytes,
        },
        vk,
    ))
}

/// The proof preimage of a guard on `args`, for a guard that exposes its
/// arguments, as `ACCEPT_ALL` does, with `private` its private witnesses.
pub fn guard_preimage(args: &[Fr], inputs: Vec<Fr>, private: Vec<Fr>) -> ProofPreimage {
    ProofPreimage {
        inputs,
        private_transcript: private,
        public_transcript_inputs: args.to_vec(),
        public_transcript_outputs: vec![],
        inner_proofs: vec![],
        inner_vks: vec![],
        binding_input: Fr::from(0u64),
        communications_commitment: None,
        key_location: KeyLocation(std::borrow::Cow::Borrowed("guard")),
    }
}

/// `ACCEPT_ALL`'s published key.
pub fn accept_all_vk() -> &'static VerifierKey {
    static VK: OnceLock<VerifierKey> = OnceLock::new();
    VK.get_or_init(|| {
        serialize::tagged_deserialize(&mut &ACCEPT_ALL_VK_RAW[..])
            .expect("the shipped ACCEPT_ALL key parses; regenerate it")
    })
}

/// `ACCEPT_ALL`'s `vk_id`, which the guarded circuit fixes.
pub fn accept_all_vk_id() -> Fr {
    static ID: OnceLock<Fr> = OnceLock::new();
    *ID.get_or_init(|| guard_vk_id(accept_all_vk()).expect("ACCEPT_ALL is a guard"))
}

/// The published proof of `ACCEPT_ALL` on all-zero arguments, which the
/// guarded circuit verifies for a coin without a rule.
pub fn accept_all_proof() -> GuardProof {
    GuardProof {
        verifier_key: accept_all_vk().original_bytes(),
        proof: ACCEPT_ALL_PROOF_RAW.to_vec(),
    }
}

/// A guard's `vk_id`, which a mode 2 descriptor's payload holds.
pub fn guard_vk_id(vk: &VerifierKey) -> anyhow::Result<Fr> {
    zkir_v4::inner_circuit_vk_id(vk)
}

/// The mode 2, version 1 payload naming a guard: its `vk_id`, little-endian.
pub fn guard_payload(vk: &VerifierKey) -> anyhow::Result<HashOutput> {
    let bytes = guard_vk_id(vk)?.as_le_bytes();
    let mut payload = [0u8; 32];
    payload.copy_from_slice(&bytes[..32]);
    Ok(HashOutput(payload))
}

/// A spend circuit: the plain circuit, or the guarded circuit.
pub fn spend_ir(guarded: bool) -> &'static IrSource {
    static PLAIN: OnceLock<IrSource> = OnceLock::new();
    static GUARDED: OnceLock<IrSource> = OnceLock::new();
    if guarded {
        GUARDED.get_or_init(|| spliced(guarded_section(accept_all_vk_id())))
    } else {
        PLAIN.get_or_init(|| spliced(plain_section()))
    }
}

/// A spend circuit's shipped verifying key.
///
/// Regenerate `zswap/static/{plain,guarded}-spend.v4.verifier` with
/// `cargo test -p midnight-zswap --release -- --ignored generate_spend_keys`
/// whenever a circuit changes.
pub fn spend_vk(guarded: bool) -> &'static VerifierKey {
    static PLAIN: OnceLock<VerifierKey> = OnceLock::new();
    static GUARDED: OnceLock<VerifierKey> = OnceLock::new();
    let (cell, raw) = if guarded {
        (&GUARDED, GUARDED_SPEND_VK_RAW)
    } else {
        (&PLAIN, PLAIN_SPEND_VK_RAW)
    };
    cell.get_or_init(|| {
        serialize::tagged_deserialize(&mut &raw[..])
            .expect("the shipped spend verifying key parses; regenerate it")
    })
}

/// Whether `location` names a spend circuit, and which.
pub fn spend_location(location: &KeyLocation) -> Option<bool> {
    match &*location.0 {
        PLAIN_SPEND_KEY_LOCATION => Some(false),
        GUARDED_SPEND_KEY_LOCATION => Some(true),
        _ => None,
    }
}

/// A spend circuit's key material, for resolvers: its IR and verifying key.
/// The prover key is derived in-process (see [`prove_spend`]), so it is
/// empty.
pub fn spend_key_material(guarded: bool) -> std::io::Result<ProvingKeyMaterial> {
    let mut ir_source = Vec::new();
    serialize::tagged_serialize(spend_ir(guarded), &mut ir_source)?;
    let mut verifier_key = Vec::new();
    serialize::tagged_serialize(spend_vk(guarded), &mut verifier_key)?;
    Ok(ProvingKeyMaterial {
        prover_key: Vec::new(),
        verifier_key,
        ir_source,
    })
}

/// A spend circuit's prover key, generated once per process. Fails if the
/// circuit's verifying key differs from the shipped one.
async fn spend_pk(
    guarded: bool,
    params: &impl ParamsProverProvider,
) -> anyhow::Result<ProverKey<IrSource>> {
    static PLAIN: tokio::sync::OnceCell<ProverKey<IrSource>> = tokio::sync::OnceCell::const_new();
    static GUARDED: tokio::sync::OnceCell<ProverKey<IrSource>> =
        tokio::sync::OnceCell::const_new();
    let cell = if guarded { &GUARDED } else { &PLAIN };
    cell.get_or_try_init(|| async {
        let (pk, vk) = spend_ir(guarded).keygen(params).await?;
        anyhow::ensure!(
            &vk == spend_vk(guarded),
            "the spend circuit does not match its shipped verifying key; regenerate it"
        );
        Ok(pk)
    })
    .await
    .cloned()
}

/// Proves a spend, with its circuit's key generated in-process.
pub async fn prove_spend(
    rng: impl Rng + CryptoRng,
    params: &impl ParamsProverProvider,
    preimage: &ProofPreimage,
) -> Result<(Proof, Vec<Option<usize>>), ProvingError> {
    let guarded = spend_location(&preimage.key_location)
        .ok_or_else(|| anyhow::anyhow!("not a spend preimage"))?;
    let pk = spend_pk(guarded, params).await?;
    let (proof, pis, skips) = spend_ir(guarded).prove(rng, params, pk, preimage).await?;
    spend_vk(guarded).verify(&PARAMS_VERIFIER, &proof, pis.into_iter())?;
    Ok((proof, skips))
}

/// As [`prove_spend`], without checking the proof: a prover that skips the
/// check. Only for testing that verifiers refuse what it makes.
#[doc(hidden)]
pub async fn prove_spend_unchecked(
    rng: impl Rng + CryptoRng,
    params: &impl ParamsProverProvider,
    preimage: &ProofPreimage,
) -> Result<Proof, ProvingError> {
    let guarded = spend_location(&preimage.key_location)
        .ok_or_else(|| anyhow::anyhow!("not a spend preimage"))?;
    let pk = spend_pk(guarded, params).await?;
    Ok(spend_ir(guarded).prove(rng, params, pk, preimage).await?.0)
}

/// Checks a spend preimage against its circuit.
pub fn check_spend(preimage: &ProofPreimage) -> Result<Vec<Option<usize>>, ProvingError> {
    let guarded = spend_location(&preimage.key_location)
        .ok_or_else(|| anyhow::anyhow!("not a spend preimage"))?;
    spend_ir(guarded).check(preimage)
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::prove::ZswapResolver;
    use crate::structure::ZSWAP_EXPECTED_FILES;
    use base_crypto::data_provider::{FetchMode, MidnightDataProvider, OutputMode};
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    fn params() -> ZswapResolver {
        ZswapResolver(
            MidnightDataProvider::new(
                FetchMode::Synchronous,
                OutputMode::Log,
                ZSWAP_EXPECTED_FILES.to_owned(),
            )
            .expect("zswap data provider"),
        )
    }

    fn write_static(name: &str, bytes: &[u8]) {
        let path = format!("{}/static/{name}", env!("CARGO_MANIFEST_DIR"));
        std::fs::write(path, bytes).expect("write a static key file");
    }

    /// The guarded circuit's payload check accepts the canonical encoding of
    /// a `vk_id`, and refuses `vk_id + r`, which reduces to the same `vk_id`.
    #[test]
    fn payload_must_be_canonical() {
        let mut s = Section::default();
        s.input32("%payload");
        payload_vk_id(&mut s);
        s.impact(vec!["%payload_vk_id".into()]);
        let inputs: Vec<Value> = s
            .inputs
            .iter()
            .map(|name| json!({"name": name, "type": "Scalar<BLS12-381>"}))
            .collect();
        let ir = IrSource::load(
            serde_json::to_vec(&json!({
                "version": {"major": 4, "minor": 0},
                "inputs": inputs,
                "outputs": [],
                "do_communications_commitment": false,
                "instructions": s.instructions,
            }))
            .unwrap()
            .as_slice(),
        )
        .expect("the payload check parses");

        // `bytes` as the circuit inputs `%payload_{hi,lo}`, and the vk_id.
        let check = |bytes: [u8; 32], vk_id: Fr| {
            let mut fields = Vec::new();
            HashOutput(bytes).field_repr(&mut fields);
            ir.check(&guard_preimage(&[vk_id], fields, vec![]))
        };
        let vk_id = Fr::from(5u64);
        let mut canonical = [0u8; 32];
        canonical.copy_from_slice(&vk_id.as_le_bytes()[..32]);
        check(canonical, vk_id).expect("the canonical payload is accepted");

        // `5 + r`, as a 256-bit little-endian integer: `(r - 1) + 6`.
        let mut aliased = [0u8; 32];
        aliased.copy_from_slice(&(-Fr::from(1u64)).as_le_bytes()[..32]);
        let mut carry = 6u16;
        for byte in aliased.iter_mut() {
            let sum = *byte as u16 + carry;
            *byte = sum as u8;
            carry = sum >> 8;
        }
        assert_eq!(carry, 0, "5 + r fits in 256 bits");
        assert!(
            Fr::from_le_bytes(&aliased).is_none(),
            "5 + r is not a canonical field element"
        );
        assert!(
            check(aliased, vk_id).is_err(),
            "a payload aliasing a vk_id modulo r must be refused"
        );
    }

    #[test]
    fn spend_circuits_parse() {
        for guarded in [false, true] {
            let ir = spliced(if guarded {
                guarded_section(Fr::from(7u64))
            } else {
                plain_section()
            });
            assert_eq!(ir.inner_vk_slots(), guarded as usize);
            assert_eq!(ir.accumulator_count(), guarded as usize);
        }
    }

    /// Writes `zswap/static/accept-all.v4.{verifier,proof}`. Run, and
    /// rebuild, before [`generate_spend_keys`]: the guarded circuit fixes
    /// `ACCEPT_ALL`'s `vk_id`.
    #[tokio::test]
    #[ignore = "regenerates the shipped ACCEPT_ALL key and proof"]
    async fn generate_accept_all() {
        let ir = accept_all_ir();
        let params = params();
        let (pk, vk) = ir.keygen(&params).await.expect("ACCEPT_ALL keygen");
        let args = vec![Fr::from(0u64); GUARD_ARGS_LEN];
        let preimage = guard_preimage(&args, args.clone(), vec![]);
        let (proof, _, _) = ir
            .prove(StdRng::seed_from_u64(0xacce), &params, pk, &preimage)
            .await
            .expect("ACCEPT_ALL proves");
        let mut vk_bytes = Vec::new();
        serialize::tagged_serialize(&vk, &mut vk_bytes).unwrap();
        write_static("accept-all.v4.verifier", &vk_bytes);
        write_static("accept-all.v4.proof", &proof.bytes);
    }

    /// Writes `zswap/static/{plain,guarded}-spend.v4.verifier`, and prints
    /// the circuits' sizes.
    #[tokio::test]
    #[ignore = "regenerates the shipped spend verifying keys"]
    async fn generate_spend_keys() {
        let params = params();
        for guarded in [false, true] {
            let ir = spend_ir(guarded);
            let m = ir.model();
            println!(
                "{} spend circuit: k = {}, rows = {}",
                if guarded { "guarded" } else { "plain" },
                m.k(),
                m.rows()
            );
            let vk = ir.keygen_vk(&params).await.expect("spend keygen");
            let mut bytes = Vec::new();
            serialize::tagged_serialize(&vk, &mut bytes).unwrap();
            let name = if guarded { "guarded" } else { "plain" };
            write_static(&format!("{name}-spend.v4.verifier"), &bytes);
        }
    }
}

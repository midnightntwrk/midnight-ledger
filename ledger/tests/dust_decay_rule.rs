// This file is part of midnight-ledger.
// Copyright (C) Midnight Foundation
// SPDX-License-Identifier: Apache-2.0
// Tests the Rust Dust decay rule: the issue example, successor decay start, and re-spend chains.
use base_crypto::hash::HashOutput;
use base_crypto::time::Timestamp;
use midnight_ledger::dust::{
    DustGenerationInfo, DustOutput, DustPublicKey, INITIAL_DUST_PARAMETERS, InitialNonce,
};
use midnight_ledger_v10 as midnight_ledger;
use rand::{Rng, SeedableRng, rngs::StdRng};
use transient_crypto::curve::Fr;

const RATE: u128 = 8_267;
const CAP: u128 = 5_000_000_000; // 1 Star * night_dust_ratio

fn geninfo(value: u128, dtime: u64) -> DustGenerationInfo {
    DustGenerationInfo {
        value,
        owner: DustPublicKey(Fr::from(1u64)),
        nonce: InitialNonce(HashOutput([0; 32])),
        dtime: Timestamp::from_secs(dtime),
    }
}

fn out(initial_value: u128, ctime: u64) -> DustOutput {
    DustOutput {
        initial_value,
        owner: DustPublicKey(Fr::from(1u64)),
        nonce: Fr::from(2u64),
        seq: 0,
        ctime: Timestamp::from_secs(ctime),
    }
}

fn val(o: &DustOutput, g: &DustGenerationInfo, t: u64) -> u128 {
    o.updated_value(g, Timestamp::from_secs(t), &INITIAL_DUST_PARAMETERS)
}

// Issue #911 example: full UTXO, Night spent at 1000, re-spent at 2000, zero fee.
#[test]
fn issue_example_respend_at_2000_zero_fee() {
    let g = geninfo(1, 1000);
    let o = out(CAP, 0);
    let v1000 = val(&o, &g, 1000);
    let v2000 = val(&o, &g, 2000);
    let v3000 = val(&o, &g, 3000);
    assert_eq!(v1000, CAP);
    assert_eq!(v2000, CAP - 1000 * RATE);
    assert_eq!(v3000, CAP - 2000 * RATE);
    let succ = out(v2000, 2000);
    assert_eq!(val(&succ, &g, 2000), v2000);
    assert_eq!(val(&succ, &g, 3000), v3000);
}

// Successor created after dtime does not decay over [dtime, ctime] again.
#[test]
fn successor_decays_only_from_its_ctime() {
    let g = geninfo(1, 1000);
    let succ = out(1_000_000, 5000);
    assert_eq!(val(&succ, &g, 5000), 1_000_000);
    assert_eq!(val(&succ, &g, 5010), 1_000_000 - 10 * RATE);
}

// Live generation (dtime = MAX) has a zero-length decay phase and does not overflow.
#[test]
fn live_generation_never_decays() {
    let g = DustGenerationInfo {
        dtime: Timestamp::MAX,
        ..geninfo(1, 0)
    };
    let o = out(100, 50);
    assert_eq!(val(&o, &g, 50), 100);
    assert_eq!(val(&o, &g, 60), 100 + 10 * RATE);
    assert_eq!(val(&o, &g, 1 << 40), CAP);
}

// Re-spends during decay, with and without fees, over many spends.
#[test]
fn respend_chain_is_decay_neutral() {
    let mut rng = StdRng::seed_from_u64(911);
    for case in 0..500 {
        let nights: u128 = rng.gen_range(1..=1000);
        let g = geninfo(nights, 1000);
        let cap = nights * CAP;
        let rate = nights * RATE;
        let start_value = rng.gen_range(0..=cap);
        let untouched = out(start_value, rng.gen_range(0..1000));
        let mut cur = untouched;
        let mut fees: u128 = 0;
        let mut t = 1000u64;
        let n = rng.gen_range(1..=8);
        let zero_fee = case % 2 == 0;
        for _ in 0..n {
            t += rng.gen_range(0..=600);
            let avail = val(&cur, &g, t);
            let fee = if zero_fee || avail == 0 {
                0
            } else {
                rng.gen_range(0..=avail.min(rate * 50))
            };
            fees += fee;
            cur = out(avail - fee, t);
        }
        for later in [t, t + 1, t + 777, t + 100_000_000] {
            let expect = val(&untouched, &g, later).saturating_sub(fees);
            assert_eq!(val(&cur, &g, later), expect, "case {case} t={later}");
        }
    }
}

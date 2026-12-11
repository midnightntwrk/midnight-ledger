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

//! `ChildRef` keeps the nodes it references in the back-end while it lives, in every order the
//! callers use, `gc_rcmap`'s included: a parent held only by its `ChildRef` whose child gets its
//! own `ChildRef` before the parent's goes.
use derive_where::derive_where;
use midnight_storage as storage;
use midnight_storage::arena::{ArenaHash, ArenaKey, Sp};
use midnight_storage::db::DB;
use midnight_storage::delta_tracking::{
    ChildRef, RcMap, incremental_write_delete_costs, initial_write_delete_costs,
};
use midnight_storage::storable::{Loader, SMALL_OBJECT_LIMIT};
use midnight_storage::storage::default_storage;
use midnight_storage::{DefaultDB, Storable};
use serialize::Tagged;
use std::collections::BTreeSet;

type D = DefaultDB;
type H = <D as DB>::Hasher;

#[derive(Storable, Debug, Hash)]
#[derive_where(Clone, PartialEq, Eq)]
#[storable(db = D)]
#[tag = "child_ref_holds_node[v1]"]
struct Node<D: DB = DefaultDB> {
    id: u64,
    child: Option<Sp<Node<D>, D>>,
    _data: [u8; SMALL_OBJECT_LIMIT],
}

fn node(id: u64, children: &[Sp<Node>]) -> Sp<Node> {
    Sp::new(Node {
        id,
        child: children.first().cloned(),
        _data: [0; SMALL_OBJECT_LIMIT],
    })
}

fn in_backend(k: &ArenaHash<H>) -> bool {
    default_storage::<D>().arena.children(k).is_ok()
}

/// The root count of `k`, pending updates included: what the next flush writes to disk.
/// A `ChildRef` must add none, or a stop while it lives leaves a durable GC root.
fn root_count(k: &ArenaHash<H>) -> Option<u32> {
    default_storage::<D>().with_backend(|b| b.get_roots().get(k).copied())
}

fn assert_no_root(k: &ArenaHash<H>) {
    assert_eq!(root_count(k), None, "a ChildRef must add no GC root");
}

fn rf(k: &ArenaHash<H>) -> ArenaKey<H> {
    ArenaKey::Ref(k.clone())
}

/// A child that still has a live `Sp` when its `ChildRef` is made.
#[test]
fn keeps_a_child_that_has_a_live_sp() {
    let x = node(1001, &[]);
    let p = node(1000, std::slice::from_ref(&x));
    let (kp, kx) = (p.hash(), x.hash());
    assert!(matches!(p.as_child(), ArenaKey::Ref(_)));
    let c_p = ChildRef::<D>::new(rf(&kp));
    let c_x = ChildRef::<D>::new(rf(&kx));
    drop(p);
    drop(x);
    drop(c_p);
    assert!(in_backend(&kx), "X must stay while ChildRef(X) lives");
    assert_no_root(&kx);
    drop(c_x);
}

/// The order `gc_rcmap` relies on: the parent is kept only by its `ChildRef`, its `Sp`s gone;
/// then the child's `ChildRef` is made, then the parent's goes. No flush anywhere.
#[test]
fn keeps_a_new_child_whose_sps_and_parent_are_gone() {
    let x = node(2001, &[]);
    let p = node(2000, std::slice::from_ref(&x));
    let (kp, kx) = (p.hash(), x.hash());
    let c_p = ChildRef::<D>::new(rf(&kp));
    drop(p);
    drop(x);
    assert!(
        in_backend(&kp) && in_backend(&kx),
        "P held by its ChildRef, X by P"
    );
    assert_no_root(&kp);
    let c_x = ChildRef::<D>::new(rf(&kx));
    drop(c_p);
    assert!(in_backend(&kx), "X must stay while ChildRef(X) lives");
    assert_no_root(&kx);
    drop(c_x);
}

/// A `ChildRef` made before its node is allocated (the order of `Deserializable`).
#[test]
fn keeps_a_child_allocated_after_the_reference() {
    let kx = node(3001, &[]).hash(); // allocated and dropped again: not in the back-end
    assert!(!in_backend(&kx));
    let c_x = ChildRef::<D>::new(rf(&kx));
    let x = node(3001, &[]);
    assert_eq!(x.hash(), kx);
    assert!(
        in_backend(&kx),
        "X allocated while ChildRef(X) lives must reach the back-end"
    );
    drop(x);
    assert!(in_backend(&kx), "and stay while ChildRef(X) lives");
    assert_no_root(&kx);
    drop(c_x);
}

fn roots(sp: &Sp<Node>) -> BTreeSet<ArenaKey<H>> {
    [sp.as_child()].into_iter().collect()
}

fn hashes(sps: &[&Sp<Node>]) -> Vec<ArenaHash<H>> {
    sps.iter().map(|sp| sp.hash().clone()).collect()
}

fn step(k: &RcMap<D>, r: &BTreeSet<ArenaKey<H>>, limit: usize) -> RcMap<D> {
    incremental_write_delete_costs(k, r, |_, _| Default::default(), |_| limit).updated_charged_keys
}

/// Through the `RcMap` API only: a chain A -> B -> C -> D replaced by Z, collected one step per
/// call, each previous `RcMap` dropped once the next exists. No flush.
#[test]
fn rcmap_gc_step_by_step_on_unwritten_state() {
    let d = node(4004, &[]);
    let c = node(4003, std::slice::from_ref(&d));
    let b = node(4002, std::slice::from_ref(&c));
    let a = node(4001, std::slice::from_ref(&b));
    let k0: RcMap<D> =
        initial_write_delete_costs(&roots(&a), |_, _| Default::default()).updated_charged_keys;
    let z = node(4999, &[]);
    let rz = roots(&z);
    let k1 = step(&k0, &rz, 0);
    drop(k0);
    let chain = hashes(&[&a, &b, &c, &d, &z]);
    drop((a, b, c, d));
    let mut k = k1;
    for _ in 0..6 {
        let next = step(&k, &rz, 1);
        drop(k);
        k = next;
    }
    chain.iter().for_each(assert_no_root);
}

/// As above, but like a ledger: each new `RcMap` is put under a stored holder node before the
/// previous one is dropped.
#[derive(Storable)]
#[derive_where(Clone)]
#[storable(db = D)]
#[tag = "child_ref_holds_holder[v1]"]
struct Holder<D: DB = DefaultDB> {
    rc: RcMap<D>,
    _data: [u8; SMALL_OBJECT_LIMIT],
}

#[test]
fn rcmap_gc_step_by_step_under_a_stored_holder() {
    let d = node(5004, &[]);
    let c = node(5003, std::slice::from_ref(&d));
    let b = node(5002, std::slice::from_ref(&c));
    let a = node(5001, std::slice::from_ref(&b));
    let k0: RcMap<D> =
        initial_write_delete_costs(&roots(&a), |_, _| Default::default()).updated_charged_keys;
    let z = node(5999, &[]);
    let rz = roots(&z);
    let hold = |rc: RcMap<D>| {
        Sp::<Holder, D>::new(Holder {
            rc,
            _data: [0; SMALL_OBJECT_LIMIT],
        })
    };
    let mut h = hold(step(&k0, &rz, 0));
    drop(k0);
    let chain = hashes(&[&a, &b, &c, &d, &z]);
    drop((a, b, c, d));
    for _ in 0..6 {
        let next = hold(step(&h.rc, &rz, 1));
        drop(h);
        h = next;
    }
    chain.iter().for_each(assert_no_root);
}

/// As above, but the previous holder is dropped before the next one is allocated.
#[test]
fn rcmap_gc_step_by_step_with_the_holder_dropped_first() {
    let d = node(6004, &[]);
    let c = node(6003, std::slice::from_ref(&d));
    let b = node(6002, std::slice::from_ref(&c));
    let a = node(6001, std::slice::from_ref(&b));
    let k0: RcMap<D> =
        initial_write_delete_costs(&roots(&a), |_, _| Default::default()).updated_charged_keys;
    let z = node(6999, &[]);
    let rz = roots(&z);
    let hold = |rc: RcMap<D>| {
        Sp::<Holder, D>::new(Holder {
            rc,
            _data: [0; SMALL_OBJECT_LIMIT],
        })
    };
    let mut h = hold(step(&k0, &rz, 0));
    drop(k0);
    let chain = hashes(&[&a, &b, &c, &d, &z]);
    drop((a, b, c, d));
    for _ in 0..6 {
        let rc = step(&h.rc, &rz, 1);
        drop(h);
        h = hold(rc);
    }
    chain.iter().for_each(assert_no_root);
}

/// Like a transaction with several calls: several collection steps on plain `RcMap`s between
/// two holders, the earlier holder alive until the next one is allocated.
#[test]
fn rcmap_gc_several_steps_between_holders() {
    let mut chain: Vec<Sp<Node>> = vec![node(7999, &[])];
    for i in 0..12u64 {
        let prev = chain.last().unwrap().clone();
        chain.push(node(7000 + i, &[prev]));
    }
    let top = chain.last().unwrap().clone();
    let k0: RcMap<D> =
        initial_write_delete_costs(&roots(&top), |_, _| Default::default()).updated_charged_keys;
    let z = node(7998, &[]);
    let rz = roots(&z);
    let hold = |rc: RcMap<D>| {
        Sp::<Holder, D>::new(Holder {
            rc,
            _data: [0; SMALL_OBJECT_LIMIT],
        })
    };
    let mut h = hold(step(&k0, &rz, 0));
    let keys: Vec<ArenaHash<H>> = chain
        .iter()
        .chain([&z])
        .map(|sp| sp.hash().clone())
        .collect();
    drop(k0);
    drop(top);
    drop(chain);
    for _ in 0..5 {
        let a = step(&h.rc, &rz, 1);
        let b = step(&a, &rz, 1);
        drop(a);
        let c = step(&b, &rz, 1);
        drop(b);
        let next = hold(c);
        drop(h);
        h = next;
    }
    keys.iter().for_each(assert_no_root);
}

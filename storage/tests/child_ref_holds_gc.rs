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

//! With `layout-v2` a `ChildRef` adds no GC root: a node reachable only through a live
//! `ChildRef` survives the incremental GC, a stop while it lives leaves no root count on disk,
//! and once it is dropped the node is reclaimed.
//!
//! A separate binary with one test: it flushes and collects the shared default storage.

use derive_where::derive_where;
use midnight_storage as storage;
use midnight_storage::arena::{ArenaHash, ArenaKey, Sp};
use midnight_storage::db::DB;
use midnight_storage::delta_tracking::ChildRef;
use midnight_storage::storable::{Loader, SMALL_OBJECT_LIMIT};
use midnight_storage::storage::default_storage;
use midnight_storage::{DefaultDB, Storable};
use serialize::Tagged;
use std::time::Duration;

type D = DefaultDB;
type H = <D as DB>::Hasher;

#[derive(Storable, Debug, Hash)]
#[derive_where(Clone, PartialEq, Eq)]
#[storable(db = D)]
#[tag = "child_ref_gc_node[v1]"]
struct Node<D: DB = DefaultDB> {
    id: u64,
    child: Option<Sp<Node<D>, D>>,
    _data: [u8; SMALL_OBJECT_LIMIT],
}

fn node(id: u64, child: Option<Sp<Node>>) -> Sp<Node> {
    Sp::new(Node {
        id,
        child,
        _data: [0; SMALL_OBJECT_LIMIT],
    })
}

fn flush() {
    default_storage::<D>().with_backend(|b| b.flush_all_changes_to_db());
}

fn on_disk(k: &ArenaHash<H>) -> bool {
    default_storage::<D>().with_backend(|b| b.get(k).is_some())
}

fn root_count(k: &ArenaHash<H>) -> Option<u32> {
    default_storage::<D>().with_backend(|b| b.get_roots().get(k).copied())
}

/// Run full GC cycles until `done` or a bound.
fn collect_until(done: impl Fn() -> bool) -> bool {
    for _ in 0..200 {
        flush();
        default_storage::<D>().with_backend(|b| b.gc(Duration::from_secs(1)));
        if done() {
            return true;
        }
    }
    false
}

#[test]
fn child_ref_is_no_root_and_keeps_its_target_through_gc() {
    // X -> C written to disk and unrooted: garbage but for the reference below.
    let c = node(1, None);
    let x = node(2, Some(c.clone()));
    let (kx, kc) = (x.hash(), c.hash());
    let c_x = ChildRef::<D>::new(ArenaKey::Ref(kx.clone()));
    drop((x, c));
    flush();
    assert_eq!(
        root_count(&kx),
        None,
        "a live ChildRef adds no root count, flushed or not"
    );
    assert!(on_disk(&kx) && on_disk(&kc));

    // Unrooted garbage, so completed GC cycles are observable.
    let mut g = node(3, None);
    g.persist();
    flush();
    g.unpersist();
    let garbage = g.hash();
    drop(g);
    flush();
    assert!(on_disk(&garbage));
    assert!(
        collect_until(|| !on_disk(&garbage)),
        "the GC culls unrooted garbage"
    );
    assert!(
        on_disk(&kx) && on_disk(&kc),
        "a live ChildRef keeps its target and its subtree"
    );

    drop(c_x);
    assert!(
        collect_until(|| !on_disk(&kx) && !on_disk(&kc)),
        "a dropped ChildRef's target is reclaimed"
    );
    assert_eq!(root_count(&kx), None);
}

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

//! A stop while a `ChildRef` lives leaves no GC root on disk. Before `hold_refs` a `ChildRef`
//! persisted its target: a flush during its life wrote a root count, and a stop before the
//! release reached the disk left that root forever.
//!
//! A separate binary: each test opens, closes and reopens a ParityDb as the default storage.
//! Closing drops the storage without a flush, the disk state a kill after the last flush leaves.
#![cfg(feature = "parity-db")]

use derive_where::derive_where;
use midnight_storage as storage;
use midnight_storage::DefaultHasher;
use midnight_storage::Storable;
use midnight_storage::arena::{ArenaHash, ArenaKey, Sp, TypedArenaKey};
use midnight_storage::db::{DB, ParityDb};
use midnight_storage::delta_tracking::ChildRef;
use midnight_storage::storable::{Loader, SMALL_OBJECT_LIMIT};
use midnight_storage::storage::{
    Storage, default_storage, set_default_storage, unsafe_drop_default_storage,
};
use parking_lot::Mutex;
use serialize::Tagged;
use std::path::{Path, PathBuf};

type P = ParityDb<DefaultHasher>;
type H = <P as DB>::Hasher;

/// The tests share the one default `ParityDb` storage slot, so they run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

#[derive(Storable, Debug, Hash)]
#[derive_where(Clone, PartialEq, Eq)]
#[storable(db = D)]
#[tag = "child_ref_stop_node[v1]"]
struct Node<D: DB> {
    id: u64,
    child: Option<Sp<Node<D>, D>>,
    _data: [u8; SMALL_OBJECT_LIMIT],
}

#[derive(Storable)]
#[derive_where(Clone)]
#[storable(db = D)]
#[tag = "child_ref_stop_holder[v1]"]
struct Holder<D: DB> {
    _data: [u8; SMALL_OBJECT_LIMIT],
    // Last: a `ChildRef` reads the rest of its parent's data and children.
    r: ChildRef<D>,
}

fn node(id: u64, child: Option<Sp<Node<P>, P>>) -> Sp<Node<P>, P> {
    Sp::new(Node {
        id,
        child,
        _data: [0; SMALL_OBJECT_LIMIT],
    })
}

fn tmp_dir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("child-ref-stop-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    p
}

fn open(path: &Path) {
    let path = path.to_path_buf();
    set_default_storage::<P>(move || Storage::new(1024, ParityDb::open(&path)))
        .expect("no default ParityDb storage is open");
}

fn flush() {
    default_storage::<P>().with_backend(|b| b.flush_all_changes_to_db());
}

/// Drop the default storage without a flush. Reopening the path panics if parity-db is still open.
fn stop() {
    unsafe_drop_default_storage::<P>();
}

/// Closes the default storage when a test ends early, so the next one can open its own.
struct CloseOnPanic;

impl Drop for CloseOnPanic {
    fn drop(&mut self) {
        if std::thread::panicking() {
            stop();
        }
    }
}

/// The root count of `k` in the closed database at `path`, read from disk alone.
fn disk_root_count(path: &Path, k: &ArenaHash<H>) -> u32 {
    let db = P::open(path);
    db.get_root_count(k)
}

#[test]
fn stop_with_a_live_child_ref_leaves_no_root() {
    let _serial = SERIAL.lock();
    let _close = CloseOnPanic;
    let path = tmp_dir("new");
    open(&path);
    let c = node(1, None);
    let x = node(2, Some(c.clone()));
    let kx = x.hash().clone();
    let c_x = ChildRef::<P>::new(ArenaKey::Ref(kx.clone()));
    drop((x, c));
    flush();
    // Stop with the reference alive: its release never runs.
    std::mem::forget(c_x);
    stop();
    assert_eq!(
        disk_root_count(&path, &kx),
        0,
        "a ChildRef alive at a stop must leave no root count on disk"
    );
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn stop_with_a_deserialized_child_ref_leaves_no_root() {
    let _serial = SERIAL.lock();
    let _close = CloseOnPanic;
    let path = tmp_dir("load");
    // Session 1: a stored, rooted holder whose `ChildRef` references X -> C.
    open(&path);
    let c = node(11, None);
    let x = node(12, Some(c.clone()));
    let kx = x.hash().clone();
    let mut h = Sp::<Holder<P>, P>::new(Holder {
        r: ChildRef::new(ArenaKey::Ref(kx.clone())),
        _data: [0; SMALL_OBJECT_LIMIT],
    });
    h.persist();
    let kh = h.hash().clone();
    drop((h, x, c));
    flush();
    stop();
    assert_eq!(disk_root_count(&path, &kx), 0);

    // Session 2: loading the holder deserializes its `ChildRef`; a flush runs while it lives,
    // then the node stops before another flush.
    open(&path);
    let h: Sp<Holder<P>, P> = default_storage::<P>()
        .arena
        .get(&TypedArenaKey::from(ArenaKey::Ref(kh.clone())))
        .expect("the holder is on disk");
    flush();
    drop(h);
    stop();
    assert_eq!(
        disk_root_count(&path, &kx),
        0,
        "a deserialized ChildRef alive at a flush must leave no root count on disk"
    );
    assert_eq!(
        disk_root_count(&path, &kh),
        1,
        "the holder keeps its own root"
    );
    let _ = std::fs::remove_dir_all(&path);
}

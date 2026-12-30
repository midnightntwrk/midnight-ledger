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

// Regression test for the memo table `IrLoader` keeps over one decode: a
// by-reference node referenced many times must be decoded once, even if every
// `Sp` to it is dropped between references.
//
// `IrLoader` used to remember only that a key had been decoded, and looked the
// value up again in the arena's `Sp` cache. That cache holds a value only while
// some `Sp` to it is alive, so a `Storable::from_binary_repr` that fetched a
// child and dropped it had the child decoded afresh at every later reference:
// exponential work in the depth of a graph of shared nodes.

use midnight_storage_core::Storage;
use midnight_storage_core::arena::{Arena, ArenaKey, Sp, TopoSortedNode, TopoSortedNodes};
use midnight_storage_core::db::{DB, InMemoryDB};
use midnight_storage_core::storable::{Loader, SMALL_OBJECT_LIMIT, Storable};
use serialize::Serializable;
use std::cell::Cell;

type Db = InMemoryDB;

thread_local! {
    /// The number of `Leaf::from_binary_repr` calls on this thread.
    static LEAF_DECODES: Cell<usize> = const { Cell::new(0) };
}

/// Filler large enough that a `Leaf` is stored by reference, not in-lined.
const LEAF_LEN: usize = SMALL_OBJECT_LIMIT + 64;

/// A by-reference leaf that counts how often it is decoded.
#[derive(Clone, Debug)]
struct Leaf;

impl Storable<Db> for Leaf {
    fn children(&self) -> Vec<ArenaKey<<Db as DB>::Hasher>> {
        vec![]
    }

    fn to_binary_repr<W: std::io::Write>(&self, writer: &mut W) -> Result<(), std::io::Error> {
        writer.write_all(&[0u8; LEAF_LEN])
    }

    fn from_binary_repr<R: std::io::Read>(
        reader: &mut R,
        _child_nodes: &mut impl Iterator<Item = ArenaKey<<Db as DB>::Hasher>>,
        _loader: &impl Loader<Db>,
    ) -> Result<Self, std::io::Error> {
        LEAF_DECODES.with(|c| c.set(c.get() + 1));
        reader.read_exact(&mut [0u8; LEAF_LEN])?;
        Ok(Leaf)
    }
}

/// The error `Forgetful` stops the decode with, once it has fetched every child.
const DONE: &str = "forgetful: fetched every child";

/// A node that fetches each of its children and immediately drops it, so that
/// no `Sp` to a child is alive when the next one is fetched.
///
/// It then fails, so the test needs nothing of it beyond those fetches. A
/// well-behaved `Storable` keeps its children, but `IrLoader` must not rely on
/// that to bound its work.
#[derive(Clone, Debug)]
struct Forgetful;

impl Storable<Db> for Forgetful {
    fn children(&self) -> Vec<ArenaKey<<Db as DB>::Hasher>> {
        unreachable!("a `Forgetful` is never constructed")
    }

    fn to_binary_repr<W: std::io::Write>(&self, _writer: &mut W) -> Result<(), std::io::Error> {
        unreachable!("a `Forgetful` is never constructed")
    }

    fn from_binary_repr<R: std::io::Read>(
        reader: &mut R,
        child_nodes: &mut impl Iterator<Item = ArenaKey<<Db as DB>::Hasher>>,
        loader: &impl Loader<Db>,
    ) -> Result<Self, std::io::Error> {
        let mut n = [0u8; 1];
        reader.read_exact(&mut n)?;
        for _ in 0..n[0] {
            let child: Sp<Leaf, Db> = loader.get_next(child_nodes)?;
            drop(child);
        }
        Err(std::io::Error::other(DONE))
    }
}

#[test]
fn shared_child_is_decoded_once_even_when_dropped_between_references() {
    const REFERENCES: u8 = 16;

    let arena: Arena<Db> = Storage::<Db>::new(16, Db::default()).arena;
    let nodes = TopoSortedNodes {
        nodes: vec![
            TopoSortedNode {
                child_indices: vec![],
                data: vec![0u8; LEAF_LEN],
            },
            TopoSortedNode {
                child_indices: vec![0; REFERENCES as usize],
                data: vec![REFERENCES],
            },
        ],
    };
    let mut bytes = Vec::new();
    nodes.serialize(&mut bytes).unwrap();

    LEAF_DECODES.with(|c| c.set(0));
    let res = arena.deserialize_sp::<Forgetful, _>(&mut &bytes[..], 0);
    let decodes = LEAF_DECODES.with(|c| c.get());

    let err = res.expect_err("`Forgetful` always fails");
    assert_eq!(err.to_string(), DONE, "unexpected error");
    assert_eq!(
        decodes, 1,
        "a leaf referenced {REFERENCES} times was decoded {decodes} times; `IrLoader` \
         must reuse a value it has already decoded, even once its `Sp`s are dropped"
    );
}

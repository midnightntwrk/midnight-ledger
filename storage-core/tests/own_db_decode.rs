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

// Reading back what the storage wrote itself.
//
// In-lining is bounded by size, not depth, so a stored node can hold in-lined
// children nested deeper than `serialize::RECURSION_LIMIT`. Such a node must
// still decode when it's read back from the database. Untrusted input keeps the
// limit: `<ArenaKey as Deserializable>` must keep failing where it did, and
// `IrLoader` keeps rejecting deep graphs (see `inline_recursion.rs`).

use midnight_storage_core::Storage;
use midnight_storage_core::arena::{Arena, ArenaKey, Sp, deserialize_stored_children};
use midnight_storage_core::db::{DB, InMemoryDB};
use midnight_storage_core::storable::{Loader, Storable};
use serialize::{Deserializable, Serializable, Tagged};

type Hasher = <InMemoryDB as DB>::Hasher;

/// One level of a chain, with one optional child. `payload` is decoded with
/// the loader's recursion depth, like every field of a derived `Storable`.
#[derive_where::derive_where(Clone, Debug)]
struct Link<D: DB> {
    payload: Vec<u8>,
    next: Option<Sp<Link<D>, D>>,
}

impl<D: DB> Tagged for Link<D> {
    fn tag() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("test-own-db-link")
    }
    fn tag_unique_factor() -> String {
        "test-own-db-link".into()
    }
}

impl<D: DB> Storable<D> for Link<D> {
    fn children(&self) -> Vec<ArenaKey<D::Hasher>> {
        self.next.iter().map(Sp::as_child).collect()
    }

    fn to_binary_repr<W: std::io::Write>(&self, writer: &mut W) -> Result<(), std::io::Error> {
        self.payload.serialize(writer)?;
        writer.write_all(&[self.next.is_some() as u8])
    }

    fn from_binary_repr<R: std::io::Read>(
        reader: &mut R,
        child_nodes: &mut impl Iterator<Item = ArenaKey<D::Hasher>>,
        loader: &impl Loader<D>,
    ) -> Result<Self, std::io::Error> {
        let payload = Vec::<u8>::deserialize(reader, loader.get_recursion_depth())?;
        let mut disc = [0u8; 1];
        reader.read_exact(&mut disc)?;
        let next = match disc[0] {
            0 => None,
            1 => Some(loader.get_next(child_nodes)?),
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "bad discriminant",
                ));
            }
        };
        Ok(Link { payload, next })
    }
}

/// A chain of `depth` links above a leaf. With an empty payload each level is
/// about 4 bytes, so the chain in-lines into one stored node until it reaches
/// the 1 KiB limit.
fn chain<D: DB>(arena: &Arena<D>, depth: usize) -> Sp<Link<D>, D> {
    let mut sp = arena.alloc(Link {
        payload: vec![],
        next: None,
    });
    for _ in 0..depth {
        sp = arena.alloc(Link {
            payload: vec![],
            next: Some(sp),
        });
    }
    sp
}

/// Counts the links below `link`, iteratively.
fn length<D: DB>(link: &Link<D>) -> usize {
    let mut n = 0;
    let mut cur = link.next.clone();
    while let Some(sp) = cur {
        n += 1;
        cur = sp.next.clone();
    }
    n
}

/// How deeply `keys` nest in-lined children.
fn inline_depth<H: midnight_storage_core::WellBehavedHasher>(keys: &[ArenaKey<H>]) -> usize {
    let mut deepest = 0;
    let mut stack: Vec<(&ArenaKey<H>, usize)> = keys.iter().map(|k| (k, 1)).collect();
    while let Some((key, depth)) = stack.pop() {
        if let ArenaKey::Direct(node) = key {
            deepest = deepest.max(depth);
            stack.extend(node.children.iter().map(|c| (c, depth + 1)));
        }
    }
    deepest
}

/// True if decoding `depth` nested in-lined nodes takes more steps than the
/// bounded decoder allows (2 per in-lined node).
fn beyond_recursion_limit(depth: usize) -> bool {
    depth as u32 * 2 > serialize::RECURSION_LIMIT
}

/// Runs `f` on a thread with a small stack, so recursion the decoder should
/// no longer need shows up as a crash rather than passing by luck.
fn on_small_stack(f: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap();
}

/// The children of the root of a chain of `depth`, and their encoding as a
/// stored node's child list.
fn stored_children(depth: usize) -> (Vec<ArenaKey<Hasher>>, Vec<u8>) {
    let arena = Storage::<InMemoryDB>::new(16, InMemoryDB::default()).arena;
    let keys = chain(&arena, depth).children();
    let mut bytes = Vec::new();
    keys.serialize(&mut bytes).unwrap();
    (keys, bytes)
}

#[test]
fn stored_decoder_matches_the_bounded_decoder_where_it_succeeds() {
    on_small_stack(|| {
        // Debug builds use a lower recursion limit, so skip what it rejects.
        let depths = [0, 1, 2, 10, 20, 60, 100, 123]
            .into_iter()
            .filter(|&d| !beyond_recursion_limit(inline_depth(&stored_children(d).0)))
            .collect::<Vec<_>>();
        assert!(depths.len() >= 4);
        for depth in depths {
            let (keys, bytes) = stored_children(depth);
            let bounded = Vec::<ArenaKey<Hasher>>::deserialize(&mut &bytes[..], 0)
                .unwrap_or_else(|e| panic!("depth {depth}: bounded decode failed: {e}"));
            let stored = deserialize_stored_children::<Hasher>(&mut &bytes[..]).unwrap();
            assert_eq!(stored, bounded, "depth {depth}");
            assert_eq!(stored, keys, "depth {depth}");
            for (s, k) in stored.iter().zip(&keys) {
                assert_eq!(s.hash(), k.hash(), "depth {depth}");
                assert_eq!(s.serialized_size(), k.serialized_size(), "depth {depth}");
            }
        }
    });
}

#[test]
fn stored_decoder_reads_in_lined_children_beyond_the_recursion_limit() {
    on_small_stack(|| {
        let mut deepest = 0;
        for depth in [124, 125, 150, 200, 240] {
            let (keys, bytes) = stored_children(depth);
            deepest = deepest.max(inline_depth(&keys));
            let stored = deserialize_stored_children::<Hasher>(&mut &bytes[..])
                .unwrap_or_else(|e| panic!("depth {depth}: {e}"));
            assert_eq!(stored, keys, "depth {depth}");
        }
        assert!(
            beyond_recursion_limit(deepest),
            "in-lined depth {deepest} doesn't exceed the recursion limit, so this tests nothing"
        );
    });
}

/// The bounded decoder is used on untrusted input, and other code relies on
/// where it fails. Fixing stored-node reads must not change it.
#[test]
fn bounded_arena_key_decoder_still_rejects_deep_in_lined_keys() {
    on_small_stack(|| {
        let (keys, bytes) = stored_children(150);
        assert!(beyond_recursion_limit(inline_depth(&keys)));
        assert!(Vec::<ArenaKey<Hasher>>::deserialize(&mut &bytes[..], 0).is_err());

        let mut key_bytes = Vec::new();
        keys[0].serialize(&mut key_bytes).unwrap();
        assert!(ArenaKey::<Hasher>::deserialize(&mut &key_bytes[..], 0).is_err());
    });
}

#[test]
fn stored_decoder_rejects_truncated_and_malformed_input() {
    let (_, bytes) = stored_children(150);
    for cut in [0, 1, 5, bytes.len() / 2, bytes.len() - 1] {
        assert!(
            deserialize_stored_children::<Hasher>(&mut &bytes[..cut]).is_err(),
            "cut at {cut}"
        );
    }

    let mut unknown_discriminant = Vec::new();
    1u32.serialize(&mut unknown_discriminant).unwrap();
    unknown_discriminant.push(7);
    assert!(deserialize_stored_children::<Hasher>(&mut &unknown_discriminant[..]).is_err());
}

/// The reported failure: a node with deeply in-lined children is written, and
/// every read of it after a restart panicked in `ParityDb::get_node`.
#[cfg(feature = "parity-db")]
#[test]
fn deep_in_lined_node_reads_back_from_a_cold_parity_db() {
    use midnight_storage_core::db::ParityDb;

    on_small_stack(|| {
        let dir = tempfile::TempDir::new().unwrap();
        let depths = [62, 63, 124, 125, 126, 150, 200, 240, 300];
        let mut roots = Vec::new();
        {
            let storage = Storage::<ParityDb>::new(16, ParityDb::open(dir.path()));
            for depth in depths {
                let mut sp = chain(&storage.arena, depth);
                sp.persist();
                roots.push((depth, sp.hash(), sp.as_typed_key()));
            }
            storage.arena.with_backend(|b| b.flush_all_changes_to_db());
        }

        // Reopen: nothing is cached, so every read decodes stored bytes.
        let storage = Storage::<ParityDb>::new(16, ParityDb::open(dir.path()));
        let mut deepest = 0;
        for (depth, hash, key) in roots {
            let children = storage
                .arena
                .with_backend(|b| b.get(&hash).map(|o| o.children.clone()))
                .unwrap_or_else(|| panic!("depth {depth}: root missing"));
            deepest = deepest.max(inline_depth(&children));

            let root = storage.arena.get_lazy(&key).unwrap();
            assert_eq!(root.hash(), hash, "depth {depth}");
            assert_eq!(length(&root), depth, "depth {depth}");
        }
        assert!(beyond_recursion_limit(deepest));
    });
}

/// Random child lists, encoded without the arena so any shape can be tested:
/// several children per node, references mixed with in-lined nodes, and
/// in-lined nesting both within and beyond the recursion limit.
mod random_child_lists {
    use super::*;
    use proptest::collection::vec;
    use proptest::prelude::*;
    use proptest::sample::Index;

    /// A key as it's encoded in a stored node's child list.
    #[derive(Clone, Debug)]
    enum Key {
        Ref([u8; 32]),
        Direct(Vec<u8>, Vec<Key>),
    }

    impl Key {
        fn encode(&self, out: &mut Vec<u8>) {
            match self {
                Key::Ref(hash) => {
                    0u8.serialize(out).unwrap();
                    out.extend_from_slice(hash);
                }
                Key::Direct(data, children) => {
                    1u8.serialize(out).unwrap();
                    data.serialize(out).unwrap();
                    encode_into(children, out);
                }
            }
        }

        /// How deeply in-lined nodes nest, counting this one.
        fn depth(&self) -> usize {
            match self {
                Key::Ref(_) => 0,
                Key::Direct(_, children) => 1 + list_depth(children),
            }
        }
    }

    fn encode_into(keys: &[Key], out: &mut Vec<u8>) {
        (keys.len() as u32).serialize(out).unwrap();
        for key in keys {
            key.encode(out);
        }
    }

    fn encode(keys: &[Key]) -> Vec<u8> {
        let mut out = Vec::new();
        encode_into(keys, &mut out);
        out
    }

    fn list_depth(keys: &[Key]) -> usize {
        keys.iter().map(Key::depth).max().unwrap_or(0)
    }

    fn reencode(keys: &[ArenaKey<Hasher>]) -> Vec<u8> {
        let mut out = Vec::new();
        keys.to_vec().serialize(&mut out).unwrap();
        out
    }

    fn data() -> impl Strategy<Value = Vec<u8>> {
        vec(any::<u8>(), 0..6)
    }

    fn leaf() -> impl Strategy<Value = Key> {
        prop_oneof![
            any::<[u8; 32]>().prop_map(Key::Ref),
            data().prop_map(|d| Key::Direct(d, vec![])),
        ]
    }

    /// Shallow trees with up to 4 children per node.
    fn bushy() -> BoxedStrategy<Key> {
        leaf()
            .prop_recursive(6, 48, 4, |inner| {
                (data(), vec(inner, 0..4)).prop_map(|(d, c)| Key::Direct(d, c))
            })
            .boxed()
    }

    /// A spine of up to 300 nested in-lined nodes, with shallow siblings
    /// before and after it at each level.
    fn deep() -> BoxedStrategy<Key> {
        (
            leaf(),
            vec((data(), vec(leaf(), 0..3), any::<Index>()), 0..300),
        )
            .prop_map(|(bottom, levels)| {
                let mut key = bottom;
                for (data, mut siblings, at) in levels {
                    siblings.insert(at.index(siblings.len() + 1), key);
                    key = Key::Direct(data, siblings);
                }
                key
            })
            .boxed()
    }

    fn child_list() -> impl Strategy<Value = Vec<Key>> {
        vec(prop_oneof![bushy(), deep()], 0..4)
    }

    proptest! {
        /// The stored decoder reads every child list back exactly. Where the
        /// bounded decoder also succeeds, the two agree, and the bounded
        /// decoder still fails exactly where it did.
        #[test]
        fn stored_decoder_matches_the_bounded_decoder(keys in child_list()) {
            let bytes = encode(&keys);
            let depth = list_depth(&keys);

            let stored = deserialize_stored_children::<Hasher>(&mut &bytes[..])
                .unwrap_or_else(|e| panic!("depth {depth}: {e}"));
            prop_assert_eq!(reencode(&stored), bytes.clone());

            let bounded = Vec::<ArenaKey<Hasher>>::deserialize(&mut &bytes[..], 0);
            prop_assert_eq!(bounded.is_ok(), 2 * depth < serialize::RECURSION_LIMIT as usize, "depth {}", depth);
            if let Ok(bounded) = bounded {
                prop_assert_eq!(reencode(&bounded), bytes);
                prop_assert_eq!(bounded.len(), stored.len());
                for (b, s) in bounded.iter().zip(&stored) {
                    prop_assert_eq!(b.hash(), s.hash());
                    prop_assert_eq!(b.serialized_size(), s.serialized_size());
                }
            }
        }

        /// Every strict prefix of an encoding is rejected.
        #[test]
        fn stored_decoder_rejects_truncated_child_lists(keys in child_list(), cut in any::<Index>()) {
            let bytes = encode(&keys);
            let cut = cut.index(bytes.len());
            prop_assert!(deserialize_stored_children::<Hasher>(&mut &bytes[..cut]).is_err());
        }

        /// On corrupted input the stored decoder doesn't panic, and it accepts
        /// whatever the bounded decoder accepts, with the same result.
        #[test]
        fn stored_decoder_agrees_on_corrupted_child_lists(
            keys in child_list(),
            at in any::<Index>(),
            byte in any::<u8>(),
        ) {
            let mut bytes = encode(&keys);
            if !bytes.is_empty() {
                let i = at.index(bytes.len());
                bytes[i] = byte;
            }
            let stored = deserialize_stored_children::<Hasher>(&mut &bytes[..]);
            if let Ok(bounded) = Vec::<ArenaKey<Hasher>>::deserialize(&mut &bytes[..], 0) {
                let stored = stored.expect("stored decoder rejected what the bounded one accepted");
                prop_assert_eq!(reencode(&stored), reencode(&bounded));
            }
        }
    }
}

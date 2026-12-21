# `storage-core` Changelog

## Unreleased

- fix: `cache_lazy` takes an unflushed object waiting to be written once unused back to live, as `cache` does. Before, losing its last parent dropped it from memory while a lazy `Sp` still held its key, and a new parent built from that `Sp` could not count it: with `layout-v2` its increment was skipped as for a stored object and it was never written; without `layout-v2` flushing panicked ("can't update unknown object").
- feat(gc-v1): `DB::scan_keys` and `DB::batch_get_children`, with default implementations over `scan` and `batch_get_nodes`. The garbage collector's sweep now asks for keys only and its mark phase for child references only, so a backend that can serve those without loading objects can override them (#782, #783).
- feat(gc-v1): `DB::batch_get_children` returns the by-reference children's hashes, all the mark follows, and may leave out keys that are not stored. It may report no children for nodes a backend never returns from `DB::scan_keys`, with their descendants, so gc neither sweeps nor marks below them. A key it leaves out no longer stalls the mark, and debug builds check every report against the stored objects.
- perf: flushing reads the stored root counts of all changed roots in one `DB::batch_get_root_counts` call rather than one `DB::get_root_count` per root, so a backend on a database server can read them in one round trip. It defaults to `DB::get_root_count` per key, and `WrappedDB` passes it through.
- perf(layout-v2): a reference count change to a node already in the database no longer moves it into the write cache. The database keeps no reference counts, so flushing wrote nothing for such entries, yet every new node put each of its stored children there. Nodes created in memory and not yet flushed still track reference counts, which keep them until they are written.
- perf: flushing all changes moves the pending writes out of the write cache rather than cloning them and clearing it.
- fix: `Sp::into_inner` no longer leaks an `sp_cache` entry each time it consumes the last reference to a value.
- refactor: the `Arc` behind an `Sp` is private to a new `arena::slot` module, so it can no longer escape an `Sp` and leak its `sp_cache` entry. `Sp`'s size and layout are unchanged.
- breaking: `test_helpers::read_sp_cache` returns `Option<Sp<T, D>>` instead of `Option<Arc<T>>`, as a bare `Arc` dropped last leaked its `sp_cache` entry.

## Version `1.2.5`

- fix: nodes read back from the database decode without the recursion limit.
  In-lining is bounded by size, not depth, so a stored node can nest in-lined
  children deeper than `serialize::RECURSION_LIMIT`; reading such a node back
  failed, and `ParityDb::get_node` panicked. `ParityDb` and `SqlDB` now decode
  stored nodes with `OnDiskObject::deserialize_stored` and
  `arena::deserialize_stored_children`, which walk in-lined children with an
  explicit stack. The bounded `<ArenaKey as Deserializable>` implementation is
  unchanged.

## Version `1.2.4`

- security: decoding a storage graph (`Arena::deserialize_sp`) does work
  linear in its size. `IrLoader` keeps each node it decodes, keyed by the hash
  of its wire encoding, instead of looking repeat references up in the arena's
  `Sp` cache, which keys values by their canonical encoding and so missed for
  nodes not in normal form, re-decoding shared subgraphs once per reference.
  A by-reference node whose re-encoding differs from its wire encoding is now
  rejected as soon as it is decoded.
- fix: a failed `Sp::downcast` no longer leaks a metadata reference count for its root, which kept the key out of reach of the garbage collector.
- fix: `gc_weak_pointer` now keys the `sp_cache` lookup by the concrete type of the held value, so entries are removed when the last strong reference is dropped via an upcast `Sp<dyn Any + Send + Sync>`, fixing a weak-pointer leak
- feat: expose `StorageBackend::get_root_count`, the exact per-key GC-root count including pending in-memory updates, so a reader can check after loading a state that a root still reaches it

## Version `1.2.3`

- fix: revert to `sha2` 0.10 / `digest` 0.10. `1.2.2` exposed `digest` 0.11
  through `WellBehavedHasher` and `ArenaHash`, which broke published
  `storage` 2.0.x sharing this crate.
- feat: `DagMemo` caches a function's result per distinct node, and
  `Monoid` combines results, for walks over shared DAGs in linear time.
- feat: `Storable::check_invariant_memoized` shares memos across the checks of
  one decode, so a node reached by many paths is checked once. It defaults to
  `check_invariant`. `storage-macros` 1.0.1 derives it from
  `#[storable(invariant_memoized = ...)]`.
- feat: `map_key` tells `storage` how to check `Map` keys, and `ArenaHash`
  implements `EncodingShape`.
- security: in-lined (`ArenaKey::Direct`) children now count towards the
  recursion limit when deserializing a storage graph, so a deeply nested graph
  of small nodes can no longer overflow the stack. In-lined values are also
  memoized for the lifetime of the loader.
- security: reusing an already-deserialized (memoized) node now counts its
  height towards the recursion limit, so a graph that shares nodes can no
  longer decode to a value nested deeper than the limit.
- security: deserializing a storage graph hashes each node once, rather than
  once per reference to it, so a node referenced many times no longer costs
  time quadratic in the encoding.

## Version `1.2.2`

Skips `1.2.1`, published from the `ledger-8` line.

- pull in hardened `serialize` and `base-crypto` deserialization.

## Version `1.2.0`

- feat: add incremental garbage collector, running in a time-bounded way. This requires databases to support a new scan operation.
- feat: allow parityDB to use existing instance
- fix: removed race condition from `force_as_arc`
- fix: prevent a panic in `Sp` serialization with a mix of 'promoted' and 'unpromoted' keys.
- fix: correct `Sp::into_tracked` behaviour
- feat: allow shared parity_db backend through generic Dere
- fix: remove pending Update from memory before cache_insert_new_key in get()
- fix: Respect lock ordering in `force_as_arc`
- fix: hold metadata lock across `track_lazy` and `Sp::lazy` in `BackendLoader::get` lazy path to prevent a panic when a concurrent drop removes the ref-counted entry between the two calls

## Version `1.1.0`

- feat: add layout version 2, which removes reference counting. For now, it disables garbage collection as well.

## Version `1.0.2`

- feat: optimised Sp allocations to minimise cache use and disk interactions

## Version `1.0.1`

- fix: lazy loading of embedded small nodes

## Version `1.0.0`

- Initial tracked release

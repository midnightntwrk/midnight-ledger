# getrandom 0.2.17, patched

Verbatim crates.io `getrandom` 0.2.17 plus one change: building with
`--cfg getrandom_backend="unsupported"` selects a backend that always returns
`Error::UNSUPPORTED`. Without that cfg the crate is byte-for-byte upstream behaviour.

## Why

`midnight-curves` and `midnight-proofs` enable `getrandom/js` on every
`wasm32-unknown-unknown` build. In getrandom 0.2 `js` outranks everything else, so the
final wasm imports `__wbindgen_placeholder__` functions. A non-browser host, such as a
Substrate runtime executor, cannot satisfy those and refuses to instantiate the module.

getrandom 0.3+ already has this override (same cfg name and value), so one flag covers
every getrandom version in the graph.

## Use

Only the final workspace can apply it:

```toml
[patch.crates-io]
getrandom = { git = "<this repository>", branch = "<this branch>" }
```

then build the wasm with `RUSTFLAGS='--cfg getrandom_backend="unsupported"'`.

## Changed files

- `src/lib.rs` - the extra first branch in backend selection.
- `src/unsupported.rs` - new.
- `Cargo.toml` - `check-cfg` entry for the new cfg.

Drop this directory once no dependency pins getrandom 0.2 with `js` forced on.

# Fuzzing harness

`fuzz_targets/parse_archives.rs` feeds arbitrary payloads to every parser in
`diriangen-core` (`list_archive`, `test_archive_detailed`, `extract_archive`
and `read_entry_preview`) under tight `SecurityLimits`, asserting that no
input can panic or exhaust memory.

Requires nightly Rust and `cargo-fuzz`:

```bash
cargo install cargo-fuzz
cargo +nightly fuzz run parse_archives
```

The deterministic random/mutation coverage that runs in CI lives in
`crates/diriangen-core/tests/phase13_suite.rs` (`random_and_mutated_inputs_never_panic`).

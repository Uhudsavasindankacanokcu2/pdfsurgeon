# Contributing

`pdfsurgeon` keeps `[dependencies]` in `Cargo.toml` empty on purpose so it stays auditable, fast to compile, and under 1 MB.

## Development Workflow

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo run -- test
```

Keep PRs focused on one parser, forensic detector, redaction edge case, or AcroForm improvement with a deterministic offline test in `src/selftest.rs`.

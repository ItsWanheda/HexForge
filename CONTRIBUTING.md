# Contributing to HexForge

Thank you for considering a contribution to HexForge. This guide describes the expected workflow for changes.

## Before opening a pull request

1. Check existing issues and pull requests for related work.
2. Discuss substantial changes before implementation.
3. Keep changes focused and preserve the existing modular architecture.
4. Update CLI, design, security, or accessibility documentation when behavior changes.
5. Add regression tests for command behavior and binary edge cases.

## Development requirements

- Rust 1.87 or later (stable toolchain).
- Cargo and Git.

~~~bash
rustc --version
cargo --version
~~~

## Local validation

Run these commands before submitting a change:

~~~bash
cargo fmt --all -- --check
cargo test --all-targets
cargo clippy --all-targets --all-features -- -D warnings
cargo build --release
cargo install cargo-fuzz --locked
cargo +nightly fuzz run binary_inputs -- -max_total_time=60
~~~

## Code guidelines

- Prefer safe Rust; avoid unsafe unless necessary and carefully justified.
- Keep source files read-only unless a separately reviewed feature requires writing.
- Handle invalid user input and I/O errors without panicking.
- Stream large inputs, retry interrupted reads, and keep retained data explicitly bounded.
- Keep JSON output machine-readable: no status banners or progress messages on stdout when `--json` is enabled; send diagnostics to stderr.
- Add regression tests for chunk boundaries, offsets, truncated headers, and file-size edge cases.
- Explain and justify new dependencies.
- Keep CLI parsing in src/cli.rs, command behavior under src/commands/, format readers under src/formats/, and aggregate report rendering in src/output.rs.
- Keep format recognition clearly separate from full format validation or security verdicts.

## Pull requests

Include a concise problem/solution explanation, validation commands and results, relevant tests, documentation updates, and any compatibility limitations. For parser or search changes, add or extend a cargo-fuzz target when practical.

By submitting a contribution, you agree that your contribution is licensed under the project's [MIT License](LICENSE). You retain copyright to your contributions.

## Code of Conduct

Participation is governed by the [Code of Conduct](CODE_OF_CONDUCT.md).

## Current scope

The v0.2.0 development line is a read-only binary inspection and analysis tool. Editing and patching input files are outside the current scope.

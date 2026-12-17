# Contributing to HexForge

Thank you for considering a contribution to HexForge. This guide describes the expected workflow for changes.

## Before opening a pull request

1. Check existing issues and pull requests for related work.
2. For a substantial change, open an issue first to discuss the proposed behavior.
3. Keep changes focused. Avoid unrelated formatting or refactoring.
4. Update documentation when command-line behavior or user-visible output changes.
5. Add or update unit or integration tests for behavior that can be tested.

## Development requirements

- Rust 1.87 or later (stable toolchain).
- Cargo, which is installed with Rust.
- Git.

Check the toolchain:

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
~~~

Fix any reported issues that are caused by your change.

## Code guidelines

- Prefer safe Rust; avoid unsafe unless it is necessary and carefully justified.
- Keep input files read-only unless a separately reviewed feature explicitly requires writing.
- Handle invalid user input and I/O errors without panicking.
- Keep large-file operations bounded in memory where practical.
- Add regression tests for chunk-boundary, offset, and file-size edge cases.
- Keep dependencies minimal and explain why a new dependency is needed.
- Keep command parsing in src/cli.rs and focused command logic under src/commands/.
- Put reusable byte parsing and search primitives in src/binary.rs.
- Keep JSON and text report formatting in src/output.rs.
- Use clear names and straightforward control flow.

## Pull requests

A useful pull request includes:

- A concise explanation of the problem and solution.
- The commands used for validation and their results.
- Tests for new behavior.
- Documentation updates where applicable.
- Any compatibility or platform limitations.

By submitting a contribution, you agree that your contribution is licensed under the project's [MIT License](LICENSE). You retain copyright to your contributions.

## Code of Conduct

Participation in the HexForge community is governed by the [Code of Conduct](CODE_OF_CONDUCT.md). By participating, you agree to follow its standards and enforcement process.

## Current scope

The v0.2.0 development line is a read-only binary inspection and analysis tool. Editing and patching input files are outside the current scope.

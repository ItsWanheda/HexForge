## Summary

Describe the problem and the implementation in a few sentences.

## Scope

- [ ] Bug fix
- [ ] CLI or output improvement
- [ ] New analysis capability
- [ ] Documentation
- [ ] CI, release, or maintenance

## Compatibility and safety

- [ ] Input files remain read-only.
- [ ] Existing CLI syntax and behavior are preserved, or breaking changes are documented.
- [ ] Resource use is bounded for large or adversarial inputs.
- [ ] Format recognition is not presented as full validation or a security verdict.
- [ ] New dependencies are justified.

## Validation

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo test --all-targets`
- [ ] `cargo clippy --all-targets --all-features -- -D warnings`
- [ ] `cargo build --release`
- [ ] Regression tests cover the changed behavior and relevant edge cases.

## Documentation

- [ ] README / CLI reference updated when behavior changes.
- [ ] CHANGELOG.md updated.
- [ ] Security or design documentation updated when relevant.

## Notes for reviewers

List known limitations, test data, and any follow-up work.

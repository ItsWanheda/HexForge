# Changelog

All notable changes to HexForge are documented here.

This project follows a Keep a Changelog-style structure. Versions follow Semantic Versioning.

## [Unreleased]

No changes recorded after the v0.2.0 development work.

## [0.2.0] - Unreleased

### Added

- Modular command-line structure with inspect, search, compare, signatures, entropy, stats, endian, and export commands.
- Hexadecimal pattern search with spaced and compact byte notation.
- UTF-8 text search and byte-aligned binary-pattern search.
- Streaming search that handles patterns crossing read-buffer boundaries.
- Configurable display limit for search results.
- Streaming byte-by-byte file comparison with bounded difference output.
- Common file-signature recognition for selected image, archive, document, database, and executable headers.
- Shannon entropy calculation in bits per byte.
- Byte-frequency statistics for all 256 byte values.
- Signed and unsigned 16-, 32-, and 64-bit integer interpretation in little-endian and big-endian forms.
- JSON and plain-text exports for statistics, entropy, signature checks, or all analysis.
- Export creation that refuses to overwrite an existing destination.
- Unit and command integration tests for the new features.
- CI workflow for formatting, tests, Clippy, and release builds across Linux, Windows, and macOS.

### Changed

- Bumped the Cargo package version to 0.2.0 on the v0.2.0 development branch.
- Reorganized the original read-only viewer into a dedicated inspect command while preserving its existing display formats and range options.
- Updated the README, CLI reference, design notes, security policy, accessibility notes, and contribution guidance.

### Notes

- v0.2.0 is under development and has not been tagged as a stable release.
- File signature matches are heuristic indicators, not proof of file validity or safety.
- Entropy values are statistical measurements and must not be treated as malware verdicts.
- Binary pattern searches require complete 8-bit bytes.
- Input files remain read-only; export writes to a separate, non-existing destination.

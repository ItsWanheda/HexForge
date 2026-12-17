# Changelog

All notable changes to HexForge are documented here. The project follows a Keep a Changelog-style structure and Semantic Versioning.

## [Unreleased]

No post-v0.2.0 changes have been released.

## [0.2.0] - Unreleased

### Added

- Modular inspect, search, compare, signature, entropy, statistics, endianness, and export commands.
- Hexadecimal, ASCII, and byte-aligned binary-pattern search with chunk-boundary support.
- Streaming file comparison with bounded difference output.
- Curated magic-byte signature recognition for common image, archive, document, audio, database, and executable formats.
- Basic structural header inspection for ELF, PE, PNG, ZIP, and PDF.
- Shannon entropy and 256-value byte-frequency analysis.
- ASCII, UTF-16LE, and UTF-16BE string extraction with per-string and result-count limits.
- Contiguous null-byte region detection.
- Repeated fixed-length byte-sequence detection with bounded unique-candidate tracking.
- Text byte-frequency histogram.
- Fixed-size offset mapping with per-region entropy, zero-byte, and printable-byte statistics.
- Streaming CRC32 and SHA-256 checksum calculation.
- Signed and unsigned 16-, 32-, and 64-bit integer interpretation in either byte order.
- JSON and text export for the original aggregate file statistics, entropy, and signature report.
- Unit and command-level integration tests for the analysis features.
- Cross-platform CI workflow for formatting, tests, Clippy, and release builds on Linux, Windows, and macOS.

### Changed

- Preserved the original file-first inspection interface while keeping the modular command architecture.
- Added format-specific readers under src/formats/.
- Expanded CLI, design, security, accessibility, and contributor documentation.

### Notes

- v0.2.0 is an unreleased development branch and has not been tagged as stable.
- Structural readers inspect selected headers only; they do not validate complete file formats.
- Signature matches, entropy, and checksums are analysis indicators, not malware verdicts or proof of authenticity.
- Repeated-pattern candidate tracking and string retention are bounded.
- Input files remain read-only; export writes to a separate non-existing destination.

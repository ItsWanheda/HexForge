# Changelog

All notable changes to HexForge are documented here.

This project currently uses a simple Keep a Changelog-style structure. Versions follow Semantic Versioning once the project reaches stable releases.

## [Unreleased]

No unreleased changes recorded.

## [0.1.0] - Initial implementation

### Added

- Read-only inspection of files as byte sequences.
- Hexadecimal, decimal, binary, and combined output formats.
- Hexadecimal byte offsets and printable ASCII preview.
- Decimal and `0x`-prefixed hexadecimal input for offsets and lengths.
- Configurable row width from 1 to 64 bytes.
- Streaming reads to avoid loading an entire file into memory.
- Basic unit tests for number parsing and ASCII rendering.
- Initial command-line and project documentation.

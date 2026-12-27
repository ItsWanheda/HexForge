# Changelog

All notable changes to HexForge are documented here.

## [Unreleased]

No unreleased changes recorded.

## [0.2.0] - 2026-12-26

### Added

- Streaming hexadecimal byte-pattern search with overlapping matches and byte offsets.
- UTF-8 text search with optional ASCII case-insensitive matching.
- Standard input support through the `-` file argument.
- Hexadecimal or decimal output offsets.
- Configurable color policy and byte grouping.
- Little- and big-endian interpretation for signed/unsigned integers and IEEE-754 floats.
- Best-effort identification of common file signatures.
- Byte-by-byte file comparison through `hexforge diff`.
- Interactive read-only terminal viewer through `hexforge tui`, including navigation, offset jumping, and hex search.
- Unit tests for parsing, matching, signature checks, and integer interpretation.
- Cross-platform CI workflow for formatting, linting, tests, and release builds.

### Improved

- Buffered reading handles short reads and interrupted reads deliberately.
- Output offsets expand beyond eight hexadecimal digits when necessary.
- Reader, CLI, core search, and rendering responsibilities are separated.
- Documentation now covers every supported command and option.

## [0.1.0] - Initial implementation

### Added

- Read-only inspection of files as byte sequences.
- Hexadecimal, decimal, binary, and combined output formats.
- Hexadecimal byte offsets and printable ASCII preview.
- Decimal and `0x`-prefixed hexadecimal input for offsets and lengths.
- Configurable row width from 1 to 64 bytes.
- Streaming reads to avoid loading an entire file into memory.
- Initial command-line and project documentation.

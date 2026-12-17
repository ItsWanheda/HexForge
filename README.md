# HexForge

HexForge is a lightweight Rust command-line toolkit for inspecting and analyzing binary files. It presents bytes in hexadecimal, decimal, binary, and ASCII forms, and provides search, comparison, file-signature recognition, structural header inspection, entropy, string extraction, offset mapping, checksums, and byte-level analysis.

The v0.2.0 work is under development on the v0.2.0 branch. It has not been declared a stable release.

## Features

### Binary inspection and search
- Display file bytes as hexadecimal, decimal, binary, or combined output.
- Show zero-based file offsets and a printable ASCII preview.
- Search hexadecimal, UTF-8/ASCII, and byte-aligned binary patterns.
- Compare files byte by byte, including size differences.
- Preserve matches across read-buffer boundaries.

### Advanced binary analysis
- Calculate Shannon entropy and 256-value byte-frequency distributions.
- Identify known magic-byte signatures using a curated built-in database.
- Extract printable ASCII, UTF-16LE, and UTF-16BE strings.
- Detect contiguous null-byte regions.
- Detect repeated fixed-length byte sequences with bounded candidate tracking.
- Render a text histogram of byte frequencies.
- Map fixed-size file regions and calculate per-region entropy and byte percentages.
- Calculate CRC32 and SHA-256 checksums.
- Inspect selected structural header fields in ELF, PE, PNG, ZIP, and PDF files.
- Interpret 16-, 32-, and 64-bit signed or unsigned integers using either byte order.

### Reporting
- Export the original file-level statistics, entropy, and signature analysis to JSON or text.
- Refuse to overwrite an existing export destination.

All analysis commands treat input files as read-only. Export creates a separate output file.

## Requirements

- Rust 1.87 or later and Cargo.
- Git.

## Build

~~~bash
git clone https://github.com/ItsWanheda/HexForge.git
cd HexForge
git switch v0.2.0
cargo build --release
~~~

The original file-first inspection form remains supported: hexforge sample.bin --format all is equivalent to hexforge inspect sample.bin --format all.

## Usage

### Inspect and search

~~~bash
hexforge inspect firmware.bin --offset 0x20 --length 0x80 --format all
hexforge search firmware.bin --hex "48 8B FF"
hexforge search firmware.bin --ascii "firmware"
hexforge search firmware.bin --binary "01001000 10001011"
hexforge compare original.bin modified.bin --max-diffs 250
~~~

### Identify signatures and structures

~~~bash
hexforge signatures firmware.bin
hexforge structure firmware.bin
~~~

The signature database is curated rather than exhaustive. Structural inspection reads selected headers; it is not a complete parser or file-integrity validator.

### Extract strings

~~~bash
hexforge strings firmware.bin
hexforge strings firmware.bin --encoding ascii --min-length 6
hexforge strings firmware.bin --encoding utf16le --min-length 4
hexforge strings firmware.bin --encoding utf16be --max-strings 200
~~~

Encoding accepts ascii, utf16le, utf16be, or all. Scans are byte-aligned from the beginning of the file. Output is bounded by max-strings and max-string-bytes.

### Analyze null bytes and repeated patterns

~~~bash
hexforge nulls firmware.bin --min-run 4
hexforge patterns firmware.bin --pattern-length 8 --min-occurrences 3
~~~

Repeated-pattern detection is bounded to 100,000 unique candidates. When that cap is reached, the command reports that unseen candidates may have been skipped.

### Histogram and offset mapping

~~~bash
hexforge histogram firmware.bin
hexforge histogram firmware.bin --all-values --width 24
hexforge map firmware.bin --segment-size 4096 --max-segments 128
~~~

The offset map reports inclusive start/end byte offsets, segment size, local Shannon entropy, zero-byte percentage, and printable-ASCII percentage.

### Checksums and integer interpretation

~~~bash
hexforge checksum firmware.bin
hexforge endian firmware.bin --offset 0x10 --type u32 --endian big
hexforge endian firmware.bin --offset 0x10 --type i16 --endian little
~~~

Checksums include CRC32 and SHA-256. Integer types are u16, u32, u64, i16, i32, and i64.

### Export existing file-level reports

~~~bash
hexforge export firmware.bin --analysis all --format json --output report.json
hexforge export firmware.bin --analysis stats --format text --output stats.txt
~~~

Export currently covers the original aggregate statistics, entropy, and magic-signature report. The newer focused analysis commands print their own bounded text reports.

### Help, tests, and quality checks

~~~bash
hexforge --help
hexforge strings --help
cargo fmt --all -- --check
cargo test --all-targets
cargo clippy --all-targets --all-features -- -D warnings
cargo build --release
~~~

## Project structure

~~~text
src/
├── main.rs
├── cli.rs
├── binary.rs
├── output.rs
├── commands/
│   ├── analysis.rs
│   ├── checksum.rs
│   ├── compare.rs
│   ├── endian.rs
│   ├── export.rs
│   ├── histogram.rs
│   ├── inspect.rs
│   ├── nulls.rs
│   ├── offset_map.rs
│   ├── patterns.rs
│   ├── search.rs
│   ├── strings.rs
│   └── structure.rs
└── formats/
    ├── mod.rs
    ├── elf.rs
    ├── pe.rs
    ├── png.rs
    └── zip.rs

tests/
├── cli.rs
└── advanced_analysis.rs
~~~

## Documentation

- [Command-line Reference](docs/CLI.md)
- [Design Notes](docs/DESIGN.md)
- [Changelog](CHANGELOG.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Security Policy](SECURITY.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Accessibility](ACCESSIBILITY.md)

## Current boundaries

HexForge v0.2.0 remains a read-only analysis utility. Structural inspection is intentionally partial and currently examines selected ELF, PE, PNG, ZIP, and PDF header fields. Magic-byte matches, entropy, and checksums are not malware verdicts or proof of authenticity. Repeating-pattern detection has a bounded candidate table, string extraction has a per-string byte cap, and binary search remains byte-aligned. HexForge does not patch input files, execute inspected files, or claim to validate complete file formats.

## License

HexForge is licensed under the [MIT License](LICENSE).

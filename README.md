# HexForge

HexForge is a lightweight Rust command-line toolkit for inspecting and analyzing binary files. It presents bytes in hexadecimal, decimal, binary, and ASCII forms, and provides practical search, comparison, file-signature, entropy, byte-statistics, endianness, and export commands.

The v0.2.0 work is currently under development on the v0.2.0 branch. It has not been declared a stable release.

## Features

### Binary inspection
- Display file bytes as hexadecimal, decimal, binary, or combined output.
- Show zero-based file offsets and a printable ASCII preview.
- Start at a decimal or hexadecimal offset and limit the displayed range.
- Configure row width from 1 to 64 bytes.
- Stream file content instead of loading the complete file into memory.

### Searching
- Search for hexadecimal byte sequences.
- Search for UTF-8 text represented as ASCII input.
- Search for byte-aligned binary patterns.
- Report every match count while limiting the number of printed offsets.
- Preserve matches that cross internal read-buffer boundaries.

### Comparison and analysis
- Compare two files byte by byte, including size differences.
- Recognize common file signatures from the beginning of a file.
- Calculate Shannon entropy in bits per byte.
- Calculate frequencies for all 256 possible byte values.
- Interpret 16-, 32-, and 64-bit signed or unsigned integers using either byte order.

### Export
- Export statistics, entropy, signature results, or the complete analysis.
- Write JSON or plain-text reports.
- Refuse to overwrite an existing export destination.

All inspection and analysis commands are read-only with respect to their input files. Export creates a separate output file.

## Requirements

- Rust 1.87 or later and Cargo.
- Git.

## Build

Clone the repository and build the current source:

~~~bash
git clone https://github.com/ItsWanheda/HexForge.git
cd HexForge
git switch v0.2.0
cargo build --release
~~~

The original file-first inspection form remains available for compatibility, so `hexforge sample.bin --format all` is equivalent to `hexforge inspect sample.bin --format all`.

The executable is available at:

- Linux/macOS: target/release/hexforge
- Windows: target/release/hexforge.exe

## Usage

### Inspect a file

~~~bash
hexforge inspect sample.bin
hexforge inspect sample.bin --format all
hexforge inspect sample.bin --offset 0x20 --length 0x80 --width 8
~~~

Supported display formats are hex, decimal, binary, and all.

### Search byte patterns

~~~bash
hexforge search firmware.bin --hex "48 8B FF"
hexforge search firmware.bin --ascii "firmware"
hexforge search firmware.bin --binary "01001000 10001011"
~~~

Hexadecimal input accepts spaced or compact byte pairs. Binary input must contain complete 8-bit bytes. Search results are reported as zero-based byte offsets.

### Compare files

~~~bash
hexforge compare original.bin modified.bin
hexforge compare original.bin modified.bin --max-diffs 250
~~~

A missing byte on one side of a size mismatch is shown as EOF.

### Identify file signatures

~~~bash
hexforge signatures sample.bin
~~~

Signature matches are based on a small built-in set of common file headers. A match does not prove that a file is valid or safe.

### Analyze entropy and byte frequencies

~~~bash
hexforge entropy sample.bin
hexforge stats sample.bin
~~~

Entropy is a statistical measurement, not a malware verdict. The text statistics view shows the most frequent byte values; exports contain the complete frequency table.

### Interpret integer endianness

~~~bash
hexforge endian sample.bin --offset 0x10 --type u32 --endian big
hexforge endian sample.bin --offset 0x10 --type i16 --endian little
~~~

Supported integer types are u16, u32, u64, i16, i32, and i64. The bytes are read in file order and interpreted using the selected endianness.

### Export analysis

~~~bash
hexforge export sample.bin --analysis all --format json --output analysis.json
hexforge export sample.bin --analysis stats --format text --output stats.txt
~~~

Analysis choices are all, stats, entropy, and signatures. Formats are json and text. The destination must not already exist.

### Help and tests

~~~bash
hexforge --help
hexforge search --help
cargo fmt --all -- --check
cargo test --all-targets
cargo clippy --all-targets --all-features -- -D warnings
~~~

## Documentation

- [Command-line Reference](docs/CLI.md) — subcommands, options, output formats, and examples.
- [Design Notes](docs/DESIGN.md) — byte representation, search behavior, analysis methods, and implementation boundaries.
- [Changelog](CHANGELOG.md) — notable changes by version.
- [Contributing Guide](CONTRIBUTING.md) — development setup and pull request expectations.
- [Security Policy](SECURITY.md) — supported development line and vulnerability reporting.
- [Code of Conduct](CODE_OF_CONDUCT.md) — community participation standards.
- [Accessibility](ACCESSIBILITY.md) — current accessibility features, limitations, and feedback.

## Current boundaries

HexForge v0.2.0 remains a read-only analysis utility. It does not patch or modify input files, execute inspected files, perform malware verdicts, parse full executable formats such as ELF or PE, or guarantee that a detected file signature is correct. Binary search currently operates on complete byte-aligned patterns, not arbitrary bit offsets.

## License

HexForge is licensed under the [MIT License](LICENSE).

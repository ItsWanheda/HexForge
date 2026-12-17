# HexForge

A small, read-only command-line utility written in Rust for inspecting the bytes inside files.

HexForge displays file contents as hexadecimal, decimal, binary, and ASCII. It is designed as a lightweight starting point for learning binary data and file structures.

## Features

- Inspect any file as a sequence of bytes.
- Display byte values in hexadecimal, decimal, binary, or all formats.
- Show file offsets in hexadecimal.
- Display printable ASCII characters beside byte values.
- Start reading from a decimal or hexadecimal offset.
- Limit the number of bytes displayed.
- Configure the number of bytes shown per row.
- Stream file contents instead of loading the entire file into memory.
- Read-only: HexForge does not modify the inspected file.

## Requirements

- Rust and Cargo (stable toolchain).

## Build

Clone the repository and build the application:

```bash
git clone https://github.com/ItsWanheda/HexForge.git
cd HexForge
cargo build --release
```

The executable will be available at:

- Linux/macOS: `target/release/hexforge`
- Windows: `target/release/hexforge.exe`

## Usage

Inspect a file using the default hexadecimal view:

```bash
hexforge sample.bin
```

Display decimal byte values:

```bash
hexforge sample.bin --format decimal
```

Display binary byte values:

```bash
hexforge sample.bin --format binary
```

Display hexadecimal, decimal, binary, and ASCII together:

```bash
hexforge sample.bin --format all
```

Start at offset 16 and display up to 64 bytes:

```bash
hexforge sample.bin --offset 16 --length 64
```

Offsets and lengths accept decimal values or hexadecimal values prefixed with `0x`:

```bash
hexforge sample.bin --offset 0x20 --length 0x80
```

Change the number of bytes displayed per row (between 1 and 64):

```bash
hexforge sample.bin --width 8
```

Display available options:

```bash
hexforge --help
```

## Documentation

- [Command-line Reference](docs/CLI.md) — arguments, options, output formats, and range behavior.
- [Design Notes](docs/DESIGN.md) — byte representation, offsets, ASCII preview, and current implementation boundaries.
- [Changelog](CHANGELOG.md) — notable changes by version.
- [Contributing Guide](CONTRIBUTING.md) — development setup and pull request expectations.
- [Security Policy](SECURITY.md) — supported versions and vulnerability reporting.
- [Code of Conduct](CODE_OF_CONDUCT.md) — community participation standards.
- [Accessibility](ACCESSIBILITY.md) — current accessibility features, limitations, and feedback.

## Tests

Run the test suite with:

```bash
cargo test
```

## Current scope

This initial version focuses on safe, read-only byte inspection. Editing, file comparison, file signature detection, and advanced binary analysis are not included yet.

## License

HexForge is licensed under the [MIT License](LICENSE).

# HexForge

**A fast, read-only binary inspection toolkit written in Rust.**

HexForge inspects files and streams without modifying them. It combines a conventional hex dump, streaming byte-pattern search, integer interpretation, basic file-signature identification, byte comparison, and an interactive terminal viewer.

## Features

- Hexadecimal, decimal, binary, and combined byte views.
- Configurable offsets, output ranges, row width, offset base, color, and byte grouping.
- Streaming hexadecimal-pattern and UTF-8 text search, including overlapping matches and matches across read-buffer boundaries.
- Search result offsets; optional ASCII case-insensitive text search.
- Standard input support with `-`.
- Multi-byte signed/unsigned integer and floating-point interpretation in little- or big-endian order.
- Basic signature identification for common executable, archive, image, document, database, and media formats.
- Byte-for-byte file comparison.
- Interactive read-only terminal viewer with navigation, offset jumping, and hex search.
- Bounded-memory reading for large files.
- Read-only by design: HexForge never edits the inspected files.

Signature identification is a best-effort hint based on leading bytes. It does not validate file integrity, determine whether a file is safe, or replace a format parser.

## Requirements

- Rust and Cargo (stable toolchain).

## Build

```bash
git clone https://github.com/ItsWanheda/HexForge.git
cd HexForge
cargo build --release
```

The executable is available at `target/release/hexforge` (or `hexforge.exe` on Windows).

## Usage

Inspect a file:

```bash
hexforge sample.bin
hexforge sample.bin --format all --width 16
```

Inspect a range and print offsets in decimal:

```bash
hexforge firmware.bin --offset 0x100 --length 256 --offset-base dec
```

Group displayed bytes in pairs and force color output:

```bash
hexforge sample.bin --group-size 2 --color always
```

Find a byte pattern (spaces, colons, hyphens, and underscores may separate byte pairs):

```bash
hexforge firmware.bin --find "DE AD BE EF"
```

Find an ASCII or UTF-8 string:

```bash
hexforge image.bin --find-text "password"
hexforge image.bin --find-text "PASSWORD" --ignore-case
```

Inspect bytes as a little-endian 32-bit integer:

```bash
hexforge sample.bin --interpret u32 --endian little
```

Supported interpretations are `u16`, `u32`, `u64`, `i16`, `i32`, `i64`, `f32`, and `f64`.

Identify a file by its leading signature:

```bash
hexforge unknown.bin --identify
```

Read from standard input:

```bash
cat sample.bin | hexforge -
cat sample.bin | hexforge - --offset 0x20 --length 64
cat sample.bin | hexforge - --find "50 4B 03 04"
```

Compare two files:

```bash
hexforge diff original.bin modified.bin
hexforge diff original.bin modified.bin --max-diffs 0
```

Open the interactive viewer:

```bash
hexforge tui firmware.bin
```

TUI keys: arrows navigate, Page Up/Down moves by a page, Home/End moves to the start/end of the visible range, `g` jumps to a decimal or `0x` offset, `/` searches for a hex pattern, `n` finds the next match, and `q` exits.

Display all options:

```bash
hexforge --help
hexforge diff --help
hexforge tui --help
```

## Important behavior

- Offsets are zero-based byte positions.
- `--length` is a maximum read length. For regular files, a range extending past EOF is clipped to available bytes.
- Standard input is streamed. An offset on standard input is implemented by consuming and discarding that many bytes.
- Text search matches the UTF-8 byte sequence supplied on the command line. `--ignore-case` performs ASCII-only case folding, not full Unicode case folding.
- The final incomplete integer group is displayed as `<partial>`; no bytes are silently padded.
- File comparison reports differing byte offsets and uses `EOF` where one file ends before the other.
- `--color auto` only emits color when standard output is a terminal. Use `--color never` for scripts.
- The TUI requires an interactive terminal and a seekable file.

## Development

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all
cargo build --release
```

See [CLI Reference](docs/CLI.md), [Design Notes](docs/DESIGN.md), [Changelog](CHANGELOG.md), [Contributing Guide](CONTRIBUTING.md), [Security Policy](SECURITY.md), [Code of Conduct](CODE_OF_CONDUCT.md), and [Accessibility](ACCESSIBILITY.md).

## License

MIT. See [LICENSE](LICENSE).

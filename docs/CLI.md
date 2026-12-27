# Command-line Reference

HexForge 0.2.0 provides a byte viewer, two search modes, file identification, file comparison, and an interactive terminal viewer.

## Synopsis

```text
hexforge [OPTIONS] <FILE>
hexforge diff <LEFT> <RIGHT> [--max-diffs <N>]
hexforge tui <FILE>
```

Use `-` as the file argument to read standard input.

## Byte-viewer options

| Option | Default | Description |
| --- | --- | --- |
| `--offset <VALUE>` | `0` | Starting byte offset; decimal or `0x` hexadecimal. |
| `--length <VALUE>` | Remaining bytes | Maximum number of bytes to inspect. |
| `--width <N>` | `16` | Bytes per row; valid range 1-64. |
| `--format <FORMAT>` | `hex` | `hex`, `decimal`, `binary`, or `all`. |
| `--offset-base <BASE>` | `hex` | Display offsets as `hex` or `dec`. Input offsets accept either base. |
| `--color <WHEN>` | `auto` | `auto`, `always`, or `never`. |
| `--group-size <N>` | `1` | Add a visual separator after each N bytes. |
| `--identify` | Off | Identify a likely file type from leading signature bytes. |
| `--interpret <TYPE>` | Off | Interpret fixed-size groups as `u16/u32/u64`, `i16/i32/i64`, `f32`, or `f64`. |
| `--endian <ORDER>` | `little` | `little` or `big` byte order for interpretation. |
| `--find <HEX>` | — | Find a hexadecimal byte pattern. |
| `--find-text <TEXT>` | — | Find the exact UTF-8 byte sequence for text. |
| `--ignore-case` | Off | ASCII case-insensitive matching; requires `--find-text`. |

### Examples

```bash
hexforge file.bin
hexforge file.bin --format all --width 8
hexforge file.bin --offset 0x100 --length 256 --offset-base dec
hexforge file.bin --group-size 2 --color always
hexforge file.bin --interpret u32 --endian little
hexforge file.bin --identify
```

### Search

Hexadecimal patterns contain complete byte pairs. Whitespace, `:`, `-`, and `_` are accepted separators.

```bash
hexforge file.bin --find "DE AD BE EF"
hexforge file.bin --find "0xDEADBEEF"
hexforge file.bin --find-text "password"
hexforge file.bin --find-text "PASSWORD" --ignore-case
```

Search is streaming and reports zero-based offsets. Overlapping matches and matches spanning internal read-buffer boundaries are included. Empty patterns are rejected.

### Standard input

```bash
cat file.bin | hexforge -
cat file.bin | hexforge - --offset 0x20 --length 64
cat file.bin | hexforge - --find "50 4B 03 04"
cat file.bin | hexforge - --identify
```

An offset on standard input consumes and discards bytes before inspection. Standard input has no known total size, so the size header reports `stream (unknown)`.

## Subcommands

### `diff`

```text
hexforge diff <LEFT> <RIGHT> [--max-diffs <N>]
```

Compares files byte-by-byte and prints each differing offset with the left and right byte values. `EOF` indicates that one file is shorter. The default maximum is 100 differences; set `--max-diffs 0` to print all differences.

### `tui`

```text
hexforge tui <FILE>
```

Opens an interactive, read-only terminal viewer. The viewer reads visible pages from the file rather than loading the entire file into memory.

| Key | Action |
| --- | --- |
| Arrow keys | Move by one byte (left/right) or one row (up/down). |
| Page Up / Page Down | Move by one visible page. |
| Home / End | Jump to the beginning / final page. |
| `g` | Enter a decimal or `0x` hexadecimal offset. |
| `/` | Search for a hexadecimal byte pattern. |
| `n` | Find the next occurrence of the last pattern. |
| `q` or Esc | Exit. |

## Output and bounds

- Offsets are zero-based byte positions.
- File ranges that extend past EOF are clipped to available bytes.
- Width must be 1-64. Group size must be 1 through the smaller of the selected width and 16.
- Multi-byte interpretation requires a complete group. A final incomplete group is marked `<partial>`.
- `--ignore-case` only folds ASCII bytes; it is not Unicode case folding.
- `--color auto` checks whether stdout is a terminal. Use `never` for machine-readable capture.
- Identification is based on leading magic bytes and is not validation or a safety assessment.
- The TUI requires a seekable file and an interactive terminal.

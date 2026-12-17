# Command-line Reference

This page documents the HexForge 0.1.x command-line interface.

## Synopsis

```text
hexforge [OPTIONS] <FILE>
```

When running from the repository with Cargo, replace `hexforge` with `cargo run -- <FILE>`.

## Arguments

| Argument | Required | Description |
| --- | --- | --- |
| `<FILE>` | Yes | Path to the file to inspect. |

HexForge currently reads a file path. Standard input and recursive directory scanning are not supported.

## Options

| Option | Default | Description |
| --- | --- | --- |
| `--offset <VALUE>` | `0` | Starting byte offset. Accepts decimal or `0x`-prefixed hexadecimal. |
| `--length <VALUE>` | Remaining bytes | Maximum number of bytes to display. Accepts decimal or `0x`-prefixed hexadecimal. |
| `--width <N>` | `16` | Number of bytes per row. Valid range: 1-64. |
| `--format <FORMAT>` | `hex` | Output format: `hex`, `decimal`, `binary`, or `all`. |
| `--help` | — | Display command help. |
| `--version` | — | Display the application version. |

## Examples

Default hexadecimal view:

```bash
hexforge sample.bin
```

Show decimal byte values:

```bash
hexforge sample.bin --format decimal
```

Show binary byte values:

```bash
hexforge sample.bin --format binary
```

Show all supported representations:

```bash
hexforge sample.bin --format all
```

Inspect 128 bytes starting at hexadecimal offset `0x40`:

```bash
hexforge sample.bin --offset 0x40 --length 0x80
```

Use eight bytes per row:

```bash
hexforge sample.bin --width 8
```

Combine options:

```bash
hexforge firmware.bin --offset 0x100 --length 256 --width 8 --format all
```

## Output semantics

- **Offset:** The position of the first byte in the row, displayed in hexadecimal.
- **Hex:** Each byte is displayed as two hexadecimal digits, from `00` to `FF`.
- **Decimal:** Each byte is displayed as an unsigned decimal value, from `0` to `255`.
- **Binary:** Each byte is displayed as exactly eight bits.
- **ASCII:** Printable ASCII bytes (`0x20` through `0x7E`) are shown as characters. Other byte values are represented by a period (`.`).

The decimal and binary columns describe individual bytes. They do not interpret multi-byte integers, signed values, floating-point values, or endianness.

## Bounds and errors

- An offset equal to the file size is valid and produces no byte rows.
- An offset greater than the file size is rejected.
- A requested length that extends beyond the end of the file is limited to the available bytes.
- A width outside the range 1-64 is rejected.
- File access and read failures are reported to standard error, and the process exits unsuccessfully.

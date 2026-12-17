# Design Notes

This document describes the current implementation, not a guarantee about future versions.

## Current scope

HexForge 0.1.x is a read-only command-line byte viewer. Its job is to display the raw bytes of one file in a few common representations.

It does not currently:

- Modify, patch, or overwrite files.
- Interpret multi-byte numbers or select an endianness.
- Parse executable formats such as ELF, PE, or Mach-O.
- Identify file types using magic-byte databases.
- Capture or inspect network traffic.
- Read from standard input or scan directories recursively.

## Data model

A file is read as a sequence of bytes. Each byte is an unsigned 8-bit value in the range 0-255.

The output formats represent the same byte:

| Representation | Example for decimal 255 |
| --- | --- |
| Hexadecimal | `FF` |
| Decimal | `255` |
| Binary | `11111111` |

These are display formats, not different underlying data types.

## Offsets and ranges

Offsets are zero-based byte positions.

For a file containing bytes at positions 0 through 99:

- Offset `0` refers to the first byte.
- Offset `10` refers to the eleventh byte.
- Offset `100` is the position immediately after the final byte.

The optional length specifies the maximum number of bytes to display beginning at the selected offset. Reads are bounded by the available file size.

## Endianness

HexForge currently displays each byte independently. It does not combine adjacent bytes into 16-, 32-, or 64-bit values.

For example, the bytes:

```text
12 34 56 78
```

are shown in file order. HexForge does not label them as a big-endian or little-endian integer in this version.

## ASCII preview

The ASCII column is a convenience view. Bytes in the printable ASCII range (`0x20`- `0x7E`) are displayed as their corresponding characters. All other values are displayed as periods.

This is not a text decoder. UTF-8, UTF-16, and other character encodings are not decoded.

## Reading strategy

The program opens the requested file, obtains its size, seeks to the selected offset, and reads only the requested range. It processes the data in a buffer sized to the selected row width.

This avoids loading the entire file into memory. Memory used for the byte buffer is bounded by the configured width (currently 1-64 bytes), excluding standard library and runtime overhead.

## Error handling

Expected operational errors—such as an inaccessible file, an invalid range, or a failed read—are returned to the command-line layer and printed to standard error. Invalid width values are rejected before file inspection.

## Future design considerations

Potential future work includes byte searching, side-by-side file comparison, file signature inspection, structured format parsers, and an interactive terminal viewer. Each feature should preserve clear boundaries between raw byte display and format-specific interpretation.

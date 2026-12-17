# Command-line Reference

This page documents the HexForge v0.2.0 development command-line interface.

## General help

~~~text
hexforge --help
hexforge <COMMAND> --help
~~~

## inspect

Display a file as hexadecimal, decimal, binary, or combined byte values. The original file-first syntax remains supported as a shorthand for this command.

~~~bash
hexforge sample.bin --format all
~~~

~~~text
hexforge inspect <FILE> [--offset <VALUE>] [--length <VALUE>] [--width <N>] [--format <FORMAT>]
~~~

| Option | Default | Description |
| --- | --- | --- |
| FILE | Required | File to inspect. |
| --offset | 0 | Zero-based starting byte offset. Decimal or 0x-prefixed hexadecimal. |
| --length | Remaining bytes | Maximum number of bytes to display. |
| --width | 16 | Bytes per row, from 1 to 64. |
| --format | hex | hex, decimal, binary, or all. |

Examples:

~~~bash
hexforge inspect firmware.bin
hexforge inspect firmware.bin --format all
hexforge inspect firmware.bin --offset 0x40 --length 0x80 --width 8
~~~

The ASCII preview displays printable ASCII characters and uses a period for other values.

## search

Search a file for one pattern. Exactly one pattern option must be supplied.

~~~text
hexforge search <FILE> (--hex <PATTERN> | --ascii <TEXT> | --binary <BITS>) [--max-matches <N>]
~~~

| Option | Description |
| --- | --- |
| --hex | Hexadecimal bytes, such as "48 8B FF" or "488BFF". Whitespace, colon, dash, and underscore separators are accepted. |
| --ascii | UTF-8 text to find in the byte stream. |
| --binary | A sequence of 0 and 1 characters. The bit count must be a multiple of eight; the leftmost bit is the most significant bit of the first byte. |
| --max-matches | Maximum number of offsets printed. Defaults to 1000. The total match count is still calculated. |

Examples:

~~~bash
hexforge search sample.bin --hex "DE AD BE EF"
hexforge search sample.bin --ascii "PK"
hexforge search sample.bin --binary "01001000 10001011"
~~~

Hexadecimal and binary patterns are parsed as bytes and searched at byte boundaries. Binary search does not search arbitrary bit offsets. Matches may overlap. Search reads the file in chunks and handles a match split across chunk boundaries. Patterns are limited to 1 MiB.

Reported offsets are zero-based and shown in hexadecimal and decimal.

## compare

Compare two files byte by byte.

~~~text
hexforge compare <ORIGINAL> <MODIFIED> [--max-diffs <N>]
~~~

| Option | Default | Description |
| --- | --- | --- |
| ORIGINAL | Required | First file. |
| MODIFIED | Required | Second file. |
| --max-diffs | 100 | Maximum number of difference rows to display. |

Each different byte position is counted. If file sizes differ, bytes beyond the shorter file are reported as EOF on that side. The comparison uses bounded read buffers; only the requested number of details is retained for output.

## signatures

Check the beginning of a file against the built-in magic-byte signature list.

~~~text
hexforge signatures <FILE>
~~~

The current list includes selected PNG, JPEG, GIF, PDF, ZIP, GZIP, ELF, MZ, 7-Zip, RAR, BMP, SQLite, OLE, TIFF, MP3/ID3, WAV, and WebP signatures.

The command checks the file header only. It does not fully parse formats, validate file structure, or establish that a file is safe.

## entropy

Calculate Shannon entropy across the file.

~~~text
hexforge entropy <FILE>
~~~

The result is expressed in bits per byte. The theoretical maximum for byte data is 8 bits per byte. Entropy is descriptive statistical information; a high value alone does not prove encryption, packing, corruption, or maliciousness.

## stats

Calculate byte-level statistics.

~~~text
hexforge stats <FILE>
~~~

The terminal summary includes file size, number of unique byte values, zero-byte count, printable ASCII count, and the 16 most frequent byte values. Exported statistics include all 256 byte values with counts and percentages.

## endian

Interpret bytes beginning at a file offset as an integer.

~~~text
hexforge endian <FILE> [--offset <VALUE>] [--type <TYPE>] [--endian <ORDER>]
~~~

| Option | Default | Description |
| --- | --- | --- |
| --offset | 0 | Zero-based byte offset; decimal or 0x-prefixed hexadecimal. |
| --type | u32 | u16, u32, u64, i16, i32, or i64. |
| --endian | little | little or big. |

Examples:

~~~bash
hexforge endian sample.bin --offset 0x10 --type u32 --endian big
hexforge endian sample.bin --offset 32 --type i16 --endian little
~~~

HexForge reads exactly the selected integer width. If the file does not contain enough bytes at the requested offset, the command returns an I/O error. Output includes the original bytes, decimal value, hexadecimal value, and binary representation.

## export

Write analysis results to a new JSON or plain-text file.

~~~text
hexforge export <FILE> --output <DESTINATION> [--analysis <TYPE>] [--format <FORMAT>]
~~~

| Option | Default | Description |
| --- | --- | --- |
| --output | Required | Destination file path. Existing files are not overwritten. |
| --analysis | all | all, stats, entropy, or signatures. |
| --format | json | json or text. |

Examples:

~~~bash
hexforge export sample.bin --analysis all --format json --output report.json
hexforge export sample.bin --analysis entropy --format text --output entropy.txt
~~~

JSON output contains structured fields. Statistics exports include each byte value from 0 through 255. Text output is intended for human-readable reports. The destination must not already exist.

## Exit behavior and input handling

- File-open, seek, read, and export errors are reported to standard error and return a non-zero exit status.
- Invalid pattern syntax and invalid display widths are rejected.
- Inspect offsets greater than the file size are rejected; an offset equal to the file size displays no bytes.
- Inspect lengths extending beyond EOF are clamped to available bytes.
- Search and analysis commands do not modify their input files.
- Export refuses to overwrite an existing destination.

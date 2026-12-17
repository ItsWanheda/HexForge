# Design Notes

This document describes the HexForge v0.2.0 development implementation and its current boundaries.

## Project structure

- src/main.rs: application entry point and top-level error handling.
- src/cli.rs: Clap command definitions, value types, and numeric argument parsing.
- src/binary.rs: reusable pattern parsing and bounded-memory byte search.
- src/commands/: command implementations for inspection, search, comparison, analysis, endian interpretation, and export.
- src/output.rs: plain-text and JSON rendering for analysis reports.
- tests/cli.rs: command-level integration tests.

The original byte viewer remains available as the inspect command. Its hexadecimal, decimal, binary, ASCII, offset, length, and row-width behavior is retained.

## Read-only input model

All commands open source files for reading only. Search and comparison do not write to either input file. Analysis commands do not execute inspected files. Export writes a separate destination and refuses to replace an existing file.

HexForge does not currently implement byte patching or in-place editing.

## Byte representation and offsets

A file is treated as an ordered sequence of unsigned 8-bit values. Each byte has a value from 0 through 255.

| Representation | Example for decimal 255 |
| --- | --- |
| Hexadecimal | FF |
| Decimal | 255 |
| Binary | 11111111 |

Offsets are zero-based byte positions. An offset of zero refers to the first byte. An offset equal to the file size refers to the position immediately after the final byte.

The ASCII display is a convenience view. Printable ASCII bytes (0x20 through 0x7E) are shown as characters; other byte values are represented by a period. This is not a UTF-8 or UTF-16 decoder.

## Pattern search

Hexadecimal patterns are converted to bytes before searching. ASCII input is searched as its UTF-8 byte sequence. Binary patterns are converted from groups of eight bits into bytes, with the leftmost bit as the most significant bit.

Search is byte-aligned: it does not report matches beginning at arbitrary bit positions. Matches may overlap.

The search implementation reads chunks and retains up to pattern-length minus one bytes between reads. That overlap allows patterns crossing a read-buffer boundary to be found without loading the complete file into memory. Patterns are limited to 1 MiB. The total number of matches is counted, while only up to the configured display limit of offsets is retained.

## File comparison

Comparison reads both files in bounded chunks and checks each byte position. Different byte values count as one difference. When the files have different lengths, each remaining byte in the longer file is counted as a difference against EOF.

The comparison keeps only the configured number of detailed difference records. It still counts all differing positions.

## File signatures

The signature command reads only the first 64 bytes and checks a curated set of known file headers. RIFF files are additionally checked for WAVE and WEBP identifiers at the expected header position.

Signature matching is intentionally lightweight. It does not parse a complete file format, validate internal structures, follow offsets, or verify file integrity. A signature is only a format hint and must not be treated as a security verdict.

## Entropy and byte statistics

Shannon entropy is calculated from the frequency of each possible byte value:

H = -sum(p(x) * log2(p(x)))

where p(x) is the observed probability of a byte value. An empty file has an entropy of zero. Byte entropy ranges from zero to eight bits per byte.

Entropy is a descriptive measure. High entropy can occur in compressed data, encrypted data, random data, or other binary content; it is not proof of malware or encryption.

Byte statistics count occurrences for all 256 possible byte values. The terminal view displays a summary and the most frequent values. JSON exports include the full frequency table, including values with a zero count.

## Endianness

The endian command reads exactly 2, 4, or 8 bytes at the requested offset and interprets them as a signed or unsigned integer.

Supported types are u16, u32, u64, i16, i32, and i64. Big-endian interpretation treats the first byte as the most significant byte. Little-endian interpretation treats the first byte as the least significant byte.

The displayed hexadecimal and binary forms represent the selected integer's bit pattern. Signed decimal output applies two's-complement interpretation at the selected width.

## Export format

The export command can include all analysis, statistics only, entropy only, or signature results only. It writes JSON or plain text to a new file. Existing destinations are rejected rather than overwritten.

The JSON output is generated with explicit escaping for strings and includes numeric values as JSON numbers. It is designed to be consumed by scripts as well as read by people.

## Resource boundaries

- Inspection reads only the selected range using a small row buffer.
- Search uses a fixed read buffer plus pattern overlap.
- Comparison uses two fixed read buffers and a bounded list of displayed differences.
- Signature detection reads only a short header prefix.
- Entropy and statistics use a fixed-size read buffer and a 256-entry counter table.
- Export retains the analysis report and constructs the requested output before writing it.

## Current limitations

HexForge does not currently:

- Perform arbitrary bit-offset searches.
- Support wildcard or masked byte patterns.
- Parse complete ELF, PE, Mach-O, filesystem, or firmware structures.
- Identify unknown or custom file formats.
- Determine whether a file is malicious.
- Modify, patch, or overwrite input files.
- Provide recursive directory scanning or standard-input streaming.
- Produce a graphical or interactive terminal interface.

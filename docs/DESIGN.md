# Design Notes

This document describes the HexForge 0.2.x implementation and the boundaries of its analysis features.

## Goals

HexForge is a small, read-only binary inspection toolkit. It should start quickly, stream large inputs, provide predictable offsets, and keep basic inspection separate from format-specific claims.

It is not a hex editor, file repair tool, malware scanner, or complete reverse-engineering framework. The application does not write to inspected files.

## Architecture

- `cli.rs` defines the command-line interface and validated value types.
- `core.rs` contains streaming byte search and signature identification.
- `output.rs` formats byte rows and multi-byte interpretations.
- `tui.rs` implements the interactive read-only viewer.
- `main.rs` coordinates input sources, range handling, display, and file comparison.

The reader and formatter are kept separate so search and future commands can reuse the byte-processing logic.

## Reading and memory

Regular files are sought directly to the requested offset. Standard input is supported as a forward-only stream; a requested offset is implemented by reading and discarding bytes. An optional length bounds the number of bytes consumed.

The viewer reads one row at a time. Search uses a fixed-size read buffer and a Knuth-Morris-Pratt prefix table, preserving match state across buffer boundaries. It therefore does not need to load the complete input into memory and supports overlapping matches.

The TUI seeks to each visible page and reads only the visible rows. It requires a seekable file.

## Byte representation

Each source byte is an unsigned 8-bit value. Hexadecimal, decimal, and binary are display representations of that same byte. The ASCII preview prints bytes in the printable ASCII range (0x20-0x7E) and replaces other values with periods; it is not a text decoder.

## Search semantics

Hex search accepts complete byte pairs, with optional whitespace, colon, hyphen, or underscore separators. Text search matches the UTF-8 encoding of the supplied text. Optional case-insensitive text matching performs ASCII-only case folding.

Search reports zero-based offsets. The matcher supports overlapping results and matches that cross internal buffer boundaries. Search patterns must not be empty.

## Integer interpretation

Interpretation groups bytes into fixed-width values: 16-, 32-, or 64-bit signed and unsigned integers, and 32- or 64-bit IEEE-754 floating-point values. The selected endianness determines byte assembly. An incomplete trailing group is reported as `<partial>`; missing bytes are never silently padded.

Interpretation is a view, not a file conversion. It does not infer a format's field layout or alignment.

## File identification

Identification checks a small built-in set of leading signatures. A match is a format hint only. Signatures can be absent, forged, embedded, or shared by multiple formats. Identification does not validate structure, integrity, or safety.

## File comparison

The `diff` subcommand compares corresponding byte positions and reports differences. It does not attempt semantic or format-aware comparison.

## Interactive viewer

The `tui` subcommand uses a terminal event loop and direct file seeking. It supports byte navigation, page navigation, offset jumping, and hexadecimal search. It is intentionally read-only.

## Error handling and output

Invalid ranges and options are reported as errors. File and stream read errors are propagated to the CLI. Color is automatic only for terminal output unless explicitly overridden. Use `--color never` when capturing output in scripts.

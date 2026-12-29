# Command-line Reference

This page documents the HexForge v0.2.0 development command-line interface.

## General help

The root-level `--json` flag is global and may be placed before or after a subcommand. It switches supported commands to a versioned JSON object on standard output. JSON schemas currently use `schema_version: "1"`.

```bash
hexforge stats firmware.bin --json
hexforge --json checksum firmware.bin
```

All commands retain plain-text output by default.

~~~text
hexforge --help
hexforge <COMMAND> --help
~~~

## inspect

~~~text
hexforge inspect <FILE> [--offset <VALUE>] [--length <VALUE>] [--width <N>] [--format <FORMAT>]
~~~

Displays hexadecimal, decimal, binary, or combined byte values. The original file-first syntax remains supported.

| Option | Default | Description |
| --- | --- | --- |
| FILE | Required | File to inspect. |
| --offset | 0 | Zero-based starting byte offset; decimal or 0x-prefixed hexadecimal. |
| --length | Remaining bytes | Maximum number of bytes to display. |
| --width | 16 | Bytes per row, from 1 to 64. |
| --format | hex | hex, decimal, binary, or all. |

~~~bash
hexforge sample.bin --format all
hexforge inspect firmware.bin --offset 0x40 --length 0x80 --width 8
~~~

The ASCII preview displays printable ASCII and uses a period for other byte values.

## search

~~~text
hexforge search <FILE> (--hex <PATTERN> | --ascii <TEXT> | --binary <BITS>) [--max-matches <N>]
~~~

Exactly one pattern option is required. Hex patterns accept spaced or compact byte pairs. Binary patterns must contain complete 8-bit bytes and are searched at byte boundaries. Matches may overlap and may cross internal read-buffer boundaries. Patterns are limited to 1 MiB.

~~~bash
hexforge search sample.bin --hex "DE AD BE EF"
hexforge search sample.bin --ascii "PK"
hexforge search sample.bin --binary "01001000 10001011"
~~~

## compare

~~~text
hexforge compare <ORIGINAL> <MODIFIED> [--max-diffs <N>] [--disasm] [--fail-on-diff]
~~~

By default, compares byte positions in bounded chunks. Bytes beyond the shorter file are compared with EOF. The command counts all differences but retains only the requested number of detail rows. The retained difference count is capped at 1,000,000.

With `--disasm`, analyzes both PE, ELF, or Mach-O inputs and compares discovered functions, decoded instruction fingerprints, and basic-block/control-flow structure. Functions are paired by exact address first, then by a unique non-heuristic symbol name, allowing named functions to move between builds. Instruction offsets are reported relative to each function start. Function and instruction discovery remain bounded by the normal disassembly limits; the JSON report exposes whether either analysis reached a limit and preserves parser/disassembly diagnostics. Raw input is not supported in this mode because it requires explicit architecture and address settings.

With `--fail-on-diff`, the command returns exit code 3 when the selected comparison mode reports any byte differences or function-level disassembly changes.

## edit / patch / spoof

\`\`\`text
hexforge edit <FILE> --offset <BYTE_OFFSET> --bytes "<HEX_BYTES>" --output <NEW_FILE>
hexforge edit <FILE> --offset <BYTE_OFFSET> --bytes "<HEX_BYTES>" --expect "<OLD_HEX>" --output <NEW_FILE>
hexforge edit <FILE> --bit-offset <BIT_OFFSET> --bits "<BIT_SEQUENCE>" --output <NEW_FILE>
hexforge edit <FILE> --offset <BYTE_OFFSET> --bytes "<HEX_BYTES>" --dry-run [--json]
hexforge spoof <FILE> --offset <BYTE_OFFSET> --bytes "<HEX_BYTES>" --output <NEW_FILE>
\`\`\`

Writes a bounded byte or MSB-first bit change to a new copy. Bit offset zero is the most significant bit of byte zero. Hex bytes may be compact or separated by whitespace, colons, commas, or underscores. The optional \`--expect\` guard is accepted only with byte edits and rejects the operation when the original bytes do not match. Edits are limited to 1 MiB per command and cannot extend or truncate the input file. \`--dry-run\` validates the requested change without creating an output. Real edits use create-new semantics, refuse existing destinations, verify the written range, and report SHA-256 before/after values. \`patch\` and \`spoof\` are aliases for \`edit\`; they operate on local file bytes and do not perform network impersonation or system intrusion.

## surface

\`\`\`text
hexforge surface <FILE>
hexforge surface <FILE> --json
\`\`\`

Produces a static attack-surface summary from imported symbols and memory permissions exposed by the PE, ELF, or Mach-O structure readers. It groups known imports into capability indicators (process-memory manipulation, process execution, network I/O, dynamic loading, persistence/service control, filesystem modification, and cryptography) and reports writable-executable regions when the file format provides the required permission bits. Every result includes the import or segment/section line used as evidence. This report does not determine maliciousness or prove a capability is reachable at runtime. It does not execute the file, contact a target, or perform intrusion activity.


## signatures

~~~text
hexforge signatures <FILE>
~~~

Checks the file prefix against a curated database of common signatures, including PNG, JPEG, GIF, PDF, ZIP, GZIP, ELF, MZ, 7-Zip, RAR, BMP, SQLite, OLE, TIFF, MP3/ID3, OGG, FLAC, WAV, WebP, AVI, and ISO BMFF.

A signature match is a format hint, not proof of file validity or safety. The database is not exhaustive.

## structure

~~~text
hexforge structure <FILE>
~~~

Performs bounded static inspection of ELF, PE, Mach-O, PNG, ZIP, and PDF files. Executable formats receive deeper table analysis:

- **PE:** DOS/COFF and PE32/PE32+ headers, section table, data directories, checked RVA-to-file mapping, imported libraries/names, named exports with ordinal validation, bounded resource-tree entries, base-relocation previews, WIN_CERTIFICATE record metadata, CodeView RSDS/NB10 PDB references, TLS callback pointers, and selected load-configuration fields.
- **ELF:** ELF32/ELF64 in either byte order, program headers/load segments, section headers/names, symbol-table summaries, dynamic import/export previews, REL/RELA relocation previews, DT_NEEDED dependencies from section tables or PT_DYNAMIC, PT_NOTE/SHT_NOTE records, GNU build IDs, and GNU ABI tags.
- **Mach-O:** thin 32-bit/64-bit and universal/fat headers, bounded load-command traversal, segments and sections, linked dylibs, nlist symbol/import/export previews, section relocation previews, export-trie names, UUID and build-version metadata, and CodeDirectory details from code-signature blobs.
- **PNG, ZIP, and PDF:** the existing lightweight signature and leading-header fields remain available.

Parser resource limits cap table counts, table buffers, and string reads. File ranges are checked before they are followed. The --json form exposes the same report fields in schema-versioned output.

This is static structural analysis, not a complete format validator. It does not decompress or execute content, cryptographically verify Authenticode or Apple code signatures, apply relocations, resolve every symbol, decode all architecture-specific metadata, or establish file safety. Certificate and CodeDirectory output is metadata only; it is not a signature-validity result. Findings describe parsed metadata; they are not malware verdicts. Malformed or truncated structures produce validation notes where the available header permits them.

## entropy and stats

~~~bash
hexforge entropy <FILE>
hexforge stats <FILE>
~~~

Entropy is expressed in bits per byte; 8 is the maximum. The statistics command reports file size, unique byte values, zero-byte count, printable ASCII count, and the 16 most frequent values. Entropy is descriptive, not a security verdict.

## strings

~~~text
hexforge strings <FILE> [--encoding <ENCODING>] [--min-length <N>] [--max-strings <N>] [--max-string-bytes <N>]
~~~

Extracts printable ASCII or UTF-16 strings. UTF-16 scans pair bytes from the beginning of the file and support either little-endian or big-endian code units.

| Option | Default | Description |
| --- | --- | --- |
| --encoding | all | ascii, utf16le, utf16be, or all. |
| --min-length | 4 | Minimum decoded Unicode character count. |
| --max-strings | 1000 | Maximum number of strings retained for display per scan. |
| --max-string-bytes | 1048576 | Maximum bytes retained for one string; longer strings are marked truncated. |

~~~bash
hexforge strings firmware.bin
hexforge strings firmware.bin --encoding ascii --min-length 6
hexforge strings firmware.bin --encoding utf16le --max-strings 200
~~~

Control characters delimit strings. UTF-16 scans are aligned to offset zero; an odd trailing byte is ignored. Extraction does not attempt language detection or semantic classification.

## nulls

~~~text
hexforge nulls <FILE> [--min-run <N>] [--max-regions <N>]
~~~

Finds contiguous runs of 0x00 bytes and reports each qualifying run's zero-based start offset and length. Runs can cross read-buffer boundaries. Defaults are a minimum run of one byte and at most 100 displayed regions.

## patterns

~~~text
hexforge patterns <FILE> [--pattern-length <N>] [--min-occurrences <N>] [--max-patterns <N>]
~~~

Finds repeated, fixed-length byte sequences, including overlapping windows and matches spanning read-buffer boundaries. Pattern length is limited to 2-64 bytes.

The implementation tracks at most 100,000 unique candidate sequences. If this limit is reached, new unseen candidates are skipped and a warning is printed. Results are then potentially incomplete; the command explicitly reports this condition.

## histogram

~~~text
hexforge histogram <FILE> [--width <N>] [--all-values]
~~~

Prints the frequency of each observed byte as a text bar chart. Bar width is limited to 1-120 columns. Use all-values to include zero-frequency byte values.

## map

~~~text
hexforge map <FILE> [--segment-size <N>] [--max-segments <N>]
~~~

Splits the file into contiguous fixed-size regions and calculates local Shannon entropy, zero-byte percentage, and printable-ASCII percentage for each region. Segment size is limited to 16 MiB. The last region may be shorter than the configured size. Offsets are zero-based; displayed end offsets are inclusive.

The file is still scanned in full when the display limit is reached.

## checksum

~~~text
hexforge checksum <FILE>
~~~

Calculates CRC32 and SHA-256 using bounded streaming reads. Checksums can help compare content but do not authenticate a file unless compared against a trusted reference.

## endian

~~~text
hexforge endian <FILE> [--offset <VALUE>] [--type <TYPE>] [--endian <ORDER>]
~~~

Interprets exactly 2, 4, or 8 bytes at an offset as a signed or unsigned integer. Types are u16, u32, u64, i16, i32, and i64; byte order is little or big.

## export

~~~text
hexforge export <FILE> --output <DESTINATION> [--analysis <TYPE>] [--format <FORMAT>]
~~~

Writes the original file-level analysis report to a new JSON or plain-text file. Existing destinations are rejected rather than overwritten. Analysis choices are all, stats, entropy, or signatures. Focused analysis commands can emit versioned JSON to standard output with `--json`; their command-specific reports are not included in the aggregate export-file schema.

## Exit behavior and input handling

- File-open, seek, read, and export errors are reported to standard error and return a non-zero exit status.
- Exit code `0`: command completed and, by default, comparison found no failure condition.
- Exit code `1`: I/O or runtime failure.
- Exit code `2`: CLI syntax, argument validation, or invalid option value.
- Exit code `3`: `compare --fail-on-diff` found at least one byte or function-level disassembly difference.
- Exit code `4`: `compare --disasm --fail-on-diff` could not establish an identical result because at least one analysis reached a resource limit.
- JSON output is written to standard output; diagnostics are written to standard error.
- Invalid numeric limits and unsupported ranges are rejected.
- Inspection and analysis commands are read-only. `edit` / `patch` / `spoof` deliberately write a verified copy; the source is preserved and existing destinations are rejected.
- Export creates a separate file and refuses to overwrite an existing destination.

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

With `--disasm`, analyzes both PE, ELF, or Mach-O inputs and compares discovered functions, decoded instruction fingerprints, and basic-block/control-flow structure. Functions are paired by exact address first, then by a unique non-heuristic symbol name, allowing named functions to move between builds. Instruction offsets are reported relative to each function start. Function and instruction discovery remain bounded by the normal disassembly limits; the JSON report exposes whether either analysis reached a limit and preserves parser/disassembly diagnostics. Function records include `discovery`, `confidence`, and `boundary_evidence`: symbol/entry evidence is high, direct or CFG-resolved indirect call evidence is medium, and prologue-only candidates stay low with the matched signature and sequential-decode checks listed explicitly. Raw input is not supported in this mode because it requires explicit architecture and address settings.

With `--fail-on-diff`, the command returns exit code 3 when the selected comparison mode reports any byte differences or function-level disassembly changes.

## edit / patch / spoof

```text
hexforge edit <FILE> --offset <BYTE_OFFSET> --bytes "90 90 C3" --output <NEW_FILE>
hexforge edit <FILE> --bit-offset <BIT_OFFSET> --bits "10110010" --output <NEW_FILE>
hexforge edit <FILE> --integer -2 --type i16 --endian big --offset 0x40 --output <NEW_FILE>
hexforge edit <FILE> --text "Hello" --text-encoding utf16le --offset 0x80 --output <NEW_FILE>
hexforge edit <FILE> --fill-byte 0x90 --fill-count 16 --offset 0x100 --output <NEW_FILE>
hexforge edit <FILE> --offset 0x40 --bytes "90 90" --expect "55 48" --dry-run --json

hexforge spoof <PE_FILE> --field pe.timestamp --value 0 --expect "11 22 33 44" --output <NEW_FILE>
hexforge spoof <PE_FILE> --field pe.subsystem --value 3 --output <NEW_FILE>
hexforge spoof <PE_FILE> --field pe.dll-characteristics --value 0x160 --output <NEW_FILE>
hexforge spoof <ELF_FILE> --field elf.osabi --value 3 --output <NEW_FILE>
hexforge spoof <ELF_FILE> --field elf.abi-version --value 0 --output <NEW_FILE>
hexforge spoof <THIN_MACHO_FILE> --field macho.uuid --value 00112233445566778899AABBCCDDEEFF --output <NEW_FILE>
```

Exactly one payload mode is required per operation: `--bytes`, `--bits`, `--integer`, `--text`, `--fill-byte`, or the named metadata pair `--field` / `--value`. Integer edits support signed/unsigned 8-, 16-, 32-, and 64-bit values with explicit endianness. Text edits support UTF-8, UTF-16LE, and UTF-16BE and do not append a terminator. Fill edits repeat one byte for the requested count. Bit offset zero is the most significant bit of byte zero.

Named metadata spoof fields are deliberately explicit and format-aware: PE TimeDateStamp, Subsystem, and DLL Characteristics; ELF OSABI and ABI version; and the UUID in a thin Mach-O `LC_UUID` command. Universal/fat Mach-O UUID editing is rejected until a specific slice is selected and extracted. The parser validates the file signature, relevant header/table sizes, command bounds, and replacement width before planning the edit; it does not guess offsets. `--value` uses decimal or `0x`-prefixed integers for numeric fields and exactly 16 hexadecimal bytes for `macho.uuid`.

`--expect` is an expected-old-bytes guard for the entire affected byte range, including integer, text, fill, and named-field edits. For unaligned bit edits, it guards the containing affected bytes. Edits are limited to 1 MiB per operation and cannot extend or truncate the input. `--dry-run` validates and reports the plan without writing a file. Real edits use create-new semantics, refuse an existing destination, verify the written range, and report SHA-256 before/after values. The source file is never modified. Metadata edits may invalidate an existing digital signature, code signature, PE checksum, or other derived metadata; HexForge does not claim to re-sign or automatically repair these dependent structures.

`patch` and `spoof` are aliases for the local editor, not network-identity spoofing. They do not modify a running process or contact a remote target.

## surface / attack-surface / intrusion / intrusion-audit

```text
hexforge surface <FILE>
hexforge surface <FILE> --json
hexforge intrusion-audit <FILE> --json
```

These aliases produce an offline static attack-surface and intrusion-readiness assessment from imported symbols and memory permissions exposed by the PE, ELF, or Mach-O structure readers. Findings include imported process-memory and process-execution APIs, network I/O, dynamic loading, persistence/service-control and filesystem APIs, cryptographic capabilities, and writable-executable regions when permission metadata is available. Every finding includes the import or segment/section evidence that triggered it. This is defensive triage, not proof that a capability is reachable or a verdict that the file is malicious. It does not execute the file, exploit a target, establish a network connection, or perform active intrusion.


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

## similarity

~~~text
hexforge similarity <ORIGINAL> <MODIFIED> [--json]
~~~

Calculates an explainable binary similarity score from SHA-256 equality, byte-histogram cosine similarity, deterministically sampled four-byte shingle Jaccard similarity, and parsed structure-feature Jaccard similarity when both inputs have supported executable metadata. JSON exposes each component and the weights used. Similarity is a triage score; it is not proof of common authorship, shared behavior, or malware identity.

## archive

~~~text
hexforge archive <ZIP_FILE> [--json]
~~~

Inspects ZIP central-directory metadata and recursively follows stored and DEFLATE members without extracting files. It checks local/central filenames, bounds, compression sizes, decoded sizes, and CRC32 before identifying or following embedded content. Limits are 128 MiB input, 4,096 entries, four nested levels, 64 MiB per decoded member, and 256 MiB aggregate declared output. Encrypted members, multi-disk archives, ZIP64, and compression methods other than stored/DEFLATE are reported as unsupported. Unsafe traversal paths are flagged. Nothing is extracted or executed.

## trace

~~~text
hexforge trace <TRACE_JSON_OR_JSONL> [--json]
~~~

Summarizes user-supplied Chrome Trace Event JSON/JSONL: event names, categories, phases, timestamp range, duration totals, process/thread IDs, and address values recorded in event arguments. Input is capped at 128 MiB and two million events; only a bounded event preview is returned. Trace data is evidence supplied by the user, not independent proof of process provenance.

## dump

~~~text
hexforge dump <WINDOWS_MINIDUMP> [--json]
~~~

Parses a Windows MDMP minidump offline and summarizes stream directories, architecture/OS metadata, thread IDs, module names, memory ranges, and exception details. Stream counts, memory descriptors, string lengths, file size, and every RVA are checked. The crashed process is not launched and no live process is attached.

## yara

~~~text
hexforge yara <FILE> --rules <RULES_FILE> [--engine <YARA_EXECUTABLE>] [--json]
~~~

Runs an explicitly selected external YARA CLI against a file and ruleset. YARA is optional and must be installed separately. The adapter uses argument arrays (not a shell), caps runtime at 30 seconds and stdout/stderr at 2 MiB each, and returns matched rule names. The target file is scanned, never executed by HexForge.

## emulate

~~~text
hexforge emulate <ELF_FILE> [--sysroot <GUEST_ROOT>] [--json]
hexforge emulate <ELF_FILE> --sysroot <GUEST_ROOT> --execute [--timeout-seconds 10] [--json]
~~~

The default mode identifies the ELF class, byte order, machine, matching QEMU user-mode executable, and sandbox prerequisites, then prints a launch plan without running the sample. Actual execution requires the explicit `--execute` flag, Linux, bubblewrap, prlimit, a guest sysroot, and a matching QEMU user-mode emulator. The sandbox unshares network and other namespaces, mounts host tool directories, the guest sysroot, and the sample read-only, provides only a 16 MiB temporary filesystem, and limits CPU time, address space, file size, open files, wall-clock time, and output. If any sandbox prerequisite is missing, HexForge refuses to fall back to unsandboxed execution. This is a containment aid, not a proof that emulator or kernel vulnerabilities are impossible.

## debug

~~~text
hexforge debug <EXECUTABLE> --core <CORE_FILE> [--engine gdb|lldb] [--engine-path <PATH>] [--timeout-seconds 30] [--json]
~~~

Runs GDB or LLDB in batch mode against an existing core/minidump with the supplied executable for symbols. It requests thread lists, backtraces, and register state. The adapter caps runtime at 60 seconds and each output stream at 2 MiB. The target executable is not started and no live PID is attached. GDB/LLDB must be installed separately; debugger support for core formats varies by platform and debugger build.

## debug

~~~text
hexforge debug <EXECUTABLE> --core <CORE_FILE> [--engine gdb|lldb] [--engine-path <PATH>] [--timeout-seconds 30] [--json]
~~~

Runs an optional GDB or LLDB installation in batch mode against an existing core file, using the supplied executable for symbols and address mapping. It requests thread lists, backtraces, and register state. The adapter passes an argument array (never a shell command), caps runtime at 60 seconds and stdout/stderr at 2 MiB each, and reports the external debugger's exit status and diagnostics. The target is not launched and no live PID is attached. GDB/LLDB support for core formats varies by platform and debugger build.

## decompile

~~~text
hexforge decompile <FILE> [--arch <ARCH>] [--base-address <ADDRESS>] [--address <FUNCTION_ADDRESS>]
    [--engine auto|native|ghidra] [--ghidra-headless <PATH>] [--timeout-seconds <SECONDS>]
    [--output c|llil|mlil|hlil]
hexforge decompile --project <PROJECT.hfp> [--engine <ENGINE>] [--output <STAGE>]
~~~

Decompiles discovered functions into C-like pseudocode. The analysis stage reuses the normal PE/ELF/Mach-O loader and CFG/function discovery engine. Raw code must specify --arch and --base-address; supply --address to seed a raw function that has no executable entry point. The command accepts the usual disassembly range, slice, and resource-limit options.

Backend selection:
- --engine auto (default) tries the installed Ghidra headless backend and falls back to native IL with an explicit diagnostic if Ghidra is unavailable or fails.
- --engine native uses the built-in x86-16/32/64 lifter. It renders LLIL, MLIL, HLIL, and C-like pseudocode without external dependencies.
- --engine ghidra requires Ghidra. Set HEXFORGE_GHIDRA_HEADLESS or pass --ghidra-headless as the launcher path or installation root. The adapter runs headless static analysis in a temporary project with bounded runtime and output; it never launches the sample.

~~~bash
# Built-in native x86-64 decompilation
hexforge decompile sample.elf --address 0x401000 --engine native --json

# Print just the high-level IL
hexforge decompile raw.bin --arch x86-64 --base-address 0x401000 --address 0x401000 --engine native --output hlil

# Use a saved project: target fingerprint is verified; project labels and prototypes are used
hexforge decompile --project firmware.hfp --engine auto

# Explicit Ghidra installation
hexforge decompile firmware.exe --engine ghidra --ghidra-headless /opt/ghidra/support/analyzeHeadless
~~~

--output c prints pseudocode; llil, mlil, and hlil print the corresponding native IL stage as JSON. --json always emits the complete versioned DecompilationReport. IL-stage output uses the native backend; selecting --engine ghidra with an IL-only output is rejected.

Native semantic lifting currently covers x86-16/32/64 and a conservative AArch64 subset (AAPCS64 register arguments and returns). MLIL performs block-local constant propagation and folds supported arithmetic/comparisons; those facts are cleared across calls, opaque instructions, and memory writes and are never carried across CFG blocks or joins. Unsupported opcodes remain opaque, and non-x86 instructions preserve decoded control-flow structure without being assigned guessed semantics. Register/stack variable names and inferred types are heuristic unless a project prototype supplies user definitions. The native HLIL recovers bounded, linear CFG diamonds as `if`/`else` regions and pre-tested loops with a verified single linear back-edge. Both carry explicit header and join/exit metadata. Nested, do-while, irreducible, or otherwise ambiguous control flow remains represented by labeled blocks and gotos rather than guessed structure. Ghidra may provide more complete architecture support depending on its installed processor modules and analysis settings.

The report's complete field is always false: pseudocode is not the original source code. Heuristic function boundaries carry their original discovery-confidence label. With --project, both analysis and decompilation snapshots are saved and tied to the artifact SHA-256; an accepted changed target invalidates both snapshots.


## workbench

Open a verified .hfp project in the line-oriented interactive terminal workbench:

    hexforge workbench firmware.hfp

The session verifies the stored target fingerprint, runs the project's saved analysis settings, and refreshes the native decompilation snapshot before accepting commands. Available commands include:

- functions [filter], select <address>, search <query>
- disasm, decompile, llil, mlil, hlil, xrefs
- label, prototype, comment, bookmark, structure, plus comments, bookmarks, and structures to review saved annotations
- patch <file-offset> <expected-hex> <replacement-hex> <new-output-path> for a guarded, same-size copy-only edit; the output is hash-verified and patch provenance is saved to the project
- verify, status, save, help, and quit

The shell is intentionally line-oriented rather than a full-screen terminal UI. It has a 4 KiB input-line limit and caps instruction/search output. Structure JSON inputs are limited to 1 MiB. Paths containing spaces can be surrounded by double quotes in the structure and patch commands.

## batch

Run a versioned JSON manifest of independent analysis/decompilation jobs. Example manifest:

    {
      "schema_version": 1,
      "jobs": [
        {
          "file": "firmware.elf",
          "analysis": {
            "entry_points": [4198400],
            "max_functions": 512
          },
          "decompile": true
        },
        {
          "project": "sessions/bootloader.hfp"
        }
      ]
    }

Commands:

    hexforge batch batch-manifest.json --workers 4 --output batch-report.json
    hexforge --json batch batch-manifest.json --workers 4
    hexforge batch batch-manifest.json --ndjson --checkpoint batch-checkpoint.ndjson
    hexforge batch batch-manifest.json --fail-fast --workers 2

The manifest is capped at 4 MiB and 128 jobs; worker count is capped at 16. Relative paths resolve from the manifest's directory. File jobs may supply architecture, endianness, base address, file offset/length, universal slice index, entry points, and analysis resource limits. Project jobs use their saved options and reject per-job overrides. Each project file may appear only once in a manifest to prevent concurrent writers.

Results are emitted in manifest order regardless of worker completion order. Individual job failures are isolated and included in the report; a batch with failures returns exit code 3. Fail-fast stops dispatching pending work after the first failure and labels undispatched jobs cancelled; already-running analysis is allowed to finish cleanly.

The checkpoint option creates or appends to a bounded NDJSON journal tied to the manifest SHA-256. Successful results are reused on a later invocation only when the target's current canonical path and SHA-256 still match the recorded result; failed or cancelled jobs are retried. The checkpoint is capped at 64 MiB. The ndjson option emits a start record, one record per job in manifest order, and a summary record. The output option writes a report to a new path and never overwrites an existing file.

## project

Manage persistent local analysis sessions stored as versioned JSON `.hfp` project files.

Create a project for a PE/ELF/Mach-O file:

```bash
hexforge project create --name "Firmware review" firmware.elf --output firmware.hfp
hexforge project show firmware.hfp
hexforge project verify firmware.hfp
hexforge project analyze firmware.hfp
```

For raw code, save the architecture and address settings so later analysis uses the same configuration:

```bash
hexforge project create --name "Raw x64 sample" raw.bin --architecture x86-64 --base-address 0x401000 --entry 0x401000 --output raw.hfp
hexforge project analyze raw.hfp
```

`project create` accepts `--architecture`, `--endianness`, `--base-address`, `--file-offset`, `--length`, `--slice-index`, repeatable `--entry`, and `--max-functions`, `--max-blocks`, and `--max-instructions` resource limits. A file path alone does not establish a raw binary's architecture; provide it when required.

Inspect and manage annotations:

```bash
hexforge project label firmware.hfp --address 0x401000 --name application_entry
hexforge project comment-add firmware.hfp --location 0x401020 --text "Review this indirect call"
hexforge project comment-add firmware.hfp --location 0x240 --file-offset --text "Header note"
hexforge project bookmark firmware.hfp --address 0x401020 --title "Dispatch"
hexforge project prototype-set firmware.hfp --address 0x401000 --calling-convention sysv64 --return-type int --parameter count:u32
hexforge project structure-set firmware.hfp structure.json
hexforge project xref-add firmware.hfp --from 0x401000 --to 0x401020 --kind manual-call --note "Confirmed from trace"
hexforge project show firmware.hfp --json
```

Removal and target maintenance:

```bash
hexforge project label firmware.hfp --address 0x401000 --remove
hexforge project comment-remove firmware.hfp COMMENT_ID
hexforge project bookmark firmware.hfp --address 0x401020 --remove
hexforge project prototype-remove firmware.hfp --address 0x401000
hexforge project structure-remove firmware.hfp STRUCTURE_NAME
hexforge project xref-remove firmware.hfp --from 0x401000 --to 0x401020 --kind manual-call
hexforge project relink firmware.hfp moved/firmware.elf
hexforge project accept-target firmware.hfp rebuilt/firmware.elf
```

A relink is allowed only when the moved binary's length and SHA-256 exactly match the saved artifact. `accept-target` explicitly binds the project to changed bytes, saves the previous fingerprint in artifact history, and invalidates the old analysis snapshot. Existing annotations remain, but their addresses must be reviewed against the new file.

`project verify` emits JSON with expected/observed sizes and hashes when `--json` is used. It returns exit code 3 when the target differs. `project analyze` verifies the target before analysis, then persists the versioned report snapshot and updated project revision.

Project files have a 16 MiB size cap. Current schema version 1 supports migration from the documented schema-0 shape; unknown future versions, malformed JSON, invalid annotations and oversized data are rejected. Saves use a lock file, a same-directory temporary file, and atomic replacement. Stale in-memory revisions cannot overwrite a newer project file. New project paths and save-as destinations never overwrite existing files.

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

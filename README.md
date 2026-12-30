# HexForge

<p align="center">
  <img src="docs/assets/hexforge-mark.svg" width="112" alt="HexForge mark">
</p>

<h1 align="center">HexForge</h1>
<p align="center">
  <strong>Inspect the bytes. Understand the structure.</strong><br>
  A cross-platform binary inspection, reverse-engineering, and controlled editing workbench written in Rust.
</p>

<p align="center">
  <a href="https://github.com/ItsWanheda/HexForge/actions/workflows/ci.yml"><img src="https://github.com/ItsWanheda/HexForge/actions/workflows/ci.yml/badge.svg?branch=v0.2.0" alt="CI"></a>
  <a href="https://github.com/ItsWanheda/HexForge/actions/workflows/fuzz.yml"><img src="https://github.com/ItsWanheda/HexForge/actions/workflows/fuzz.yml/badge.svg?branch=v0.2.0" alt="Scheduled fuzzing"></a>
  <img src="https://img.shields.io/badge/Rust-1.87%2B-orange?logo=rust" alt="Rust 1.87 or later">
  <a href="LICENSE"><img src="https://img.shields.io/github/license/ItsWanheda/HexForge" alt="MIT License"></a>
  <img src="https://img.shields.io/badge/status-development%20branch-blue" alt="Development branch">
</p>

HexForge is a command-line toolkit for inspecting, understanding, comparing, and deliberately editing binary files. It combines byte/bit inspection and search, PE/ELF/Mach-O structural analysis, architecture-aware disassembly and CFGs, static attack-surface reporting, byte-level comparison, copy-only edits/spoofing, statistics, string extraction, checksums, and machine-readable reports.

> **Development status:** `v0.2.0` is an active development branch, not a declared stable release. The repository's default `main` branch is not the release source for this work.

## Product direction

HexForge is being developed toward a comprehensive, modular reverse-engineering workbench. The roadmap expands its scope across executable-format analysis, disassembly, program structure, binary diffing, embedded-content inspection, debugging integrations, and security-oriented triage.

The project remains Rust-first, cross-platform, and local/offline by default. Inspection never changes its source file; explicit editing and spoofing commands write and verify a separate output copy. Unknown samples are never executed automatically.

See the [Reverse-Engineering Platform Roadmap](docs/REVERSE_ENGINEERING_ROADMAP.md) for the capability map, delivery phases, engineering principles, and definition of done.

## Capabilities

| Area | Features |
| --- | --- |
| Byte inspection | Hex, decimal, binary, combined rows, offsets, ASCII preview |
| Search | Hex, UTF-8/ASCII, byte-aligned binary patterns; overlapping and cross-buffer matches |
| Comparison | Streaming byte comparison, size differences, bounded difference samples |
| File recognition | Curated magic-byte signatures for common executable, archive, image, audio, document, and database formats |
| Structure readers | PE headers, sections, imports/exports, resources, base relocations, certificates and debug/TLS/load-config metadata; ELF segments, sections, dynamic symbols, relocations, notes/build IDs and dependencies; Mach-O load commands, segments, sections, symbols, relocations, export tries, dylibs, code-signature metadata and universal slices; PNG, ZIP and PDF headers |
| Statistical analysis | Shannon entropy, 256-bin byte frequencies, printable-byte and zero-byte counts |
| String analysis | Printable ASCII, UTF-16LE, UTF-16BE, null-byte regions, repeated byte sequences |
| Visualization | Text histogram and fixed-size offset map |
| Integrity utilities | Streaming CRC32 and SHA-256 |
| Integer interpretation | Signed and unsigned 16-, 32-, and 64-bit values in either byte order |
| Reporting | JSON output for analysis commands, static attack-surface evidence, and JSON/text aggregate report export |
| Editing and spoofing | Byte/bit edits, signed and unsigned integers with explicit endianness, UTF-8/UTF-16 text, repeated-byte fills, and named PE/ELF/thin-Mach-O metadata fields; expected-byte guards, dry-run, copy-only output, verification, and before/after SHA-256 |
| Intrusion audit | Offline import-capability and writable-executable-region triage with evidence; no sample execution, remote connection, or active exploitation |
| Similarity | Explainable byte histogram, sampled shingle, hash, and parsed-structure scores |
| Archive inspection | Bounded recursive ZIP inspection for stored/DEFLATE members, CRC checks, traversal detection, and embedded-format identification without extraction |
| Runtime evidence | Chrome Trace Event JSON/JSONL timelines and offline Windows minidump stream, thread, module, memory, and exception summaries |
| External analysis adapters | Optional YARA scanning, GDB/LLDB post-mortem core inspection, and plan-first QEMU user-mode ELF emulation with explicit bubblewrap/prlimit sandboxing |
| Decompilation | Native x86-16/32/64 and conservative AArch64-subset LLIL → MLIL → HLIL; block-local constant folding, stack/register recovery, conservative `if`/`else`/pre-tested `while` structuring; optional bounded Ghidra headless backend for broader architecture coverage |
| Persistent projects | Versioned `.hfp` sessions with target fingerprints, reusable analysis settings/snapshots, labels, comments, bookmarks, prototypes, structures, manual cross-references, patch provenance and optimistic concurrent-save detection |
| Interactive workbench | Cross-platform project-backed terminal session with function selection, disassembly, pseudocode/IL, xrefs, search, annotations, structures, target verification, and guarded copy-only patching |
| Batch analysis | Manifest-driven analysis/decompilation with up to 16 workers, deterministic result ordering, JSON/NDJSON reports, fail-fast cancellation of pending jobs, and SHA-256-bound resumable checkpoints |

### Design principles

- **Source preservation:** inspection and analysis never modify the source. Explicit `edit`, `patch`, and `spoof` operations write verified copies to new paths, refuse to overwrite existing files, and expose the exact affected range and before/after hashes. HexForge never executes inspected files.
- **Bounded memory:** large files are streamed; retained matches, patterns, strings, and displayed rows have explicit limits.
- **Honest format detection:** signature and header matches are indicators, not full format validation or security verdicts.
- **Scriptable output:** `--json` emits versioned JSON on standard output for supported commands.
- **Portable terminal output:** core commands remain plain text and non-interactive; the optional line-oriented project workbench runs without ANSI dependencies in PowerShell and Unix terminals.
- **External-tool boundaries:** YARA and GDB/LLDB are explicit optional subprocess adapters with argument arrays, time/output limits, and no shell invocation. Debugging is post-mortem only; it does not start a target or attach to a live process. QEMU execution is plan-only by default and, when explicitly requested, requires Linux bubblewrap/prlimit isolation, disabled networking, read-only host/sysroot mounts, bounded temporary storage, and resource limits.

## Quick start

### Requirements

- Rust 1.87 or later
- Cargo
- Git

### Build from source

```bash
git clone https://github.com/ItsWanheda/HexForge.git
cd HexForge
git switch v0.2.0
cargo build --release
```

The executable is created at `target/release/hexforge` (or `target/release/hexforge.exe` on Windows).

You can also install the development branch directly with Cargo:

```bash
cargo install --git https://github.com/ItsWanheda/HexForge.git --branch v0.2.0
```

Release downloads will be published by the tag-driven workflow when a version tag is created. No stable `v0.2.0` release is being claimed by this development branch.

## Rust library API

HexForge also exposes a reusable Rust API for executable-image loading, architecture resolution, disassembly, composable analysis passes, structured reports, and verified copy-only patching. The API uses the same bounded parsers and analysis engines as the CLI.

See [the Library API guide](docs/API.md) for path-based and in-memory analysis examples, extension traits, report schemas, and guarded patch workflows.

## Command examples

### Inspect bytes

```bash
hexforge inspect firmware.bin --offset 0x20 --length 0x80 --format all
```

The original file-first form remains supported:

```bash
hexforge firmware.bin --format hex
```

### Search and compare

```bash
hexforge search firmware.bin --hex "48 8B FF"
hexforge search firmware.bin --ascii "firmware"
hexforge search firmware.bin --binary "01001000 10001011"

hexforge compare original.bin modified.bin --max-diffs 50
hexforge compare original.bin modified.bin --fail-on-diff
hexforge compare original.exe modified.exe --disasm --json
hexforge surface firmware.exe --json
hexforge intrusion-audit firmware.exe --json
hexforge edit firmware.bin --offset 0x40 --bytes "90 90" --expect "55 48" --output edited.bin
hexforge edit firmware.bin --bit-offset 3 --bits "11100" --output bit-edited.bin
hexforge edit firmware.bin --integer -2 --type i16 --endian big --offset 0x20 --output integer-edited.bin
hexforge edit firmware.bin --text "Hello" --text-encoding utf16le --offset 0x80 --output text-edited.bin
hexforge edit firmware.bin --fill-byte 0x90 --fill-count 16 --offset 0x100 --output filled.bin
hexforge spoof app.exe --field pe.timestamp --value 0 --output timestamp-spoofed.exe
hexforge spoof firmware.bin --offset 0 --bytes "4D 5A" --output spoofed-header.bin
hexforge edit firmware.bin --offset 0x40 --bytes "90" --dry-run --json
```

By default, `compare` reports byte-level differences. The `--disasm` mode compares discovered functions, instruction fingerprints, and control-flow structure in PE, ELF, and Mach-O files. It pairs functions by address, then by a unique symbol name, and reports function additions/removals/changes plus analysis-limit diagnostics. `--fail-on-diff` returns exit code `3` when the selected comparison mode finds differences.

### Edit, spoof, and attack-surface analysis

`edit` supports hexadecimal bytes, MSB-first bits, signed/unsigned integers (8/16/32/64-bit), UTF-8/UTF-16 text, and repeated-byte fills. The format-aware `spoof --field` mode locates PE TimeDateStamp/Subsystem/DLL Characteristics, ELF OSABI/ABI version, and thin Mach-O `LC_UUID` fields from validated headers rather than fixed guessed offsets. `--expect` guards the existing affected bytes; `--dry-run` validates without creating a file. Edits are capped at 1 MiB, cannot extend or truncate the file, and use create-new output copies with post-write verification and before/after SHA-256. The input file and pre-existing destinations are never overwritten. Metadata edits may invalidate signatures or checksums; HexForge does not claim to re-sign or repair dependent metadata automatically. `patch` and `spoof` are local file-editing aliases, not network-identity impersonation.

`surface`, `attack-surface`, `intrusion`, and `intrusion-audit` perform the same offline static assessment. They group imported APIs into capability categories and report writable-executable regions when parser permission metadata is available. These are evidence-backed triage leads, not proof of runtime behavior or maliciousness. They do not execute the sample, connect to a target, or perform active exploitation.


### Persistent analysis projects

Create a project for an executable and retain its target fingerprint:

```bash
hexforge project create --name "Firmware review" firmware.elf --output firmware.hfp
hexforge project show firmware.hfp
hexforge project verify firmware.hfp
hexforge project analyze firmware.hfp
```

For raw code, store the architecture and base address with the project:

```bash
hexforge project create --name "Raw x64 sample" raw.bin --architecture x86-64 --base-address 0x401000 --entry 0x401000 --output raw.hfp
hexforge project analyze raw.hfp
hexforge workbench raw.hfp
hexforge batch batch-manifest.json --workers 4 --checkpoint batch-checkpoint.ndjson --ndjson
```

Projects support labels, comments, bookmarks, function prototypes, user structures, and manual cross-references. A moved target can be relinked only if its size and SHA-256 still match; a changed binary requires explicit acceptance, which invalidates the old analysis snapshot and retains the prior artifact fingerprint.

### Inspect file types and structures

```bash
hexforge signatures unknown.bin
hexforge structure firmware.bin
```

The executable readers perform bounded static table analysis for PE, ELF, and Mach-O. PE analysis includes RVA mapping, imports/exports, resource trees, base-relocation entries, WIN_CERTIFICATE metadata, CodeView/PDB references, TLS callbacks and selected load-configuration fields. ELF analysis includes program/section headers, dynamic imports/exports, relocation previews, PT_DYNAMIC dependencies, notes and GNU build IDs. Mach-O analysis includes load commands, sections, relocation previews, symbols/imports/exports, export-trie entries, dylibs, UUID/build-version metadata, code-signature blob metadata and universal slices. Signature metadata is inspected, not cryptographically verified. These parsers do not execute or decompress content and are not complete format validators or file-safety verdicts.

### Analyze and extract

```bash
hexforge entropy firmware.bin
hexforge stats firmware.bin
hexforge strings firmware.bin --encoding utf16le --min-length 5
hexforge nulls firmware.bin --min-run 8
hexforge patterns firmware.bin --pattern-length 8 --min-occurrences 3
hexforge histogram firmware.bin
hexforge map firmware.bin --segment-size 4096 --max-segments 128
```

### Checksums and integer decoding

```bash
hexforge checksum firmware.bin
hexforge endian firmware.bin --offset 0x10 --type u32 --endian big
```

### Machine-readable reports

Add `--json` to supported commands. JSON objects include a `schema_version` field; command-specific fields are documented in the [CLI reference](docs/CLI.md).

```bash
hexforge stats firmware.bin --json
hexforge search firmware.bin --hex "DE AD BE EF" --json
hexforge compare original.bin modified.bin --json
hexforge structure firmware.bin --json
```

Save an aggregate report to a new file:

```bash
hexforge export firmware.bin --analysis all --format json --output report.json
hexforge export firmware.bin --analysis stats --format text --output stats.txt
```

Export refuses to overwrite an existing destination.

## Terminal preview

The following is an illustrative preview of the plain-text structure report for the sample PNG generated by [the demo script](examples/demo.sh). It is a designed documentation preview, not a screenshot captured from a live binary run.

<p align="center">
  <img src="docs/assets/terminal-demo.svg" alt="Illustrative HexForge terminal preview showing PNG header inspection" width="900">
</p>

Run the reproducible demo locally:

```bash
chmod +x examples/demo.sh
./examples/demo.sh
```

## Resource limits and behavior

| Operation | Default / maximum |
| --- | --- |
| Search pattern | 1 MiB maximum |
| Search result offsets | 1,000,000 maximum retained |
| Compare difference rows | 1,000,000 maximum retained |
| String length | 16 MiB maximum retained per string |
| String output | 64 MiB total retained across all selected encodings |
| String count | 100,000 maximum per scan |
| Repeated-pattern candidates | 100,000 unique candidates tracked |
| Repeated-pattern length | 2–64 bytes |
| Offset-map segment | 1–16 MiB |
| Offset-map and null-region rows | 1,000,000 maximum retained |

Limits bound retained output and memory. Some commands continue scanning the complete file to calculate accurate totals after the display limit is reached; their JSON output includes truncation or retention indicators where applicable.

## Project layout

```text
src/
├── main.rs                 # CLI entry point and process exit handling
├── lib.rs                  # reusable library surface
├── cli.rs                  # Clap definitions and argument parsing
├── io_utils.rs             # source-file opening and resilient bounded reads
├── binary.rs               # pattern parsing and streaming search
├── output.rs               # versioned JSON and text serialization
├── api/project.rs         # persistent project schema, annotations, and revision-safe storage\n├── formats/model.rs        # checked address mapping, ranges, and parser limits
├── formats/executable.rs   # bounded PE, ELF, and Mach-O table analysis
├── commands/project.rs     # project/session lifecycle and annotation CLI\n├── commands/               # focused command implementations
└── formats/                # bounded PE/ELF/Mach-O plus common file-format readers

tests/                      # CLI and regression integration tests
fuzz/                       # cargo-fuzz targets for untrusted binary inputs
docs/                       # CLI, design, roadmap, demo assets, and project policies
.github/
├── workflows/              # CI, fuzzing, and release automation
├── ISSUE_TEMPLATE/         # issue forms
└── PULL_REQUEST_TEMPLATE.md
```

## Development and quality checks

```bash
cargo fmt --all -- --check
cargo test --all-targets
cargo clippy --all-targets --all-features -- -D warnings
cargo build --release
```

The CI workflow runs the quality matrix on Linux, Windows, and macOS, checks the Rust 1.87 minimum supported version, and audits the resolved dependency graph. Dependabot monitors Cargo dependencies and GitHub Actions. Scheduled/manual fuzzing targets binary parsing and search primitives.

To run the fuzz target locally, install `cargo-fuzz` with a nightly toolchain:

```bash
cargo install cargo-fuzz --locked
cargo +nightly fuzz run binary_inputs -- -max_total_time=60
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full contribution workflow.

## Documentation

- [Command-line reference](docs/CLI.md)
- [Architecture and design notes](docs/DESIGN.md)
- [Reverse-engineering platform roadmap](docs/REVERSE_ENGINEERING_ROADMAP.md)
- [Changelog](CHANGELOG.md)
- [Security policy](SECURITY.md)
- [Contribution guide](CONTRIBUTING.md)
- [Accessibility notes](ACCESSIBILITY.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)

## Security and limitations

HexForge is a local inspection utility, not an antivirus engine, sandbox, or complete file-format validator. File signatures, entropy, and checksums do not prove that a file is safe, authentic, or valid. Do not execute an untrusted file because HexForge recognizes its header.

Inspection and analysis never modify their source files. Explicit byte/bit/integer/text/fill edits and format-aware metadata spoofing create a verified copy, refuse to overwrite existing destinations, and report before/after hashes. `surface` / `intrusion-audit` are offline static capability assessments only. HexForge does not attempt unauthorized remote intrusion, persistence, credential theft, stealth, or automatic execution. For vulnerability reports, follow the private reporting instructions in [SECURITY.md](SECURITY.md).

## License

HexForge is licensed under the [MIT License](LICENSE).
\nSee [Executable Format Analysis](docs/EXECUTABLE_ANALYSIS.md) for the per-format coverage, parser safety limits, and Phase B completion gates.\n
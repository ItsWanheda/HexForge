# Executable Format Analysis

HexForge's `structure` command performs bounded, read-only structural analysis of PE, ELF, and Mach-O files. The parsers share checked file-range and address-mapping primitives and accept seekable readers, allowing the same parser entry points to be exercised by unit tests and the fuzz target.

## PE

Current analysis includes:

- DOS and COFF headers, PE32/PE32+ optional-header fields, section headers, data-directory inventory, and checked RVA-to-file mapping.
- Import libraries and imported-name/ordinal previews, named exports with ordinal checks, and per-entry RVA translation.
- Resource-tree previews with bounded traversal and cycle detection.
- Base-relocation block/type previews.
- WIN_CERTIFICATE record metadata, CodeView RSDS/NB10 PDB references, TLS metadata and callback pointers, and selected load-configuration fields.
- Bound-import and delay-import previews, IAT entries, x64 runtime-function/unwind metadata, and CLR/.NET header metadata.
- Rich-header records and an overlay-range estimate.

Certificate and debug information is metadata, not a cryptographic signature verdict. x64 runtime-function records are decoded only for the supported AMD64 layout; other machine types are identified but their architecture-specific unwind encodings are not decoded. Resource and import/export output is capped.

## ELF

Current analysis includes:

- ELF32 and ELF64 headers, both byte orders, machine and file type fields, and extended numbering through section header zero.
- Program headers and load-segment metadata; section headers and section-name resolution.
- Static and dynamic symbol summaries, dynamic import/export previews, and REL/RELA relocation previews with common machine-specific type labels.
- Shared-library dependencies from dynamic sections or the PT_DYNAMIC program header.
- PT_NOTE/SHT_NOTE records, GNU build IDs, and GNU ABI tags.

The symbol and relocation listings are bounded previews. HexForge does not apply relocations, perform complete symbol resolution, decompress compressed debug sections, or fully decode DWARF at this stage.

## Mach-O

Current analysis includes:

- Thin 32-bit and 64-bit headers, universal/fat headers, architecture alignment/range checks, raw CPU type and subtype cross-checks against every embedded thin-slice header (including unselected slices), and nested analysis of recognized thin slices through a range-limited reader.
- Bounded load-command traversal, segment/section summaries, linked dylib references, UUID and build-version metadata.
- nlist symbol/import/export previews, section-relocation previews, and export-trie decoding with depth/node/output limits.
- Code-signature SuperBlob/CodeDirectory metadata previews.

Code-signature data is inspected but not cryptographically verified. Full dyld chained-fixup application, Objective-C runtime graph reconstruction, complete bind/rebase opcode interpretation, and all architecture-specific relocation semantics are not implemented yet.

## Safety and output contracts

Parsing, inspection, disassembly, comparison, and intrusion-surface reporting are static and read-only. They never execute the input, load it into the OS loader, upload it, contact a target, or modify it. Explicit `edit` / `patch` / `spoof` commands can write bounded byte, bit, integer, text, fill, or named metadata changes to a separate copy; they use expected-byte guards where requested, create-new output semantics, post-write range verification, and before/after SHA-256 reporting. Named metadata spoofing currently supports PE TimeDateStamp/Subsystem/DLL Characteristics, ELF OSABI/ABI version, and thin Mach-O LC_UUID. Universal Mach-O UUID editing is rejected until the user supplies a specific extracted slice. Edits do not automatically re-sign, recalculate PE checksums, or repair derived metadata. Table and string sizes are capped; offsets and arithmetic are checked before file reads; malformed data is surfaced as validation diagnostics rather than treated as a safety or malware verdict.

JSON output from `structure --json` is schema-versioned and includes stable parser diagnostics. A successful parse does not imply full format conformance or file safety.

The `surface` command and its `attack-surface` / `intrusion` / `intrusion-audit` aliases are offline static assessments. They summarize capabilities suggested by imported APIs and memory permissions; they do not prove runtime reachability or perform active exploitation, network access, or process modification.


## Phase B completion criteria

Phase B remains open until the parser set has a broader independent fixture corpus from real toolchains/loaders, malformed-input and fuzz regression coverage for expanded parser paths, documented per-format limitations, and a clean strict CI run on Linux and Windows, the declared MSRV, and dependency audit. macOS runner validation is intentionally out of scope; Mach-O behavior remains covered by deterministic parser and universal-slice regression fixtures. Cross-architecture fixtures must be independently emitted by compiler/linker toolchains, not hand-authored PE/ELF headers. Phase C implementation has started on the feature branch in parallel; that work does not close or waive the Phase B exit criteria.

## Current synthetic-fixture coverage

The parser unit suite now exercises the added PE directory paths with bounded in-memory fixtures, including bound-import module names, delay-import descriptors and named thunks, AMD64 runtime-function records, CLR header metadata/range mapping, Rich-header XOR records, certificate-table offsets, and overlay estimation. A combined PE32+ fixture verifies that these reports are reachable through the public executable parser path rather than only through private helper calls.

The fixture set also covers PE imports whose descriptors cross non-contiguous raw section ranges, ELF extended numbering, malformed ELF headers, thin Mach-O parsing inside a universal binary, invalid load-command sizes, checked slice boundaries, and universal Mach-O fat-header CPU type/subtype mismatches (including invalid unselected slices). Synthetic fixtures verify parser behavior but do not replace the Phase B requirement for independent outputs from real PE/ELF/Mach-O toolchains and loaders.

## Native compiler-generated smoke fixtures

Linux CI builds native ELF executables/shared objects with the host compiler, ELF32/ELF64 relocatable objects for x86, ARM, MIPS, PowerPC, RISC-V and AArch64 with Clang, and freestanding PE/COFF ARM/Thumb and ARM64 executables with Clang plus LLD. Windows CI builds native PE executable/DLL fixtures with MSVC and an independent x86 PE32 executable. The validator checks PE machine/class metadata, ELF class/machine/endianness/sections/relocations, native imports/exports, and executable disassembly; it also performs structural self-comparison and static surface validation. Mach-O remains covered by deterministic parser fixtures, bounded universal-slice tests and fuzz input coverage; macOS runner validation is deliberately not part of this project gate. Generated compiler artifacts are parsed but never launched or committed as opaque binaries.

# D9.1 — Architecture Coverage Inventory

## Purpose

This inventory establishes an evidence-backed baseline for architecture coverage before adding more compiler and optimization combinations. A decoder constructor accepting a mode is not proof of correct instruction semantics, function recovery, control-flow analysis, or reference resolution.

## Declared decoder modes

The decoder maps the following public modes to Capstone:

| Family | Modes |
|---|---|
| x86 | x86-16, x86-32, x86-64 |
| ARM | ARM, Thumb |
| ARM 64-bit | AArch64 |
| MIPS | MIPS32, MIPS64, MIPS32 Release 6, MIPS64 Release 6 |
| PowerPC | PowerPC32, PowerPC64 |
| RISC-V | RISC-V32, RISC-V64 |

The D9.1 regression test constructs every listed mode with both endian settings. This is a backend-initialization check, not a decoding or semantic-correctness claim. x86 instruction decoding is endian-independent; other architectures may have ABI, instruction-set-extension, or mode restrictions beyond successful backend construction.

## Compiler-produced fixture evidence already present

The current native fixture validator checks compiler-produced ELF relocatable objects and disassembles their extracted .text sections for:

| Architecture | ELF class | Byte order | Evidence |
|---|---:|---|---|
| x86-32 | ELF32 | Little | Object metadata and raw .text disassembly |
| ARM | ELF32 | Little | Object metadata and raw .text disassembly |
| MIPS32 | ELF32 | Little | Object metadata and raw .text disassembly |
| PowerPC32 | ELF32 | Big | Object metadata and raw .text disassembly |
| MIPS64 | ELF64 | Little | Object metadata and raw .text disassembly |
| PowerPC64 | ELF64 | Big | Object metadata and raw .text disassembly |
| RISC-V64 | ELF64 | Little | Object metadata and raw .text disassembly |
| AArch64 | ELF64 | Little | Object metadata and raw .text disassembly |

The Linux fixture path also validates PE ARM/Thumb-2 and AArch64 executable images through structural inspection and disassembly. The fixture validator checks D7 consistency and self-comparison in the relevant paths. These checks establish that the fixtures are recognized and yield analysis output; they do not independently prove every decoded instruction or recovered function is correct.

## Existing semantic implementation surface

The current engine contains architecture-specific flow classification and data-reference logic for x86, ARM/Thumb, AArch64, MIPS, PowerPC, and RISC-V. CFG/data-flow handling also includes architecture-specific behavior. This is implementation evidence, not a substitute for architecture-stratified ground truth. D9.5–D9.7 will evaluate those layers against independently verified expectations.

## Explicit coverage gaps

- No compiler-produced x86-16 fixture is currently listed in the native fixture validator.
- No compiler-produced RISC-V32 fixture is currently listed.
- No compiler-produced MIPS Release 6 fixture is currently listed; Release 6 modes must not inherit legacy MIPS semantic claims without dedicated evidence.
- The present compiler-object set is not a broad endian matrix. PowerPC32/64 fixtures are big-endian; the other listed ELF fixtures are little-endian.
- Compiler, ABI, architecture extension, and optimization diversity are not yet systematically stratified.
- There is not yet a uniform independently labelled corpus for function boundaries, control-flow edges, references, and confidence findings across all architectures.

## Evidence vocabulary

D9 reports these independently:

1. **Mode initializes** — backend construction succeeds for the requested mode and byte order.
2. **Fixture decodes** — a compiler-produced fixture is parsed and produces non-empty disassembly output.
3. **Layer validated** — a specific analysis layer agrees with independently specified expected results.
4. **Unsupported / untested** — no applicable implementation or fixture evidence exists.
5. **Contradictory** — observed outputs violate a stated invariant or independent expected result.
6. **Unknown** — evidence is insufficient to classify the behavior.

Do not promote a mode from “initializes” to “validated” based only on successful decoding.

## D9.1 result

D9.1 adds an exhaustive decoder-construction regression test for every declared architecture mode and both endian settings, and records the existing compiler-fixture baseline and gaps. No claim is made that D9.1 completes semantic validation across every architecture. The next step is D9.2, compiler diversity, while retaining this inventory as the baseline for later optimization and semantic reliability measurements.

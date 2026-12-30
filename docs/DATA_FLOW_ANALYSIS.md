# Data-flow Intelligence

HexForge's disassembly report includes a conservative, read-only data-flow summary derived from its decoded functions and control-flow graph.

The analysis is available through `AnalysisReport::data_flow()` and is embedded in `disasm --json` output under `data_flow`. Text reports include an aggregate data-flow summary.

## Findings

### Register definitions and uses

- Records instruction-level reaching definitions for register reads.
- Merges definitions from predecessor blocks at control-flow joins instead of selecting one path.
- Normalizes common register aliases, including x86 subregister families, AArch64 `Wn`/`Xn`, ARM stack/link/program-counter aliases, MIPS register names, and RISC-V ABI names.
- Reports registers read before a local definition as entry-block input candidates.
- Reports known register constants before the instruction where the value is available, using the existing architecture-aware CFG constant propagation.

A reaching-definition edge means that an instruction may define a register value consumed by a later instruction along a decoded CFG path. It does not prove that the instruction executes at runtime.

### Memory and stack references

Memory-access findings are grouped into:

- `stack-relative`: a decoded memory operand based on a recognized stack/frame register.
- `address-computation`: an address-only expression such as x86 `lea` or ARM/AArch64 `adr`; this is not counted as a memory read or write.
- `indirect`: a memory operand whose effective address could not be resolved statically, including indexed base-plus-index expressions.
- `implicit-stack`: stack reads/writes implied by x86 `push`, `pop`, `call`, and `ret` instructions.
- `resolved-data`: a data cross-reference already established by the disassembly engine.

Stack-variable summaries group explicit scalar accesses by base register and decoded displacement, with read/write counts and instruction sites. Indexed expressions retain their index register and remain unresolved rather than being collapsed into a misleading scalar stack slot; absolute numeric addresses are not treated as register names. Compare/test operands are treated as reads; address-only calculations do not create stack-variable accesses. Implicit stack effects are reported separately because their exact slot displacement is not reconstructed. Offsets are relative to the register named in the memory operand; they are not normalized to the function-entry stack pointer and are not guaranteed to identify source-language local variables.

### Function relationships

- Identifies candidate ABI argument registers read before local definitions.
- Traces reaching register definitions into argument registers at resolved call sites.
- Associates return instructions with the reaching definition of the architecture's conventional return-value register.
- Connects data addresses referenced from multiple functions into shared-memory relationships.

For x86-64, the file format selects the argument-register convention: PE uses the Windows x64 register arguments; ELF and Mach-O use the System V AMD64 register arguments. Raw x86-64 input does not identify a platform ABI, so the analyzer deliberately does not guess. The current model covers register arguments, not stack-passed arguments or variadic-call reconstruction.

## Conservative behavior and limits

- Calls invalidate tracked register definitions because the current implementation does not model every ABI's caller-saved set.
- Indirect memory addresses without a proven static target remain unresolved.
- Shared-memory relationships require an existing resolved data cross-reference; matching symbolic expressions alone do not establish aliasing.
- The analysis does not yet perform full symbolic-expression propagation, memory alias analysis, heap-object reconstruction, path-sensitive predicate reasoning, or stack-pointer-delta normalization.
- Results are bounded: at most 32 reaching definitions are retained per register at a merge, and register dependencies, constant facts, and memory-access facts each have a global 100,000-item budget per report. Reaching-definition iteration has a bounded worklist budget.
- When a budget is exhausted, `data_flow.truncated` is set and diagnostics explain that the result may be incomplete.

These findings are static evidence, not proof of runtime behavior. Unknown values and unresolved targets are retained as unknown rather than being replaced with guessed addresses.

## JSON shape

The `data_flow` object contains:

- `method`: the analysis strategy identifier.
- `functions`: per-function register inputs, reaching-definition edges, constant facts, memory accesses (including base and index registers), stack slots, return-value definitions, and call-argument flows.
- `shared_memory_relationships`: data addresses referenced by more than one function.
- `truncated` and `diagnostics`: completeness information.

Addresses are virtual addresses. Numeric values are emitted as unsigned JSON integers; unknown addresses and optional symbols are emitted as `null`.

## Regression coverage

Unit regressions cover CFG join definitions, stack read/write classification, known constants, shared global references, call clobber conservatism, call-argument provenance, ABI non-assumption for raw x86-64, x86 register aliases, return-value provenance, address-only expressions, and versioned JSON output.

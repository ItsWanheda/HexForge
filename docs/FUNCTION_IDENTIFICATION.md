# Function Identification

HexForge recovers function candidates from executable code regions without executing the input. Function identification is evidence-driven: symbol and entry metadata, decoded call targets, resolved indirect-call targets, and architecture-specific entry-pattern heuristics remain distinguishable in the report.

## Discovery sources and confidence

Every function report includes:

- `discovery`: the source that produced the seed.
- `confidence`: a categorical summary (`high`, `medium`, `low`, or `unknown`).
- `confidence_score`: a deterministic 0-100 evidence-strength score. It is not a statistical probability.
- `boundary_evidence`: human-readable evidence and limitations.
- `boundary_end` and `recovered_size`: the maximum decoded instruction end and its distance from the function entry.

The current score policy is:

| Discovery source | Score | Category |
| --- | ---: | --- |
| Format entry point | 100 | High |
| Function symbol or symbol-backed call target | 96 | High |
| Explicit user entry | 92 | High |
| CFG-constant-resolved indirect call | 88 | High |
| Decoded direct or register-resolved indirect call | 82 | High |
| Architecture-specific prologue heuristic | 42 | Low |
| Unclassified source | 0 | Unknown |

Scores encode evidence provenance, not correctness guarantees. A symbol can be stale, a call target can be a thunk, and a user-supplied entry can be wrong. Consumers should retain the source and evidence alongside the score.

## Heuristic recovery

When explicit seeds and decoded call-derived seeds are exhausted, the analyzer performs a bounded scan of executable regions for architecture-specific entry signatures. The scan:

- Uses architecture-appropriate candidate alignment and per-function decoding mode.
- Is capped at 64 MiB of executable-region bytes and a bounded candidate queue.
- Validates a candidate by decoding a short sequential instruction sequence.
- Requires either at least three normal instructions or at least two normal instructions followed by a return.
- Rejects candidates that fall inside known function starts or already decoded instruction ranges.
- Stops validation when the candidate sequence reaches another known function start or previously decoded instruction range.
- Preserves heuristic provenance and low confidence even after sequence validation.

The current signatures cover supported x86, ARM, Thumb, AArch64, MIPS, PowerPC and RISC-V entry patterns. They are intentionally conservative and cannot prove that matching bytes are code rather than embedded data. A low-confidence candidate must be reviewed against surrounding control flow, symbols, relocations and other independent evidence.

## Boundary semantics

A function's reported end is the highest decoded instruction end observed in its recovered CFG. It is an extent, not a declaration that every byte between entry and end belongs to that function. Gaps, jump tables, embedded data, alternate entry points and overlapping code can exist in real binaries. The analyzer does not manufacture a precise function size when the input contains no authoritative size metadata.

Declared symbol size remains available separately as `declared_size`. The observed decoded extent is reported separately as `recovered_size`; consumers must not silently substitute one for the other.

## Limits and diagnostics

Function discovery is bounded by the analysis function, block and instruction limits. If a limit is reached, the report marks analysis as partial and emits diagnostics. Heuristic recovery is skipped when no candidate budget remains. A lack of recovered functions does not prove that the image contains no functions: stripped binaries, unusual compiler prologues, hand-written assembly, obfuscation and unsupported instruction modes can all prevent recovery.

## Regression coverage

The CFG and model unit suites cover source confidence classification, JSON evidence, numeric scores, observed boundary extents, stripped x86 recovery, rejection of unconditional-jump false candidates, and prevention of heuristic validation sequences crossing into a known function boundary.

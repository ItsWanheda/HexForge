# Function Identification

HexForge recovers function candidates from executable code regions without executing the input. Function identification is evidence-driven: symbol and entry metadata, decoded call targets, resolved indirect-call targets, and architecture-specific entry-pattern heuristics remain distinguishable in the report.

## Discovery origin and evidence confidence

Every function report includes:

- `discovery`: the source that produced the seed.
- `discovery_origin_prior` and `discovery_origin_prior_score`: a legacy source-only prior retained to describe provenance. These are **not** the authoritative confidence result.
- `boundary_evidence`: human-readable boundary evidence and limitations.
- `boundary_end` and `recovered_size`: the maximum decoded instruction end and its distance from the function entry.

The authoritative confidence is the D6 `analysis_confidence.functions[]` finding. It combines source provenance with observed instruction validity, decoded sequence depth, basic-block/CFG consistency, declared-size agreement, incoming decoded call sites, independent caller count, and instruction ownership overlaps. Its evidence array identifies every supporting, contradicting, or limiting observation and the points actually applied.

A source label alone cannot produce a high D6 score. For example, an entry-point or symbol seed with no valid decoded body remains less certain than a function with consistent decoding and independent call-site corroboration. A prologue-only candidate remains low-confidence unless independent evidence corroborates it.

Scores are deterministic 0-100 evidence-strength indices, not statistical probabilities. See [Analysis Confidence](ANALYSIS_CONFIDENCE.md) for the full D6 scoring methodology.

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


## D9.4 — boundary reliability evidence

The D9 compiler/optimization harness now extracts the function inventory from each static disassembly report and summarizes discovery origins, recovered extents, malformed boundary records, and overlapping observed extents. It verifies that every reported start/end pair is well-formed and that `recovered_size` equals `boundary_end - address`. It does not infer a function boundary from a decoded instruction count alone.

Overlaps are retained as review evidence, not automatically treated as defects: aliases, alternate entries, tail sharing, and conservative extent recovery can produce legitimate or unresolved overlap. Overlap examples are capped to bound report size and processing. Discovery labels describe provenance and are not ground-truth labels.

The harness still lacks a compiler-independent, source-to-binary mapping for every optimized function. A function absent from an optimized output may have been inlined or eliminated; a changed boundary may be a compiler transformation or a recovery limitation. Therefore this stage reports observations and invariant violations without claiming complete boundary recall or precision. Independent labelled boundary fixtures are still required for semantic accuracy claims.

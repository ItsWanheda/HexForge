# D6 — Evidence-Based Analysis Confidence

HexForge D6 assigns transparent evidence-strength scores to recovered function boundaries and resolved cross-references. The report is deterministic and explainable: every nonzero contribution names the observation, its polarity, the requested points, points actually applied after correlation caps, whether the cap limited the contribution, and the number of observations represented.

**A score is not a probability.** A score of 80 does not mean an 80% chance of correctness. It is an evidence-strength index under methodology version \`d6-evidence-v1\`. Unknown targets do not receive fabricated numeric scores.

## Output and API

The Rust API is:

- \`AnalysisReport::confidence_analysis()\` — returns the full \`AnalysisConfidenceReport\`.
- \`AnalysisConfidenceReport::function(address)\` — looks up one recovered function's boundary finding.
- \`AnalysisConfidenceReport::reference(from, to, kind)\` — looks up a resolved reference finding.
- \`AnalysisConfidenceReport::json()\` and \`text_summary()\` — structured and concise report representations.
- \`AnalysisConfidenceReport::text_details(max_findings_per_kind)\` — bounded per-function/per-reference evidence detail, including requested/applied weights and cap suppression.

The top-level disassembly JSON adds \`analysis_confidence\`. It includes:

- \`methodology_version\` and \`score_semantics\`.
- \`summary\`: high/medium/low/unknown counts across all findings, total and resolved reference counts, mean scores for scored findings, unresolved-target counts, instruction coverage counts, and a partial-analysis indicator. \`reference_unknown\` includes unresolved flow and memory targets; \`mean_reference_score\` averages only resolved references with numeric scores.
- \`functions\`: one finding per recovered function, including score, level, observed/invalid instruction counts, observed incoming call-site count, independently corroborating call-site count, observed caller count, independently anchored caller count, declared-size agreement, and evidence.
- \`references\`: one finding per resolved xref plus explicit unknown records for unresolved control-flow and memory targets.

Call-graph function nodes use the same D6 function-boundary score and level. The D3 source-only value is labelled `discovery_origin_prior` / `discovery_origin_prior_score`; it is provenance metadata, not the authoritative confidence result. The legacy per-function JSON keys `confidence` / `confidence_score` remain as deprecated compatibility aliases for those same D3 priors. New consumers should use `analysis_confidence.functions[]` for D6.

## Confidence levels

| Level | Score | Interpretation |
| --- | ---: | --- |
| High | 80–100 | Multiple strong, mutually consistent evidence classes support the finding. |
| Medium | 50–79 | Useful evidence exists, but an important part of the result remains weak or uncorroborated. |
| Low | 0–49 | Evidence is sparse, heuristic, inconsistent, or materially limited. |
| Unknown | No usable evidence | A numeric score is withheld because there is no scored evidence, most importantly for unresolved targets. |

Scores are clamped to 0–100 after contributions and contradictions are combined. A low score does not necessarily mean a finding is false; it means the observed evidence does not justify stronger confidence.

## Function-boundary scoring

Function scores are composed from the following observed evidence. The points shown are requested weights; category caps, corroboration overlap and contradictions can reduce the points actually applied. The exact applied points are emitted in each finding.

| Evidence | Requested points | Category cap | Meaning |
| --- | ---: | ---: | --- |
| Format-declared entry point | +38 | 38 | Entry address matches the executable's declared entry point. |
| Parsed function symbol | +32 | 34 | Seed comes from parsed function-symbol metadata. |
| Symbol-backed call seed | +28 | 34 | Function-symbol metadata exists and the symbol is call-referenced. |
| Explicit user entry | +20 | 24 | User supplied the entry address; it is not format verification. |
| Decoded direct-call seed | +6 | 18 shared call-evidence cap | Candidate originated from a decoded call. |
| Constant-resolved indirect-call seed | +4 | 18 shared call-evidence cap | Candidate originated from a tracked indirect-call target. |
| Prologue heuristic | +4 | 8 | Architecture-specific entry pattern and bounded sequential decode are heuristic only. |
| All decoded instructions structurally valid | +12 | 16 | Nonzero sizes, exact decoded-byte lengths, and no invalid flow state. |
| At least three decoded instructions | +3 | 5 shared sequence cap | More than a single opcode supports a real sequence. |
| At least ten decoded instructions | +2 | 5 shared sequence cap | A longer validated instruction sequence adds limited corroboration. |
| Coherent basic-block extents | +4 | 7 shared CFG cap | Block starts, contiguous instruction addresses, and exact decoded block ends agree. |
| Function entry has a decoded block | +5 | Same 7-point shared CFG cap | A block and its first decoded instruction begin at the reported function address. |
| All CFG successors resolve to block starts | +4 | Same 7-point shared CFG cap | Successor edges point to recovered basic-block starts. |
| Decoded extent fits declared symbol size | +5 | 8 | Observed code remains within the declared extent. |

Negative or limiting evidence is also scored:

| Evidence | Applied policy | Why it matters |
| --- | ---: | --- |
| Empty recovered function | −18 | There is no decoded body to validate. |
| Invalid/zero-sized/byte-length-inconsistent instruction | −4 each, up to 4 observations | Decoder output or instruction representation is inconsistent. |
| Duplicate instruction addresses within a function | −12 | The recovered body has ambiguous instruction ownership. |
| Inconsistent basic-block extents | −6 | CFG block boundaries do not match decoded instructions. |
| No decoded block at the reported function entry | −8 limiting | The claimed entry address does not begin a recovered basic block. |
| Unresolved CFG successors | −3 | Some CFG edges cannot be tied to a recovered block start. |
| Declared extent conflicts with decoded extent | −9 | Observed code exceeds or contradicts the supplied size. |
| Instructions shared by overlapping functions | −3 per site, up to 3 | Function ownership is ambiguous; shared tails and aliases may be legitimate. |
| Heuristic-only boundary | −8 limiting | A prologue match is not a symbol, entry point or independent call-site guarantee. |
| Call-derived seed without independently anchored incoming site | −4 limiting | The candidate was discovered from a call, but no incoming site has an independently anchored caller and verified instruction target. |
| Unanchored incoming caller | −2 per caller, up to 3 | Heuristic, call-derived, or mismatched-entrypoint callers are observed but do not independently corroborate a destination function. |

A source label alone cannot produce a high D6 score. For example, a function with a parsed entry-point or symbol origin but no valid decoded body remains low-confidence; the decoded result must corroborate the origin. Under the current weights, a one-instruction entry-point candidate with a decoded entry block scores 57 (medium), a one-instruction symbol candidate scores 51 (medium), and a one-instruction prologue-only candidate scores 15 (low). These fixed examples make the principle testable: provenance contributes evidence, but decoded results and independent corroboration determine whether confidence rises.

### Independent corroboration and correlation caps

Incoming call evidence is indexed by exact destination function entry and unique instruction address. Direct decoded call sites and constant-propagated call sites share an 18-point cap. The discovery-source contribution for a call-derived seed uses that same group, so the same call cannot be counted at full weight once as a seed and again as a reference. Distinct callers use a separate, smaller capped contribution. A site contributes to positive call-site evidence only when it has exactly one recovered source-function owner, its instruction bytes and call/tail-call flow are valid, its xref provenance is decoded control flow or constant propagation, and its caller is independently anchored by a verified image entry, parsed function symbol, or explicit user entry. A call-derived function, prologue-only function, or mismatched entry-point source is not an independent caller, even when its call instruction decodes correctly. Such callers remain observable but contribute limiting evidence, not positive corroboration. `incoming_call_site_count` and `observed_caller_count` report all observed sites/callers; `corroborating_call_site_count` and `independent_caller_count` report the filtered evidence actually used for positive corroboration.

Instruction-count bonuses share a single sequence cap. Basic-block extent, entry-block, and successor checks share a single 7-point positive CFG cap; inconsistent block extents and missing entry blocks share a separate 10-point negative CFG cap. These caps prevent repeated observations within one evidence family from overwhelming independent signal.

## Reference scoring

Each resolved reference is scored separately from the function containing its source instruction. Reference scores do not consume the final function score; source/target provenance is read independently to avoid circular reinforcement.

| Reference provenance | Requested points | What was actually observed |
| --- | ---: | --- |
| Decoded control-flow operand | +34 | Target address decoded from a control-flow instruction. |
| Constant-propagated target | +27 | Target resolved through tracked register/CFG constants. |
| Parsed import thunk | +38 | Destination backed by parsed import metadata. |
| Decoded memory operand | +29 | Data address extracted from a decoded memory operand. |
| Data-flow symbol resolution | +32 | Memory analysis resolved the address to a named symbol. |
| Data-flow absolute-address resolution | +23 | Data-flow resolved an effective address without a symbol. |

Target identity contributes separately: exact recovered function entry (+22), parsed import (+24), symbol/string (+16), code address (+8), or data address (+7). A decoded direct call/tail-call/branch gets additional target-address agreement evidence (+8) only when the instruction's decoded target exactly equals the xref destination; a mismatch is contradictory (−12). References from instructions shared by multiple recovered functions receive a source-ownership limitation (−4). A source/target `entry-point` origin is accepted only when its address exactly matches the executable's declared entry point; mismatches are limiting evidence (−5 source, −6 target). Call-derived target-function origins are limited rather than treated as independent symbol/entry evidence. Category caps limit each evidence family.

A data operand on an indirect call or jump remains a valid data-reference source; the instruction's control-flow classification does not invalidate its memory operand.

## Unresolved results

An unresolved indirect call/branch or an unresolved memory access is included in \`references\` with:

- \`resolved: false\`
- \`score: null\`
- \`level: "unknown"\`
- A limiting evidence record that explains which target could not be established.

This is deliberate. A guessed destination with a numeric confidence score would misrepresent the evidence.

## Coverage, missing evidence and limitations

The summary's \`truncated\` flag is true when CFG/function discovery, data-flow, or D4 xref analysis reached a recorded resource limit. Scores remain available for the evidence that was observed, but consumers must treat the report as partial. The summary's \`invalid_instruction_count\` uses the same structural-validity rule as function scoring: invalid flow, zero size, or decoded byte length that differs from the reported instruction size.

Confidence depends on the correctness and coverage of lower-level parsing/decoding. Missing symbols, undiscovered functions, unsupported instruction semantics, stripped relocations, hidden indirect targets, overlapping code, and incorrect user-supplied entry points can all affect results. D6 does not claim semantic correctness of a function, complete program behavior, or runtime reachability.

No single whole-binary confidence number is emitted. A global average would conceal the difference between a strongly supported function, an unresolved indirect call, and a low-confidence heuristic candidate. Use the per-finding scores and their evidence arrays instead.

## Regression coverage

The D6 unit suite covers evidence-sensitive function scoring, source-prior versus heuristic behavior, invalid decoding and declared-size contradictions, capped call-site/caller corroboration, direct versus constant-propagated reference scoring, indirect-call memory operands, unresolved targets without invented scores, and machine-readable methodology/coverage output.


## D7 cross-layer validation

D7 adds a separate validation pass; it does not change D6 scores or silently repair analysis output. The public entry point is `AnalysisReport::validation_report()`, and the top-level disassembly JSON includes `analysis_validation` with schema version 1 and methodology `d7-cross-layer-v1`.

The validator checks these independently produced layers against one another:

- Every xref source must correspond to a decoded instruction, and its reference kind must agree with the decoded flow classification.
- Resolved function destinations must agree with the referenced destination and a recovered function entry.
- Xref source instructions with overlapping function ownership are reported as warnings rather than silently attributed to one function.
- Data-flow function summaries must refer to recovered functions; constant and memory facts must refer to observed decoded instruction addresses.
- D6 function findings must map to recovered functions, and every recovered function should have a confidence finding.
- Every resolved D6 reference must have a matching xref edge. Unresolved references must not carry numeric scores.
- Resource-limited analysis is marked partial. Partial coverage alone is not a consistency error.

Findings are deterministic and include a stable code, severity, primary address, optional related address, and explanation. Errors mean an invariant across analysis layers failed; warnings identify ambiguity that does not necessarily invalidate the analysis. Validation is observational and never invents a target, changes a score, or rewrites a finding.

The independent compiler-fixture validator now requires D7 output for each disassembly fixture, checks the methodology version and consistency result, and cross-checks the number of functions and instructions reported as checked. Existing Linux and Windows CI jobs already execute this validator against compiler-produced PE and ELF fixtures (and the existing Mach-O fixture path where available). Rust unit tests exercise empty-layer consistency, JSON schema output, and partial-analysis handling.

D7 consistency is not ground-truth semantic correctness. Compiler-generated fixture assertions provide independent format/compiler inputs, but they do not prove every recovered function or reference is correct. Empirical score calibration against a labelled corpus remains a separate measurement task; D6 scores remain evidence-strength indices, not probabilities.

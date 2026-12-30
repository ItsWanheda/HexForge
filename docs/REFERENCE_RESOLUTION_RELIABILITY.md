# D9.6 — Reference-Resolution Reliability

## Objective

Evaluate the integrity, classification, provenance, and compiler/optimization behavior of HexForge's resolved and unresolved references. D9.6 adds cross-layer report checks to the existing compiler-diversity matrix. It does not claim that all references in a binary have been discovered or that every resolved target is semantically correct.

## Evidence sources

The harness follows the current serialized schemas:

- Top-level cross_references: the original instruction-to-address reference records.
- cross_reference_analysis: address nodes, typed edges, function relationships, constant uses, shared-data relationships, unresolved control-flow and memory references, and an analysis truncation flag.
- data_flow: per-function memory accesses and shared-memory relationships.
- analysis_confidence: D6 reference findings and summary counts/scores.

The validator requires the cross-reference schema version, D6 methodology version, and data-flow schema version currently emitted by HexForge. Schema changes must be reviewed deliberately rather than silently interpreted as the old report shape.

## Structural and cross-layer checks

The report validator checks:

1. **Node and edge inventory**
   - Unique non-negative node addresses and unique (from, to, kind) edges.
   - Recognized node kinds, edge kinds, target kinds, and evidence-provenance labels.
   - Every edge endpoint exists in the node inventory.
   - Incoming/outgoing node counts equal the degree counts recomputed from the edge inventory.
   - Target-node classification is not weaker than a classification already supplied by an incoming edge.
   - Source-function owners and optional target-function entries refer to recovered functions. A resolved function target must equal the edge destination.

2. **Function relationships**
   - Each relationship has valid recovered function endpoints and a valid relationship kind.
   - Its unique instruction-site list and reference_count agree with the resolved edge inventory.
   - Every resolved edge to a recovered function contributes to the corresponding source-function relationship.

3. **Data and reference evidence**
   - Constant-use records contain valid function ownership, definition/use sites, register names, and values.
   - Shared-data relationships identify multiple distinct functions and agree between cross-reference and data-flow reports.
   - Each resolved data-flow memory access is represented by a corresponding data-reference edge.
   - The unresolved-memory inventory agrees with data-flow accesses whose target is null.
   - The legacy top-level cross_references inventory is a subset of the enriched edge graph.

4. **D6 confidence reconciliation**
   - Each resolved reference-confidence finding maps to exactly one enriched reference edge and agrees on source owners and target classification.
   - Every enriched edge has a matching resolved D6 finding.
   - Unresolved control-flow and memory findings match the corresponding D4 unresolved records.
   - Unresolved findings retain a null target, null numeric score, and unknown confidence level.
   - Resolved counts, confidence-level buckets, mean reference score, and truncation state agree with the D6 report and upstream analysis state.

Structural contradictions fail that compiler/profile result. Error examples are bounded to 100 while aggregate metrics continue to be counted. If the cross-reference report is truncated, omitted resolved-memory edges are recorded as coverage gaps rather than automatic structural failures.

## Metrics

Each compiler/optimization result records:

- Resolved enriched edge count and raw legacy-reference count.
- Resolved control-flow references split by decoded-control-flow provenance versus constant-propagation provenance; these are evidence categories, not proof of direct versus indirect instruction form.
- Node, edge-kind, target-kind, node-kind, and evidence-provenance distributions.
- Function relationship count and call-site count.
- Constant-use and shared-data relationship counts.
- Import, string, symbol, code-address, data-address, and unknown-target counts.
- Resolved/unresolved memory access counts, symbol-resolved memory accesses, operation distributions, unresolved-memory evidence, and unresolved control-flow kinds.
- D6 resolved-reference count, confidence-level distribution, mean score across resolved findings, and truncation state.
- Decoded-control-flow versus constant-propagation provenance counts for resolved control-flow references, plus decoded-memory and data-flow-resolved reference counts.
- Cross-reference truncation, data-flow truncation, upstream analysis-limit state, and resolved memory accesses whose corresponding edge is absent from a truncated xref report.

A destination classified as unknown can still be a resolved address edge: the destination is known, while its semantic identity is not. Conversely, an unresolved record does not acquire a target or score merely because the source instruction has a recognizable mnemonic.

## Compiler and optimization comparison

Every successful O0/O1/O2/O3/Os/Oz profile (and optional LTO profile) is compared with that compiler's O0 result. The report records deltas for resolved references, function relationships/sites, constant uses, shared-data references, imports, strings, symbols, unknown targets, data references, decoded-control-flow versus constant-propagation control-flow evidence, decoded-memory and data-flow-resolved references, missing data-edge correspondence in truncated graphs, unresolved control-flow and memory targets, and D6 mean reference score. It also records category-distribution deltas for edge kinds, target kinds, node kinds, and evidence provenance.

These are aggregate observations. Inlining, constant folding, load elimination, relocation changes, identical-code folding, linker behavior, symbol stripping, and LTO can legitimately change the reference inventory. Function or reference identities are not paired across compiler profiles without an independent mapping.

## Native fixture coverage

tests/fixtures/native/format_smoke.c now includes:

- A named, exported string marker used by the executable.
- An explicit pointer load through the exported global pointer and a subsequent indirect data read.
- Existing global data/table references, switch/branch cases, function-pointer callback invocation, and the D9.5 tail-call candidate.

These source constructs invite particular reference patterns; they do not force the compiler to emit a specific relocation, instruction, or xref kind. The generated binaries are inspected statically and never executed.

## Limitations

- The compiler fixture does not yet carry independent, compiler-neutral labels for every expected code/data/string/import reference. D9.6 validates report integrity and measures observed behavior; it does not establish reference precision or recall.
- A resolved edge is an observed destination plus a target classification. It is not proof that the destination's semantic identity is correct.
- Unknown target kinds, unresolved indirect control flow, unresolved memory expressions, and truncation remain explicit. No target is guessed to improve the totals.
- Evidence provenance and D6 scores are not probabilities.
- Optimization changes are not automatic failures. A missing reference in one output is not declared a false negative without independent source, relocation, or binary ground truth.
- The harness validates the current JSON contract. A future schema extension such as new target kinds or evidence labels requires a deliberate validator/schema update.

## Running the checks

Targeted regression tests:

~~~bash
python -m unittest discover -s tests -p "test_reference_resolution_reliability.py" -v
~~~

Compiler/optimization matrix, using a built HexForge release executable:

~~~bash
python tests/validate_compiler_diversity.py --compiler gcc --output-dir artifacts/d9-reference-resolution
~~~

Repeat --compiler for additional locally available compilers. Use --include-lto to request optional LTO profiles.

## Execution status

D9.6 implementation, documentation, fixture expansion, and 15 regression cases have been added to the feature branch. The targeted unit tests and compiler/optimization matrix have **not** been executed in this implementation pass. No compiler or optimization profile is newly claimed as empirically validated.

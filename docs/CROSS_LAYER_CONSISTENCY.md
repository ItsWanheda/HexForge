# D9.7 — Cross-Layer Consistency

## Objective

Check whether HexForge's serialized CFG, data-flow, cross-reference, call-graph, D6 confidence, and D7 validation layers describe the same recovered analysis. D9.7 focuses on internal agreement and provenance. It does not establish source-level correctness or prove that every instruction, function, or edge in the binary was recovered.

## Cross-layer invariants

### CFG and recovered function inventory

- Reconciles top-level function, block, and instruction totals with nested function/block/instruction inventories.
- Checks unique function entry addresses, valid block extents, block and function instruction counts, and valid instruction addresses, sizes, and flow labels.
- Builds address-to-function ownership from decoded instructions. Overlapping ownership is preserved rather than silently collapsed.

### Data flow and instruction ownership

- Requires one data-flow summary for each recovered function and rejects duplicate or unknown function owners.
- Reconciles register-dependency, constant-fact, memory-access, and stack-variable totals with their per-function records.
- Verifies register definition/use sites, constant sites, memory sites, stack-variable access sites, return sites/definitions, and call-argument definition sites against the owning function's CFG instruction inventory.
- A return-value definition must refer to a decoded return instruction in the same function.
- A call-argument flow must refer to a decoded call instruction in its caller and must have a matching call xref with the same destination.

### CFG instructions and cross-references

- Every xref source must map to a decoded instruction.
- Xref source-function ownership and xref node containing_functions must agree with CFG-derived instruction ownership.
- Xref kind must be compatible with the decoded instruction flow; resolved function targets must identify the exact recovered destination entry.
- A decoded direct call or branch destination must have a corresponding typed xref: call/import or branch/tail_call. If the xref report is truncated, missing direct-transfer correspondence is counted as a coverage gap rather than an automatic contradiction.

### Cross-references and call graph

- Derives expected call-graph edges from call, tail-call, and import xrefs plus the normalized D4 function relationships.
- Checks call-graph source/target node kinds, unique edges, call-site ownership, reference_count, and exact site correspondence.
- Recomputes graph node fan-in/fan-out, roots, leaves, and entry-point reachability from the serialized edges.
- Recomputes strongly connected components iteratively and compares membership, stable component IDs, recursive flags, and per-function component metadata.
- Checks the unresolved call-site inventory against D4 unresolved control-flow calls.
- Requires xref truncation to propagate to the derived call graph. Missing call-graph sites are surfaced as coverage gaps only when the call graph reports truncation; the validator never invents replacement edges.

### D6 confidence and D7 validation

- Call-graph function-node confidence must equal the corresponding D6 function score and level.
- Call-graph edge confidence must equal the minimum available D6 score across that edge's call sites, with the corresponding score-derived level.
- D6 function-confidence records must cover the recovered function inventory. Resolved reference-confidence records must align with the enriched xref inventory, with the explicit xref-truncation allowance.
- Reconciles D7's checked function, instruction, data-flow function, xref, function-confidence, and reference-confidence counts with the actual serialized inventories.
- Recounts D7 error/warning/info findings and checks is_consistent against the error count. Warnings remain distinct from errors.
- D7 truncation must agree with upstream analysis-limit, data-flow, and xref truncation state.

## Compiler and optimization comparison

Each successfully analyzed compiler/optimization profile now reports cross-layer metrics including direct control-flow targets and missing xref correspondences, call-graph function/import edges, components, recursion, reachability, unresolved calls, missing call-graph sites, and D7 finding/error/warning totals.

The profile comparison records aggregate deltas against that compiler's O0 result. These are observations, not automatic defects. Inlining, dead-code elimination, tail-call conversion, import/relocation handling, symbol changes, and compiler lowering can legitimately change graph topology or warning counts. The harness does not assume one-to-one source function identity across optimized outputs.

## Truncation and interpretation

Explicit truncation is part of the evidence:

- An xref-truncated report may omit direct-transfer references; the missing correspondence is counted.
- The call graph must retain upstream xref truncation. If the call graph itself is truncated, omitted xref-derived call sites are counted instead of treated as unexplained contradictions.
- Reachability, SCCs, roots, and leaves are calculated from the serialized call graph actually present. They describe that graph, not a complete whole-program graph when the report is partial.
- D7 warnings are preserved as warnings and do not become errors solely because D9.7 reports them.
- Unresolved targets remain unresolved. No synthetic call, branch, or data edge is added to make the layers agree.

A structurally consistent report can still contain semantically incorrect analysis. Independent ground-truth labels and empirical execution are needed to establish semantic precision/recall.

## Regression tests

The focused D9.7 suite is:

~~~bash
python -m unittest discover -s tests -p "test_cross_layer_consistency.py" -v
~~~

It contains 15 cases for a consistent report, missing call-graph edges, invalid call sites, D6 confidence disagreement, call-argument/return-site ownership, D7 count and warning handling, SCC mismatch, unresolved call mismatch, missing direct-transfer xrefs, graph truncation, CFG count disagreement, missing data-flow function summaries, and reachability disagreement.

## Compiler matrix

With a built HexForge release executable:

~~~bash
python tests/validate_compiler_diversity.py --compiler gcc --output-dir artifacts/d9-cross-layer
~~~

Repeat --compiler for other installed toolchains. --include-lto requests the optional LTO profiles. Generated native fixtures are analyzed statically and are not executed.

## Execution status

D9.7 validator integration, documentation, and 15 focused regression tests have been added to the feature branch. The D9.7 unit tests and compiler/optimization matrix have **not** been executed in this implementation pass. No compiler profile or semantic correctness result is claimed as newly validated.

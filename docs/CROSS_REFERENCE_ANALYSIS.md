# Cross-reference Analysis

HexForge's D4 cross-reference layer turns the instruction-level references produced by CFG analysis into a bidirectional, queryable relationship report.

## What is included

- **Address references:** existing call, tail-call, import, branch, and data edges are represented as typed graph edges.
- **Function relationships:** references are grouped by caller function, destination function, relationship kind, and call/reference sites. A destination is treated as a function only when it matches a recovered function entry; nearby code addresses are not promoted to functions.
- **Reverse navigation:** incoming and outgoing edge indexes support address-centric queries. Function-centric queries return references emitted by a function or references targeting a function.
- **Target classification:** destination nodes are classified as functions, imports, strings, symbols, code addresses, data addresses, or unknown addresses. Names are preserved when supplied by the existing symbol/import metadata.
- **Constant use chains:** constant facts are joined with register-definition/use relationships to report the defining instruction, consuming instruction, register, and value. These are data-flow relationships, not claims that every constant is a pointer.
- **Shared data:** cross-function memory relationships discovered by data-flow analysis are surfaced with the address, optional symbol name, participating functions, and reference count.
- **Unresolved references:** indirect calls and branches with no resolved target remain explicit unresolved control-flow entries. Memory accesses with no absolute target are also retained with their operation, region, register context, offset, and analyzer evidence.

## Report shape

The top-level disassembly JSON keeps the existing \`cross_references\` array unchanged and adds \`cross_reference_analysis\`:

- \`nodes\`: address, node kind, optional name, containing functions, incoming count, and outgoing count.
- \`edges\`: source and destination addresses, relationship kind, containing source functions, optional destination function, target kind, and evidence provenance.
- \`function_relationships\`: aggregated function-to-function relationships and their instruction sites.
- \`constant_uses\`: register constant definition/use pairs.
- \`shared_data_references\`: data locations referenced by multiple functions.
- \`unresolved_control_flow\` and \`unresolved_memory_references\`: unresolved evidence that must not be interpreted as a resolved target.
- \`truncated\`: set when the CFG/data-flow analysis was already limited or the cross-reference edge budget is reached.

The API is available from \`AnalysisReport::cross_reference_analysis()\`. The returned \`CrossReferenceReport\` provides:

- \`incoming(address)\` and \`outgoing(address)\`
- \`references_from_function(function_address)\`
- \`references_to_function(function_address)\`

The results are stable-sorted by address and relationship kind. The per-address reverse indexes are built after edge ordering so their stored positions remain aligned with the serialized edge list.

## Evidence and interpretation

The \`evidence\` field distinguishes ordinary decoded control-flow edges, decoded memory references, import-thunk references, and relationships resolved by constant propagation or data-flow memory analysis. It describes provenance, not a numeric confidence score.

A target name supplied by the parser is retained. Import nodes are identified from import relationships or import-style names. String nodes are now backed by bounded extraction from mapped file bytes rather than requiring pre-existing symbol metadata.

The image loader recovers printable ASCII/UTF-8 and UTF-16 little-/big-endian strings from raw input regions, non-executable PE sections, readable non-executable ELF PT_LOAD segments (including stripped images without section headers) and allocated non-executable ELF PROGBITS sections, and file-backed Mach-O literal/data sections that are not marked as instruction data. Each recovered string carries its virtual start address and byte extent. A decoded data reference anywhere inside that extent is associated with the same string node, while the actual referenced address is preserved on the edge.

String recovery is deliberately bounded: at least four printable characters, at most 4 KiB per string, up to 8,192 candidates per image, and at most 64 MiB scanned per mapped section/region. Invalid encodings, control-heavy data, zero-fill sections, and unmapped non-allocatable ELF tables are not promoted to strings. UTF-16 surrogate-pair sequences and encodings outside the supported forms are not currently decoded. These are explicit parser limits, not grounds for inventing a string name. Unresolved indirect control flow remains an unresolved record and is never converted into a synthetic edge.

## Resource limits and caveats

The cross-reference edge budget is capped at 500,000 edges. Any upstream analysis limit or this cap marks the report as partial. An absent edge is not proof that no reference exists: stripped symbols, undiscovered functions, unsupported instruction semantics, and unresolved indirect expressions can all leave gaps.

Shared-data relationships are based on the data-flow analyzer's resolved memory addresses. Stack-relative or otherwise unresolved memory operations remain in the unresolved-memory list and are not represented as global data references.


## D9.6 — Reference-resolution reliability

The D9 compiler/optimization harness now validates the serialized cross-reference graph against its associated data-flow and D6 confidence reports. It reconciles node degrees, edge endpoints and target classifications, source/target function ownership, function-relationship sites, constant-use records, shared-data relationships, resolved memory accesses, unresolved memory/control-flow records, and the D6 resolved/unknown reference inventory.

The matrix records target-kind, edge-kind, node-kind, and evidence-provenance distributions alongside import/string/symbol/data/unknown targets, function relationships, shared data, constant uses, and resolved/unresolved memory metrics. O0 comparisons are aggregate observations; optimization may alter the reference inventory without proving a missing reference is a defect.

A resolved edge is an observed destination with a classification, not proof of semantic identity. Unknown targets remain resolved only as addresses; unresolved targets remain targetless. The compiler fixture now includes a named string marker and an indirect pointer-based data read to broaden the source scenarios. No compiler-specific reference precision/recall claim is made without independent ground-truth labels.


## D9.6 — Reference-resolution reliability

The D9 compiler/optimization harness now validates the serialized cross-reference graph against its associated data-flow and D6 confidence reports. It reconciles node degrees, edge endpoints and target classifications, source/target function ownership, function-relationship sites, constant-use records, shared-data relationships, resolved memory accesses, unresolved memory/control-flow records, and the D6 resolved/unknown reference inventory.

The matrix records target-kind, edge-kind, node-kind, and evidence-provenance distributions alongside import/string/symbol/data/unknown targets, function relationships, shared data, constant uses, and resolved/unresolved memory metrics. Resolved control-flow references also retain their evidence category: decoded control-flow versus constant-propagation resolution. These labels describe provenance and are not a universal direct/indirect instruction classifier.

O0 comparisons are aggregate observations; optimization may alter the reference inventory without proving a missing reference is a defect. A resolved edge is an observed destination with a classification, not proof of semantic identity. Unknown targets remain resolved only as addresses; unresolved targets remain targetless. If the xref report is truncated, missing data-edge correspondence is recorded as a coverage gap, not automatically treated as a structural contradiction.

The compiler fixture now includes a named string marker and an indirect pointer-based data read to broaden the source scenarios. No compiler-specific reference precision/recall claim is made without independent ground-truth labels.

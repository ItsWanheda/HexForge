# Call-Graph Intelligence

HexForge's D5 call graph is derived from recovered functions and the typed D4 cross-reference report. It groups instruction-level call evidence into directed interprocedural relationships and provides query and graph-analysis APIs.

## Graph model

- **Function nodes** represent recovered function entry addresses. They retain the function name and the D6 evidence-based boundary score/level. The D3 source-origin prior is not used as the call-graph confidence.
- **Import nodes** represent resolved import/IAT targets. Import edges remain distinguishable from calls to recovered functions.
- **Unresolved-target nodes** preserve a known call destination address when that destination did not resolve to a recovered function or a recognized import. They are not promoted to functions.
- **Call edges** represent direct or conservatively resolved calls, with the instruction sites and reference count.
- **Tail-call edges** remain separate from ordinary calls and preserve their call-site evidence.
- **Unresolved call sites** with no usable destination are reported independently; no synthetic target node or guessed address is created.

Edges are aggregated by source function, destination, and relationship kind. The listed `call_sites` are unique instruction addresses; `reference_count` is the number of these sites. Each edge exposes a conservative D6 confidence equal to the minimum numeric confidence among its resolved instruction sites; the full site-level evidence remains in `analysis_confidence.references[]`. The score is an evidence-strength index, not a probability.

## Graph intelligence

The report includes:

- **Fan-in / fan-out:** unique incoming and outgoing graph-edge counts per node.
- **Strongly connected components:** deterministic SCC membership over known function-to-function call edges. Multi-function cycles and self-recursive functions are marked recursive.
- **Roots:** recovered functions with no known incoming function-to-function call edge.
- **Leaves:** recovered functions with no known outgoing function-to-function call edge. A function that only calls imports can still be a leaf in the internal function graph.
- **Entrypoint reachability:** computed when the executable entry point exactly matches a recovered function entry. Each node then exposes reachable_from_entry; functions outside the traversal are listed in unreachable_functions.
- **Unresolved calls:** call instructions whose control-flow target remains unknown after the D4 reference analysis.

If there is no entry point, or it does not match a recovered function entry, reachable_from_entry remains null and the analyzer does not claim that functions are reachable or unreachable from the executable entry.

## Library API

AnalysisReport::call_graph() returns a CallGraphReport with:

- callers_of(function_address) and callees_of(function_address) for direct known-function relationships.
- reachable_from(address) for all reachable graph nodes, including import and unresolved-address nodes.
- shortest_path(from, to) for the shortest known function-to-function call path.

The top-level disassembly JSON adds a call_graph object. Function nodes use the same D6 evidence score exposed by analysis_confidence.functions[]; import and unresolved-target nodes do not receive invented function scores. The text report includes graph metrics. AnalysisReport::call_graph_dot() renders function, import, unresolved-target, ordinary-call, tail-call, recursion, and D6 confidence information in Graphviz DOT. See Analysis Confidence (ANALYSIS_CONFIDENCE.md) for the scoring model.

## Resource limits and interpretation

The graph has a 250,000-edge budget. If the D4 xref analysis is partial or this budget is reached, the call-graph report is marked truncated. Function discovery limits also affect graph completeness.

A missing edge is not proof that no call exists. Stripped or undiscovered functions, unsupported instruction semantics, unresolved indirect calls, and incomplete data-flow evidence can leave gaps. An unresolved-address node means the address was decoded as a target but could not be tied to a recovered function; it is not automatically an external library function.

The graph is static evidence. It does not model runtime dispatch, dynamic symbol interposition, callbacks registered outside analyzed code, or execution-dependent function pointers.

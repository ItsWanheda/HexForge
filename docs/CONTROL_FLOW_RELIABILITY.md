# D9.5 — Control-Flow Reliability

## Objective

Measure the integrity and observable behavior of HexForge's recovered control-flow graphs (CFGs) across the D9 compiler and optimization matrix. This milestone validates the serialized analysis graph and records graph evidence; it does not claim source-level semantic equivalence.

## Evidence source and schema

The checks follow the current disassembly JSON serializer:

- The functions array contains each recovered function and its address, instruction_count, block_count, and blocks.
- Each block contains start, end, instruction_count, instructions, successors, and typed edges (to, kind).
- Each instruction contains an address, size, flow (normal, call, jump, conditional_jump, return, trap, or invalid), and an optional direct target.
- The analysis-level call_graph contains typed call-graph edges and unresolved call sites. Tail-call edge evidence is counted there, not inferred solely from a CFG jump.

The harness checks report integrity: block and instruction counts, valid non-empty extents, instruction ordering and contiguity within blocks, block start/end agreement with the first/last instruction, function-entry instruction presence, unique block starts and successors, and exact agreement between typed edge targets and the block's successor list. Structural contradictions fail that compiler/profile result. Diagnostic samples are capped at 100 while aggregate counts remain complete.

Reachability starts from the block containing the function entry instruction. This avoids assuming that an entry address must always be a block's first byte in every recovered graph. Successors that are not represented as local block starts are counted and sampled, not automatically rejected: a truncated CFG, a tail transfer, or incomplete target recovery can leave such a target outside the function-local graph.

## Metrics

The report includes:

- Per-function and aggregate block, edge, instruction, reachable-block, and unreachable-block counts.
- Counts by instruction flow kind and typed CFG edge kind, including architecture-specific MIPS delay-slot edge labels emitted by the CFG model.
- Unresolved branch/jump and call target counts (transfers with a null decoded target; a missing target alone does not prove that the instruction is indirect).
- Direct transfer counts, multi-successor dispatch candidates (three or more successors), and trap instruction counts.
- Call-graph tail-call edge counts, unresolved call-site counts, call-graph truncation state, and the analysis-level limits_reached state.
- O0-baseline deltas for CFG shape, reachability, transfer classes, flow kinds, edge kinds, trap counts, and tail-call edges.

Three-or-more successors are only a multiway-dispatch candidate. They are not proof of a compiler switch statement or jump table. Null branch/call targets are unresolved evidence, not necessarily decoder defects. Unreachable blocks are surfaced for review rather than treated as automatic failures.

## Native source fixture

The native format_smoke.c fixture now includes branch/loop logic, a wider switch, and a tail-call candidate in addition to its existing conditional switch and indirect callback invocation. These constructs provide compiler-diverse input scenarios. They do not force a specific instruction sequence: compilers and optimization levels may lower, merge, inline, outline, or eliminate them differently. The report therefore records actual binary results instead of assuming that a source construct must correspond to a particular CFG shape.

The fixture is built but never executed by the validator. The compiler command, compiler identity/version/target, optimization profile, source hash, binary hash, and analysis metrics are retained in the matrix report.

## Limitations

- No independent instruction-by-instruction or edge-by-edge ground-truth labels are yet attached to this compiler fixture. D9.5 measures report integrity and observable CFG shape, not edge precision/recall.
- A multi-successor block is not classified as a switch without independent evidence.
- Indirect transfer targets can remain unresolved; the harness never guesses them.
- Trap instructions are counted. The current CFG JSON does not expose a separate language exception-flow graph for unwind tables, SEH metadata, landing pads, or exception dispatch edges.
- Tail calls are counted from typed call-graph edges; not every unconditional jump is assumed to be a tail call.
- Optimization can substantially change basic-block structure. O0 comparisons are aggregate observations and do not pair functions across profiles.
- D7 cross-layer consistency is retained, but is not treated as proof that the CFG is semantically correct.

## Running the checks

Targeted unit tests:

~~~bash
python -m unittest discover -s tests -p "test_control_flow_reliability.py" -v
~~~

Compiler/optimization matrix (using a built HexForge release executable):

~~~bash
python tests/validate_compiler_diversity.py --compiler gcc --output-dir artifacts/d9-control-flow
~~~

Select multiple compilers by repeating --compiler. Add --include-lto to include optional LTO profiles when supported by the selected toolchain. Unsupported profiles are recorded rather than silently substituted.

## Execution status

D9.5 implementation and regression cases have been added to the feature branch. The unit tests and native compiler matrix have **not** been executed in this implementation pass. No compiler, optimization profile, or architecture is newly claimed as empirically validated by D9.5.

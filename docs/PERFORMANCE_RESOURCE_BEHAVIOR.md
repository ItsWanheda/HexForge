# D9.9 — Performance and Resource Behavior

## Objective and evidence boundary

D9.9 adds a reproducible benchmark harness for throughput, latency, input-size scaling, CFG/disassembly workload growth, malformed-input handling, and resource-limit behavior. It measures the built HexForge executable as a subprocess. Synthetic raw inputs are data only and are never executed.

The harness is an observation tool, not a universal performance certification. Results depend on CPU frequency, operating system, filesystem cache, background load, compiler flags, and build configuration. A performance regression candidate must be confirmed on a controlled host with repeated runs.

## Workloads

`tests/benchmark_performance.py` creates deterministic SHA-256-identified raw inputs at configurable sizes (default 4 KiB, 64 KiB, 1 MiB, and 4 MiB):

- **nop-ret:** x86-64 NOP stream ending in RET, for bounded raw disassembly and CFG work.
- **mixed:** deterministic instruction-byte mixture, for decoder and CFG behavior.
- **malformed:** non-executable byte patterns, for structural parser and disassembly failure/timeout behavior.

For valid raw fixtures, the harness measures:
- `stats` and `checksum` for streaming throughput;
- `strings` for bounded content scanning;
- `disasm` for instruction decoding, function/CFG construction, and cross-reference workload.

For malformed fixtures, it runs `structure` and raw `disasm` under a wall-clock timeout. Non-zero results are recorded as command failures, not silently treated as successful analysis. The benchmark does not require malformed input to be accepted.

## Reproduction

Build the same release binary you intend to measure:

```bash
cargo build --release
python tests/benchmark_performance.py \
  --hexforge target/release/hexforge \
  --sizes 4096,65536,1048576,4194304 \
  --warmups 1 --repeats 5 \
  --timeout 30 \
  --output artifacts/d9.9/performance.json
```

For PowerShell, use a single line or PowerShell line-continuation syntax. The harness also defaults to `target/release/hexforge`.

The report stores:
- platform, Python version, machine and CPU count;
- HexForge executable SHA-256;
- input size, deterministic fixture SHA-256, exact command and per-run status;
- warm-up outcomes, raw samples, median, p95, min, max, and standard deviation;
- streaming throughput where applicable;
- per-workload size/latency scaling points and JSON-derived function, block, instruction, xref-node/edge, and call-graph-node/edge counts when the command emits a parseable analysis report;
- timeout and failure totals.

The default sizes are bounded at 64 MiB each. Repeats, warm-ups, timeout, and instruction limits are validated before execution.

## Memory and resource limits

Optional child-process RSS sampling is available with `--sample-memory` when the optional `psutil` package is installed. It is a polling estimate and may miss short-lived peaks. If psutil is absent, the report explicitly says memory sampling is unavailable; it does not substitute parent-process memory or claim a measured peak.

Every workload subprocess has a hard wall-clock timeout. Raw disassembly also receives an explicit maximum instruction count and block count. Timeout, launch failure, and non-zero exit are distinct statuses. The runner kills a timed-out child and records the available output tail. This is a harness-level timeout, not a claim that HexForge has a global internal deadline for every command.

## Regression comparison

A prior JSON report can be compared with `--baseline`:

```bash
python tests/benchmark_performance.py \
  --hexforge target/release/hexforge \
  --baseline artifacts/d9.9/baseline.json \
  --regression-percent 25 \
  --output artifacts/d9.9/current.json
```

A comparison requires the same fixture hash and workload name. Missing or non-comparable baselines are labelled rather than guessed. A median latency increase beyond the configured percentage is a **regression candidate**, not an automatic failure: confirm it with repeated runs on the same controlled host, same HexForge build configuration, and comparable system state. The report records the executable hash to make build identity visible; users should compare reports from the same host and compatible build settings.

## Tests

Run the focused unit tests:

```bash
python -m unittest discover -s tests -p "test_performance_benchmark.py" -v
```

Tests cover percentile/summary calculations, deterministic fixture sizing and hashing, workload command selection, launch failures, baseline matching, threshold detection, and methodology rejection.

## Limitations

- The current benchmark inputs are synthetic x86-64 raw byte streams, not a broad executable-format corpus. D9.8 remains responsible for independent architecture/compiler ground truth.
- CFG and call-graph scaling is measured through raw disassembly outputs and elapsed time; this harness does not yet assert graph semantic correctness.
- Memory sampling is optional and approximate; no peak-RSS claim is made without successful sampling.
- Benchmark timings and size-scaling ratios are reported, not treated as fixed universal budgets.
- The benchmark does not execute generated or user-supplied binaries.

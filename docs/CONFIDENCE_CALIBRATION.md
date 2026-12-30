# D8 — Ground-Truth Confidence Evaluation

D8 adds a reproducible evaluation harness for the D6 evidence-strength index. It does not change D6 weights, thresholds, or emitted scores. It measures how well those scores rank independently labelled correct and incorrect findings.

## Important semantics

D6 scores are evidence-strength indices, not probabilities. D8 therefore does **not** call score/100 a probability, compute a Brier score from raw D6 values, or fit a probability transform. It reports ranking metrics and empirical correctness by score band. Any future probability calibration or weight change requires a separate held-out corpus and a versioned methodology.

Ground truth must be assigned independently of the D6 score and analysis output being evaluated. A label should mean that the exact recovered function boundary or reference destination was verified against an authoritative source, such as a compiler/linker map, debug symbols with validated address ranges, source-level build metadata, or a manually reviewed disassembly with documented provenance. Labels inferred from the same heuristic under test are circular and invalid.

## Rust API

- `CalibrationDataset::from_json(input)` parses and validates a bounded version-1 dataset.
- `CalibrationDataset::evaluate()` computes the report.
- `calibration::evaluate(dataset_id, observations)` evaluates already-constructed observations.
- `CalibrationReport::json()` emits deterministic structured output.

The parser rejects unknown fields, unsupported schema versions, empty identifiers, duplicate observation IDs, inputs larger than 16 MiB, and datasets larger than 100,000 observations. Unknown findings may use a null score; they are counted but excluded from ranking metrics. Scores above 100 are rejected by the dataset parser and excluded from ranking if supplied directly through the in-memory API.

## Dataset schema

```json
{
  "schema_version": "1",
  "dataset_id": "compiler-fixtures-2026q4",
  "observations": [
    {
      "id": "sample-sha256:function:0x401000",
      "kind": "function_boundary",
      "score": 87,
      "ground_truth": "correct",
      "architecture": "x86-64",
      "provenance": "debug-symbol-and-map"
    },
    {
      "id": "sample-sha256:reference:0x401020",
      "kind": "reference",
      "score": null,
      "ground_truth": "incorrect",
      "architecture": "x86-64",
      "provenance": "manual-review"
    }
  ]
}
```

Allowed finding kinds are `function_boundary` and `reference`; labels are `correct` and `incorrect`. Each ID must uniquely identify one evaluated finding within the dataset. The dataset should also be version-controlled or otherwise content-addressed by the corpus owner, with source binary hashes and label provenance retained alongside it.

## Reported metrics

- **ROC-AUC:** pairwise ranking probability, with tied scores receiving half credit. It measures ranking discrimination, not probability calibration.
- **Average precision:** grouped-tie precision-recall area for ranking.
- **Score-band empirical precision:** observed correctness fraction in bands 0–19, 20–39, 40–59, 60–79, and 80–100.
- **Wilson 95% intervals:** uncertainty intervals for each non-empty score band's empirical correctness fraction.
- **Threshold confusion metrics:** TP/FP/TN/FN, precision, recall and F1 at thresholds 50 and 80.
- **Monotonicity violations:** adjacent non-empty score bands where a higher score band has lower observed correctness.
- **Finding-kind stratification:** total/scored/correct counts, ROC-AUC and average precision are reported independently for function boundaries and references.
- **Counts:** all labels, scored labels, unscored/unknown findings, and out-of-range scores.

A report is marked `reviewable_not_calibrated` only when it contains at least 30 scored findings and at least 10 correct and 10 incorrect scored findings. This is a minimum review gate, not a claim of statistical sufficiency. Smaller or single-class datasets are marked `insufficient_ground_truth`; undefined metrics are null, never zero-filled.

## Evaluation protocol

1. Build a corpus from independently compiled binaries and independently verified symbol/map/debug metadata. Include stripped and optimized binaries, multiple architectures, and both correct and incorrect candidates.
2. Freeze the corpus and labels before evaluating a D6 methodology version. Keep source binary SHA-256, toolchain/build settings, architecture, label provenance, and reviewer adjudication.
3. Avoid leakage: do not tune weights on the same corpus used to report final performance. Split by binary/build family, not by individual finding, so near-identical functions from one binary cannot appear in both train and holdout sets.
4. Report function-boundary and reference results separately in downstream analysis; aggregate results can hide a failure mode in one finding type.
5. Review score-band intervals, false positives at high thresholds, false negatives, architecture/provenance strata, and monotonicity violations. Keep unknown findings visible; do not convert them into incorrect labels.
6. Only after a sufficiently broad independent holdout demonstrates stable behavior should a future methodology revision consider changing weights or level thresholds. Preserve D6 output compatibility and version any new scoring model.

## Current limitation

D8 supplies the evaluation engine and strict dataset contract, not a fabricated ground-truth corpus. No empirical performance claim is made until independently verified labels are collected and evaluated. The initial unit tests use synthetic observations to validate metric arithmetic and input validation only; they are not evidence of real-world accuracy.

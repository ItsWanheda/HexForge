//! Ground-truth evaluation for D6 evidence-strength scores.
//! D6 scores are ordinal evidence indices, not probabilities. This module
//! evaluates ranking quality and empirical correctness by score band; it never
//! relabels a raw D6 score as a probability or silently rewrites D6 output.

use crate::output::JsonValue;
use serde::Deserialize;
use std::collections::BTreeSet;

const MAX_DATASET_BYTES: usize = 16 * 1024 * 1024;
const MAX_OBSERVATIONS: usize = 100_000;
const MIN_TOTAL_FOR_REVIEW: usize = 30;
const MIN_PER_CLASS_FOR_REVIEW: usize = 10;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    FunctionBoundary,
    Reference,
}

impl FindingKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::FunctionBoundary => "function_boundary",
            Self::Reference => "reference",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum GroundTruth {
    Correct,
    Incorrect,
}

impl GroundTruth {
    fn is_correct(self) -> bool {
        self == Self::Correct
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CalibrationObservation {
    pub id: String,
    pub kind: FindingKind,
    pub score: Option<u8>,
    pub ground_truth: GroundTruth,
    #[serde(default)]
    pub architecture: Option<String>,
    #[serde(default)]
    pub provenance: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CalibrationDataset {
    pub schema_version: String,
    pub dataset_id: String,
    pub observations: Vec<CalibrationObservation>,
}

#[derive(Clone, Debug)]
pub struct ScoreBand {
    pub lower: u8,
    pub upper: u8,
    pub count: usize,
    pub correct: usize,
    pub empirical_precision: Option<f64>,
    pub wilson_95_low: Option<f64>,
    pub wilson_95_high: Option<f64>,
}

#[derive(Clone, Debug)]
pub struct ThresholdMetrics {
    pub threshold: u8,
    pub true_positive: usize,
    pub false_positive: usize,
    pub true_negative: usize,
    pub false_negative: usize,
    pub precision: Option<f64>,
    pub recall: Option<f64>,
    pub f1: Option<f64>,
}

#[derive(Clone, Debug)]
pub struct FindingKindReport {
    pub kind: FindingKind,
    pub total_count: usize,
    pub scored_count: usize,
    pub correct_count: usize,
    pub roc_auc: Option<f64>,
    pub average_precision: Option<f64>,
}

#[derive(Clone, Debug)]
pub struct CalibrationReport {
    pub methodology_version: &'static str,
    pub dataset_id: String,
    pub total_count: usize,
    pub scored_count: usize,
    pub unscored_count: usize,
    pub invalid_score_count: usize,
    pub correct_count: usize,
    pub incorrect_count: usize,
    pub roc_auc: Option<f64>,
    pub average_precision: Option<f64>,
    pub mean_score_correct: Option<f64>,
    pub mean_score_incorrect: Option<f64>,
    pub score_bands: Vec<ScoreBand>,
    pub thresholds: Vec<ThresholdMetrics>,
    pub by_kind: Vec<FindingKindReport>,
    pub monotonicity_violations: usize,
    pub evaluation_status: &'static str,
    pub limitations: Vec<String>,
}

impl CalibrationDataset {
    /// Parse a bounded, versioned dataset. Unknown fields and duplicate IDs fail closed.
    pub fn from_json(input: &str) -> Result<Self, String> {
        if input.len() > MAX_DATASET_BYTES {
            return Err(format!("calibration dataset exceeds {MAX_DATASET_BYTES} bytes"));
        }
        let dataset: Self = serde_json::from_str(input)
            .map_err(|error| format!("invalid calibration dataset: {error}"))?;
        if dataset.schema_version != "1" {
            return Err(format!(
                "unsupported calibration schema_version '{}'; expected '1'",
                dataset.schema_version
            ));
        }
        if dataset.dataset_id.trim().is_empty() {
            return Err("calibration dataset_id must not be empty".to_string());
        }
        if dataset.observations.len() > MAX_OBSERVATIONS {
            return Err(format!(
                "calibration dataset exceeds {MAX_OBSERVATIONS} observations"
            ));
        }
        let mut ids = BTreeSet::new();
        for observation in &dataset.observations {
            if observation.id.trim().is_empty() {
                return Err("calibration observation id must not be empty".to_string());
            }
            if observation.score.is_some_and(|score| score > 100) {
                return Err(format!(
                    "calibration observation '{}' has score above 100",
                    observation.id
                ));
            }
            if !ids.insert(observation.id.as_str()) {
                return Err(format!(
                    "duplicate calibration observation id '{}'",
                    observation.id
                ));
            }
        }
        Ok(dataset)
    }

    pub fn evaluate(&self) -> CalibrationReport {
        evaluate(&self.dataset_id, &self.observations)
    }
}

/// Evaluate scores against independently labelled correctness. Ranking metrics
/// are not probability calibration; no score remapping is performed.
pub fn evaluate(dataset_id: &str, observations: &[CalibrationObservation]) -> CalibrationReport {
    let scored = observations
        .iter()
        .filter_map(|item| {
            item.score
                .filter(|score| *score <= 100)
                .map(|score| (score, item.ground_truth.is_correct()))
        })
        .collect::<Vec<_>>();
    let correct_count = observations
        .iter()
        .filter(|item| item.ground_truth.is_correct())
        .count();
    let incorrect_count = observations.len().saturating_sub(correct_count);
    let positives = scored.iter().filter(|(_, correct)| *correct).count();
    let negatives = scored.len().saturating_sub(positives);
    let correct_scores = scored
        .iter()
        .filter(|(_, correct)| *correct)
        .map(|(score, _)| *score)
        .collect::<Vec<_>>();
    let incorrect_scores = scored
        .iter()
        .filter(|(_, correct)| !*correct)
        .map(|(score, _)| *score)
        .collect::<Vec<_>>();
    let by_kind = [FindingKind::FunctionBoundary, FindingKind::Reference]
        .into_iter()
        .map(|kind| {
            let selected = observations
                .iter()
                .filter(|item| item.kind == kind)
                .collect::<Vec<_>>();
            let kind_scored = selected
                .iter()
                .filter_map(|item| {
                    item.score
                        .filter(|score| *score <= 100)
                        .map(|score| (score, item.ground_truth.is_correct()))
                })
                .collect::<Vec<_>>();
            FindingKindReport {
                kind,
                total_count: selected.len(),
                scored_count: kind_scored.len(),
                correct_count: selected
                    .iter()
                    .filter(|item| item.ground_truth.is_correct())
                    .count(),
                roc_auc: roc_auc(&kind_scored),
                average_precision: average_precision(&kind_scored),
            }
        })
        .collect::<Vec<_>>();
    let bands = [(0, 19), (20, 39), (40, 59), (60, 79), (80, 100)]
        .into_iter()
        .map(|(lower, upper)| score_band(&scored, lower, upper))
        .collect::<Vec<_>>();
    let violations = bands
        .iter()
        .filter(|band| band.count > 0)
        .filter_map(|band| band.empirical_precision)
        .collect::<Vec<_>>()
        .windows(2)
        .filter(|pair| pair[1] + f64::EPSILON < pair[0])
        .count();
    let adequate = scored.len() >= MIN_TOTAL_FOR_REVIEW
        && positives >= MIN_PER_CLASS_FOR_REVIEW
        && negatives >= MIN_PER_CLASS_FOR_REVIEW;
    let mut limitations = vec![
        "D6 scores are evidence-strength indices, not probabilities; no probability calibration is claimed."
            .to_string(),
        "Ground-truth labels must be established independently of the D6 score and analysis output being evaluated."
            .to_string(),
        "Metrics describe this dataset only; use a separate held-out corpus before changing score weights or thresholds."
            .to_string(),
    ];
    if scored.len() < MIN_TOTAL_FOR_REVIEW {
        limitations.push(format!(
            "Only {} scored observations; at least {} are required for a reviewable corpus.",
            scored.len(),
            MIN_TOTAL_FOR_REVIEW
        ));
    }
    if positives < MIN_PER_CLASS_FOR_REVIEW || negatives < MIN_PER_CLASS_FOR_REVIEW {
        limitations.push(format!(
            "Scored class counts are insufficient ({} correct, {} incorrect); at least {} in each class are required.",
            positives,
            negatives,
            MIN_PER_CLASS_FOR_REVIEW
        ));
    }
    if scored.is_empty() {
        limitations.push(
            "No numeric scores are available; ranking metrics are undefined.".to_string(),
        );
    }
    CalibrationReport {
        methodology_version: "d8-ground-truth-evaluation-v1",
        dataset_id: dataset_id.to_string(),
        total_count: observations.len(),
        scored_count: scored.len(),
        unscored_count: observations.len().saturating_sub(scored.len()),
        correct_count,
        incorrect_count,
        roc_auc: roc_auc(&scored),
        average_precision: average_precision(&scored),
        mean_score_correct: mean_score(&correct_scores),
        mean_score_incorrect: mean_score(&incorrect_scores),
        score_bands: bands,
        thresholds: [50, 80]
            .into_iter()
            .map(|threshold| threshold_metrics(&scored, threshold))
            .collect(),
        by_kind,
        monotonicity_violations: violations,
        evaluation_status: if adequate {
            "reviewable_not_calibrated"
        } else {
            "insufficient_ground_truth"
        },
        limitations,
    }
}

impl CalibrationReport {
    pub fn json(&self) -> JsonValue {
        JsonValue::object([
            ("methodology_version", JsonValue::string(self.methodology_version)),
            ("dataset_id", JsonValue::string(self.dataset_id.clone())),
            (
                "score_semantics",
                JsonValue::string("D6 evidence-strength index; not a probability"),
            ),
            ("evaluation_status", JsonValue::string(self.evaluation_status)),
            (
                "counts",
                JsonValue::object([
                    ("total", JsonValue::U64(self.total_count as u64)),
                    ("scored", JsonValue::U64(self.scored_count as u64)),
                    ("unscored", JsonValue::U64(self.unscored_count as u64)),
                    ("invalid_score", JsonValue::U64(self.invalid_score_count as u64)),
                    ("correct", JsonValue::U64(self.correct_count as u64)),
                    ("incorrect", JsonValue::U64(self.incorrect_count as u64)),
                ]),
            ),
            (
                "ranking",
                JsonValue::object([
                    ("roc_auc", opt(self.roc_auc)),
                    ("average_precision", opt(self.average_precision)),
                    ("mean_score_correct", opt(self.mean_score_correct)),
                    ("mean_score_incorrect", opt(self.mean_score_incorrect)),
                    (
                        "monotonicity_violations",
                        JsonValue::U64(self.monotonicity_violations as u64),
                    ),
                ]),
            ),
            (
                "by_kind",
                JsonValue::array(self.by_kind.iter().map(|finding| {
                    JsonValue::object([
                        ("kind", JsonValue::string(finding.kind.label())),
                        ("total", JsonValue::U64(finding.total_count as u64)),
                        ("scored", JsonValue::U64(finding.scored_count as u64)),
                        ("correct", JsonValue::U64(finding.correct_count as u64)),
                        ("roc_auc", opt(finding.roc_auc)),
                        ("average_precision", opt(finding.average_precision)),
                    ])
                })),
            ),
            (
                "score_bands",
                JsonValue::array(self.score_bands.iter().map(|band| {
                    JsonValue::object([
                        ("lower", JsonValue::U64(u64::from(band.lower))),
                        ("upper", JsonValue::U64(u64::from(band.upper))),
                        ("count", JsonValue::U64(band.count as u64)),
                        ("correct", JsonValue::U64(band.correct as u64)),
                        ("empirical_precision", opt(band.empirical_precision)),
                        ("wilson_95_low", opt(band.wilson_95_low)),
                        ("wilson_95_high", opt(band.wilson_95_high)),
                    ])
                })),
            ),
            (
                "thresholds",
                JsonValue::array(self.thresholds.iter().map(|metrics| {
                    JsonValue::object([
                        ("threshold", JsonValue::U64(u64::from(metrics.threshold))),
                        ("true_positive", JsonValue::U64(metrics.true_positive as u64)),
                        ("false_positive", JsonValue::U64(metrics.false_positive as u64)),
                        ("true_negative", JsonValue::U64(metrics.true_negative as u64)),
                        ("false_negative", JsonValue::U64(metrics.false_negative as u64)),
                        ("precision", opt(metrics.precision)),
                        ("recall", opt(metrics.recall)),
                        ("f1", opt(metrics.f1)),
                    ])
                })),
            ),
            (
                "limitations",
                JsonValue::array(self.limitations.iter().cloned().map(JsonValue::string)),
            ),
        ])
    }
}

fn opt(value: Option<f64>) -> JsonValue {
    value.map(JsonValue::F64).unwrap_or(JsonValue::Null)
}

fn mean_score(scores: &[u8]) -> Option<f64> {
    if scores.is_empty() {
        None
    } else {
        Some(scores.iter().map(|score| f64::from(*score)).sum::<f64>() / scores.len() as f64)
    }
}

fn roc_auc(items: &[(u8, bool)]) -> Option<f64> {
    let positives = items.iter().filter(|(_, correct)| *correct).count();
    let negatives = items.len().saturating_sub(positives);
    if positives == 0 || negatives == 0 {
        return None;
    }

    // Mann–Whitney rank formulation with tie groups: O(n log n), rather
    // than comparing every positive/negative pair (which is quadratic).
    let mut sorted = items.to_vec();
    sorted.sort_by_key(|(score, _)| *score);
    let mut negatives_before = 0_usize;
    let mut wins = 0.0_f64;
    let mut index = 0_usize;
    while index < sorted.len() {
        let score = sorted[index].0;
        let (mut group_positive, mut group_negative) = (0_usize, 0_usize);
        while index < sorted.len() && sorted[index].0 == score {
            if sorted[index].1 {
                group_positive += 1;
            } else {
                group_negative += 1;
            }
            index += 1;
        }
        wins += group_positive as f64
            * (negatives_before as f64 + group_negative as f64 * 0.5);
        negatives_before += group_negative;
    }

    Some(wins / (positives as f64 * negatives as f64))
}

fn average_precision(items: &[(u8, bool)]) -> Option<f64> {
    let positives = items.iter().filter(|(_, correct)| *correct).count();
    if positives == 0 || positives == items.len() || items.is_empty() {
        return None;
    }
    let mut sorted = items.to_vec();
    sorted.sort_by(|left, right| right.0.cmp(&left.0));
    let (mut seen, mut true_positive, mut area, mut index) = (0_usize, 0_usize, 0.0, 0_usize);
    while index < sorted.len() {
        let score = sorted[index].0;
        let (mut group_count, mut group_positive) = (0_usize, 0_usize);
        while index < sorted.len() && sorted[index].0 == score {
            group_count += 1;
            if sorted[index].1 {
                group_positive += 1;
            }
            index += 1;
        }
        seen += group_count;
        true_positive += group_positive;
        area += (group_positive as f64 / positives as f64)
            * (true_positive as f64 / seen as f64);
    }
    Some(area)
}

fn score_band(items: &[(u8, bool)], lower: u8, upper: u8) -> ScoreBand {
    let selected = items
        .iter()
        .filter(|(score, _)| *score >= lower && *score <= upper)
        .collect::<Vec<_>>();
    let count = selected.len();
    let correct = selected.iter().filter(|(_, label)| *label).count();
    let (precision, low, high) = wilson(correct, count);
    ScoreBand {
        lower,
        upper,
        count,
        correct,
        empirical_precision: precision,
        wilson_95_low: low,
        wilson_95_high: high,
    }
}

fn wilson(successes: usize, total: usize) -> (Option<f64>, Option<f64>, Option<f64>) {
    if total == 0 {
        return (None, None, None);
    }
    let n = total as f64;
    let proportion = successes as f64 / n;
    let z = 1.959_963_984_540_054_f64;
    let z_squared = z * z;
    let denominator = 1.0 + z_squared / n;
    let center = (proportion + z_squared / (2.0 * n)) / denominator;
    let margin = z
        * ((proportion * (1.0 - proportion) / n + z_squared / (4.0 * n * n)).sqrt())
        / denominator;
    (
        Some(proportion),
        Some((center - margin).max(0.0)),
        Some((center + margin).min(1.0)),
    )
}

fn threshold_metrics(items: &[(u8, bool)], threshold: u8) -> ThresholdMetrics {
    let (mut true_positive, mut false_positive, mut true_negative, mut false_negative) =
        (0, 0, 0, 0);
    for (score, correct) in items {
        match (*score >= threshold, *correct) {
            (true, true) => true_positive += 1,
            (true, false) => false_positive += 1,
            (false, false) => true_negative += 1,
            (false, true) => false_negative += 1,
        }
    }
    let precision = ratio(true_positive, true_positive + false_positive);
    let recall = ratio(true_positive, true_positive + false_negative);
    let f1 = match (precision, recall) {
        (Some(p), Some(r)) if p + r > 0.0 => Some(2.0 * p * r / (p + r)),
        _ => None,
    };
    ThresholdMetrics {
        threshold,
        true_positive,
        false_positive,
        true_negative,
        false_negative,
        precision,
        recall,
        f1,
    }
}


fn ratio(numerator: usize, denominator: usize) -> Option<f64> {
    (denominator > 0).then_some(numerator as f64 / denominator as f64)
}

#[cfg(test)]
mod tests {
    use super::{evaluate, CalibrationDataset, CalibrationObservation, FindingKind, GroundTruth};

    fn item(id: &str, score: Option<u8>, truth: GroundTruth) -> CalibrationObservation {
        CalibrationObservation {
            id: id.to_string(),
            kind: FindingKind::FunctionBoundary,
            score,
            ground_truth: truth,
            architecture: None,
            provenance: None,
        }
    }

    #[test]
    fn ranking_metrics_are_deterministic_and_scores_are_not_probabilities() {
        let mut data = Vec::new();
        for index in 0..15 {
            data.push(item(
                &format!("p{index}"),
                Some(80 + index),
                GroundTruth::Correct,
            ));
            let mut negative = item(
                &format!("n{index}"),
                Some(index),
                GroundTruth::Incorrect,
            );
            negative.kind = FindingKind::Reference;
            data.push(negative);
        }

        let report = evaluate("balanced", &data);
        assert_eq!(report.evaluation_status, "reviewable_not_calibrated");
        assert_eq!(report.roc_auc, Some(1.0));
        assert_eq!(report.average_precision, Some(1.0));
        assert_eq!(report.scored_count, 30);
        assert_eq!(report.by_kind[0].total_count, 15);
        assert_eq!(report.by_kind[1].total_count, 15);
        assert!(report.json().to_json().contains("not a probability"));
    }

    #[test]
    fn roc_auc_gives_tied_positive_and_negative_scores_half_credit() {
        let observations = vec![
            item("positive", Some(80), GroundTruth::Correct),
            item("negative", Some(80), GroundTruth::Incorrect),
        ];
        let report = evaluate("tied-scores", &observations);
        assert_eq!(report.roc_auc, Some(0.5));
        assert_eq!(report.average_precision, Some(0.5));
    }

    #[test]
    fn unknown_scores_are_counted_but_not_ranked() {
        let dataset = CalibrationDataset::from_json(
            r#"{
                "schema_version": "1",
                "dataset_id": "unknown",
                "observations": [
                    {
                        "id": "a",
                        "kind": "reference",
                        "score": 74,
                        "ground_truth": "correct"
                    },
                    {
                        "id": "b",
                        "kind": "reference",
                        "score": null,
                        "ground_truth": "incorrect"
                    }
                ]
            }"#,
        )
        .unwrap();

        let report = dataset.evaluate();
        assert_eq!(report.total_count, 2);
        assert_eq!(report.scored_count, 1);
        assert_eq!(report.unscored_count, 1);
        assert_eq!(report.roc_auc, None);
    }

    #[test]
    fn rejects_duplicate_ids_unknown_fields_and_bad_versions() {
        let duplicate = r#"{
            "schema_version": "1",
            "dataset_id": "x",
            "observations": [
                {"id": "same", "kind": "reference", "score": 1, "ground_truth": "correct"},
                {"id": "same", "kind": "reference", "score": 2, "ground_truth": "incorrect"}
            ]
        }"#;
        assert!(CalibrationDataset::from_json(duplicate)
            .unwrap_err()
            .contains("duplicate"));

        let unsupported = r#"{"schema_version": "2", "dataset_id": "x", "observations": []}"#;
        assert!(CalibrationDataset::from_json(unsupported)
            .unwrap_err()
            .contains("unsupported"));

        let unknown_field =
            r#"{"schema_version": "1", "dataset_id": "x", "extra": true, "observations": []}"#;
        assert!(CalibrationDataset::from_json(unknown_field)
            .unwrap_err()
            .contains("invalid"));

        let invalid_score = r#"{"schema_version":"1","dataset_id":"x","observations":[{"id":"bad","kind":"reference","score":101,"ground_truth":"correct"}]}"#;
        assert!(CalibrationDataset::from_json(invalid_score)
            .unwrap_err()
            .contains("above 100"));
    }

    #[test]
    fn reports_wilson_intervals_and_threshold_confusion_counts() {
        let observations = vec![
            item("a", Some(90), GroundTruth::Correct),
            item("b", Some(90), GroundTruth::Incorrect),
            item("c", Some(20), GroundTruth::Incorrect),
        ];
        let report = evaluate("bands", &observations);
        let high_band = report
            .score_bands
            .iter()
            .find(|band| band.lower == 80)
            .unwrap();

        assert_eq!(high_band.count, 2);
        assert_eq!(high_band.correct, 1);
        assert!(high_band.wilson_95_low.unwrap() < 0.5);
        assert!(high_band.wilson_95_high.unwrap() > 0.5);

        let high_threshold = report
            .thresholds
            .iter()
            .find(|metrics| metrics.threshold == 80)
            .unwrap();
        assert_eq!(high_threshold.true_positive, 1);
        assert_eq!(high_threshold.false_positive, 1);
    }
}

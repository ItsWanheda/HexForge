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
pub enum FindingKind { FunctionBoundary, Reference }

impl FindingKind {
    pub fn label(self) -> &'static str {
        match self { Self::FunctionBoundary => "function_boundary", Self::Reference => "reference" }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum GroundTruth { Correct, Incorrect }

impl GroundTruth { fn is_correct(self) -> bool { self == Self::Correct } }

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
    pub lower: u8, pub upper: u8, pub count: usize, pub correct: usize,
    pub empirical_precision: Option<f64>, pub wilson_95_low: Option<f64>, pub wilson_95_high: Option<f64>,
}

#[derive(Clone, Debug)]
pub struct ThresholdMetrics {
    pub threshold: u8, pub true_positive: usize, pub false_positive: usize,
    pub true_negative: usize, pub false_negative: usize,
    pub precision: Option<f64>, pub recall: Option<f64>, pub f1: Option<f64>,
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
    pub total_count: usize, pub scored_count: usize, pub unscored_count: usize,
    pub correct_count: usize, pub incorrect_count: usize,
    pub roc_auc: Option<f64>, pub average_precision: Option<f64>,
    pub mean_score_correct: Option<f64>, pub mean_score_incorrect: Option<f64>,
    pub score_bands: Vec<ScoreBand>, pub thresholds: Vec<ThresholdMetrics>,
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
            return Err(format!("unsupported calibration schema_version '{}'; expected '1'", dataset.schema_version));
        }
        if dataset.dataset_id.trim().is_empty() {
            return Err("calibration dataset_id must not be empty".to_string());
        }
        if dataset.observations.len() > MAX_OBSERVATIONS {
            return Err(format!("calibration dataset exceeds {MAX_OBSERVATIONS} observations"));
        }
        let mut ids = BTreeSet::new();
        for observation in &dataset.observations {
            if observation.id.trim().is_empty() {
                return Err("calibration observation id must not be empty".to_string());
            }
            if !ids.insert(observation.id.as_str()) {
                return Err(format!("duplicate calibration observation id '{}'", observation.id));
            }
        }
        Ok(dataset)
    }

    pub fn evaluate(&self) -> CalibrationReport { evaluate(&self.dataset_id, &self.observations) }
}

/// Evaluate scores against independently labelled correctness. Ranking metrics
/// are not probability calibration; no score remapping is performed.
pub fn evaluate(dataset_id: &str, observations: &[CalibrationObservation]) -> CalibrationReport {
    let scored = observations.iter()
        .filter_map(|item| item.score.map(|score| (score, item.ground_truth.is_correct())))
        .collect::<Vec<_>>();
    let correct_count = observations.iter().filter(|item| item.ground_truth.is_correct()).count();
    let incorrect_count = observations.len().saturating_sub(correct_count);
    let positives = scored.iter().filter(|(_, correct)| *correct).count();
    let negatives = scored.len().saturating_sub(positives);
    let correct_scores = scored.iter().filter(|(_, correct)| *correct).collect::<Vec<_>>();
    let incorrect_scores = scored.iter().filter(|(_, correct)| !*correct).collect::<Vec<_>>();
    let by_kind = [FindingKind::FunctionBoundary, FindingKind::Reference].into_iter()
        .map(|kind| {
            let selected = observations.iter().filter(|item| item.kind == kind).collect::<Vec<_>>();
            let kind_scored = selected.iter()
                .filter_map(|item| item.score.map(|score| (score, item.ground_truth.is_correct())))
                .collect::<Vec<_>>();
            FindingKindReport {
                kind,
                total_count: selected.len(),
                scored_count: kind_scored.len(),
                correct_count: selected.iter().filter(|item| item.ground_truth.is_correct()).count(),
                roc_auc: roc_auc(&kind_scored),
                average_precision: average_precision(&kind_scored),
            }
        }).collect::<Vec<_>>();
    let bands = [(0,19),(20,39),(40,59),(60,79),(80,100)].into_iter()
        .map(|(lo,hi)| score_band(&scored,lo,hi)).collect::<Vec<_>>();
    let violations = bands.iter().filter(|b| b.count > 0)
        .filter_map(|b| b.empirical_precision).collect::<Vec<_>>().windows(2)
        .filter(|pair| pair[1] + f64::EPSILON < pair[0]).count();
    let adequate = scored.len() >= MIN_TOTAL_FOR_REVIEW
        && positives >= MIN_PER_CLASS_FOR_REVIEW && negatives >= MIN_PER_CLASS_FOR_REVIEW;
    let mut limitations = vec![
        "D6 scores are evidence-strength indices, not probabilities; no probability calibration is claimed.".to_string(),
        "Ground-truth labels must be established independently of the D6 score and analysis output being evaluated.".to_string(),
        "Metrics describe this dataset only; use a separate held-out corpus before changing score weights or thresholds.".to_string(),
    ];
    if scored.len() < MIN_TOTAL_FOR_REVIEW {
        limitations.push(format!("Only {} scored observations; at least {} are required for a reviewable corpus.",scored.len(),MIN_TOTAL_FOR_REVIEW));
    }
    if positives < MIN_PER_CLASS_FOR_REVIEW || negatives < MIN_PER_CLASS_FOR_REVIEW {
        limitations.push(format!("Scored class counts are insufficient ({} correct, {} incorrect); at least {} in each class are required.",positives,negatives,MIN_PER_CLASS_FOR_REVIEW));
    }
    if scored.is_empty() { limitations.push("No numeric scores are available; ranking metrics are undefined.".to_string()); }
    CalibrationReport {
        methodology_version:"d8-ground-truth-evaluation-v1", dataset_id:dataset_id.to_string(),
        total_count:observations.len(), scored_count:scored.len(),
        unscored_count:observations.len().saturating_sub(scored.len()),
        correct_count, incorrect_count, roc_auc:roc_auc(&scored), average_precision:average_precision(&scored),
        mean_score_correct:mean_score(&correct_scores), mean_score_incorrect:mean_score(&incorrect_scores),
        score_bands:bands, thresholds:[50,80].into_iter().map(|t|threshold_metrics(&scored,t)).collect(), by_kind,
        monotonicity_violations:violations,
        evaluation_status:if adequate {"reviewable_not_calibrated"} else {"insufficient_ground_truth"},
        limitations,
    }
}

impl CalibrationReport {
    pub fn json(&self) -> JsonValue {
        JsonValue::object([
            ("methodology_version",JsonValue::string(self.methodology_version)),
            ("dataset_id",JsonValue::string(self.dataset_id.clone())),
            ("score_semantics",JsonValue::string("D6 evidence-strength index; not a probability")),
            ("evaluation_status",JsonValue::string(self.evaluation_status)),
            ("counts",JsonValue::object([
                ("total",JsonValue::U64(self.total_count as u64)),("scored",JsonValue::U64(self.scored_count as u64)),
                ("unscored",JsonValue::U64(self.unscored_count as u64)),("correct",JsonValue::U64(self.correct_count as u64)),
                ("incorrect",JsonValue::U64(self.incorrect_count as u64))])),
            ("ranking",JsonValue::object([
                ("roc_auc",opt(self.roc_auc)),("average_precision",opt(self.average_precision)),
                ("mean_score_correct",opt(self.mean_score_correct)),("mean_score_incorrect",opt(self.mean_score_incorrect)),
                ("monotonicity_violations",JsonValue::U64(self.monotonicity_violations as u64))])),
            ("by_kind",JsonValue::array(self.by_kind.iter().map(|k|JsonValue::object([
                ("kind",JsonValue::string(k.kind.label())),
                ("total",JsonValue::U64(k.total_count as u64)),
                ("scored",JsonValue::U64(k.scored_count as u64)),
                ("correct",JsonValue::U64(k.correct_count as u64)),
                ("roc_auc",opt(k.roc_auc)),
                ("average_precision",opt(k.average_precision))])))),
            ("score_bands",JsonValue::array(self.score_bands.iter().map(|b|JsonValue::object([
                ("lower",JsonValue::U64(u64::from(b.lower))),("upper",JsonValue::U64(u64::from(b.upper))),
                ("count",JsonValue::U64(b.count as u64)),("correct",JsonValue::U64(b.correct as u64)),
                ("empirical_precision",opt(b.empirical_precision)),("wilson_95_low",opt(b.wilson_95_low)),
                ("wilson_95_high",opt(b.wilson_95_high))])))),
            ("thresholds",JsonValue::array(self.thresholds.iter().map(|m|JsonValue::object([
                ("threshold",JsonValue::U64(u64::from(m.threshold))),("true_positive",JsonValue::U64(m.true_positive as u64)),
                ("false_positive",JsonValue::U64(m.false_positive as u64)),("true_negative",JsonValue::U64(m.true_negative as u64)),
                ("false_negative",JsonValue::U64(m.false_negative as u64)),("precision",opt(m.precision)),
                ("recall",opt(m.recall)),("f1",opt(m.f1))])))),
            ("limitations",JsonValue::array(self.limitations.iter().cloned().map(JsonValue::string))),
        ])
    }
}

fn opt(value:Option<f64>)->JsonValue { value.map(JsonValue::F64).unwrap_or(JsonValue::Null) }
fn mean_score(items:&[&(u8,bool)])->Option<f64> {
    if items.is_empty(){None}else{Some(items.iter().map(|(s,_)|f64::from(*s)).sum::<f64>()/items.len() as f64)}
}
fn roc_auc(items:&[(u8,bool)])->Option<f64> {
    let p=items.iter().filter(|(_,y)|*y).count(); let n=items.len().saturating_sub(p);
    if p==0||n==0{return None}
    let mut wins=0.0;
    for (ps,_) in items.iter().filter(|(_,y)|*y) {
        for (ns,_) in items.iter().filter(|(_,y)|!*y) {
            if ps>ns{wins+=1.0}else if ps==ns{wins+=0.5}
        }
    }
    Some(wins/(p*n) as f64)
}
fn average_precision(items:&[(u8,bool)])->Option<f64> {
    let positives=items.iter().filter(|(_,y)|*y).count();
    if positives==0||positives==items.len()||items.is_empty(){return None}
    let mut sorted=items.to_vec(); sorted.sort_by(|a,b|b.0.cmp(&a.0));
    let(mut seen,mut tp,mut area,mut i)=(0usize,0usize,0.0,0usize);
    while i<sorted.len(){
        let score=sorted[i].0; let(mut count,mut group_tp)=(0usize,0usize);
        while i<sorted.len()&&sorted[i].0==score {count+=1;if sorted[i].1{group_tp+=1}i+=1;}
        seen+=count;tp+=group_tp; area+=(group_tp as f64/positives as f64)*(tp as f64/seen as f64);
    }
    Some(area)
}
fn score_band(items:&[(u8,bool)],lower:u8,upper:u8)->ScoreBand {
    let selected=items.iter().filter(|(s,_)|*s>=lower&&*s<=upper).collect::<Vec<_>>();
    let count=selected.len();let correct=selected.iter().filter(|(_,y)|*y).count();
    let(p,lo,hi)=wilson(correct,count);
    ScoreBand{lower,upper,count,correct,empirical_precision:p,wilson_95_low:lo,wilson_95_high:hi}
}
fn wilson(success:usize,total:usize)->(Option<f64>,Option<f64>,Option<f64>){
    if total==0{return(None,None,None)}
    let n=total as f64;let p=success as f64/n;let z=1.959963984540054_f64;let z2=z*z;
    let d=1.0+z2/n;let c=(p+z2/(2.0*n))/d;let m=z*((p*(1.0-p)/n+z2/(4.0*n*n)).sqrt())/d;
    (Some(p),Some((c-m).max(0.0)),Some((c+m).min(1.0)))
}
fn threshold_metrics(items:&[(u8,bool)],threshold:u8)->ThresholdMetrics{
    let(mut tp,mut fp,mut tn,mut fnc)=(0,0,0,0);
    for(s,y)in items{match(*s>=threshold,*y){(true,true)=>tp+=1,(true,false)=>fp+=1,(false,false)=>tn+=1,(false,true)=>fnc+=1}}
    let precision=ratio(tp,tp+fp);let recall=ratio(tp,tp+fnc);
    let f1=match(precision,recall){(Some(p),Some(r))if p+r>0.0=>Some(2.0*p*r/(p+r)),_=>None};
    ThresholdMetrics{threshold,true_positive:tp,false_positive:fp,true_negative:tn,false_negative:fnc,precision,recall,f1}
}
fn ratio(a:usize,b:usize)->Option<f64>{(b>0).then_some(a as f64/b as f64)}

#[cfg(test)]
mod tests{
    use super::*;
    fn item(id:&str,score:Option<u8>,truth:GroundTruth)->CalibrationObservation{
        CalibrationObservation{id:id.into(),kind:FindingKind::FunctionBoundary,score,ground_truth:truth,architecture:None,provenance:None}
    }
    #[test]fn ranking_metrics_are_deterministic_and_scores_are_not_probabilities(){
        let mut data=Vec::new();for i in 0..12{data.push(item(&format!("p{i}"),Some(80+i),GroundTruth::Correct));let mut negative=item(&format!("n{i}"),Some(i),GroundTruth::Incorrect);negative.kind=FindingKind::Reference;data.push(negative);}
        let r=evaluate("balanced",&data);assert_eq!(r.evaluation_status,"reviewable_not_calibrated");
        assert_eq!(r.roc_auc,Some(1.0));assert_eq!(r.average_precision,Some(1.0));assert_eq!(r.scored_count,24);assert_eq!(r.by_kind[0].total_count,12);assert_eq!(r.by_kind[1].total_count,12);
        assert!(r.json().to_json().contains("not a probability"));
    }
    #[test]fn unknown_scores_are_counted_but_not_ranked(){
        let d=CalibrationDataset::from_json(r#"{"schema_version":"1","dataset_id":"unknown","observations":[{"id":"a","kind":"reference","score":74,"ground_truth":"correct"},{"id":"b","kind":"reference","score":null,"ground_truth":"incorrect"}]}"#).unwrap();
        let r=d.evaluate();assert_eq!(r.total_count,2);assert_eq!(r.scored_count,1);assert_eq!(r.unscored_count,1);assert_eq!(r.roc_auc,None);
    }
    #[test]fn rejects_duplicate_ids_unknown_fields_and_bad_versions(){
        let d=r#"{"schema_version":"1","dataset_id":"x","observations":[{"id":"same","kind":"reference","score":1,"ground_truth":"correct"},{"id":"same","kind":"reference","score":2,"ground_truth":"incorrect"}]}"#;
        assert!(CalibrationDataset::from_json(d).unwrap_err().contains("duplicate"));
        assert!(CalibrationDataset::from_json(r#"{"schema_version":"2","dataset_id":"x","observations":[]}"#).unwrap_err().contains("unsupported"));
        assert!(CalibrationDataset::from_json(r#"{"schema_version":"1","dataset_id":"x","extra":true,"observations":[]}"#).unwrap_err().contains("invalid"));
    }
    #[test]fn reports_wilson_intervals_and_threshold_confusion_counts(){
        let data=vec![item("a",Some(90),GroundTruth::Correct),item("b",Some(90),GroundTruth::Incorrect),item("c",Some(20),GroundTruth::Incorrect)];
        let r=evaluate("bands",&data);let high=r.score_bands.iter().find(|b|b.lower==80).unwrap();
        assert_eq!(high.count,2);assert_eq!(high.correct,1);assert!(high.wilson_95_low.unwrap()<0.5);assert!(high.wilson_95_high.unwrap()>0.5);
        let t=r.thresholds.iter().find(|m|m.threshold==80).unwrap();assert_eq!(t.true_positive,1);assert_eq!(t.false_positive,1);
    }
}

pub mod cfg;
pub mod dataflow;
pub mod engine;
pub mod image;
pub mod model;
pub mod xref;
pub mod callgraph;
pub mod confidence;
pub mod validation;
pub mod calibration;

use self::cfg::analyze_image;
use self::image::{load_image, ImageOptions};
use self::model::{AnalysisLimits, AnalysisReport};
use std::path::Path;

pub fn analyze(
    path: &Path,
    image_options: &ImageOptions,
    entries: &[u64],
    limits: AnalysisLimits,
) -> Result<AnalysisReport, String> {
    let image = load_image(path, image_options)?;
    analyze_image(image, entries, limits)
}

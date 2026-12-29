//! Public disassembly-engine interfaces and the built-in Capstone adapter.

use crate::api::error::WorkbenchError;
use crate::disasm::cfg::analyze_image_ref;
use crate::disasm::model::{AnalysisLimits, AnalysisReport, ExecutableImage};

pub use crate::disasm::engine::{
    DecodedInstruction, Decoder, DisassemblyBackend, DisassemblyError,
};

/// An analysis engine that turns a loaded image into functions, basic blocks,
/// control-flow data, and cross-references.
pub trait Disassembler: Send + Sync {
    fn analyze(
        &self,
        image: &ExecutableImage,
        entries: &[u64],
        limits: AnalysisLimits,
    ) -> Result<AnalysisReport, WorkbenchError>;
}

/// Uses HexForge's existing Capstone-backed CFG and function analysis engine.
#[derive(Clone, Copy, Debug, Default)]
pub struct CapstoneDisassembler;

impl Disassembler for CapstoneDisassembler {
    fn analyze(
        &self,
        image: &ExecutableImage,
        entries: &[u64],
        limits: AnalysisLimits,
    ) -> Result<AnalysisReport, WorkbenchError> {
        analyze_image_ref(image, entries, limits).map_err(WorkbenchError::Analysis)
    }
}

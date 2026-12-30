//! Stable, reusable Rust interfaces for HexForge's local reverse-engineering engines.
//!
//! The API shares the same bounded parsers and Capstone-backed CFG analysis used by
//! the CLI. Inspection is source-preserving; explicit patch operations only write
//! a verified copy to a new path.

/// Current public library API major version.
pub const API_VERSION: u32 = 1;

pub mod analysis;
pub mod architecture;
pub mod decompiler;
pub mod disassembly;
pub mod error;
pub mod ghidra;
pub mod loader;
pub mod patch;
pub mod project;
pub mod report;

/// Shared file, address, executable-image, instruction, CFG, function, and xref models.
pub mod model {
    pub use crate::disasm::model::{
        AnalysisLimits, AnalysisReport, BasicBlock, CodeRegion, CrossReference, DataSymbol,
        DisasmArchitecture, ExecutableImage, FlowKind, Function, FunctionSymbol, Instruction,
        XrefKind,
    };
    pub use crate::formats::model::{
        AddressMap, AddressMapping, ByteRange, Diagnostic, DiagnosticSeverity, Endianness,
        FileOffset, RelativeVirtualAddress, ResourceLimits, VirtualAddress,
    };
}

pub use analysis::{
    AnalysisContext, AnalysisPass, AnalysisPipeline, AnalysisRequest, AnalysisResult,
    DisassemblyPass, Workbench,
};
pub use architecture::{
    ArchitectureProfile, ArchitectureProvider, ImageMetadataArchitectureProvider,
};
pub use decompiler::{
    DecompilationReport, DecompileHints, DecompiledFunction, HighLevelFunction, HlilBlock,
    HlilStatement, IlBlock, IlOperand, IlStage, IlVariable, LlilInstruction, LlilOperation,
    LowLevelFunction, MediumLevelFunction, MlilBlock, MlilInstruction, MlilOperation,
    NativeDecompiler, PrototypeHint, StructuredControlRegion, DECOMPILER_SCHEMA_VERSION,
};
pub use disassembly::{CapstoneDisassembler, Disassembler};
pub use error::WorkbenchError;
pub use ghidra::{GhidraDecompiler, GhidraError, MAX_GHIDRA_LOG_BYTES, MAX_GHIDRA_OUTPUT_BYTES};
pub use loader::{ExecutableImageLoader, ImageLoadOptions, ImageLoader};
pub use patch::{apply_patch_copy, PatchError, PatchOperation, PatchReport, PatchSet};
pub use project::{
    ArtifactFingerprint, ArtifactRevision, CodeComment, FunctionLabel, FunctionPrototype,
    PatchHistoryEntry, PatchHistoryOperation, Project, ProjectAnalysisSnapshot, ProjectAnnotations,
    ProjectBookmark, ProjectDecompilationSnapshot, ProjectError, ProjectOptions, ProjectStore,
    PrototypeParameter, StructureDefinition, StructureField, TargetVerification,
    UserCrossReference, MAX_ANNOTATION_TEXT_BYTES, MAX_PROJECT_FILE_BYTES, MAX_PROJECT_NAME_BYTES,
    PROJECT_SCHEMA_VERSION,
};
pub use report::WorkbenchReport;

/// Parse supported executable structures using the same implementation as the CLI.
pub use crate::formats::inspect as inspect_structures;
pub use crate::formats::StructureReport;

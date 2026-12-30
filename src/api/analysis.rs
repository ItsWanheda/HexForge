//! Workbench orchestration and composable analysis passes.

use crate::api::architecture::{
    ArchitectureProfile, ArchitectureProvider, ImageMetadataArchitectureProvider,
};
use crate::api::disassembly::{CapstoneDisassembler, Disassembler};
use crate::api::error::WorkbenchError;
use crate::api::loader::{ExecutableImageLoader, ImageLoadOptions, ImageLoader};
use crate::api::report::WorkbenchReport;
use crate::disasm::model::{AnalysisLimits, AnalysisReport, ExecutableImage};
use crate::formats::model::{Diagnostic, DiagnosticSeverity};
use crate::output::JsonValue;
use std::path::Path;
use std::sync::Arc;

/// Controls image loading and the work performed by an analysis pipeline.
#[derive(Clone, Debug, Default)]
pub struct AnalysisRequest {
    pub image_options: ImageLoadOptions,
    pub entries: Vec<u64>,
    pub limits: AnalysisLimits,
}

impl AnalysisRequest {
    /// Reject zero analysis budgets and excessive user-supplied entry-point lists.
    pub fn validate(&self) -> Result<(), WorkbenchError> {
        if self.limits.max_functions == 0
            || self.limits.max_blocks == 0
            || self.limits.max_instructions == 0
        {
            return Err(WorkbenchError::Analysis(
                "analysis limits must all be greater than zero".to_string(),
            ));
        }
        if self.entries.len() > 16_384 {
            return Err(WorkbenchError::Analysis(
                "user entry-point count exceeds the 16,384 entry limit".to_string(),
            ));
        }
        Ok(())
    }

    /// Configure an architecture and base address for a raw code/data image.
    pub fn raw(architecture: crate::disasm::model::DisasmArchitecture, base_address: u64) -> Self {
        let mut request = Self::default();
        request.image_options.architecture = Some(architecture);
        request.image_options.base_address = Some(base_address);
        request
    }
}

/// Immutable input shared with each analysis pass.
#[derive(Clone, Debug)]
pub struct AnalysisContext {
    pub source_name: String,
    pub image: Arc<ExecutableImage>,
    pub architecture: ArchitectureProfile,
    pub entries: Vec<u64>,
    pub limits: AnalysisLimits,
}

/// Accumulated output from the passes that completed successfully.
#[derive(Clone, Debug)]
pub struct AnalysisResult {
    pub source_name: String,
    pub image: Arc<ExecutableImage>,
    pub architecture: ArchitectureProfile,
    pub disassembly: Option<AnalysisReport>,
    pub diagnostics: Vec<Diagnostic>,
    pub completed_passes: Vec<String>,
}

/// A composable analysis unit.
///
/// Passes receive an immutable image and may append typed diagnostics or populate
/// supported report slots. They must not modify the source artifact.
pub trait AnalysisPass: Send + Sync {
    fn id(&self) -> &'static str;

    fn run(
        &self,
        context: &AnalysisContext,
        result: &mut AnalysisResult,
    ) -> Result<(), WorkbenchError>;
}

/// Runs registered analysis passes in deterministic registration order.
pub struct AnalysisPipeline {
    passes: Vec<Box<dyn AnalysisPass>>,
}

impl AnalysisPipeline {
    /// Create an empty pipeline for custom analysis-pass compositions.
    pub fn new() -> Self {
        Self { passes: Vec::new() }
    }

    /// Create the built-in pipeline, currently including Capstone CFG analysis.
    pub fn standard() -> Self {
        let mut pipeline = Self::new();
        pipeline
            .add_pass(DisassemblyPass::default())
            .expect("the standard pipeline has unique pass identifiers");
        pipeline
    }

    /// Register a pass. Duplicate stable identifiers are rejected.
    pub fn add_pass<P>(&mut self, pass: P) -> Result<(), WorkbenchError>
    where
        P: AnalysisPass + 'static,
    {
        if self
            .passes
            .iter()
            .any(|existing| existing.id() == pass.id())
        {
            return Err(WorkbenchError::DuplicatePass(pass.id().to_string()));
        }
        self.passes.push(Box::new(pass));
        Ok(())
    }

    pub fn pass_ids(&self) -> Vec<&'static str> {
        self.passes.iter().map(|pass| pass.id()).collect()
    }

    pub fn is_empty(&self) -> bool {
        self.passes.is_empty()
    }

    fn run(&self, context: AnalysisContext) -> Result<AnalysisResult, WorkbenchError> {
        let diagnostics = context
            .image
            .warnings
            .iter()
            .map(|warning| Diagnostic {
                code: "IMAGE_LOADER_NOTE",
                severity: DiagnosticSeverity::Warning,
                file_offset: None,
                message: warning.clone(),
            })
            .collect();

        let mut result = AnalysisResult {
            source_name: context.source_name.clone(),
            image: Arc::clone(&context.image),
            architecture: context.architecture,
            disassembly: None,
            diagnostics,
            completed_passes: Vec::with_capacity(self.passes.len()),
        };

        for pass in &self.passes {
            pass.run(&context, &mut result)
                .map_err(|error| WorkbenchError::PassFailed {
                    pass: pass.id().to_string(),
                    message: error.to_string(),
                })?;
            result.completed_passes.push(pass.id().to_string());
        }
        Ok(result)
    }
}

impl Default for AnalysisPipeline {
    fn default() -> Self {
        Self::standard()
    }
}

/// Standard pass that executes HexForge's existing CFG/function analysis engine.
pub struct DisassemblyPass {
    disassembler: Box<dyn Disassembler>,
}

impl DisassemblyPass {
    pub fn new<D>(disassembler: D) -> Self
    where
        D: Disassembler + 'static,
    {
        Self {
            disassembler: Box::new(disassembler),
        }
    }
}

impl Default for DisassemblyPass {
    fn default() -> Self {
        Self::new(CapstoneDisassembler)
    }
}

impl AnalysisPass for DisassemblyPass {
    fn id(&self) -> &'static str {
        "capstone-control-flow"
    }

    fn run(
        &self,
        context: &AnalysisContext,
        result: &mut AnalysisResult,
    ) -> Result<(), WorkbenchError> {
        result.disassembly = Some(self.disassembler.analyze(
            &context.image,
            &context.entries,
            context.limits,
        )?);
        Ok(())
    }
}

/// Public facade combining an image loader, architecture provider, and pass pipeline.
pub struct Workbench {
    loader: Box<dyn ImageLoader>,
    architecture_provider: Box<dyn ArchitectureProvider>,
    pipeline: AnalysisPipeline,
}

impl Workbench {
    pub fn new<L, A>(loader: L, architecture_provider: A, pipeline: AnalysisPipeline) -> Self
    where
        L: ImageLoader + 'static,
        A: ArchitectureProvider + 'static,
    {
        Self::from_components(Box::new(loader), Box::new(architecture_provider), pipeline)
    }

    pub fn from_components(
        loader: Box<dyn ImageLoader>,
        architecture_provider: Box<dyn ArchitectureProvider>,
        pipeline: AnalysisPipeline,
    ) -> Self {
        Self {
            loader,
            architecture_provider,
            pipeline,
        }
    }

    pub fn pipeline(&self) -> &AnalysisPipeline {
        &self.pipeline
    }

    pub fn add_pass<P>(&mut self, pass: P) -> Result<(), WorkbenchError>
    where
        P: AnalysisPass + 'static,
    {
        self.pipeline.add_pass(pass)
    }

    pub fn load_path(
        &self,
        path: &Path,
        options: &ImageLoadOptions,
    ) -> Result<ExecutableImage, WorkbenchError> {
        self.loader.load_path(path, options)
    }

    pub fn load_bytes(
        &self,
        source_name: &Path,
        bytes: &[u8],
        options: &ImageLoadOptions,
    ) -> Result<ExecutableImage, WorkbenchError> {
        self.loader.load_bytes(source_name, bytes, options)
    }

    pub fn analyze_path(
        &self,
        path: &Path,
        request: &AnalysisRequest,
    ) -> Result<AnalysisResult, WorkbenchError> {
        request.validate()?;
        let image = self.load_path(path, &request.image_options)?;
        self.analyze_loaded_image(path.display().to_string(), image, request)
    }

    /// Analyze the exact binary bound to a project, rejecting stale target contents
    /// before running the pipeline. The report snapshot is attached in memory; persist
    /// it with ProjectStore::save after any desired annotations are complete.
    pub fn analyze_project(
        &self,
        project: &mut crate::api::project::Project,
    ) -> Result<AnalysisResult, WorkbenchError> {
        let verification = project
            .verify_target()
            .map_err(|error| WorkbenchError::Analysis(error.to_string()))?;
        if !verification.matches {
            return Err(WorkbenchError::Analysis(
                "project target no longer matches its saved size and SHA-256; relink or explicitly accept the changed file before analysis".to_string(),
            ));
        }
        let request = project
            .analysis_request()
            .map_err(|error| WorkbenchError::Analysis(error.to_string()))?;
        let path = Path::new(&project.artifact().path);
        let result = self.analyze_path(path, &request)?;
        let after = project
            .verify_target()
            .map_err(|error| WorkbenchError::Analysis(error.to_string()))?;
        if !after.matches {
            project.clear_analysis_snapshot();
            return Err(WorkbenchError::Analysis(
                "project target changed while analysis was running; the result was discarded"
                    .to_string(),
            ));
        }
        if let Some(report) = &result.disassembly {
            project
                .set_analysis_snapshot(report, result.completed_passes.clone())
                .map_err(|error| WorkbenchError::Analysis(error.to_string()))?;
        }
        Ok(result)
    }

    pub fn analyze_bytes(
        &self,
        source_name: &str,
        bytes: &[u8],
        request: &AnalysisRequest,
    ) -> Result<AnalysisResult, WorkbenchError> {
        request.validate()?;
        let image = self.load_bytes(Path::new(source_name), bytes, &request.image_options)?;
        self.analyze_loaded_image(source_name.to_string(), image, request)
    }

    fn analyze_loaded_image(
        &self,
        source_name: String,
        image: ExecutableImage,
        request: &AnalysisRequest,
    ) -> Result<AnalysisResult, WorkbenchError> {
        let architecture = self
            .architecture_provider
            .resolve(&image)
            .map_err(|error| WorkbenchError::Architecture(error.to_string()))?;
        let context = AnalysisContext {
            source_name,
            image: Arc::new(image),
            architecture,
            entries: request.entries.clone(),
            limits: request.limits,
        };
        self.pipeline.run(context)
    }
}

impl Default for Workbench {
    fn default() -> Self {
        Self::new(
            ExecutableImageLoader,
            ImageMetadataArchitectureProvider,
            AnalysisPipeline::standard(),
        )
    }
}

impl WorkbenchReport for AnalysisResult {
    fn to_json(&self) -> String {
        let diagnostics = self
            .diagnostics
            .iter()
            .map(|diagnostic| {
                JsonValue::object([
                    ("code", JsonValue::string(diagnostic.code)),
                    (
                        "severity",
                        JsonValue::string(match diagnostic.severity {
                            DiagnosticSeverity::Info => "info",
                            DiagnosticSeverity::Warning => "warning",
                            DiagnosticSeverity::Error => "error",
                        }),
                    ),
                    (
                        "file_offset",
                        diagnostic
                            .file_offset
                            .map(|offset| JsonValue::U64(offset.0))
                            .unwrap_or(JsonValue::Null),
                    ),
                    ("message", JsonValue::string(diagnostic.message.clone())),
                ])
            })
            .collect::<Vec<_>>();
        JsonValue::object([
            (
                "schema_version",
                JsonValue::U64(u64::from(self.schema_version())),
            ),
            ("source", JsonValue::string(self.source_name.clone())),
            ("format", JsonValue::string(self.image.format.clone())),
            ("architecture", JsonValue::string(self.architecture.label())),
            (
                "endianness",
                JsonValue::string(match self.architecture.endianness {
                    crate::formats::model::Endianness::Little => "little",
                    crate::formats::model::Endianness::Big => "big",
                }),
            ),
            (
                "pointer_width",
                JsonValue::U64(u64::from(self.architecture.pointer_width)),
            ),
            (
                "completed_passes",
                JsonValue::array(self.completed_passes.iter().cloned().map(JsonValue::string)),
            ),
            ("diagnostics", JsonValue::array(diagnostics)),
            (
                "disassembly",
                self.disassembly
                    .as_ref()
                    .map(AnalysisReport::json)
                    .unwrap_or(JsonValue::Null),
            ),
        ])
        .to_json()
    }

    fn to_text(&self) -> String {
        if let Some(report) = &self.disassembly {
            report.text()
        } else {
            format!(
                "HexForge analysis: {} | {} | {}-bit | completed passes: {}\n",
                self.source_name,
                self.architecture.label(),
                self.architecture.pointer_width,
                self.completed_passes.join(", ")
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AnalysisPass, AnalysisPipeline, AnalysisRequest, AnalysisResult, Workbench};
    use crate::api::architecture::ImageMetadataArchitectureProvider;
    use crate::api::error::WorkbenchError;
    use crate::api::loader::{ExecutableImageLoader, ImageLoadOptions, ImageLoader};
    use crate::api::model::ExecutableImage;
    use crate::api::report::WorkbenchReport;
    use crate::disasm::model::DisasmArchitecture;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "hexforge-analysis-project-{}-{}",
                std::process::id(),
                NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct MutatingLoader {
        target: PathBuf,
    }

    impl ImageLoader for MutatingLoader {
        fn load_path(
            &self,
            path: &Path,
            options: &ImageLoadOptions,
        ) -> Result<ExecutableImage, WorkbenchError> {
            let image = ExecutableImageLoader.load_path(path, options)?;
            std::fs::write(&self.target, [0x90, 0xC3])
                .map_err(|error| WorkbenchError::ImageLoad(error.to_string()))?;
            Ok(image)
        }

        fn load_bytes(
            &self,
            source_name: &Path,
            bytes: &[u8],
            options: &ImageLoadOptions,
        ) -> Result<ExecutableImage, WorkbenchError> {
            ExecutableImageLoader.load_bytes(source_name, bytes, options)
        }
    }

    struct MarkerPass {
        id: &'static str,
        events: Arc<Mutex<Vec<&'static str>>>,
    }

    impl AnalysisPass for MarkerPass {
        fn id(&self) -> &'static str {
            self.id
        }

        fn run(
            &self,
            _context: &super::AnalysisContext,
            _result: &mut AnalysisResult,
        ) -> Result<(), WorkbenchError> {
            self.events.lock().unwrap().push(self.id);
            Ok(())
        }
    }

    #[test]
    fn standard_workbench_loads_and_analyzes_in_memory_raw_code() {
        let workbench = Workbench::default();
        let request = AnalysisRequest::raw(DisasmArchitecture::X86_64, 0x401000);
        let result = workbench
            .analyze_bytes("tiny-x64.bin", &[0xC3], &request)
            .unwrap();

        assert_eq!(result.image.format, "raw");
        assert_eq!(result.architecture.architecture, DisasmArchitecture::X86_64);
        assert_eq!(result.architecture.pointer_width, 64);
        assert_eq!(
            result.completed_passes,
            vec!["capstone-control-flow".to_string()]
        );
        let report = result.disassembly.as_ref().unwrap();
        assert_eq!(report.functions.len(), 1);
        assert_eq!(report.instruction_count(), 1);
        assert!(result.to_json().contains("\"schema_version\":1"));
    }

    #[test]
    fn custom_passes_run_in_registration_order() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut pipeline = AnalysisPipeline::standard();
        pipeline
            .add_pass(MarkerPass {
                id: "first-extension",
                events: Arc::clone(&events),
            })
            .unwrap();
        pipeline
            .add_pass(MarkerPass {
                id: "second-extension",
                events: Arc::clone(&events),
            })
            .unwrap();
        let workbench = Workbench::new(
            crate::api::loader::ExecutableImageLoader,
            crate::api::architecture::ImageMetadataArchitectureProvider,
            pipeline,
        );
        let request = AnalysisRequest::raw(DisasmArchitecture::X86_64, 0x1000);
        let result = workbench
            .analyze_bytes("pipeline.bin", &[0xC3], &request)
            .unwrap();

        assert_eq!(
            *events.lock().unwrap(),
            ["first-extension", "second-extension"]
        );
        assert_eq!(
            result.completed_passes,
            vec![
                "capstone-control-flow".to_string(),
                "first-extension".to_string(),
                "second-extension".to_string()
            ]
        );
    }

    #[test]
    fn pipeline_rejects_duplicate_pass_identifiers() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut pipeline = AnalysisPipeline::new();
        pipeline
            .add_pass(MarkerPass {
                id: "duplicate",
                events: Arc::clone(&events),
            })
            .unwrap();
        assert!(pipeline
            .add_pass(MarkerPass {
                id: "duplicate",
                events,
            })
            .is_err());
    }

    #[test]
    fn request_validation_rejects_zero_budgets_before_loading() {
        let mut request = AnalysisRequest::raw(DisasmArchitecture::X86_64, 0x1000);
        request.limits.max_instructions = 0;
        let error = Workbench::default()
            .analyze_bytes("invalid-budget.bin", &[0xC3], &request)
            .unwrap_err();
        assert!(error
            .to_string()
            .contains("limits must all be greater than zero"));
    }

    #[test]
    fn project_analysis_discards_snapshot_if_target_changes_during_loading() {
        let directory = TestDirectory::new();
        let target = directory.path("target.bin");
        std::fs::write(&target, [0xC3]).unwrap();
        let request = AnalysisRequest::raw(DisasmArchitecture::X86_64, 0x1000);
        let mut project = crate::api::project::Project::create_for_file(
            "concurrent target mutation",
            &target,
            crate::api::project::ProjectOptions::from_request(&request),
        )
        .unwrap();
        let workbench = Workbench::new(
            MutatingLoader {
                target: target.clone(),
            },
            ImageMetadataArchitectureProvider,
            AnalysisPipeline::standard(),
        );

        let error = workbench.analyze_project(&mut project).unwrap_err();
        assert!(error
            .to_string()
            .contains("changed while analysis was running"));
        assert!(project.analysis_snapshot().is_none());
    }

    #[test]
    fn raw_request_keeps_user_selected_architecture_and_base() {
        let request = AnalysisRequest::raw(DisasmArchitecture::Aarch64, 0x8000);
        assert_eq!(
            request.image_options.architecture,
            Some(DisasmArchitecture::Aarch64)
        );
        assert_eq!(request.image_options.base_address, Some(0x8000));
    }
}

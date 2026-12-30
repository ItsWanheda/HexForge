//! Versioned, local-first analysis projects with persistent annotations and history.

use crate::api::analysis::AnalysisRequest;
use crate::api::patch::{PatchReport, PatchSet};
use crate::disasm::model::{AnalysisLimits, AnalysisReport, DisasmArchitecture};
use crate::formats::model::Endianness;
use crate::io_utils::read_retry;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::error::Error;
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const PROJECT_SCHEMA_VERSION: u32 = 1;
pub const MAX_PROJECT_FILE_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_PROJECT_NAME_BYTES: usize = 256;
pub const MAX_ANNOTATION_TEXT_BYTES: usize = 16 * 1024;
const MAX_LABELS: usize = 4096;
const MAX_COMMENTS: usize = 16_384;
const MAX_BOOKMARKS: usize = 4096;
const MAX_PROTOTYPES: usize = 4096;
const MAX_STRUCTURES: usize = 1024;
const MAX_STRUCTURE_FIELDS: usize = 16_384;
const MAX_USER_XREFS: usize = 32_768;
const MAX_PATCH_HISTORY: usize = 1024;
const MAX_PATCH_RECORDS_PER_ENTRY: usize = 4096;
const MAX_ENTRY_POINTS: usize = 16_384;
const MAX_ANALYSIS_SNAPSHOT_BYTES: usize = 8 * 1024 * 1024;
const HASH_BUFFER_SIZE: usize = 64 * 1024;

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

/// Project-file, validation, target-identity, and concurrent-save failures.
#[derive(Debug)]
pub enum ProjectError {
    Io(io::Error),
    Invalid(String),
    UnsupportedSchema(u64),
    Conflict(String),
    TargetMismatch(String),
}

impl fmt::Display for ProjectError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "project I/O failed: {error}"),
            Self::Invalid(message) => formatter.write_str(message),
            Self::UnsupportedSchema(version) => {
                write!(
                    formatter,
                    "project schema version {version} is not supported"
                )
            }
            Self::Conflict(message) => write!(formatter, "project save conflict: {message}"),
            Self::TargetMismatch(message) => {
                write!(formatter, "project target mismatch: {message}")
            }
        }
    }
}

impl Error for ProjectError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Invalid(_)
            | Self::UnsupportedSchema(_)
            | Self::Conflict(_)
            | Self::TargetMismatch(_) => None,
        }
    }
}

impl From<io::Error> for ProjectError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// A stable identity for the binary being analyzed. The path is a locator; size and
/// SHA-256 are the identity and are checked before a project analysis is reused.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactFingerprint {
    pub path: String,
    pub size_bytes: u64,
    pub sha256: String,
}

impl ArtifactFingerprint {
    pub fn capture(path: &Path) -> Result<Self, ProjectError> {
        let canonical = fs::canonicalize(path)?;
        let mut file = File::open(&canonical)?;
        let before = file.metadata()?;
        if !before.is_file() {
            return Err(ProjectError::Invalid(
                "project target must be a regular file".to_string(),
            ));
        }
        let sha256 = hash_reader(&mut file)?;
        let after = fs::metadata(&canonical)?;
        if before.len() != after.len() || before.modified().ok() != after.modified().ok() {
            return Err(ProjectError::Conflict(
                "target metadata changed while its fingerprint was being calculated".to_string(),
            ));
        }
        Ok(Self {
            path: canonical.display().to_string(),
            size_bytes: after.len(),
            sha256,
        })
    }

    pub fn matches(&self, other: &Self) -> bool {
        self.size_bytes == other.size_bytes && self.sha256.eq_ignore_ascii_case(&other.sha256)
    }
}

/// Analysis settings retained with the project so sessions are reproducible.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProjectOptions {
    pub architecture: Option<String>,
    pub endianness: Option<String>,
    pub base_address: Option<u64>,
    pub file_offset: Option<u64>,
    pub length: Option<u64>,
    pub slice_index: usize,
    pub entry_points: Vec<u64>,
    pub max_functions: usize,
    pub max_blocks: usize,
    pub max_instructions: usize,
}

impl Default for ProjectOptions {
    fn default() -> Self {
        let limits = AnalysisLimits::default();
        Self {
            architecture: None,
            endianness: None,
            base_address: None,
            file_offset: None,
            length: None,
            slice_index: 0,
            entry_points: Vec::new(),
            max_functions: limits.max_functions,
            max_blocks: limits.max_blocks,
            max_instructions: limits.max_instructions,
        }
    }
}

impl ProjectOptions {
    pub fn from_request(request: &AnalysisRequest) -> Self {
        Self {
            architecture: request
                .image_options
                .architecture
                .map(|value| value.label().to_string()),
            endianness: request.image_options.endianness.map(|value| match value {
                Endianness::Little => "little".to_string(),
                Endianness::Big => "big".to_string(),
            }),
            base_address: request.image_options.base_address,
            file_offset: request.image_options.file_offset,
            length: request.image_options.length,
            slice_index: request.image_options.slice_index,
            entry_points: request.entries.clone(),
            max_functions: request.limits.max_functions,
            max_blocks: request.limits.max_blocks,
            max_instructions: request.limits.max_instructions,
        }
    }

    pub fn to_request(&self) -> Result<AnalysisRequest, ProjectError> {
        let architecture = self
            .architecture
            .as_deref()
            .map(parse_architecture)
            .transpose()?;
        let endianness = self
            .endianness
            .as_deref()
            .map(|value| match value {
                "little" => Ok(Endianness::Little),
                "big" => Ok(Endianness::Big),
                other => Err(ProjectError::Invalid(format!(
                    "unsupported project endianness '{other}'"
                ))),
            })
            .transpose()?;
        let request = AnalysisRequest {
            image_options: crate::api::ImageLoadOptions {
                architecture,
                endianness,
                base_address: self.base_address,
                file_offset: self.file_offset,
                length: self.length,
                slice_index: self.slice_index,
            },
            entries: self.entry_points.clone(),
            limits: AnalysisLimits {
                max_functions: self.max_functions,
                max_blocks: self.max_blocks,
                max_instructions: self.max_instructions,
            },
        };
        request
            .validate()
            .map_err(|error| ProjectError::Invalid(error.to_string()))?;
        Ok(request)
    }
}

fn parse_architecture(value: &str) -> Result<DisasmArchitecture, ProjectError> {
    match value {
        "x86-16" => Ok(DisasmArchitecture::X86_16),
        "x86-32" => Ok(DisasmArchitecture::X86_32),
        "x86-64" => Ok(DisasmArchitecture::X86_64),
        "ARM" => Ok(DisasmArchitecture::Arm),
        "Thumb" => Ok(DisasmArchitecture::Thumb),
        "AArch64" => Ok(DisasmArchitecture::Aarch64),
        "MIPS32" => Ok(DisasmArchitecture::Mips32),
        "MIPS64" => Ok(DisasmArchitecture::Mips64),
        "PowerPC32" => Ok(DisasmArchitecture::PowerPc32),
        "PowerPC64" => Ok(DisasmArchitecture::PowerPc64),
        "RISC-V32" => Ok(DisasmArchitecture::RiscV32),
        "RISC-V64" => Ok(DisasmArchitecture::RiscV64),
        other => Err(ProjectError::Invalid(format!(
            "unsupported project architecture '{other}'"
        ))),
    }
}

/// User-defined function name or label.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionLabel {
    pub address: u64,
    pub name: String,
}

/// A comment attached to a virtual address or a file offset.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeComment {
    pub id: String,
    pub address: Option<u64>,
    pub file_offset: Option<u64>,
    pub text: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// A user bookmark at a virtual address.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectBookmark {
    pub address: u64,
    pub title: String,
    pub note: String,
    pub created_at_ms: u64,
}

/// One parameter in a user-supplied function prototype.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrototypeParameter {
    pub name: String,
    pub type_name: String,
}

/// User-supplied function signature metadata; this is an annotation, not inference.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionPrototype {
    pub address: u64,
    pub calling_convention: String,
    pub return_type: String,
    pub parameters: Vec<PrototypeParameter>,
}

/// A field in a user-defined structure.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StructureField {
    pub name: String,
    pub offset: u64,
    pub size_bytes: u64,
    pub type_name: String,
}

/// A user-defined structure layout.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StructureDefinition {
    pub name: String,
    pub size_bytes: Option<u64>,
    pub fields: Vec<StructureField>,
}

/// A user-maintained cross-reference, kept separate from parser-derived xrefs.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserCrossReference {
    pub from: u64,
    pub to: u64,
    pub kind: String,
    pub note: String,
}

/// One serialized patch operation in project history.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchHistoryOperation {
    pub offset: u64,
    pub expected_hex: Option<String>,
    pub replacement_hex: String,
}

/// Patch provenance linked to the exact source fingerprint and verified output hash.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchHistoryEntry {
    pub id: String,
    pub created_at_ms: u64,
    pub source_sha256: String,
    pub output_path: String,
    pub output_sha256: String,
    pub changed_bytes: u64,
    pub operations: Vec<PatchHistoryOperation>,
}

/// Prior artifact identity retained when a user explicitly accepts a changed binary.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactRevision {
    pub changed_at_ms: u64,
    pub path: String,
    pub size_bytes: u64,
    pub sha256: String,
}

/// Persistent annotation collections. Parser-derived data stays in the analysis
/// snapshot; user-authored records are kept separate and can be edited independently.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProjectAnnotations {
    pub labels: Vec<FunctionLabel>,
    pub comments: Vec<CodeComment>,
    pub bookmarks: Vec<ProjectBookmark>,
    pub prototypes: Vec<FunctionPrototype>,
    pub structures: Vec<StructureDefinition>,
    pub cross_references: Vec<UserCrossReference>,
    pub patch_history: Vec<PatchHistoryEntry>,
}

/// Saved report JSON plus the artifact fingerprint it was produced from.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectAnalysisSnapshot {
    pub captured_at_ms: u64,
    pub artifact_sha256: String,
    pub completed_passes: Vec<String>,
    pub report: Value,
}

/// Saved native/Ghidra decompilation bound to the exact project target fingerprint.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectDecompilationSnapshot {
    pub captured_at_ms: u64,
    pub artifact_sha256: String,
    pub schema_version: u32,
    pub engine: String,
    pub report: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectDocument {
    schema_version: u32,
    project_id: String,
    name: String,
    created_at_ms: u64,
    updated_at_ms: u64,
    revision: u64,
    artifact: ArtifactFingerprint,
    #[serde(default)]
    options: ProjectOptions,
    #[serde(default)]
    annotations: ProjectAnnotations,
    #[serde(default)]
    artifact_history: Vec<ArtifactRevision>,
    #[serde(default)]
    analysis_snapshot: Option<ProjectAnalysisSnapshot>,
    #[serde(default)]
    decompilation_snapshot: Option<ProjectDecompilationSnapshot>,
}

/// An editable, in-memory project. Save through ProjectStore to retain optimistic
/// concurrency protection and the on-disk revision token.
#[derive(Clone, Debug)]
pub struct Project {
    document: ProjectDocument,
    storage_path: Option<PathBuf>,
    storage_digest: Option<String>,
    migrated: bool,
}

impl Project {
    pub fn new(
        name: impl Into<String>,
        artifact: ArtifactFingerprint,
        options: ProjectOptions,
    ) -> Result<Self, ProjectError> {
        let now = now_ms();
        let name = name.into();
        let project_id = new_id("project");
        let project = Self {
            document: ProjectDocument {
                schema_version: PROJECT_SCHEMA_VERSION,
                project_id,
                name,
                created_at_ms: now,
                updated_at_ms: now,
                revision: 0,
                artifact,
                options,
                annotations: ProjectAnnotations::default(),
                artifact_history: Vec::new(),
                analysis_snapshot: None,
                decompilation_snapshot: None,
            },
            storage_path: None,
            storage_digest: None,
            migrated: false,
        };
        validate_project(&project.document)?;
        Ok(project)
    }

    pub fn create_for_file(
        name: impl Into<String>,
        target: &Path,
        options: ProjectOptions,
    ) -> Result<Self, ProjectError> {
        Self::new(name, ArtifactFingerprint::capture(target)?, options)
    }

    pub fn id(&self) -> &str {
        &self.document.project_id
    }

    pub fn name(&self) -> &str {
        &self.document.name
    }

    pub fn set_name(&mut self, name: impl Into<String>) -> Result<(), ProjectError> {
        let name = name.into();
        validate_text("project name", &name, MAX_PROJECT_NAME_BYTES, false)?;
        self.document.name = name;
        Ok(())
    }

    pub fn created_at_ms(&self) -> u64 {
        self.document.created_at_ms
    }

    pub fn updated_at_ms(&self) -> u64 {
        self.document.updated_at_ms
    }

    pub fn revision(&self) -> u64 {
        self.document.revision
    }

    pub fn artifact(&self) -> &ArtifactFingerprint {
        &self.document.artifact
    }

    pub fn options(&self) -> &ProjectOptions {
        &self.document.options
    }

    pub fn set_options(&mut self, options: ProjectOptions) -> Result<(), ProjectError> {
        validate_options(&options)?;
        self.document.options = options;
        Ok(())
    }

    pub fn annotations(&self) -> &ProjectAnnotations {
        &self.document.annotations
    }

    pub fn artifact_history(&self) -> &[ArtifactRevision] {
        &self.document.artifact_history
    }

    pub fn analysis_snapshot(&self) -> Option<&ProjectAnalysisSnapshot> {
        self.document.analysis_snapshot.as_ref()
    }

    pub fn analysis_is_current(&self) -> bool {
        self.document
            .analysis_snapshot
            .as_ref()
            .is_some_and(|snapshot| snapshot.artifact_sha256 == self.document.artifact.sha256)
    }

    pub fn decompilation_snapshot(&self) -> Option<&ProjectDecompilationSnapshot> {
        self.document.decompilation_snapshot.as_ref()
    }

    pub fn decompilation_is_current(&self) -> bool {
        self.document
            .decompilation_snapshot
            .as_ref()
            .is_some_and(|snapshot| snapshot.artifact_sha256 == self.document.artifact.sha256)
    }

    pub fn set_decompilation_snapshot(
        &mut self,
        report: &crate::api::decompiler::DecompilationReport,
    ) -> Result<(), ProjectError> {
        let observed = ArtifactFingerprint::capture(Path::new(&report.source))?;
        if observed.path != self.document.artifact.path
            || !self.document.artifact.matches(&observed)
        {
            return Err(ProjectError::TargetMismatch(
                "decompilation report source does not match the project's current target"
                    .to_string(),
            ));
        }
        let value = serde_json::to_value(report).map_err(|error| {
            ProjectError::Invalid(format!("cannot encode decompilation snapshot: {error}"))
        })?;
        let encoded = serde_json::to_vec(&value).map_err(|error| {
            ProjectError::Invalid(format!("cannot encode decompilation snapshot: {error}"))
        })?;
        if encoded.len() > MAX_ANALYSIS_SNAPSHOT_BYTES {
            return Err(ProjectError::Invalid(format!(
                "decompilation snapshot exceeds the {}-byte project limit",
                MAX_ANALYSIS_SNAPSHOT_BYTES
            )));
        }
        self.document.decompilation_snapshot = Some(ProjectDecompilationSnapshot {
            captured_at_ms: now_ms(),
            artifact_sha256: self.document.artifact.sha256.clone(),
            schema_version: report.schema_version,
            engine: report.engine.clone(),
            report: value,
        });
        Ok(())
    }

    pub fn clear_decompilation_snapshot(&mut self) {
        self.document.decompilation_snapshot = None;
    }

    pub fn needs_migration(&self) -> bool {
        self.migrated
    }

    pub fn project_path(&self) -> Option<&Path> {
        self.storage_path.as_deref()
    }

    /// Check whether the file currently at the stored target path still has the
    /// exact recorded length and SHA-256. A path alone never establishes identity.
    pub fn verify_target(&self) -> Result<TargetVerification, ProjectError> {
        let observed = ArtifactFingerprint::capture(Path::new(&self.document.artifact.path))?;
        Ok(TargetVerification {
            expected_sha256: self.document.artifact.sha256.clone(),
            observed_sha256: observed.sha256.clone(),
            expected_size_bytes: self.document.artifact.size_bytes,
            observed_size_bytes: observed.size_bytes,
            matches: self.document.artifact.matches(&observed),
            path: observed.path,
        })
    }

    /// Relink to a moved copy only when its byte identity exactly matches.
    pub fn relink_target(&mut self, new_path: &Path) -> Result<(), ProjectError> {
        let observed = ArtifactFingerprint::capture(new_path)?;
        if !self.document.artifact.matches(&observed) {
            return Err(ProjectError::TargetMismatch(
                "the selected file does not match the project's recorded size and SHA-256"
                    .to_string(),
            ));
        }
        self.document.artifact.path = observed.path;
        Ok(())
    }

    /// Explicitly accept a changed target. The previous identity is retained,
    /// while the old analysis snapshot is invalidated. User annotations remain
    /// available but must be reviewed against the new binary.
    pub fn accept_changed_target(&mut self, new_path: &Path) -> Result<(), ProjectError> {
        let observed = ArtifactFingerprint::capture(new_path)?;
        self.document.artifact_history.push(ArtifactRevision {
            changed_at_ms: now_ms(),
            path: self.document.artifact.path.clone(),
            size_bytes: self.document.artifact.size_bytes,
            sha256: self.document.artifact.sha256.clone(),
        });
        if self.document.artifact_history.len() > 128 {
            self.document.artifact_history.remove(0);
        }
        self.document.artifact = observed;
        self.document.analysis_snapshot = None;
        self.document.decompilation_snapshot = None;
        Ok(())
    }

    pub fn set_analysis_snapshot(
        &mut self,
        report: &AnalysisReport,
        completed_passes: Vec<String>,
    ) -> Result<(), ProjectError> {
        let report_value: Value =
            serde_json::from_str(&report.json().to_json()).map_err(|error| {
                ProjectError::Invalid(format!("cannot encode analysis snapshot: {error}"))
            })?;
        let encoded = serde_json::to_vec(&report_value).map_err(|error| {
            ProjectError::Invalid(format!("cannot encode analysis snapshot: {error}"))
        })?;
        if encoded.len() > MAX_ANALYSIS_SNAPSHOT_BYTES {
            return Err(ProjectError::Invalid(format!(
                "analysis snapshot exceeds the {}-byte project limit",
                MAX_ANALYSIS_SNAPSHOT_BYTES
            )));
        }
        self.document.analysis_snapshot = Some(ProjectAnalysisSnapshot {
            captured_at_ms: now_ms(),
            artifact_sha256: self.document.artifact.sha256.clone(),
            completed_passes,
            report: report_value,
        });
        Ok(())
    }

    pub fn clear_analysis_snapshot(&mut self) {
        self.document.analysis_snapshot = None;
        self.document.decompilation_snapshot = None;
    }

    pub fn upsert_label(&mut self, label: FunctionLabel) -> Result<(), ProjectError> {
        validate_text("label", &label.name, MAX_ANNOTATION_TEXT_BYTES, false)?;
        if let Some(existing) = self
            .document
            .annotations
            .labels
            .iter_mut()
            .find(|item| item.address == label.address)
        {
            *existing = label;
        } else {
            ensure_capacity(
                self.document.annotations.labels.len(),
                MAX_LABELS,
                "function labels",
            )?;
            self.document.annotations.labels.push(label);
            self.document
                .annotations
                .labels
                .sort_by_key(|item| item.address);
        }
        Ok(())
    }

    pub fn remove_label(&mut self, address: u64) -> bool {
        remove_first(&mut self.document.annotations.labels, |item| {
            item.address == address
        })
    }

    pub fn add_comment(
        &mut self,
        address: Option<u64>,
        file_offset: Option<u64>,
        text: impl Into<String>,
    ) -> Result<String, ProjectError> {
        if address.is_some() == file_offset.is_some() {
            return Err(ProjectError::Invalid(
                "a comment must have exactly one virtual address or file offset".to_string(),
            ));
        }
        let text = text.into();
        validate_text("comment", &text, MAX_ANNOTATION_TEXT_BYTES, false)?;
        ensure_capacity(
            self.document.annotations.comments.len(),
            MAX_COMMENTS,
            "comments",
        )?;
        let id = new_id("comment");
        let now = now_ms();
        self.document.annotations.comments.push(CodeComment {
            id: id.clone(),
            address,
            file_offset,
            text,
            created_at_ms: now,
            updated_at_ms: now,
        });
        Ok(id)
    }

    pub fn update_comment(
        &mut self,
        id: &str,
        text: impl Into<String>,
    ) -> Result<bool, ProjectError> {
        let text = text.into();
        validate_text("comment", &text, MAX_ANNOTATION_TEXT_BYTES, false)?;
        if let Some(comment) = self
            .document
            .annotations
            .comments
            .iter_mut()
            .find(|item| item.id == id)
        {
            comment.text = text;
            comment.updated_at_ms = now_ms();
            return Ok(true);
        }
        Ok(false)
    }

    pub fn remove_comment(&mut self, id: &str) -> bool {
        remove_first(&mut self.document.annotations.comments, |item| {
            item.id == id
        })
    }

    pub fn upsert_bookmark(&mut self, mut bookmark: ProjectBookmark) -> Result<(), ProjectError> {
        validate_text("bookmark title", &bookmark.title, 1024, false)?;
        validate_text(
            "bookmark note",
            &bookmark.note,
            MAX_ANNOTATION_TEXT_BYTES,
            true,
        )?;
        if let Some(existing) = self
            .document
            .annotations
            .bookmarks
            .iter_mut()
            .find(|item| item.address == bookmark.address)
        {
            if bookmark.created_at_ms == 0 {
                bookmark.created_at_ms = existing.created_at_ms;
            }
            *existing = bookmark;
        } else {
            ensure_capacity(
                self.document.annotations.bookmarks.len(),
                MAX_BOOKMARKS,
                "bookmarks",
            )?;
            if bookmark.created_at_ms == 0 {
                bookmark.created_at_ms = now_ms();
            }
            self.document.annotations.bookmarks.push(bookmark);
            self.document
                .annotations
                .bookmarks
                .sort_by_key(|item| item.address);
        }
        Ok(())
    }

    pub fn remove_bookmark(&mut self, address: u64) -> bool {
        remove_first(&mut self.document.annotations.bookmarks, |item| {
            item.address == address
        })
    }

    pub fn upsert_prototype(&mut self, prototype: FunctionPrototype) -> Result<(), ProjectError> {
        validate_text(
            "calling convention",
            &prototype.calling_convention,
            256,
            false,
        )?;
        validate_text("return type", &prototype.return_type, 1024, false)?;
        if prototype.parameters.len() > 256 {
            return Err(ProjectError::Invalid(
                "function prototypes are limited to 256 parameters".to_string(),
            ));
        }
        if prototype.parameters.len() > 256 {
            return Err(ProjectError::Invalid(
                "function prototypes are limited to 256 parameters".to_string(),
            ));
        }
        for parameter in &prototype.parameters {
            validate_text("parameter name", &parameter.name, 256, false)?;
            validate_text("parameter type", &parameter.type_name, 1024, false)?;
        }
        if let Some(existing) = self
            .document
            .annotations
            .prototypes
            .iter_mut()
            .find(|item| item.address == prototype.address)
        {
            *existing = prototype;
        } else {
            ensure_capacity(
                self.document.annotations.prototypes.len(),
                MAX_PROTOTYPES,
                "function prototypes",
            )?;
            self.document.annotations.prototypes.push(prototype);
            self.document
                .annotations
                .prototypes
                .sort_by_key(|item| item.address);
        }
        Ok(())
    }

    pub fn remove_prototype(&mut self, address: u64) -> bool {
        remove_first(&mut self.document.annotations.prototypes, |item| {
            item.address == address
        })
    }

    pub fn upsert_structure(&mut self, structure: StructureDefinition) -> Result<(), ProjectError> {
        validate_structure(&structure)?;
        if let Some(existing) = self
            .document
            .annotations
            .structures
            .iter_mut()
            .find(|item| item.name == structure.name)
        {
            *existing = structure;
        } else {
            ensure_capacity(
                self.document.annotations.structures.len(),
                MAX_STRUCTURES,
                "user structures",
            )?;
            self.document.annotations.structures.push(structure);
            self.document
                .annotations
                .structures
                .sort_by(|left, right| left.name.cmp(&right.name));
        }
        Ok(())
    }

    pub fn remove_structure(&mut self, name: &str) -> bool {
        remove_first(&mut self.document.annotations.structures, |item| {
            item.name == name
        })
    }

    pub fn add_cross_reference(&mut self, xref: UserCrossReference) -> Result<(), ProjectError> {
        validate_text("cross-reference kind", &xref.kind, 128, false)?;
        validate_text(
            "cross-reference note",
            &xref.note,
            MAX_ANNOTATION_TEXT_BYTES,
            true,
        )?;
        if self
            .document
            .annotations
            .cross_references
            .iter()
            .any(|item| item.from == xref.from && item.to == xref.to && item.kind == xref.kind)
        {
            return Err(ProjectError::Invalid(
                "that user cross-reference already exists".to_string(),
            ));
        }
        ensure_capacity(
            self.document.annotations.cross_references.len(),
            MAX_USER_XREFS,
            "user cross-references",
        )?;
        self.document.annotations.cross_references.push(xref);
        self.document
            .annotations
            .cross_references
            .sort_by_key(|item| (item.from, item.to, item.kind.clone()));
        Ok(())
    }

    pub fn remove_cross_reference(&mut self, from: u64, to: u64, kind: &str) -> bool {
        remove_first(&mut self.document.annotations.cross_references, |item| {
            item.from == from && item.to == to && item.kind == kind
        })
    }

    /// Append patch provenance only when its before-hash identifies this project's
    /// current target. Patch bytes are recorded as hex; the actual edited file stays
    /// separate and is never embedded in the project.
    pub fn record_patch(
        &mut self,
        report: &PatchReport,
        patch_set: &PatchSet,
    ) -> Result<(), ProjectError> {
        if patch_set.is_empty()
            || patch_set.len() > MAX_PATCH_RECORDS_PER_ENTRY
            || patch_set.len() != report.operation_count
        {
            return Err(ProjectError::Invalid(
                "patch history entry has an invalid operation count".to_string(),
            ));
        }
        let source = ArtifactFingerprint::capture(Path::new(&self.document.artifact.path))?;
        let expected_input_path = fs::canonicalize(&self.document.artifact.path)?;
        let reported_input_path = fs::canonicalize(&report.input_path)?;
        if !self.document.artifact.matches(&source)
            || report.sha256_before != source.sha256
            || reported_input_path != expected_input_path
        {
            return Err(ProjectError::TargetMismatch(
                "patch source file and SHA-256 do not match the project's current artifact"
                    .to_string(),
            ));
        }
        let output = ArtifactFingerprint::capture(&report.output_path)?;
        if output.sha256 != report.sha256_after
            || output.size_bytes != report.output_size_bytes
            || report.input_size_bytes != source.size_bytes
            || report.output_size_bytes != report.input_size_bytes
        {
            return Err(ProjectError::TargetMismatch(
                "patch output does not match the report's verified size and SHA-256".to_string(),
            ));
        }
        let mut output_file = File::open(&report.output_path)?;
        for operation in patch_set.operations() {
            output_file.seek(SeekFrom::Start(operation.offset()))?;
            let mut observed = vec![0_u8; operation.len()];
            output_file.read_exact(&mut observed)?;
            if observed != operation.replacement() {
                return Err(ProjectError::TargetMismatch(
                    "patch output bytes do not match the recorded patch operations".to_string(),
                ));
            }
        }
        ensure_capacity(
            self.document.annotations.patch_history.len(),
            MAX_PATCH_HISTORY,
            "patch history entries",
        )?;
        let operations = patch_set
            .operations()
            .iter()
            .map(|operation| PatchHistoryOperation {
                offset: operation.offset(),
                expected_hex: operation.expected().map(encode_hex),
                replacement_hex: encode_hex(operation.replacement()),
            })
            .collect();
        self.document
            .annotations
            .patch_history
            .push(PatchHistoryEntry {
                id: new_id("patch"),
                created_at_ms: now_ms(),
                source_sha256: report.sha256_before.clone(),
                output_path: report.output_path.display().to_string(),
                output_sha256: report.sha256_after.clone(),
                changed_bytes: report.changed_bytes,
                operations,
            });
        Ok(())
    }

    pub fn analysis_request(&self) -> Result<AnalysisRequest, ProjectError> {
        self.document.options.to_request()
    }

    pub fn from_legacy_json(value: Value) -> Result<(Self, bool), ProjectError> {
        let version = value
            .get("schema_version")
            .and_then(Value::as_u64)
            .ok_or_else(|| {
                ProjectError::Invalid(
                    "project file is missing an unsigned schema_version".to_string(),
                )
            })?;
        match version {
            0 => {
                let migrated = migrate_v0(value)?;
                validate_project(&migrated)?;
                Ok((
                    Self {
                        document: migrated,
                        storage_path: None,
                        storage_digest: None,
                        migrated: true,
                    },
                    true,
                ))
            }
            1 => {
                let document: ProjectDocument = serde_json::from_value(value).map_err(|error| {
                    ProjectError::Invalid(format!("invalid project JSON: {error}"))
                })?;
                validate_project(&document)?;
                Ok((
                    Self {
                        document,
                        storage_path: None,
                        storage_digest: None,
                        migrated: false,
                    },
                    false,
                ))
            }
            other => Err(ProjectError::UnsupportedSchema(other)),
        }
    }
}

/// Result of comparing the current target bytes against the saved fingerprint.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TargetVerification {
    pub path: String,
    pub expected_sha256: String,
    pub observed_sha256: String,
    pub expected_size_bytes: u64,
    pub observed_size_bytes: u64,
    pub matches: bool,
}

/// Versioned project persistence with bounded reads, optimistic concurrency checks,
/// lock-file exclusion, temporary-file writes, and atomic replacement.
pub struct ProjectStore;

impl ProjectStore {
    pub fn create(path: &Path, project: &mut Project) -> Result<(), ProjectError> {
        Self::save(path, project)
    }

    pub fn load(path: &Path) -> Result<Project, ProjectError> {
        let path = absolute_path(path)?;
        let metadata = fs::metadata(&path)?;
        if !metadata.is_file() {
            return Err(ProjectError::Invalid(
                "project path must identify a regular file".to_string(),
            ));
        }
        if metadata.len() > MAX_PROJECT_FILE_BYTES {
            return Err(ProjectError::Invalid(format!(
                "project file is {} bytes; the limit is {} bytes",
                metadata.len(),
                MAX_PROJECT_FILE_BYTES
            )));
        }
        let file = File::open(&path)?;
        let mut bytes = Vec::new();
        Read::take(file, MAX_PROJECT_FILE_BYTES.saturating_add(1)).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_PROJECT_FILE_BYTES {
            return Err(ProjectError::Invalid(
                "project file grew beyond the configured size limit while being read".to_string(),
            ));
        }
        let digest = sha256_bytes(&bytes);
        let value: Value = serde_json::from_slice(&bytes).map_err(|error| {
            ProjectError::Invalid(format!("project file is not valid JSON: {error}"))
        })?;
        let (mut project, migrated) = Project::from_legacy_json(value)?;
        project.storage_path = Some(path);
        project.storage_digest = Some(digest);
        project.migrated = migrated;
        Ok(project)
    }

    /// Save a project. First saves require a new path; updates require the same
    /// path and the exact on-disk digest observed at load time. Save-as never
    /// overwrites an existing destination.
    pub fn save(path: &Path, project: &mut Project) -> Result<(), ProjectError> {
        let path = absolute_path(path)?;
        let parent = path.parent().ok_or_else(|| {
            ProjectError::Invalid("project path has no parent directory".to_string())
        })?;
        if !parent.is_dir() {
            return Err(ProjectError::Invalid(format!(
                "project parent directory '{}' does not exist",
                parent.display()
            )));
        }

        let _lock = ProjectLock::acquire(&path)?;
        let updating_same_file = project.storage_path.as_ref() == Some(&path);
        match (
            updating_same_file,
            project.storage_digest.as_deref(),
            path.exists(),
        ) {
            (true, Some(expected), true) => {
                let actual = hash_file(&path)?;
                if actual != expected {
                    return Err(ProjectError::Conflict(
                        "the project file changed since it was loaded; reload before saving to avoid losing another writer's changes".to_string(),
                    ));
                }
            }
            (true, _, false) => {
                return Err(ProjectError::Conflict(
                    "the previously loaded project file no longer exists".to_string(),
                ));
            }
            (false, _, true) => {
                return Err(ProjectError::Conflict(format!(
                    "destination '{}' already exists; save-as never overwrites an existing file",
                    path.display()
                )));
            }
            (false, _, false) => {}
            (true, None, true) => {
                return Err(ProjectError::Conflict(
                    "project has no revision token for this existing file".to_string(),
                ));
            }
        }

        let mut next = project.document.clone();
        next.schema_version = PROJECT_SCHEMA_VERSION;
        next.revision = next.revision.saturating_add(1);
        next.updated_at_ms = now_ms();
        validate_project(&next)?;
        let bytes = serde_json::to_vec_pretty(&next)
            .map_err(|error| ProjectError::Invalid(format!("cannot serialize project: {error}")))?;
        if bytes.len() as u64 > MAX_PROJECT_FILE_BYTES {
            return Err(ProjectError::Invalid(format!(
                "serialized project exceeds the {}-byte file limit",
                MAX_PROJECT_FILE_BYTES
            )));
        }

        let temp_path = sibling_path(
            &path,
            &format!(
                ".tmp.{}.{}",
                std::process::id(),
                NEXT_ID.fetch_add(1, Ordering::Relaxed)
            ),
        );
        let mut cleanup = TemporaryFile::new(temp_path.clone());
        let mut temp = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)?;
        temp.write_all(&bytes)?;
        temp.sync_all()?;
        drop(temp);

        // Recheck the revision immediately before replacing the file.
        if updating_same_file {
            let expected = project.storage_digest.as_deref().ok_or_else(|| {
                ProjectError::Conflict("missing project revision token".to_string())
            })?;
            if !path.exists() || hash_file(&path)? != expected {
                return Err(ProjectError::Conflict(
                    "project changed during save; the newer file was not overwritten".to_string(),
                ));
            }
        } else if path.exists() {
            return Err(ProjectError::Conflict(
                "destination appeared during save; it was not overwritten".to_string(),
            ));
        }

        if updating_same_file {
            atomic_replace(&temp_path, &path)?;
        } else {
            // Hard-link creation is atomic and fails rather than replacing a path
            // created by another process after the existence check.
            fs::hard_link(&temp_path, &path)?;
            fs::remove_file(&temp_path)?;
        }
        cleanup.disarm();
        if let Ok(directory) = File::open(parent) {
            let _ = directory.sync_all();
        }
        project.storage_digest = Some(sha256_bytes(&bytes));
        project.storage_path = Some(path);
        project.document = next;
        project.migrated = false;
        Ok(())
    }
}

struct ProjectLock {
    path: PathBuf,
}

impl ProjectLock {
    fn acquire(project_path: &Path) -> Result<Self, ProjectError> {
        let path = sibling_path(project_path, ".lock");
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|error| {
                if error.kind() == io::ErrorKind::AlreadyExists {
                    ProjectError::Conflict("another writer holds the project lock".to_string())
                } else {
                    ProjectError::Io(error)
                }
            })?;
        Ok(Self { path })
    }
}

impl Drop for ProjectLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

struct TemporaryFile {
    path: PathBuf,
    armed: bool,
}

impl TemporaryFile {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TemporaryFile {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn atomic_replace(source: &Path, destination: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
        const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
        #[link(name = "Kernel32")]
        extern "system" {
            fn MoveFileExW(existing_name: *const u16, new_name: *const u16, flags: u32) -> i32;
        }
        let source_wide = source
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect::<Vec<_>>();
        let destination_wide = destination
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect::<Vec<_>>();
        // SAFETY: both paths are encoded as NUL-terminated UTF-16 strings and remain
        // alive for the duration of the system call.
        let result = unsafe {
            MoveFileExW(
                source_wide.as_ptr(),
                destination_wide.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if result == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
    #[cfg(not(windows))]
    {
        fs::rename(source, destination)
    }
}

fn absolute_path(path: &Path) -> Result<PathBuf, ProjectError> {
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    if path.exists() {
        return fs::canonicalize(path).map_err(ProjectError::Io);
    }
    let parent = path
        .parent()
        .ok_or_else(|| ProjectError::Invalid("path has no parent".to_string()))?;
    let canonical_parent = fs::canonicalize(parent)?;
    let name = path
        .file_name()
        .ok_or_else(|| ProjectError::Invalid("path has no file name".to_string()))?;
    Ok(canonical_parent.join(name))
}

fn sibling_path(path: &Path, suffix: &str) -> PathBuf {
    let mut name: OsString = path.file_name().unwrap_or_default().to_os_string();
    name.push(suffix);
    path.with_file_name(name)
}

fn hash_reader(reader: &mut impl Read) -> Result<String, ProjectError> {
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; HASH_BUFFER_SIZE];
    loop {
        let count = read_retry(reader, &mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(hex_digest(hasher.finalize()))
}

fn hash_file(path: &Path) -> Result<String, ProjectError> {
    hash_reader(&mut BufReader::new(File::open(path)?))
}

fn sha256_bytes(bytes: &[u8]) -> String {
    hex_digest(Sha256::digest(bytes))
}

fn hex_digest(digest: impl AsRef<[u8]>) -> String {
    digest
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn new_id(prefix: &str) -> String {
    let now = now_ms();
    let sequence = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let seed = format!("{prefix}:{now}:{}:{sequence}", std::process::id());
    format!("{prefix}-{}", &sha256_bytes(seed.as_bytes())[..24])
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

fn validate_text(
    name: &str,
    value: &str,
    max_bytes: usize,
    allow_empty: bool,
) -> Result<(), ProjectError> {
    if (!allow_empty && value.trim().is_empty()) || value.len() > max_bytes || value.contains('\0')
    {
        return Err(ProjectError::Invalid(format!(
            "{name} must be {} and at most {max_bytes} UTF-8 bytes",
            if allow_empty { "valid" } else { "non-empty" }
        )));
    }
    Ok(())
}

fn ensure_capacity(current: usize, maximum: usize, name: &str) -> Result<(), ProjectError> {
    if current >= maximum {
        Err(ProjectError::Invalid(format!(
            "{name} exceed the limit of {maximum} records"
        )))
    } else {
        Ok(())
    }
}

fn remove_first<T>(items: &mut Vec<T>, predicate: impl Fn(&T) -> bool) -> bool {
    if let Some(index) = items.iter().position(predicate) {
        items.remove(index);
        true
    } else {
        false
    }
}

fn validate_options(options: &ProjectOptions) -> Result<(), ProjectError> {
    if options.entry_points.len() > MAX_ENTRY_POINTS {
        return Err(ProjectError::Invalid(format!(
            "project entry points exceed the {MAX_ENTRY_POINTS}-entry limit"
        )));
    }
    if options.max_functions == 0 || options.max_blocks == 0 || options.max_instructions == 0 {
        return Err(ProjectError::Invalid(
            "project analysis limits must all be greater than zero".to_string(),
        ));
    }
    if options.max_functions > 65_536
        || options.max_blocks > 1_000_000
        || options.max_instructions > 5_000_000
        || options.slice_index > 128
    {
        return Err(ProjectError::Invalid(
            "project analysis settings exceed the supported resource limits".to_string(),
        ));
    }
    if let Some(architecture) = &options.architecture {
        parse_architecture(architecture)?;
    }
    if options
        .endianness
        .as_deref()
        .is_some_and(|value| value != "little" && value != "big")
    {
        return Err(ProjectError::Invalid(
            "project endianness must be 'little' or 'big'".to_string(),
        ));
    }
    Ok(())
}

fn validate_structure(structure: &StructureDefinition) -> Result<(), ProjectError> {
    validate_text("structure name", &structure.name, 256, false)?;
    if structure.fields.len() > MAX_STRUCTURE_FIELDS {
        return Err(ProjectError::Invalid(format!(
            "structure '{}' has too many fields",
            structure.name
        )));
    }
    let mut fields = structure.fields.iter().collect::<Vec<_>>();
    fields.sort_by_key(|field| field.offset);
    let mut previous_end = 0_u64;
    for (index, field) in fields.iter().enumerate() {
        validate_text("structure field name", &field.name, 256, false)?;
        validate_text("structure field type", &field.type_name, 1024, false)?;
        if field.size_bytes == 0 {
            return Err(ProjectError::Invalid(
                "structure field sizes must be non-zero".to_string(),
            ));
        }
        let end = field
            .offset
            .checked_add(field.size_bytes)
            .ok_or_else(|| ProjectError::Invalid("structure field range overflows".to_string()))?;
        if index > 0 && field.offset < previous_end {
            return Err(ProjectError::Invalid(
                "structure fields may not overlap".to_string(),
            ));
        }
        if structure.size_bytes.is_some_and(|size| end > size) {
            return Err(ProjectError::Invalid(
                "structure field exceeds the declared structure size".to_string(),
            ));
        }
        previous_end = end;
    }
    Ok(())
}

fn validate_project(document: &ProjectDocument) -> Result<(), ProjectError> {
    if document.schema_version != PROJECT_SCHEMA_VERSION {
        return Err(ProjectError::UnsupportedSchema(u64::from(
            document.schema_version,
        )));
    }
    validate_text("project ID", &document.project_id, 128, false)?;
    validate_text(
        "project name",
        &document.name,
        MAX_PROJECT_NAME_BYTES,
        false,
    )?;
    validate_text("artifact path", &document.artifact.path, 4096, false)?;
    validate_sha256(&document.artifact.sha256)?;
    validate_options(&document.options)?;

    let annotations = &document.annotations;
    ensure_bounded(annotations.labels.len(), MAX_LABELS, "labels")?;
    ensure_bounded(annotations.comments.len(), MAX_COMMENTS, "comments")?;
    ensure_bounded(annotations.bookmarks.len(), MAX_BOOKMARKS, "bookmarks")?;
    ensure_bounded(annotations.prototypes.len(), MAX_PROTOTYPES, "prototypes")?;
    ensure_bounded(annotations.structures.len(), MAX_STRUCTURES, "structures")?;
    ensure_bounded(
        annotations.cross_references.len(),
        MAX_USER_XREFS,
        "cross-references",
    )?;
    ensure_bounded(
        annotations.patch_history.len(),
        MAX_PATCH_HISTORY,
        "patch history",
    )?;
    ensure_bounded(document.artifact_history.len(), 128, "artifact history")?;
    ensure_bounded(
        annotations
            .prototypes
            .iter()
            .map(|prototype| prototype.parameters.len())
            .sum(),
        16_384,
        "function prototype parameters",
    )?;

    let mut label_addresses = std::collections::BTreeSet::new();
    for label in &annotations.labels {
        if !label_addresses.insert(label.address) {
            return Err(ProjectError::Invalid(
                "duplicate function-label addresses are not allowed".to_string(),
            ));
        }
    }
    let mut bookmark_addresses = std::collections::BTreeSet::new();
    for bookmark in &annotations.bookmarks {
        if !bookmark_addresses.insert(bookmark.address) {
            return Err(ProjectError::Invalid(
                "duplicate bookmark addresses are not allowed".to_string(),
            ));
        }
    }
    let mut prototype_addresses = std::collections::BTreeSet::new();
    for prototype in &annotations.prototypes {
        if !prototype_addresses.insert(prototype.address) {
            return Err(ProjectError::Invalid(
                "duplicate function prototypes for one address are not allowed".to_string(),
            ));
        }
    }
    let mut structure_names = std::collections::BTreeSet::new();
    for structure in &annotations.structures {
        if !structure_names.insert(&structure.name) {
            return Err(ProjectError::Invalid(
                "duplicate structure names are not allowed".to_string(),
            ));
        }
    }

    for label in &annotations.labels {
        validate_text("label", &label.name, MAX_ANNOTATION_TEXT_BYTES, false)?;
    }
    for comment in &annotations.comments {
        validate_text("comment ID", &comment.id, 128, false)?;
        validate_text("comment", &comment.text, MAX_ANNOTATION_TEXT_BYTES, false)?;
        if comment.address.is_some() == comment.file_offset.is_some() {
            return Err(ProjectError::Invalid(
                "saved comments must have exactly one virtual address or file offset".to_string(),
            ));
        }
    }
    for bookmark in &annotations.bookmarks {
        validate_text("bookmark title", &bookmark.title, 1024, false)?;
        validate_text(
            "bookmark note",
            &bookmark.note,
            MAX_ANNOTATION_TEXT_BYTES,
            true,
        )?;
    }
    for prototype in &annotations.prototypes {
        validate_text(
            "calling convention",
            &prototype.calling_convention,
            256,
            false,
        )?;
        validate_text("return type", &prototype.return_type, 1024, false)?;
        for parameter in &prototype.parameters {
            validate_text("parameter name", &parameter.name, 256, false)?;
            validate_text("parameter type", &parameter.type_name, 1024, false)?;
        }
    }
    let mut total_fields = 0_usize;
    for structure in &annotations.structures {
        validate_structure(structure)?;
        total_fields = total_fields.saturating_add(structure.fields.len());
    }
    ensure_bounded(total_fields, MAX_STRUCTURE_FIELDS, "total structure fields")?;
    for xref in &annotations.cross_references {
        validate_text("cross-reference kind", &xref.kind, 128, false)?;
        validate_text(
            "cross-reference note",
            &xref.note,
            MAX_ANNOTATION_TEXT_BYTES,
            true,
        )?;
    }
    for entry in &annotations.patch_history {
        validate_text("patch history ID", &entry.id, 128, false)?;
        validate_sha256(&entry.source_sha256)?;
        validate_sha256(&entry.output_sha256)?;
        validate_text("patch output path", &entry.output_path, 4096, false)?;
        ensure_bounded(
            entry.operations.len(),
            MAX_PATCH_RECORDS_PER_ENTRY,
            "patch history operations",
        )?;
        for operation in &entry.operations {
            validate_hex(&operation.replacement_hex)?;
            if operation.replacement_hex.len() > 2 * 1024 * 1024 {
                return Err(ProjectError::Invalid(
                    "patch-history replacement exceeds the 1 MiB per-operation limit".to_string(),
                ));
            }
            if let Some(expected) = &operation.expected_hex {
                validate_hex(expected)?;
                if expected.len() != operation.replacement_hex.len() {
                    return Err(ProjectError::Invalid("patch-history expected bytes and replacement bytes must have equal lengths".to_string()));
                }
            }
        }
    }

    if let Some(snapshot) = &document.analysis_snapshot {
        validate_sha256(&snapshot.artifact_sha256)?;
        ensure_bounded(
            snapshot.completed_passes.len(),
            256,
            "analysis snapshot pass IDs",
        )?;
        for pass in &snapshot.completed_passes {
            validate_text("analysis pass ID", pass, 256, false)?;
        }
        let encoded = serde_json::to_vec(&snapshot.report).map_err(|error| {
            ProjectError::Invalid(format!("invalid analysis snapshot: {error}"))
        })?;
        if encoded.len() > MAX_ANALYSIS_SNAPSHOT_BYTES {
            return Err(ProjectError::Invalid(
                "analysis snapshot exceeds the project limit".to_string(),
            ));
        }
    }
    if let Some(snapshot) = &document.decompilation_snapshot {
        validate_sha256(&snapshot.artifact_sha256)?;
        if snapshot.schema_version == 0 {
            return Err(ProjectError::Invalid(
                "decompilation snapshot schema version must be greater than zero".to_string(),
            ));
        }
        validate_text("decompilation engine", &snapshot.engine, 128, false)?;
        let encoded = serde_json::to_vec(&snapshot.report).map_err(|error| {
            ProjectError::Invalid(format!("invalid decompilation snapshot: {error}"))
        })?;
        if encoded.len() > MAX_ANALYSIS_SNAPSHOT_BYTES {
            return Err(ProjectError::Invalid(
                "decompilation snapshot exceeds the project limit".to_string(),
            ));
        }
    }
    let total = serde_json::to_vec(document).map_err(|error| {
        ProjectError::Invalid(format!("cannot validate project serialization: {error}"))
    })?;
    if total.len() as u64 > MAX_PROJECT_FILE_BYTES {
        return Err(ProjectError::Invalid(
            "project data exceeds the project-file size limit".to_string(),
        ));
    }
    Ok(())
}

fn ensure_bounded(count: usize, maximum: usize, name: &str) -> Result<(), ProjectError> {
    if count > maximum {
        Err(ProjectError::Invalid(format!(
            "project {name} exceed the limit of {maximum}"
        )))
    } else {
        Ok(())
    }
}

fn validate_sha256(value: &str) -> Result<(), ProjectError> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Err(ProjectError::Invalid(
            "SHA-256 fingerprints must contain exactly 64 hexadecimal characters".to_string(),
        ))
    } else {
        Ok(())
    }
}

fn validate_hex(value: &str) -> Result<(), ProjectError> {
    if value.is_empty()
        || value.len() % 2 != 0
        || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        Err(ProjectError::Invalid(
            "patch-history byte strings must be non-empty even-length hexadecimal".to_string(),
        ))
    } else {
        Ok(())
    }
}

fn migrate_v0(value: Value) -> Result<ProjectDocument, ProjectError> {
    let name = value
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("Migrated HexForge project");
    let target = value.get("artifact").cloned().unwrap_or_else(|| {
        json!({
            "path": value.get("artifact_path").and_then(Value::as_str).unwrap_or(""),
            "size_bytes": value.get("artifact_size_bytes").and_then(Value::as_u64).unwrap_or(0),
            "sha256": value.get("artifact_sha256").and_then(Value::as_str).unwrap_or(""),
        })
    });
    let artifact: ArtifactFingerprint = serde_json::from_value(target).map_err(|error| {
        ProjectError::Invalid(format!(
            "legacy project has no usable artifact fingerprint: {error}"
        ))
    })?;
    let now = now_ms();
    let migrated = ProjectDocument {
        schema_version: PROJECT_SCHEMA_VERSION,
        project_id: new_id("migrated"),
        name: name.to_string(),
        created_at_ms: value
            .get("created_at_ms")
            .and_then(Value::as_u64)
            .unwrap_or(now),
        updated_at_ms: now,
        revision: 0,
        artifact,
        options: ProjectOptions::default(),
        annotations: ProjectAnnotations::default(),
        artifact_history: Vec::new(),
        analysis_snapshot: None,
        decompilation_snapshot: None,
    };
    Ok(migrated)
}

#[cfg(test)]
mod tests {
    use super::{
        ArtifactFingerprint, FunctionLabel, FunctionPrototype, Project, ProjectBookmark,
        ProjectError, ProjectOptions, ProjectStore, StructureDefinition, StructureField,
        UserCrossReference, PROJECT_SCHEMA_VERSION,
    };
    use crate::api::{AnalysisRequest, PatchOperation, PatchSet, Workbench};
    use crate::disasm::model::DisasmArchitecture;
    use serde_json::json;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "hexforge-project-{}-{}",
                std::process::id(),
                NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn create_project(directory: &TestDirectory) -> Project {
        let target = directory.path("target.bin");
        fs::write(&target, [0xC3, 0x90, 0x90, 0xC3]).unwrap();
        Project::create_for_file("test workspace", &target, ProjectOptions::default()).unwrap()
    }

    #[test]
    fn project_round_trip_persists_annotations_options_and_revision() {
        let directory = TestDirectory::new();
        let project_path = directory.path("sample.hfp");
        let mut project = create_project(&directory);
        let mut options = ProjectOptions::from_request(&AnalysisRequest::raw(
            DisasmArchitecture::X86_64,
            0x401000,
        ));
        options.entry_points.push(0x401003);
        project.set_options(options).unwrap();
        project
            .upsert_label(FunctionLabel {
                address: 0x401000,
                name: "entry".to_string(),
            })
            .unwrap();
        project
            .add_comment(Some(0x401000), None, "review call target")
            .unwrap();
        project
            .upsert_bookmark(ProjectBookmark {
                address: 0x401003,
                title: "exit".to_string(),
                note: "return path".to_string(),
                created_at_ms: 1,
            })
            .unwrap();
        project
            .upsert_prototype(FunctionPrototype {
                address: 0x401000,
                calling_convention: "sysv64".to_string(),
                return_type: "int".to_string(),
                parameters: vec![],
            })
            .unwrap();
        project
            .upsert_structure(StructureDefinition {
                name: "IMAGE_HEADER".to_string(),
                size_bytes: Some(8),
                fields: vec![StructureField {
                    name: "magic".to_string(),
                    offset: 0,
                    size_bytes: 4,
                    type_name: "u32".to_string(),
                }],
            })
            .unwrap();
        project
            .add_cross_reference(UserCrossReference {
                from: 0x401000,
                to: 0x401003,
                kind: "manual-call".to_string(),
                note: "confirmed in local review".to_string(),
            })
            .unwrap();

        ProjectStore::create(&project_path, &mut project).unwrap();
        let loaded = ProjectStore::load(&project_path).unwrap();
        assert_eq!(loaded.name(), "test workspace");
        assert_eq!(loaded.revision(), 1);
        assert_eq!(loaded.options().entry_points, [0x401003]);
        assert_eq!(loaded.annotations().labels.len(), 1);
        assert_eq!(loaded.annotations().comments.len(), 1);
        assert_eq!(loaded.annotations().bookmarks.len(), 1);
        assert_eq!(loaded.annotations().prototypes.len(), 1);
        assert_eq!(loaded.annotations().structures.len(), 1);
        assert_eq!(loaded.annotations().cross_references.len(), 1);
    }

    #[test]
    fn save_detects_a_concurrent_writer_instead_of_losing_changes() {
        let directory = TestDirectory::new();
        let project_path = directory.path("sample.hfp");
        let mut first = create_project(&directory);
        ProjectStore::create(&project_path, &mut first).unwrap();
        let mut second = ProjectStore::load(&project_path).unwrap();

        first.set_name("writer one").unwrap();
        ProjectStore::save(&project_path, &mut first).unwrap();
        second.set_name("writer two").unwrap();
        let error = ProjectStore::save(&project_path, &mut second).unwrap_err();
        assert!(matches!(error, ProjectError::Conflict(_)));
        assert_eq!(
            ProjectStore::load(&project_path).unwrap().name(),
            "writer one"
        );
    }

    #[test]
    fn target_verification_detects_changes_and_relink_requires_exact_hash() {
        let directory = TestDirectory::new();
        let target = directory.path("target.bin");
        let moved = directory.path("moved.bin");
        let changed = directory.path("changed.bin");
        fs::write(&target, b"same bytes").unwrap();
        fs::write(&moved, b"same bytes").unwrap();
        fs::write(&changed, b"different").unwrap();
        let mut project =
            Project::create_for_file("target", &target, ProjectOptions::default()).unwrap();

        fs::remove_file(&target).unwrap();
        assert!(project.verify_target().is_err());
        project.relink_target(&moved).unwrap();
        assert!(project.verify_target().unwrap().matches);
        assert!(project.relink_target(&changed).is_err());
    }

    #[test]
    fn decompilation_snapshots_are_bound_to_the_project_target_and_invalidated_on_replacement() {
        let directory = TestDirectory::new();
        let mut project = create_project(&directory);
        let other = directory.path("other.bin");
        let changed = directory.path("changed.bin");
        fs::write(&other, b"unrelated binary").unwrap();
        fs::write(&changed, b"replacement binary").unwrap();

        let mut report = crate::api::decompiler::DecompilationReport {
            schema_version: crate::api::decompiler::DECOMPILER_SCHEMA_VERSION,
            command: "decompile".to_string(),
            source: project.artifact().path.clone(),
            format: "raw".to_string(),
            architecture: "x86-64".to_string(),
            engine: "native".to_string(),
            functions: Vec::new(),
            user_structures: Vec::new(),
            diagnostics: Vec::new(),
            complete: false,
        };
        project.set_decompilation_snapshot(&report).unwrap();
        assert!(project.decompilation_is_current());

        report.source = other.display().to_string();
        assert!(matches!(
            project.set_decompilation_snapshot(&report),
            Err(ProjectError::TargetMismatch(_))
        ));
        assert!(project.decompilation_is_current());

        project.accept_changed_target(&changed).unwrap();
        assert!(!project.decompilation_is_current());
        assert!(project.decompilation_snapshot().is_none());
    }

    #[test]
    fn accepting_a_changed_binary_invalidates_old_analysis_and_keeps_history() {
        let directory = TestDirectory::new();
        let target = directory.path("target.bin");
        let changed = directory.path("changed.bin");
        fs::write(&target, [0xC3]).unwrap();
        fs::write(&changed, [0x90, 0xC3]).unwrap();
        let mut project =
            Project::create_for_file("target", &target, ProjectOptions::default()).unwrap();
        let workbench = Workbench::default();
        let request = AnalysisRequest::raw(DisasmArchitecture::X86_64, 0x1000);
        let report = workbench
            .analyze_bytes("snapshot.bin", &[0xC3], &request)
            .unwrap();
        project
            .set_analysis_snapshot(
                report.disassembly.as_ref().unwrap(),
                report.completed_passes.clone(),
            )
            .unwrap();
        assert!(project.analysis_is_current());

        project.accept_changed_target(&changed).unwrap();
        assert!(!project.analysis_is_current());
        assert_eq!(project.artifact_history().len(), 1);
    }

    #[test]
    fn workbench_can_analyze_a_project_and_attach_a_persistable_snapshot() {
        let directory = TestDirectory::new();
        let target = directory.path("target.bin");
        fs::write(&target, [0xC3]).unwrap();
        let mut project = Project::create_for_file(
            "raw project",
            &target,
            ProjectOptions::from_request(&AnalysisRequest::raw(DisasmArchitecture::X86_64, 0x1000)),
        )
        .unwrap();
        let result = Workbench::default().analyze_project(&mut project).unwrap();
        assert_eq!(result.disassembly.as_ref().unwrap().instruction_count(), 1);
        assert!(project.analysis_is_current());
        let project_path = directory.path("analysis.hfp");
        ProjectStore::create(&project_path, &mut project).unwrap();
        let reloaded = ProjectStore::load(&project_path).unwrap();
        assert!(reloaded.analysis_is_current());
        assert_eq!(
            reloaded.analysis_snapshot().unwrap().report["function_count"],
            1
        );
    }

    #[test]
    fn schema_zero_projects_migrate_and_resave_as_current_schema() {
        let directory = TestDirectory::new();
        let target = directory.path("target.bin");
        let project_path = directory.path("legacy.hfp");
        fs::write(&target, b"abc").unwrap();
        let fingerprint = ArtifactFingerprint::capture(&target).unwrap();
        fs::write(
            &project_path,
            serde_json::to_vec(&json!({
                "schema_version": 0,
                "name": "legacy project",
                "artifact": fingerprint,
            }))
            .unwrap(),
        )
        .unwrap();

        let mut project = ProjectStore::load(&project_path).unwrap();
        assert!(project.needs_migration());
        ProjectStore::save(&project_path, &mut project).unwrap();
        assert!(!project.needs_migration());
        let value: serde_json::Value =
            serde_json::from_slice(&fs::read(project_path).unwrap()).unwrap();
        assert_eq!(value["schema_version"], PROJECT_SCHEMA_VERSION);
    }

    #[test]
    fn malformed_oversized_and_future_schema_files_are_rejected() {
        let directory = TestDirectory::new();
        let malformed = directory.path("broken.hfp");
        fs::write(&malformed, b"{").unwrap();
        assert!(ProjectStore::load(&malformed).is_err());

        let future = directory.path("future.hfp");
        fs::write(&future, br#"{"schema_version":999}"#).unwrap();
        assert!(matches!(
            ProjectStore::load(&future),
            Err(ProjectError::UnsupportedSchema(999))
        ));

        let oversized = directory.path("oversized.hfp");
        let file = std::fs::File::create(&oversized).unwrap();
        file.set_len(super::MAX_PROJECT_FILE_BYTES + 1).unwrap();
        assert!(ProjectStore::load(&oversized).is_err());
    }

    #[test]
    fn save_as_refuses_existing_destination_and_does_not_replace_it() {
        let directory = TestDirectory::new();
        let existing = directory.path("existing.hfp");
        fs::write(&existing, b"do not replace").unwrap();
        let mut project = create_project(&directory);
        assert!(ProjectStore::create(&existing, &mut project).is_err());
        assert_eq!(fs::read(existing).unwrap(), b"do not replace");
    }

    #[test]
    fn annotations_validate_ranges_and_support_removal() {
        let directory = TestDirectory::new();
        let mut project = create_project(&directory);
        assert!(project
            .upsert_structure(StructureDefinition {
                name: "overlap".to_string(),
                size_bytes: Some(8),
                fields: vec![
                    StructureField {
                        name: "a".to_string(),
                        offset: 0,
                        size_bytes: 4,
                        type_name: "u32".to_string()
                    },
                    StructureField {
                        name: "b".to_string(),
                        offset: 2,
                        size_bytes: 4,
                        type_name: "u32".to_string()
                    },
                ],
            })
            .is_err());

        project
            .upsert_label(FunctionLabel {
                address: 0x1000,
                name: "start".to_string(),
            })
            .unwrap();
        assert!(project.remove_label(0x1000));
        let id = project.add_comment(Some(0x1000), None, "note").unwrap();
        assert!(project.remove_comment(&id));
        assert!(!project.remove_bookmark(0));
    }

    #[test]
    fn empty_comment_locations_and_invalid_project_options_are_rejected() {
        let directory = TestDirectory::new();
        let mut project = create_project(&directory);
        assert!(project.add_comment(None, None, "missing location").is_err());
        assert!(project
            .add_comment(Some(1), Some(2), "ambiguous location")
            .is_err());
        let options = ProjectOptions {
            max_instructions: 0,
            ..ProjectOptions::default()
        };
        assert!(project.set_options(options).is_err());
    }

    #[test]
    fn verified_patch_history_is_persisted_with_source_and_output_provenance() {
        let directory = TestDirectory::new();
        let mut project = create_project(&directory);
        let target_path = PathBuf::from(project.artifact().path.clone());
        let output_path = directory.path("target-patched.bin");
        let mut patches = PatchSet::new();
        patches
            .push(PatchOperation::replace_guarded(0, vec![0xC3], vec![0x90]).unwrap())
            .unwrap();
        let report = patches.apply_copy(&target_path, &output_path).unwrap();
        project.record_patch(&report, &patches).unwrap();
        let project_path = directory.path("patch-history.hfp");
        ProjectStore::create(&project_path, &mut project).unwrap();
        let loaded = ProjectStore::load(&project_path).unwrap();
        assert_eq!(loaded.annotations().patch_history.len(), 1);
        assert_eq!(
            loaded.annotations().patch_history[0].operations[0].replacement_hex,
            "90"
        );
    }

    #[test]
    fn patch_history_requires_source_hash_to_match_project_target() {
        let directory = TestDirectory::new();
        let mut project = create_project(&directory);
        let mut patches = PatchSet::new();
        patches
            .push(PatchOperation::replace(0, vec![0x90]).unwrap())
            .unwrap();
        assert!(project.annotations().patch_history.is_empty());
        // A report from a different source identity is never accepted into this project.
        let fake = crate::api::patch::PatchReport {
            input_path: PathBuf::from("other.bin"),
            output_path: PathBuf::from("other-patched.bin"),
            input_size_bytes: 4,
            output_size_bytes: 4,
            operation_count: 1,
            changed_bytes: 1,
            sha256_before: "f".repeat(64),
            sha256_after: "e".repeat(64),
        };
        assert!(project.record_patch(&fake, &patches).is_err());
    }
}

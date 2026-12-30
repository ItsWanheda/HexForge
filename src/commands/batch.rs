//! Bounded, deterministic batch analysis/decompilation runner with resumable results.

use crate::api::{
    AnalysisRequest, ArtifactFingerprint, DecompileHints, NativeDecompiler, Project,
    ProjectOptions, ProjectStore, PrototypeHint, Workbench, WorkbenchReport,
};
use crate::commands::CommandExitError;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;

const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
const MAX_BATCH_JOBS: usize = 128;
const MAX_BATCH_WORKERS: usize = 16;
const MAX_BATCH_REPORT_BYTES: usize = 64 * 1024 * 1024;
const MAX_CHECKPOINT_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchManifest {
    schema_version: u32,
    jobs: Vec<BatchJob>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchAnalysisOptions {
    architecture: Option<String>,
    endianness: Option<String>,
    base_address: Option<u64>,
    file_offset: Option<u64>,
    length: Option<u64>,
    slice_index: Option<usize>,
    #[serde(default)]
    entry_points: Vec<u64>,
    max_functions: Option<usize>,
    max_blocks: Option<usize>,
    max_instructions: Option<usize>,
}

impl BatchAnalysisOptions {
    fn is_empty(&self) -> bool {
        self.architecture.is_none()
            && self.endianness.is_none()
            && self.base_address.is_none()
            && self.file_offset.is_none()
            && self.length.is_none()
            && self.slice_index.is_none()
            && self.entry_points.is_empty()
            && self.max_functions.is_none()
            && self.max_blocks.is_none()
            && self.max_instructions.is_none()
    }

    fn to_request(&self) -> Result<AnalysisRequest, Box<dyn Error>> {
        let mut options = ProjectOptions::default();
        options.architecture = self.architecture.clone();
        options.endianness = self.endianness.clone();
        options.base_address = self.base_address;
        options.file_offset = self.file_offset;
        options.length = self.length;
        options.slice_index = self.slice_index.unwrap_or_default();
        options.entry_points = self.entry_points.clone();
        options.max_functions = self.max_functions.unwrap_or(options.max_functions);
        options.max_blocks = self.max_blocks.unwrap_or(options.max_blocks);
        options.max_instructions = self.max_instructions.unwrap_or(options.max_instructions);
        Ok(options.to_request()?)
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchJob {
    file: Option<PathBuf>,
    project: Option<PathBuf>,
    #[serde(default)]
    analysis: BatchAnalysisOptions,
    #[serde(default = "default_true")]
    decompile: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BatchJobResult {
    index: usize,
    file: String,
    project: Option<String>,
    status: String,
    source_sha256: Option<String>,
    project_sha256: Option<String>,
    analysis: Option<Value>,
    decompilation: Option<Value>,
    error: Option<String>,
}

struct ExecutedJob {
    file: String,
    project_path: Option<PathBuf>,
    source_sha256: String,
    project_sha256: Option<String>,
    analysis: Value,
    decompilation: Option<Value>,
}

#[derive(Clone, Debug, Serialize)]
struct BatchReport {
    schema_version: u32,
    command: &'static str,
    manifest: String,
    manifest_sha256: String,
    worker_count: usize,
    total_jobs: usize,
    successful_jobs: usize,
    failed_jobs: usize,
    cancelled_jobs: usize,
    resumed_jobs: usize,
    results: Vec<BatchJobResult>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CheckpointHeader {
    schema_version: u32,
    record_type: String,
    manifest_sha256: String,
    total_jobs: usize,
}

struct CheckpointWriter {
    file: File,
    bytes_written: u64,
}

impl CheckpointWriter {
    fn create_or_append(path: &Path, header: &CheckpointHeader) -> Result<Self, Box<dyn Error>> {
        if path.exists() {
            let metadata = fs::metadata(path)?;
            if metadata.len() > MAX_CHECKPOINT_BYTES {
                return Err(
                    format!("checkpoint exceeds the {MAX_CHECKPOINT_BYTES}-byte limit").into(),
                );
            }
            let file = OpenOptions::new().append(true).read(true).open(path)?;
            Ok(Self {
                file,
                bytes_written: metadata.len(),
            })
        } else {
            let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
            let mut line = serde_json::to_vec(header)?;
            line.push(b'\n');
            file.write_all(&line)?;
            file.flush()?;
            file.sync_all()?;
            Ok(Self {
                file,
                bytes_written: line.len() as u64,
            })
        }
    }

    fn append(&mut self, result: &BatchJobResult) -> Result<(), Box<dyn Error>> {
        let mut line = serde_json::to_vec(result)?;
        line.push(b'\n');
        let next_size = self
            .bytes_written
            .checked_add(line.len() as u64)
            .ok_or("checkpoint size overflow")?;
        if next_size > MAX_CHECKPOINT_BYTES {
            return Err(format!(
                "checkpoint journal exceeds the {MAX_CHECKPOINT_BYTES}-byte limit"
            )
            .into());
        }
        self.file.write_all(&line)?;
        self.file.flush()?;
        self.file.sync_data()?;
        self.bytes_written = next_size;
        Ok(())
    }
}

pub fn run(
    manifest_path: &Path,
    workers: usize,
    output_path: Option<&Path>,
    ndjson: bool,
    fail_fast: bool,
    checkpoint_path: Option<&Path>,
    json_output: bool,
) -> Result<(), Box<dyn Error>> {
    if !(1..=MAX_BATCH_WORKERS).contains(&workers) {
        return Err(format!("--workers must be between 1 and {MAX_BATCH_WORKERS}").into());
    }
    let metadata = fs::metadata(manifest_path)?;
    if !metadata.is_file() || metadata.len() > MAX_MANIFEST_BYTES {
        return Err(format!(
            "batch manifest must be a regular file no larger than {MAX_MANIFEST_BYTES} bytes"
        )
        .into());
    }
    let manifest_bytes = fs::read(manifest_path)?;
    let manifest_sha256 = sha256(&manifest_bytes);
    let manifest: BatchManifest = serde_json::from_slice(&manifest_bytes)?;
    if manifest.schema_version != 1 {
        return Err(format!(
            "unsupported batch manifest schema_version {}; expected 1",
            manifest.schema_version
        )
        .into());
    }
    if manifest.jobs.is_empty() || manifest.jobs.len() > MAX_BATCH_JOBS {
        return Err(
            format!("batch manifest must contain between 1 and {MAX_BATCH_JOBS} jobs").into(),
        );
    }

    let base_directory = manifest_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    validate_unique_project_destinations(&manifest.jobs, &base_directory)?;

    let checkpoint_header = CheckpointHeader {
        schema_version: 1,
        record_type: "hexforge-batch-checkpoint".to_string(),
        manifest_sha256: manifest_sha256.clone(),
        total_jobs: manifest.jobs.len(),
    };
    let mut resumed = if let Some(path) = checkpoint_path {
        load_checkpoint(path, &checkpoint_header)?
    } else {
        vec![None; manifest.jobs.len()]
    };
    let mut resumed_jobs = 0usize;
    for (index, job) in manifest.jobs.iter().enumerate() {
        if resumed[index]
            .as_ref()
            .is_some_and(|result| checkpoint_result_matches(job, &base_directory, result))
        {
            resumed_jobs += 1;
        } else {
            resumed[index] = None;
        }
    }

    let checkpoint_writer = checkpoint_path
        .map(|path| CheckpointWriter::create_or_append(path, &checkpoint_header))
        .transpose()?;
    let checkpoint_writer = checkpoint_writer.map(Mutex::new);

    let next = AtomicUsize::new(0);
    let cancel_pending = AtomicBool::new(false);
    let slots = Mutex::new(resumed);
    let checkpoint_error = Mutex::new(None::<String>);
    let worker_count = workers.min(manifest.jobs.len());

    std::thread::scope(|scope| {
        for _ in 0..worker_count {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, Ordering::Relaxed);
                if index >= manifest.jobs.len() {
                    break;
                }

                let already_complete = slots
                    .lock()
                    .ok()
                    .and_then(|results| {
                        results[index]
                            .as_ref()
                            .map(|result| result.status == "success")
                    })
                    .unwrap_or(false);
                if already_complete {
                    continue;
                }

                let result = if cancel_pending.load(Ordering::Acquire) {
                    cancelled_result(index, &manifest.jobs[index], &base_directory)
                } else {
                    run_one_job(index, &manifest.jobs[index], &base_directory)
                };

                if fail_fast && result.status == "failed" {
                    cancel_pending.store(true, Ordering::Release);
                }

                if let Ok(mut results) = slots.lock() {
                    results[index] = Some(result.clone());
                } else {
                    cancel_pending.store(true, Ordering::Release);
                    break;
                }

                if let Some(writer) = checkpoint_writer.as_ref() {
                    let write_result = writer
                        .lock()
                        .map_err(|_| "checkpoint writer lock was poisoned".to_string())
                        .and_then(|mut writer| {
                            writer.append(&result).map_err(|error| error.to_string())
                        });
                    if let Err(error) = write_result {
                        if let Ok(mut checkpoint_error) = checkpoint_error.lock() {
                            *checkpoint_error = Some(error);
                        }
                        cancel_pending.store(true, Ordering::Release);
                    }
                }
            });
        }
    });

    if let Some(error) = checkpoint_error
        .into_inner()
        .map_err(|_| "checkpoint error lock was poisoned")?
    {
        return Err(format!("could not persist batch checkpoint: {error}").into());
    }

    let mut results = slots
        .into_inner()
        .map_err(|_| "batch result collection lock was poisoned")?
        .into_iter()
        .enumerate()
        .map(|(index, result)| {
            result.ok_or_else(|| format!("batch worker did not return result for job {index}"))
        })
        .collect::<Result<Vec<_>, _>>()?;

    results.sort_by_key(|result| result.index);
    let successful_jobs = results
        .iter()
        .filter(|result| result.status == "success")
        .count();
    let failed_jobs = results
        .iter()
        .filter(|result| result.status == "failed")
        .count();
    let cancelled_jobs = results
        .iter()
        .filter(|result| result.status == "cancelled")
        .count();
    let report = BatchReport {
        schema_version: 1,
        command: "batch",
        manifest: manifest_path.display().to_string(),
        manifest_sha256,
        worker_count,
        total_jobs: results.len(),
        successful_jobs,
        failed_jobs,
        cancelled_jobs,
        resumed_jobs,
        results,
    };
    let encoded = if ndjson {
        encode_ndjson(&report)?
    } else {
        serde_json::to_vec_pretty(&report)?
    };
    if encoded.len() > MAX_BATCH_REPORT_BYTES {
        return Err(format!(
            "batch report exceeds the {}-byte output limit",
            MAX_BATCH_REPORT_BYTES
        )
        .into());
    }

    if let Some(path) = output_path {
        write_new_file(path, &encoded)?;
    }

    if json_output || ndjson {
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(&encoded)?;
        if !encoded.ends_with(b"\n") {
            stdout.write_all(b"\n")?;
        }
        stdout.flush()?;
    } else {
        println!(
            "Batch complete: {} succeeded, {} failed, {} cancelled, {} resumed ({} total, {} workers).",
            report.successful_jobs,
            report.failed_jobs,
            report.cancelled_jobs,
            report.resumed_jobs,
            report.total_jobs,
            report.worker_count
        );
        for result in &report.results {
            println!(
                "[{}] {} | {}",
                result.status.to_ascii_uppercase(),
                result.file,
                result.error.as_deref().unwrap_or("completed")
            );
        }
        if let Some(path) = output_path {
            println!("JSON report: {}", path.display());
        }
        if let Some(path) = checkpoint_path {
            println!("Checkpoint journal: {}", path.display());
        }
    }

    if failed_jobs > 0 || cancelled_jobs > 0 {
        return Err(Box::new(CommandExitError::new(
            format!(
                "batch completed with {failed_jobs} failed and {cancelled_jobs} cancelled job(s); see the per-job report"
            ),
            3,
        )));
    }
    Ok(())
}

fn sha256(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

fn validate_unique_project_destinations(
    jobs: &[BatchJob],
    base_directory: &Path,
) -> Result<(), Box<dyn Error>> {
    let mut destinations = HashSet::new();
    for job in jobs {
        if let Some(path) = &job.project {
            let path = resolve_path(base_directory, path);
            let identity = fs::canonicalize(&path).unwrap_or(path.clone());
            if !destinations.insert(identity) {
                return Err(format!(
                    "batch manifest uses the same project file more than once: {}",
                    path.display()
                )
                .into());
            }
        }
    }
    Ok(())
}

fn load_checkpoint(
    path: &Path,
    expected_header: &CheckpointHeader,
) -> Result<Vec<Option<BatchJobResult>>, Box<dyn Error>> {
    if !path.exists() {
        return Ok(vec![None; expected_header.total_jobs]);
    }
    let metadata = fs::metadata(path)?;
    if !metadata.is_file() || metadata.len() > MAX_CHECKPOINT_BYTES {
        return Err(format!(
            "checkpoint must be a regular file no larger than {MAX_CHECKPOINT_BYTES} bytes"
        )
        .into());
    }

    let file = File::open(path)?;
    let mut lines = BufReader::new(file).lines();
    let first = lines.next().ok_or("checkpoint is empty")??;
    let header: CheckpointHeader = serde_json::from_str(&first)?;
    if header.schema_version != expected_header.schema_version
        || header.record_type != expected_header.record_type
        || header.manifest_sha256 != expected_header.manifest_sha256
        || header.total_jobs != expected_header.total_jobs
    {
        return Err(
            "checkpoint does not match this manifest's SHA-256, schema, or job count".into(),
        );
    }

    let mut results = vec![None; expected_header.total_jobs];
    for line in lines {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let result: BatchJobResult = serde_json::from_str(&line)?;
        if result.index >= results.len()
            || !matches!(result.status.as_str(), "success" | "failed" | "cancelled")
        {
            return Err("checkpoint contains an invalid job result record".into());
        }
        // Journal entries are append-only; the latest record for an index wins.
        let index = result.index;
        results[index] = Some(result);
    }
    Ok(results)
}

fn checkpoint_result_matches(
    job: &BatchJob,
    base_directory: &Path,
    result: &BatchJobResult,
) -> bool {
    if result.status != "success" {
        return false;
    }
    let Some(expected_sha256) = result.source_sha256.as_deref() else {
        return false;
    };
    let Ok((input, project_path)) = resolve_job_target(job, base_directory) else {
        return false;
    };
    if input.display().to_string() != result.file {
        return false;
    }
    if result.project != project_path.as_ref().map(|path| path.display().to_string()) {
        return false;
    }
    if let Some(project_path) = project_path.as_deref() {
        let Some(expected_project_sha256) = result.project_sha256.as_deref() else {
            return false;
        };
        if !ArtifactFingerprint::capture(project_path)
            .map(|fingerprint| fingerprint.sha256 == expected_project_sha256)
            .unwrap_or(false)
        {
            return false;
        }
    } else if result.project_sha256.is_some() {
        return false;
    }
    ArtifactFingerprint::capture(&input)
        .map(|fingerprint| fingerprint.sha256 == expected_sha256)
        .unwrap_or(false)
}

fn run_one_job(index: usize, job: &BatchJob, base_directory: &Path) -> BatchJobResult {
    match execute_job(job, base_directory) {
        Ok(executed) => BatchJobResult {
            index,
            file: executed.file,
            project: executed.project_path.map(|path| path.display().to_string()),
            status: "success".to_string(),
            source_sha256: Some(executed.source_sha256),
            project_sha256: executed.project_sha256,
            analysis: Some(executed.analysis),
            decompilation: executed.decompilation,
            error: None,
        },
        Err(error) => {
            BatchJobResult {
                index,
                file: job
                    .file
                    .as_ref()
                    .map(|path| resolve_path(base_directory, path).display().to_string())
                    .or_else(|| {
                        job.project
                            .as_ref()
                            .map(|path| resolve_path(base_directory, path).display().to_string())
                    })
                    .unwrap_or_else(|| "<missing file>".to_string()),
                project: job
                    .project
                    .as_ref()
                    .map(|path| resolve_path(base_directory, path).display().to_string()),
                status: "failed".to_string(),
                source_sha256: None,
                project_sha256: None,
                analysis: None,
                decompilation: None,
                error: Some(error.to_string()),
            }
        },
    }
}

fn cancelled_result(index: usize, job: &BatchJob, base_directory: &Path) -> BatchJobResult {
    BatchJobResult {
        index,
        file: job
            .file
            .as_ref()
            .map(|path| resolve_path(base_directory, path).display().to_string())
            .or_else(|| {
                job.project
                    .as_ref()
                    .map(|path| resolve_path(base_directory, path).display().to_string())
            })
            .unwrap_or_else(|| "<missing file>".to_string()),
        project: job
            .project
            .as_ref()
            .map(|path| resolve_path(base_directory, path).display().to_string()),
        status: "cancelled".to_string(),
        source_sha256: None,
        project_sha256: None,
        analysis: None,
        decompilation: None,
        error: Some(
            "not started because --fail-fast or checkpoint persistence stopped dispatch"
                .to_string(),
        ),
    }
}

fn resolve_job_target(
    job: &BatchJob,
    base_directory: &Path,
) -> Result<(PathBuf, Option<PathBuf>), Box<dyn Error>> {
    let project_path = job
        .project
        .as_ref()
        .map(|path| canonicalize_with_context(&resolve_path(base_directory, path)))
        .transpose()?;
    let file_argument = job
        .file
        .as_ref()
        .map(|path| canonicalize_with_context(&resolve_path(base_directory, path)))
        .transpose()?;
    let project = project_path
        .as_deref()
        .map(ProjectStore::load)
        .transpose()?;

    if project.is_some() && !job.analysis.is_empty() {
        return Err("a project-backed batch job cannot override its saved analysis options".into());
    }

    let input = match (file_argument, project.as_ref()) {
        (Some(file), Some(project)) => {
            let target = canonicalize_with_context(Path::new(&project.artifact().path))?;
            if file != target {
                return Err("job file does not match the binary bound to its project".into());
            }
            target
        }
        (None, Some(project)) => canonicalize_with_context(Path::new(&project.artifact().path))?,
        (Some(file), None) => file,
        (None, None) => return Err("batch job requires either file or project".into()),
    };
    Ok((input, project_path))
}

fn execute_job(job: &BatchJob, base_directory: &Path) -> Result<ExecutedJob, Box<dyn Error>> {
    let (input, project_path) = resolve_job_target(job, base_directory)?;
    let before = ArtifactFingerprint::capture(&input)?;
    let mut project = project_path
        .as_deref()
        .map(ProjectStore::load)
        .transpose()?;

    let analysis_result = if let Some(project) = project.as_mut() {
        let result = Workbench::default().analyze_project(project)?;
        if let Some(path) = project_path.as_deref() {
            ProjectStore::save(path, project)?;
        }
        result
    } else {
        let request = job.analysis.to_request()?;
        Workbench::default().analyze_path(&input, &request)?
    };

    let after = ArtifactFingerprint::capture(&input)?;
    if before.sha256 != after.sha256 || before.size_bytes != after.size_bytes {
        return Err("target changed while batch analysis was running; result discarded".into());
    }

    let analysis = analysis_result
        .disassembly
        .as_ref()
        .ok_or("analysis pipeline did not produce a disassembly report")?;
    let analysis_json: Value = serde_json::from_str(&analysis_result.to_json())?;

    let decompilation_json = if job.decompile {
        let hints = project.as_ref().map(project_hints).unwrap_or_default();
        let report = NativeDecompiler.decompile(analysis, &hints);
        let value: Value = serde_json::from_str(&report.to_json())?;
        if let Some(project) = project.as_mut() {
            project.set_decompilation_snapshot(&report)?;
            let path = project_path
                .as_deref()
                .ok_or("project job is missing its project path")?;
            ProjectStore::save(path, project)?;
        }
        Some(value)
    } else {
        None
    };

    let project_sha256 = project_path
        .as_deref()
        .map(ArtifactFingerprint::capture)
        .transpose()?
        .map(|fingerprint| fingerprint.sha256);
    Ok(ExecutedJob {
        file: input.display().to_string(),
        project_path,
        source_sha256: after.sha256,
        project_sha256,
        analysis: analysis_json,
        decompilation: decompilation_json,
    })
}

fn project_hints(project: &Project) -> DecompileHints {
    let mut hints = DecompileHints {
        labels: BTreeMap::new(),
        prototypes: BTreeMap::new(),
        user_structures: project.annotations().structures.clone(),
    };
    for label in &project.annotations().labels {
        hints.labels.insert(label.address, label.name.clone());
    }
    for prototype in &project.annotations().prototypes {
        hints.prototypes.insert(
            prototype.address,
            PrototypeHint {
                calling_convention: prototype.calling_convention.clone(),
                return_type: prototype.return_type.clone(),
                parameters: prototype
                    .parameters
                    .iter()
                    .map(|parameter| (parameter.name.clone(), parameter.type_name.clone()))
                    .collect(),
            },
        );
    }
    hints
}

fn encode_ndjson(report: &BatchReport) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut output = Vec::new();
    serde_json::to_writer(
        &mut output,
        &json!({
            "schema_version": report.schema_version,
            "type": "batch_start",
            "command": report.command,
            "manifest": report.manifest,
            "manifest_sha256": report.manifest_sha256,
            "worker_count": report.worker_count,
            "total_jobs": report.total_jobs
        }),
    )?;
    output.push(b'\n');
    for result in &report.results {
        serde_json::to_writer(
            &mut output,
            &json!({"type": "job_result", "result": result}),
        )?;
        output.push(b'\n');
    }
    serde_json::to_writer(
        &mut output,
        &json!({
            "schema_version": report.schema_version,
            "type": "batch_summary",
            "successful_jobs": report.successful_jobs,
            "failed_jobs": report.failed_jobs,
            "cancelled_jobs": report.cancelled_jobs,
            "resumed_jobs": report.resumed_jobs
        }),
    )?;
    output.push(b'\n');
    Ok(output)
}

fn canonicalize_with_context(path: &Path) -> Result<PathBuf, Box<dyn Error>> {
    fs::canonicalize(path).map_err(|error| {
        Box::new(std::io::Error::new(
            error.kind(),
            format!("cannot resolve '{}': {error}", path.display()),
        )) as Box<dyn Error>
    })
}

fn resolve_path(base_directory: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base_directory.join(path)
    }
}

fn write_new_file(path: &Path, bytes: &[u8]) -> Result<(), Box<dyn Error>> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    file.flush()?;
    file.sync_all()?;
    Ok(())
}

# HexForge Rust Library API

The public library surface is exposed from the `hexforge::api` module. It is designed to let applications, scripts, and later HexForge interfaces reuse the same local parsers and analysis engines as the CLI.

The current API version is `hexforge::api::API_VERSION == 1`. Report payloads carry their own `schema_version`; consumers should check that field before persisting serialized output.

## Built-in workbench

The default `Workbench` uses:
- `ExecutableImageLoader` for PE, ELF, Mach-O, and caller-described raw code images.
- `ImageMetadataArchitectureProvider` for loader-derived architecture, byte order, and pointer width.
- `AnalysisPipeline::standard()` with the Capstone-backed CFG/function analysis pass.

A path-based analysis:

```rust
use hexforge::api::{AnalysisRequest, Workbench, WorkbenchReport};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let workbench = Workbench::default();
    let result = workbench.analyze_path(
        std::path::Path::new("sample.exe"),
        &AnalysisRequest::default(),
    )?;

    println!("{}", result.to_text());
    std::fs::write("analysis.json", result.to_json())?;
    Ok(())
}
```

The same loader and pipeline work with in-memory bytes. Raw inputs must declare their architecture and base address:

```rust
use hexforge::api::{AnalysisRequest, Workbench, WorkbenchReport};
use hexforge::api::model::DisasmArchitecture;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bytes = [0x90, 0x90, 0xC3];
    let request = AnalysisRequest::raw(DisasmArchitecture::X86_64, 0x401000);
    let result = Workbench::default().analyze_bytes("memory-buffer.bin", &bytes, &request)?;
    println!("{}", result.to_json());
    Ok(())
}
```

## Extension contracts

| Contract | Purpose |
| --- | --- |
| `ImageLoader` | Load an `ExecutableImage` from a path or caller-supplied bytes. |
| `ArchitectureProvider` | Resolve a normalized `ArchitectureProfile` for a loaded image. |
| `Disassembler` | Produce an `AnalysisReport` from an image, entry addresses, and analysis limits. |
| `AnalysisPass` | Add a composable pass to an ordered `AnalysisPipeline`. |
| `WorkbenchReport` | Serialize supported results to versioned JSON or text. |

Use `Workbench::new(loader, architecture_provider, pipeline)` to inject alternate components. Custom passes implement `AnalysisPass`, receive an immutable `AnalysisContext`, and write to an `AnalysisResult`. Pass IDs are stable identifiers and duplicate IDs are rejected. A failing pass stops the pipeline and reports the failing pass ID.

The current built-in pass is `DisassemblyPass`. Its output includes the existing instruction, basic-block, function, CFG, and cross-reference models. The same models are re-exported from `hexforge::api::model`; existing lower-level modules remain available for advanced consumers.

## Reports and diagnostics

`AnalysisResult` contains the loaded image metadata, resolved architecture profile, completed pass IDs, typed loader diagnostics, and optional disassembly report. Use `WorkbenchReport::to_json` or `to_text` for serialization.

`StructureReport` also implements `WorkbenchReport`. Load structural reports with `inspect_structures(path)`; the existing bounded parser diagnostics are preserved. Diagnostic codes and severities are evidence about parser validation, not a malware verdict or proof of safety.

## Decompilation (E3)

The decompiler shares the AnalysisReport produced by the built-in Capstone CFG engine. The native backend exposes three serializable intermediate stages:

- **LLIL:** instruction-level operations, operands, branch/call targets, original instruction evidence, and basic-block successors.
- **MLIL:** normalized assignments, expressions, stack/register variables, calls, comparisons, returns, and control-flow operations.
- **HLIL:** C-like statements and pseudocode, including conservative `if`/`else` and pre-tested `while` regions when the CFG proves their shape; ambiguous flow retains labeled blocks and explicit branches.

Native semantic lifting currently targets x86-16/32/64 and a conservative AArch64 subset (common moves, address calculations, arithmetic/bitwise operations, comparisons, memory loads/stores, and conditional branches). The AArch64 lifter uses AAPCS64 x0–x7 argument registers and x0 return values. It infers common register argument locations for the System V and Windows x64 ABIs, plus stack-passed arguments in x86/x64 frame-pointer layouts. Width-based integer types are provisional. MLIL performs conservative block-local constant propagation and folds supported immediate/register arithmetic into assignments and comparisons. Facts are invalidated by calls, opaque instructions and memory writes; they are not propagated across basic-block boundaries, so no value is guessed across a CFG join. Unsupported instructions remain visible as opaque IL rather than being guessed. Other architectures outside those native subsets (including MIPS, PowerPC, ARM32/Thumb, and RISC-V) preserve decoded control flow but retain opaque semantic operations unless the optional Ghidra backend is used.

An optional Ghidra headless adapter provides source-like decompiler output across architectures supported by the installed Ghidra distribution. It has no compile-time dependency. Set HEXFORGE_GHIDRA_HEADLESS or pass the launcher path to GhidraDecompiler::discover; the adapter uses a temporary project, never executes the imported program, terminates on timeout, and caps exported pseudocode/log size. Ghidra must be installed locally.

~~~rust
use hexforge::api::{
    AnalysisRequest, DecompileHints, NativeDecompiler, Workbench,
};
use hexforge::api::model::DisasmArchitecture;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Raw code needs both its architecture and virtual base address.
    let bytes = [0x48, 0x89, 0xF8, 0x48, 0x83, 0xC0, 0x01, 0xC3];
    let mut request = AnalysisRequest::raw(DisasmArchitecture::X86_64, 0x401000);
    request.entries.push(0x401000);

    let analysis = Workbench::default()
        .analyze_bytes("raw-function.bin", &bytes, &request)?;
    let disassembly = analysis.disassembly.as_ref().expect("standard pass");
    let decompiled = NativeDecompiler.decompile(disassembly, &DecompileHints::default());

    println!("{}", decompiled.to_text());
    println!("{}", decompiled.render_stage(hexforge::api::IlStage::Hlil));
    Ok(())
}
~~~

The DecompilationReport has its own schema version and marks complete=false: pseudocode is a reconstruction, not recovered source. DecompileHints accepts project labels and user-defined function prototypes. Project-backed CLI decompilation persists the decompilation report against the project's current target SHA-256; changing the target invalidates both analysis and decompilation snapshots.

The public native types include IlOperand, LlilOperation, MlilOperation, IlVariable, LowLevelFunction, MediumLevelFunction, HighLevelFunction, StructuredControlRegion, and DecompiledFunction. Structured regions include their header, condition, arm block lists, join/exit address, and confidence. Consumers can inspect the stages separately or serialize the complete report with DecompilationReport::to_json.

## Copy-only patching

The patch API is active, not read-only. `PatchSet` accepts same-length byte replacements and applies them to a new output file:

```rust
use hexforge::api::{PatchOperation, PatchSet, WorkbenchReport, apply_patch_copy};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut patches = PatchSet::new();
    patches.push(PatchOperation::replace_guarded(
        0x120,
        vec![0x75],
        vec![0xEB],
    )?)?;

    let report = apply_patch_copy(
        std::path::Path::new("original.bin"),
        std::path::Path::new("patched-copy.bin"),
        &patches,
    )?;
    println!("{}", report.to_json());
    Ok(())
}
```

Patch guarantees and boundaries:
- The source is opened for reading and is never modified.
- Output uses exclusive create semantics; existing destinations are never overwritten.
- Expected-byte guards are checked before output creation and checked again while copying.
- Empty, overlapping, overflowed, out-of-bounds, or mismatched guarded ranges are rejected.
- Replacements do not insert or remove bytes; output length remains equal to input length.
- A patch set is capped at 4,096 operations and 1 MiB of replacement payload.
- Input is copied in bounded 64 KiB chunks. The output is flushed, synced, re-read, and SHA-256 verified before a successful report is returned.
- A failed write or verification removes the incomplete output where possible.

Use `PatchOperation::replace` for an unguarded replacement or `replace_guarded` to bind a patch to expected source bytes. Expected-byte guards are recommended for reproducible patch workflows.

## Persistent projects and annotations (E2)

A project is a versioned `.hfp` document managed by `ProjectStore`. It is not just a saved report: it binds annotations and analysis settings to a target artifact fingerprint and records the history needed to resume a review.

Create and analyze a project:

```rust
use hexforge::api::{
    FunctionLabel, Project, ProjectOptions, ProjectStore, Workbench,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let binary = std::path::Path::new("sample.exe");
    let project_path = std::path::Path::new("sample.hfp");
    let mut project = Project::create_for_file(
        "sample review",
        binary,
        ProjectOptions::default(),
    )?;

    project.upsert_label(FunctionLabel {
        address: 0x401000,
        name: "application_entry".to_string(),
    })?;

    Workbench::default().analyze_project(&mut project)?;
    ProjectStore::create(project_path, &mut project)?;

    // Later sessions load the document and its saved annotations/report.
    let mut reopened = ProjectStore::load(project_path)?;
    assert!(reopened.analysis_is_current());
    reopened.set_name("sample review - annotated")?;
    ProjectStore::save(project_path, &mut reopened)?;
    Ok(())
}
```

Project contents include:
- Project ID, name, created/updated timestamps, and monotonically increasing revision.
- Target path, byte length, and SHA-256 fingerprint.
- Disassembly options, selected ranges/slices, entry points, and bounded analysis limits.
- User labels, address/file-offset comments, bookmarks, function prototypes, structure layouts, and manual cross-references.
- Saved JSON analysis snapshot with its captured artifact hash and completed analysis-pass IDs.
- Prior artifact fingerprints after an explicit target update.
- Patch history with source/output SHA-256, output path, changed-byte count, guarded source bytes, and replacement bytes.

Parser-derived functions and cross-references are stored in the analysis snapshot. User annotations are stored separately, so a new analysis does not silently replace human labels, comments, prototypes, structures, or manual xrefs.

### Target identity and stale analysis

The path is a locator, not an identity. `Project::verify_target` recalculates the current file length and SHA-256. `Workbench::analyze_project` refuses to analyze a target that no longer matches the saved fingerprint.

For a moved but byte-identical file, call `Project::relink_target`. It requires an exact size and hash match. For an intentionally updated binary, call `Project::accept_changed_target`; the previous fingerprint is added to artifact history and the previous analysis snapshot is invalidated. User annotations remain available but should be reviewed because their addresses may no longer correspond to the new binary.

### Save, conflict, and migration behavior

- Current project schema version: `1`. Files larger than 16 MiB are rejected before parsing; serialized projects are subject to the same cap.
- Schema version `0` is migrated in memory to version 1. Its supported legacy shape has `name` and an `artifact` object containing `path`, `size_bytes`, and `sha256`. Saving the loaded project writes version 1.
- Unknown future schema versions, malformed JSON, invalid fingerprints, overlapping structure fields, invalid annotation locations, and resource-limit violations are rejected.
- New project paths use create-new semantics and never overwrite existing files.
- Updates use a sibling lock file, a same-directory temporary file, and atomic replacement. A loaded project carries the digest of the bytes it was loaded from; a save is rejected when another writer changed the file. Reload and merge the other writer's changes before retrying.
- Save-as requires a new destination. Existing project paths are not overwritten accidentally by copying another in-memory project over them.

`ProjectOptions` can be converted from/to `AnalysisRequest`, which keeps the project settings aligned with the same workbench pipeline. `Project::record_patch` accepts a `PatchReport` and its `PatchSet` only when the source fingerprint and actual output file match the report; it records patch provenance but never embeds or modifies the target binary.

## E2 completion boundary

E2 provides persistent project files, versioned schema migration, target fingerprints/relink/update handling, reproducible analysis settings and snapshots, annotation collections and CRUD operations, patch provenance, conflict-safe persistence, CLI workflows, and corruption/concurrency/resource-limit tests. Decompiler IR and pseudocode (E3), interactive TUI (E4), and advanced integrations (E5) remain separate phases.

## Resource and safety model

The built-in image loader retains the existing executable-image input cap and parser bounds. Disassembly limits are controlled with `AnalysisLimits`. Custom loaders and passes are responsible for equivalent resource bounds when processing untrusted input.

The API does not execute loaded samples, open remote connections, upload artifacts, or change source files. Runtime execution remains an explicit separate QEMU sandbox workflow in the CLI.

## E1 and E2 completion boundary

E1 establishes the public loader, architecture, disassembly, analysis-pass, model, report, and patching contracts. E2 adds persistent projects, annotations, snapshots, artifact identity and patch provenance as described above. Neither phase includes decompiler IR and pseudocode (E3), interactive TUI (E4), or the advanced analysis and integration suite (E5).

## Ground-truth confidence evaluation (D8)

The lower-level `hexforge::disasm::calibration` module evaluates D6 function-boundary and reference scores against independently supplied labels. It does not change D6 scoring or interpret a score as a probability.

```rust
use hexforge::disasm::calibration::CalibrationDataset;

fn evaluate_labels(json: &str) -> Result<String, String> {
    let dataset = CalibrationDataset::from_json(json)?;
    let report = dataset.evaluate();
    Ok(report.json().to_json())
}
```

The version-1 dataset parser is bounded and rejects unknown fields, duplicate identifiers, unsupported schema versions, and scores above 100. Reports include ROC-AUC, average precision, empirical score-band correctness with Wilson intervals, threshold metrics, and separate function/reference ranking summaries. A report marked `reviewable_not_calibrated` has only met a minimum sample-count gate; it is not evidence that scores are probabilities or that the methodology is fully calibrated. See [Confidence Calibration](CONFIDENCE_CALIBRATION.md) for the dataset contract and independent-label protocol.

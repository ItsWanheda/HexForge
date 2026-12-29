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

## Resource and safety model

The built-in image loader retains the existing executable-image input cap and parser bounds. Disassembly limits are controlled with `AnalysisLimits`. Custom loaders and passes are responsible for equivalent resource bounds when processing untrusted input.

The API does not execute loaded samples, open remote connections, upload artifacts, or change source files. Runtime execution remains an explicit separate QEMU sandbox workflow in the CLI.

## E1 completion boundary

E1 establishes the public loader, architecture, disassembly, analysis-pass, model, report, and patching contracts. It does not include project/session persistence (E2), decompiler IR and pseudocode (E3), interactive TUI (E4), or the advanced analysis and integration suite (E5). Those phases remain separate and will not be marked complete by the existence of these interfaces.

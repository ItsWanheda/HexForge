//! CLI entry point for native and Ghidra-backed decompilation.

use crate::api::{AnalysisRequest, ImageLoadOptions};
use crate::api::{
    DecompileHints, GhidraDecompiler, IlStage, NativeDecompiler, Project, ProjectStore,
    PrototypeHint, Workbench,
};
use crate::cli::{DecompileOutput, DecompilerEngineChoice, DisasmArch, Endian};
use crate::disasm::model::AnalysisLimits;
use crate::formats::model::Endianness;
use std::collections::BTreeMap;
use std::error::Error;
use std::path::{Path, PathBuf};

pub struct DecompileOptions {
    pub file: Option<PathBuf>,
    pub project: Option<PathBuf>,
    pub architecture: Option<DisasmArch>,
    pub endian: Option<Endian>,
    pub base_address: Option<u64>,
    pub function_address: Option<u64>,
    pub offset: Option<u64>,
    pub length: Option<u64>,
    pub slice_index: usize,
    pub max_functions: usize,
    pub max_blocks: usize,
    pub max_instructions: usize,
    pub engine: DecompilerEngineChoice,
    pub ghidra_headless: Option<PathBuf>,
    pub timeout_seconds: u64,
    pub output: DecompileOutput,
}

pub fn run(options: DecompileOptions, json_output: bool) -> Result<(), Box<dyn Error>> {
    if !(1..=16_384).contains(&options.max_functions) {
        return Err("--max-functions must be between 1 and 16,384".into());
    }
    if !(1..=65_536).contains(&options.max_blocks) {
        return Err("--max-blocks must be between 1 and 65,536".into());
    }
    if !(1..=2_000_000).contains(&options.max_instructions) {
        return Err("--max-instructions must be between 1 and 2,000,000".into());
    }
    let mut project = options
        .project
        .as_deref()
        .map(ProjectStore::load)
        .transpose()?;
    let input = match (options.file, project.as_ref()) {
        (Some(file), Some(project)) => {
            let selected = std::fs::canonicalize(&file)?;
            let target = std::fs::canonicalize(Path::new(&project.artifact().path))?;
            if selected != target {
                return Err("the --file path does not match the binary bound to --project".into());
            }
            file
        }
        (None, Some(project)) => PathBuf::from(&project.artifact().path),
        (Some(file), None) => file,
        (None, None) => return Err("provide a binary file or --project".into()),
    };

    let mut request = if let Some(project) = project.as_ref() {
        let verification = project.verify_target()?;
        if !verification.matches {
            return Err("project target changed; relink or explicitly accept the target before decompilation".into());
        }
        project.analysis_request()?
    } else {
        let mut image_options = ImageLoadOptions::default();
        image_options.architecture = options.architecture.map(Into::into);
        image_options.endianness = options.endian.map(|value| match value {
            Endian::Little => Endianness::Little,
            Endian::Big => Endianness::Big,
        });
        image_options.base_address = options.base_address;
        image_options.file_offset = options.offset;
        image_options.length = options.length;
        image_options.slice_index = options.slice_index;
        AnalysisRequest {
            image_options,
            entries: Vec::new(),
            limits: AnalysisLimits {
                max_functions: options.max_functions,
                max_blocks: options.max_blocks,
                max_instructions: options.max_instructions,
            },
        }
    };
    if let Some(address) = options.function_address {
        if !request.entries.contains(&address) {
            request.entries.push(address);
        }
    }

    let analysis = Workbench::default().analyze_path(&input, &request)?;
    if let Some(project) = project.as_mut() {
        let after = project.verify_target()?;
        if !after.matches {
            return Err(
                "project target changed during analysis; decompilation was discarded".into(),
            );
        }
        if let Some(disassembly) = analysis.disassembly.as_ref() {
            project.set_analysis_snapshot(disassembly, analysis.completed_passes.clone())?;
        }
    }
    let analysis_report = analysis
        .disassembly
        .as_ref()
        .ok_or("the selected analysis pipeline did not produce a disassembly report")?;

    let wants_il = !matches!(options.output, DecompileOutput::C);
    if wants_il && matches!(options.engine, DecompilerEngineChoice::Ghidra) {
        return Err("LLIL, MLIL, and HLIL views are provided by the native engine; use --engine native or --engine auto for an IL stage".into());
    }

    let hints = project.as_ref().map(project_hints).unwrap_or_default();
    let selected_engine = if wants_il {
        DecompilerEngineChoice::Native
    } else {
        options.engine
    };
    let mut report = match selected_engine {
        DecompilerEngineChoice::Native => NativeDecompiler.decompile(analysis_report, &hints),
        DecompilerEngineChoice::Ghidra => {
            let ghidra = GhidraDecompiler::discover(options.ghidra_headless.as_deref())?;
            ghidra.decompile(
                &input,
                analysis_report,
                options.function_address,
                request.limits.max_functions,
                options.timeout_seconds,
            )?
        }
        DecompilerEngineChoice::Auto => {
            match GhidraDecompiler::discover(options.ghidra_headless.as_deref()) {
                Ok(ghidra) => match ghidra.decompile(
                    &input,
                    analysis_report,
                    options.function_address,
                    request.limits.max_functions,
                    options.timeout_seconds,
                ) {
                    Ok(report) => report,
                    Err(error) => {
                        let mut report = NativeDecompiler.decompile(analysis_report, &hints);
                        report.diagnostics.push(format!("automatic Ghidra decompilation failed; native IL was used instead: {error}"));
                        report
                    }
                },
                Err(error) => {
                    let mut report = NativeDecompiler.decompile(analysis_report, &hints);
                    report.diagnostics.push(format!(
                        "Ghidra was not available; native IL was used instead: {error}"
                    ));
                    report
                }
            }
        }
    };

    if let Some(project) = project.as_mut() {
        let after = project.verify_target()?;
        if !after.matches {
            return Err("project target changed during decompilation; result was discarded".into());
        }
    }
    if let Some(address) = options.function_address {
        report
            .functions
            .retain(|function| function.address == address);
        if report.functions.is_empty() {
            return Err(
                format!("no decompilation result was produced for function 0x{address:X}").into(),
            );
        }
    }

    if let Some(project) = project.as_mut() {
        project.set_decompilation_snapshot(&report)?;
        let project_path = options
            .project
            .as_deref()
            .ok_or("internal error: project session has no storage path")?;
        ProjectStore::save(project_path, project)?;
    }

    if json_output {
        println!("{}", report.to_json());
    } else {
        match options.output {
            DecompileOutput::C => print!("{}", report.to_text()),
            DecompileOutput::Llil => println!("{}", report.render_stage(IlStage::Llil)),
            DecompileOutput::Mlil => println!("{}", report.render_stage(IlStage::Mlil)),
            DecompileOutput::Hlil => println!("{}", report.render_stage(IlStage::Hlil)),
        }
    }
    Ok(())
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

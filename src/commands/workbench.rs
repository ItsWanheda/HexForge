//! Project-backed, line-oriented interactive reverse-engineering workbench.
//!
//! The shell is intentionally dependency-free and works in PowerShell, Windows
//! Terminal, and Unix terminals. Mutations are persisted to the project; binary
//! edits are always guarded and written to a new copy.

use crate::api::{
    DecompileHints, DecompiledFunction, FunctionLabel, FunctionPrototype, NativeDecompiler,
    PatchOperation, PatchSet, Project, ProjectBookmark, ProjectStore, PrototypeHint,
    PrototypeParameter, StructureDefinition, Workbench,
};
use crate::disasm::model::{AnalysisReport, CrossReference};
use std::collections::{BTreeMap, HashSet};
use std::error::Error;
use std::io::{self, BufRead, Write};
use std::path::Path;

const MAX_COMMAND_LINE_BYTES: usize = 4096;
const MAX_DISPLAY_INSTRUCTIONS: usize = 2000;

pub fn run(project_path: &Path, json_output: bool) -> Result<(), Box<dyn Error>> {
    if json_output {
        return Err("workbench is interactive; remove --json".into());
    }

    let mut project = ProjectStore::load(project_path)?;
    let verification = project.verify_target()?;
    if !verification.matches {
        return Err(
            "project target no longer matches its saved fingerprint; use project relink or accept-target before opening the workbench"
                .into(),
        );
    }

    println!("Loading project and running bounded analysis...");
    let result = Workbench::default().analyze_project(&mut project)?;
    let analysis = result
        .disassembly
        .clone()
        .ok_or("analysis pipeline did not produce a disassembly report")?;
    let mut decompilation = refresh_decompilation(&mut project, &analysis)?;
    ProjectStore::save(project_path, &mut project)?;

    let mut selected = analysis.functions.first().map(|function| function.address);
    print_banner(&project, &analysis, selected);
    print_help();

    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let stdout = io::stdout();
    let mut output = stdout.lock();
    let mut line = String::new();

    loop {
        write!(output, "hexforge> ")?;
        output.flush()?;
        line.clear();
        let read = reader.read_line(&mut line)?;
        if read == 0 {
            writeln!(output, "Leaving workbench.")?;
            break;
        }
        if read > MAX_COMMAND_LINE_BYTES {
            writeln!(
                output,
                "Command exceeds the {MAX_COMMAND_LINE_BYTES}-byte limit."
            )?;
            continue;
        }
        let input = line.trim();
        if input.is_empty() {
            continue;
        }
        let (command, arguments) = split_command(input);
        match command {
            "help" | "?" => print_help(),
            "quit" | "exit" | "q" => {
                writeln!(output, "Leaving workbench.")?;
                break;
            }
            "status" => print_status(&project, &analysis, selected),
            "functions" | "funcs" => {
                list_functions(&analysis, &decompilation.functions, arguments.unwrap_or(""))
            }
            "select" => {
                let Some(value) = arguments else {
                    writeln!(output, "Usage: select <function-address>")?;
                    continue;
                };
                match parse_address(value) {
                    Ok(address)
                        if analysis
                            .functions
                            .iter()
                            .any(|function| function.address == address) =>
                    {
                        selected = Some(address);
                        if let Some(function) = selected_function(&analysis, selected) {
                            let name = selected_decompiled(&decompilation.functions, selected)
                                .map(|item| item.name.as_str())
                                .unwrap_or(function.name.as_str());
                            writeln!(output, "Selected {name} at 0x{:X}.", function.address)?;
                        }
                    }
                    Ok(address) => {
                        writeln!(output, "No discovered function starts at 0x{address:X}.")?
                    }
                    Err(error) => writeln!(output, "{error}")?,
                }
            }
            "disasm" | "asm" => {
                let Some(function) = require_selected(&analysis, selected, &mut output)? else {
                    continue;
                };
                render_disassembly(function, &mut output)?;
            }
            "decompile" | "c" => {
                if let Some(function) = selected_decompiled(&decompilation.functions, selected) {
                    writeln!(output, "{}", function.pseudocode)?;
                } else {
                    writeln!(output, "No decompilation exists for the selected function.")?;
                }
            }
            "llil" | "mlil" | "hlil" => {
                let Some(function) = selected_decompiled(&decompilation.functions, selected) else {
                    writeln!(output, "No decompilation exists for the selected function.")?;
                    continue;
                };
                let value = match command {
                    "llil" => &function.llil,
                    "mlil" => &function.mlil,
                    _ => &function.hlil,
                };
                match value {
                    Some(value) => writeln!(output, "{}", serde_json::to_string_pretty(value)?)?,
                    None => writeln!(
                        output,
                        "{command} is unavailable for this decompiler backend."
                    )?,
                }
            }
            "xrefs" => {
                let Some(function) = require_selected(&analysis, selected, &mut output)? else {
                    continue;
                };
                list_cross_references(&analysis, function, &mut output)?;
            }
            "comments" => list_comments(&project, &mut output)?,
            "bookmarks" => list_bookmarks(&project, &mut output)?,
            "search" => {
                let Some(query) = arguments.map(str::trim).filter(|value| !value.is_empty()) else {
                    writeln!(output, "Usage: search <function-name|mnemonic|operand>")?;
                    continue;
                };
                search_analysis(&analysis, &decompilation.functions, query, &mut output)?;
            }
            "structures" => list_structures(&project, &mut output)?,
            "structure" => {
                let Some(path) = arguments.map(str::trim).filter(|value| !value.is_empty()) else {
                    writeln!(output, "Usage: structure <structure-definition.json>")?;
                    continue;
                };
                let definition_path = Path::new(unquote_path(path));
                let metadata = std::fs::metadata(definition_path)?;
                if metadata.len() > 1024 * 1024 {
                    writeln!(output, "Structure JSON exceeds the 1 MiB input limit.")?;
                    continue;
                }
                let bytes = std::fs::read(definition_path)?;
                let structure: StructureDefinition = match serde_json::from_slice(&bytes) {
                    Ok(structure) => structure,
                    Err(error) => {
                        writeln!(output, "Invalid structure JSON: {error}")?;
                        continue;
                    }
                };
                let structure_name = structure.name.clone();
                project.upsert_structure(structure)?;
                decompilation = refresh_decompilation(&mut project, &analysis)?;
                ProjectStore::save(project_path, &mut project)?;
                writeln!(
                    output,
                    "Structure '{structure_name}' saved; decompilation refreshed."
                )?;
            }
            "uncomment" => {
                let Some(id) = arguments.map(str::trim).filter(|value| !value.is_empty()) else {
                    writeln!(output, "Usage: uncomment <comment-id>")?;
                    continue;
                };
                let removed = project.remove_comment(id);
                ProjectStore::save(project_path, &mut project)?;
                writeln!(
                    output,
                    "Comment {}.",
                    if removed { "removed" } else { "not found" }
                )?;
            }
            "unbookmark" => {
                let Some(value) = arguments else {
                    writeln!(output, "Usage: unbookmark <address>")?;
                    continue;
                };
                let address = match parse_address(value) {
                    Ok(address) => address,
                    Err(error) => {
                        writeln!(output, "{error}")?;
                        continue;
                    }
                };
                let removed = project.remove_bookmark(address);
                ProjectStore::save(project_path, &mut project)?;
                writeln!(
                    output,
                    "Bookmark {}.",
                    if removed { "removed" } else { "not found" }
                )?;
            }
            "label" => {
                let Some(name) = arguments.map(str::trim).filter(|value| !value.is_empty()) else {
                    writeln!(output, "Usage: label <new-function-name>")?;
                    continue;
                };
                let Some(address) = selected else {
                    writeln!(output, "Select a function first.")?;
                    continue;
                };
                project.upsert_label(FunctionLabel {
                    address,
                    name: name.to_string(),
                })?;
                decompilation = refresh_decompilation(&mut project, &analysis)?;
                ProjectStore::save(project_path, &mut project)?;
                writeln!(output, "Label saved; pseudocode refreshed.")?;
                write_selected_pseudocode(&decompilation.functions, selected, &mut output)?;
            }
            "comment" => {
                let Some(value) = arguments else {
                    writeln!(output, "Usage: comment <address> <text>")?;
                    continue;
                };
                let Some((address, text)) = split_first_token(value) else {
                    writeln!(output, "Usage: comment <address> <text>")?;
                    continue;
                };
                let address = match parse_address(address) {
                    Ok(address) => address,
                    Err(error) => {
                        writeln!(output, "{error}")?;
                        continue;
                    }
                };
                if text.trim().is_empty() {
                    writeln!(output, "Comment text cannot be empty.")?;
                    continue;
                }
                let id = project.add_comment(Some(address), None, text.trim())?;
                ProjectStore::save(project_path, &mut project)?;
                writeln!(output, "Comment saved ({id}).")?;
            }
            "bookmark" => {
                let Some(value) = arguments else {
                    writeln!(output, "Usage: bookmark <address> <title> [note]")?;
                    continue;
                };
                let Some((address_text, remainder)) = split_first_token(value) else {
                    writeln!(output, "Usage: bookmark <address> <title> [note]")?;
                    continue;
                };
                let Some((title, note)) = split_first_token(remainder) else {
                    writeln!(output, "Usage: bookmark <address> <title> [note]")?;
                    continue;
                };
                let address = match parse_address(address_text) {
                    Ok(address) => address,
                    Err(error) => {
                        writeln!(output, "{error}")?;
                        continue;
                    }
                };
                project.upsert_bookmark(ProjectBookmark {
                    address,
                    title: title.to_string(),
                    note: note.trim().to_string(),
                    created_at_ms: 0,
                })?;
                ProjectStore::save(project_path, &mut project)?;
                writeln!(output, "Bookmark saved at 0x{address:X}.")?;
            }
            "prototype" => {
                let Some(value) = arguments else {
                    writeln!(
                        output,
                        "Usage: prototype <return-type> <calling-convention> [name:type ...]"
                    )?;
                    continue;
                };
                let Some(address) = selected else {
                    writeln!(output, "Select a function first.")?;
                    continue;
                };
                match parse_prototype(value) {
                    Ok((return_type, calling_convention, parameters)) => {
                        project.upsert_prototype(FunctionPrototype {
                            address,
                            calling_convention,
                            return_type,
                            parameters,
                        })?;
                        decompilation = refresh_decompilation(&mut project, &analysis)?;
                        ProjectStore::save(project_path, &mut project)?;
                        writeln!(output, "Prototype saved; pseudocode refreshed.")?;
                        write_selected_pseudocode(&decompilation.functions, selected, &mut output)?;
                    }
                    Err(error) => writeln!(output, "{error}")?,
                }
            }
            "patch" => {
                let Some(value) = arguments else {
                    writeln!(output, "Usage: patch <file-offset> <expected-hex> <replacement-hex> <new-output-path>")?;
                    continue;
                };
                match apply_guarded_patch(&mut project, project_path, value) {
                    Ok(report) => {
                        writeln!(
                            output,
                            "Verified copy created: {} | {} bytes changed | SHA-256 {}",
                            report.output_path.display(),
                            report.changed_bytes,
                            report.sha256_after
                        )?;
                    }
                    Err(error) => writeln!(output, "Patch rejected: {error}")?,
                }
            }
            "verify" => {
                let verification = project.verify_target()?;
                if verification.matches {
                    writeln!(
                        output,
                        "Target fingerprint matches (SHA-256 {}).",
                        verification.observed_sha256
                    )?;
                } else {
                    writeln!(
                        output,
                        "TARGET MISMATCH: use project relink or accept-target before continuing."
                    )?;
                }
            }
            "save" => {
                ProjectStore::save(project_path, &mut project)?;
                writeln!(output, "Project saved (revision {}).", project.revision())?;
            }
            other => writeln!(output, "Unknown command '{other}'. Type 'help'.")?,
        }
    }

    Ok(())
}

fn print_banner(project: &Project, analysis: &AnalysisReport, selected: Option<u64>) {
    println!();
    println!("HEXFORGE WORKBENCH");
    println!("Project : {} ({})", project.name(), project.id());
    println!("Target  : {}", project.artifact().path);
    println!(
        "Image   : {} | {} | {:?}",
        analysis.format,
        analysis.architecture.label(),
        analysis.endianness
    );
    println!(
        "Analysis: {} functions | {} instructions | {} xrefs",
        analysis.functions.len(),
        analysis
            .functions
            .iter()
            .map(|function| function.instruction_count())
            .sum::<usize>(),
        analysis.cross_references.len()
    );
    if let Some(address) = selected {
        println!("Selected: 0x{address:X}");
    }
    println!();
}

fn print_help() {
    println!("Commands:");
    println!("  functions [filter]       list functions; optional case-insensitive name filter");
    println!("  select <address>         select a function by entry address");
    println!("  disasm                   show decoded instructions for the selected function");
    println!("  decompile                show pseudocode for the selected function");
    println!("  llil | mlil | hlil        inspect one intermediate-IL stage as JSON");
    println!("  xrefs                    show references entering/leaving the selected function");
    println!("  label <name>             save a function label and refresh pseudocode");
    println!("  prototype <ret> <cc> [name:type ...]  override the selected function signature");
    println!("  comment <address> <text> persist a virtual-address comment");
    println!("  bookmark <address> <title> [note]     save a project bookmark");
    println!("  search <query>            search function names, mnemonics, and operands");
    println!("  comments | bookmarks     list persistent annotations");
    println!("  structure <json>         import a bounded user structure definition (quote paths with spaces)");
    println!("  structures               list saved user structures");
    println!("  uncomment <id>           remove a comment");
    println!("  unbookmark <address>     remove a bookmark");
    println!("  patch <offset> <expect> <bytes> <out> guarded patch to a new, verified copy");
    println!(
        "  verify | status | save   verify the target, show session status, or persist the project"
    );
    println!("  help | quit              show this help or leave the workbench");
}

fn print_status(project: &Project, analysis: &AnalysisReport, selected: Option<u64>) {
    let verification = project.verify_target();
    println!(
        "Project: {} | revision {}",
        project.name(),
        project.revision()
    );
    println!(
        "Analysis snapshot current: {}",
        project.analysis_is_current()
    );
    println!(
        "Decompilation snapshot current: {}",
        project.decompilation_is_current()
    );
    println!(
        "Target status: {}",
        match verification {
            Ok(value) if value.matches => "verified",
            Ok(_) => "MISMATCH",
            Err(_) => "unavailable",
        }
    );
    println!(
        "Functions: {} | xrefs: {}",
        analysis.functions.len(),
        analysis.cross_references.len()
    );
    println!(
        "Selected: {}",
        selected
            .map(|value| format!("0x{value:X}"))
            .unwrap_or_else(|| "none".to_string())
    );
}

fn list_functions(analysis: &AnalysisReport, decompiled: &[DecompiledFunction], filter: &str) {
    let filter = filter.to_ascii_lowercase();
    println!(
        "{:<18} {:<9} {:<8} {:<12} {}",
        "ADDRESS", "BLOCKS", "INSNS", "CONFIDENCE", "FUNCTION"
    );
    for function in &analysis.functions {
        let name = selected_decompiled(decompiled, Some(function.address))
            .map(|item| item.name.as_str())
            .unwrap_or(function.name.as_str());
        if !filter.is_empty() && !name.to_ascii_lowercase().contains(&filter) {
            continue;
        }
        println!(
            "0x{:<16X} {:<9} {:<8} {:<12} {}",
            function.address,
            function.blocks.len(),
            function.instruction_count(),
            function.discovery_confidence(),
            name
        );
    }
}

fn selected_function<'a>(
    analysis: &'a AnalysisReport,
    selected: Option<u64>,
) -> Option<&'a crate::disasm::model::Function> {
    let address = selected?;
    analysis
        .functions
        .iter()
        .find(|function| function.address == address)
}

fn selected_decompiled<'a>(
    functions: &'a [DecompiledFunction],
    selected: Option<u64>,
) -> Option<&'a DecompiledFunction> {
    let address = selected?;
    functions
        .iter()
        .find(|function| function.address == address)
}

fn require_selected<'a, W: Write>(
    analysis: &'a AnalysisReport,
    selected: Option<u64>,
    output: &mut W,
) -> Result<Option<&'a crate::disasm::model::Function>, Box<dyn Error>> {
    let Some(function) = selected_function(analysis, selected) else {
        writeln!(output, "Select a function first.")?;
        return Ok(None);
    };
    Ok(Some(function))
}

fn render_disassembly<W: Write>(
    function: &crate::disasm::model::Function,
    output: &mut W,
) -> Result<(), Box<dyn Error>> {
    writeln!(
        output,
        "{} at 0x{:X} | {} | {} blocks",
        function.name,
        function.address,
        function.discovery_confidence(),
        function.blocks.len()
    )?;
    let mut emitted = 0usize;
    for block in &function.blocks {
        writeln!(output, "\nloc_{:X}:", block.start)?;
        for instruction in &block.instructions {
            if emitted >= MAX_DISPLAY_INSTRUCTIONS {
                writeln!(
                    output,
                    "... display capped at {MAX_DISPLAY_INSTRUCTIONS} instructions"
                )?;
                return Ok(());
            }
            let bytes = instruction
                .bytes
                .iter()
                .map(|byte| format!("{byte:02X}"))
                .collect::<Vec<_>>()
                .join(" ");
            writeln!(
                output,
                "  {:016X}  {:<32} {:<10} {}",
                instruction.address, bytes, instruction.mnemonic, instruction.operands
            )?;
            emitted += 1;
        }
        if !block.successors.is_empty() {
            writeln!(
                output,
                "    -> {}",
                block
                    .successors
                    .iter()
                    .map(|address| format!("0x{address:X}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            )?;
        }
    }
    Ok(())
}

fn list_cross_references<W: Write>(
    analysis: &AnalysisReport,
    function: &crate::disasm::model::Function,
    output: &mut W,
) -> Result<(), Box<dyn Error>> {
    let addresses: HashSet<u64> = function
        .blocks
        .iter()
        .flat_map(|block| {
            block
                .instructions
                .iter()
                .map(|instruction| instruction.address)
        })
        .collect();
    let references: Vec<&CrossReference> = analysis
        .cross_references
        .iter()
        .filter(|reference| addresses.contains(&reference.from) || reference.to == function.address)
        .collect();
    if references.is_empty() {
        writeln!(output, "No cross-references found for {}.", function.name)?;
        return Ok(());
    }
    for reference in references {
        writeln!(
            output,
            "0x{:X} -> 0x{:X} | {}{}",
            reference.from,
            reference.to,
            reference.kind.label(),
            reference
                .target_name
                .as_ref()
                .map(|name| format!(" | {name}"))
                .unwrap_or_default()
        )?;
    }
    Ok(())
}

fn search_analysis<W: Write>(
    analysis: &AnalysisReport,
    decompiled: &[DecompiledFunction],
    query: &str,
    output: &mut W,
) -> Result<(), Box<dyn Error>> {
    const MAX_MATCHES: usize = 1000;
    let query = query.to_ascii_lowercase();
    let mut matches = 0usize;
    for function in &analysis.functions {
        let display_name = selected_decompiled(decompiled, Some(function.address))
            .map(|item| item.name.as_str())
            .unwrap_or(function.name.as_str());
        if display_name.to_ascii_lowercase().contains(&query) {
            writeln!(
                output,
                "FUNCTION 0x{:X} | {}",
                function.address, display_name
            )?;
            matches += 1;
        }
        for block in &function.blocks {
            for instruction in &block.instructions {
                if instruction.mnemonic.to_ascii_lowercase().contains(&query)
                    || instruction.operands.to_ascii_lowercase().contains(&query)
                {
                    writeln!(
                        output,
                        "0x{:016X} | {} {} | {}",
                        instruction.address,
                        instruction.mnemonic,
                        instruction.operands,
                        display_name
                    )?;
                    matches += 1;
                    if matches >= MAX_MATCHES {
                        writeln!(output, "Search capped at {MAX_MATCHES} matches.")?;
                        return Ok(());
                    }
                }
            }
        }
        if matches >= MAX_MATCHES {
            writeln!(output, "Search capped at {MAX_MATCHES} matches.")?;
            return Ok(());
        }
    }
    if matches == 0 {
        writeln!(output, "No matches for '{query}'.")?;
    } else {
        writeln!(output, "{matches} match(es).")?;
    }
    Ok(())
}

fn list_structures<W: Write>(project: &Project, output: &mut W) -> Result<(), Box<dyn Error>> {
    if project.annotations().structures.is_empty() {
        writeln!(output, "No user structures.")?;
        return Ok(());
    }
    for structure in &project.annotations().structures {
        writeln!(
            output,
            "{} | size {} | {} field(s)",
            structure.name,
            structure
                .size_bytes
                .map(|size| format!("{size} bytes"))
                .unwrap_or_else(|| "unsized".to_string()),
            structure.fields.len()
        )?;
        for field in &structure.fields {
            writeln!(
                output,
                "  +0x{:X} {:<12} {} ({})",
                field.offset, field.name, field.type_name, field.size_bytes
            )?;
        }
    }
    Ok(())
}

fn list_comments<W: Write>(project: &Project, output: &mut W) -> Result<(), Box<dyn Error>> {
    if project.annotations().comments.is_empty() {
        writeln!(output, "No comments.")?;
        return Ok(());
    }
    for comment in &project.annotations().comments {
        let location = comment
            .address
            .map(|value| format!("VA 0x{value:X}"))
            .or_else(|| comment.file_offset.map(|value| format!("file+0x{value:X}")))
            .unwrap_or_else(|| "unknown location".to_string());
        writeln!(output, "{} | {} | {}", comment.id, location, comment.text)?;
    }
    Ok(())
}

fn list_bookmarks<W: Write>(project: &Project, output: &mut W) -> Result<(), Box<dyn Error>> {
    if project.annotations().bookmarks.is_empty() {
        writeln!(output, "No bookmarks.")?;
        return Ok(());
    }
    for bookmark in &project.annotations().bookmarks {
        writeln!(
            output,
            "0x{:X} | {} | {}",
            bookmark.address, bookmark.title, bookmark.note
        )?;
    }
    Ok(())
}

fn refresh_decompilation(
    project: &mut Project,
    analysis: &AnalysisReport,
) -> Result<crate::api::DecompilationReport, Box<dyn Error>> {
    let hints = project_hints(project);
    let report = NativeDecompiler.decompile(analysis, &hints);
    project.set_decompilation_snapshot(&report)?;
    Ok(report)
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

fn write_selected_pseudocode<W: Write>(
    functions: &[DecompiledFunction],
    selected: Option<u64>,
    output: &mut W,
) -> Result<(), Box<dyn Error>> {
    if let Some(function) = selected_decompiled(functions, selected) {
        writeln!(output, "{}", function.pseudocode)?;
    }
    Ok(())
}

fn split_command(input: &str) -> (&str, Option<&str>) {
    match input.find(char::is_whitespace) {
        Some(index) => (&input[..index], Some(input[index..].trim())),
        None => (input, None),
    }
}

fn split_first_token(input: &str) -> Option<(&str, &str)> {
    let input = input.trim();
    if input.is_empty() {
        return None;
    }
    match input.find(char::is_whitespace) {
        Some(index) => Some((&input[..index], input[index..].trim())),
        None => Some((input, "")),
    }
}

fn parse_address(value: &str) -> Result<u64, String> {
    let value = value.trim();
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).map_err(|error| format!("invalid address '{value}': {error}"))
    } else {
        value
            .parse::<u64>()
            .map_err(|error| format!("invalid address '{value}': {error}"))
    }
}

fn parse_prototype(value: &str) -> Result<(String, String, Vec<PrototypeParameter>), String> {
    let mut parts = value.split_whitespace();
    let return_type = parts
        .next()
        .ok_or("prototype requires a return type")?
        .to_string();
    let calling_convention = parts
        .next()
        .ok_or("prototype requires a calling convention")?
        .to_string();
    let mut parameters = Vec::new();
    for parameter in parts {
        let (name, type_name) = parameter
            .split_once(':')
            .ok_or_else(|| format!("invalid parameter '{parameter}'; expected name:type"))?;
        if name.is_empty() || type_name.is_empty() {
            return Err(format!(
                "invalid parameter '{parameter}'; expected name:type"
            ));
        }
        parameters.push(PrototypeParameter {
            name: name.to_string(),
            type_name: type_name.to_string(),
        });
    }
    Ok((return_type, calling_convention, parameters))
}

fn apply_guarded_patch(
    project: &mut Project,
    project_path: &Path,
    input: &str,
) -> Result<crate::api::PatchReport, Box<dyn Error>> {
    let mut parts = input.splitn(4, char::is_whitespace);
    let offset_text = parts.next().ok_or("missing file offset")?;
    let expected_text = parts.next().ok_or("missing expected bytes")?;
    let replacement_text = parts.next().ok_or("missing replacement bytes")?;
    let output_text = parts
        .next()
        .ok_or("expected: <file-offset> <expected-hex> <replacement-hex> <new-output-path>")?;
    let offset = parse_address(offset_text)?;
    let expected = parse_hex_bytes(expected_text)?;
    let replacement = parse_hex_bytes(replacement_text)?;
    let output_path = Path::new(unquote_path(output_text.trim()));
    let operation = PatchOperation::replace_guarded(offset, expected, replacement)?;
    let mut patch_set = PatchSet::new();
    patch_set.push(operation)?;
    let report = patch_set.apply_copy(Path::new(&project.artifact().path), output_path)?;
    project.record_patch(&report, &patch_set)?;
    ProjectStore::save(project_path, project)?;
    Ok(report)
}

fn unquote_path(value: &str) -> &str {
    value
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .unwrap_or(value)
}

fn parse_hex_bytes(value: &str) -> Result<Vec<u8>, String> {
    let compact = value
        .chars()
        .filter(|character| !character.is_whitespace() && *character != '_' && *character != '-')
        .collect::<String>();
    if compact.is_empty() || compact.len() % 2 != 0 || !compact.is_ascii() {
        return Err(
            "hex byte sequences must contain a non-empty even number of hexadecimal digits"
                .to_string(),
        );
    }
    compact
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let text = std::str::from_utf8(pair)
                .map_err(|error| format!("invalid hex byte sequence: {error}"))?;
            u8::from_str_radix(text, 16)
                .map_err(|error| format!("invalid hex byte '{text}': {error}"))
        })
        .collect()
}

use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "hexforge",
    version,
    about = "Inspect, analyze, disassemble, decompile, compare, and deliberately edit binary files."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Commands>,
    /// Legacy shorthand: inspect this file when no subcommand is provided.
    #[arg(value_name = "FILE")]
    pub file: Option<PathBuf>,
    /// Legacy shorthand option: starting byte offset.
    #[arg(long, value_parser = parse_number, default_value = "0")]
    pub offset: u64,
    /// Legacy shorthand option: maximum number of bytes to display.
    #[arg(long, value_parser = parse_number)]
    pub length: Option<u64>,
    /// Legacy shorthand option: number of bytes per row.
    #[arg(long, default_value_t = 16)]
    pub width: usize,
    /// Legacy shorthand option: byte representation.
    #[arg(long, value_enum, default_value = "hex")]
    pub format: OutputFormat,
    /// Emit structured JSON instead of human-readable terminal output where supported.
    #[arg(long, global = true)]
    pub json: bool,
}

impl Cli {
    pub fn into_command(self) -> Result<(Commands, bool), String> {
        let json = self.json;
        if let Some(command) = self.command {
            if self.file.is_some() {
                return Err("do not combine a subcommand with the legacy FILE argument".to_string());
            }
            return Ok((command, json));
        }

        let file = self.file.ok_or_else(|| {
            "provide a command or a file path; run 'hexforge --help' for usage".to_string()
        })?;

        Ok((
            Commands::Inspect {
                file,
                offset: self.offset,
                length: self.length,
                width: self.width,
                format: self.format,
            },
            json,
        ))
    }
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Display a stored workbench project or update its persistent annotations.
    Project {
        #[command(subcommand)]
        action: ProjectCommands,
    },

    /// Open an interactive terminal workbench for a verified .hfp project.
    Workbench {
        /// Project file created with `hexforge project create`.
        project: PathBuf,
    },

    /// Run a bounded, deterministic batch of native analysis/decompilation jobs.
    Batch {
        /// JSON batch manifest.
        manifest: PathBuf,
        /// Maximum concurrent workers (1-16).
        #[arg(long, default_value_t = 4)]
        workers: usize,
        /// Write the complete JSON or NDJSON report to a new file (never overwrites).
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Emit newline-delimited JSON records instead of one JSON document.
        #[arg(long)]
        ndjson: bool,
        /// Stop dispatching pending jobs after the first failed job.
        #[arg(long)]
        fail_fast: bool,
        /// Append hash-bound results to a checkpoint journal; successful jobs are reused on rerun.
        #[arg(long)]
        checkpoint: Option<PathBuf>,
    },

    /// Decompile discovered functions into pseudocode and inspectable IL stages.
    ///
    /// The native engine lifts common x86 instructions. Use --engine ghidra with a
    /// Ghidra headless installation for higher-fidelity cross-architecture output.
    Decompile {
        /// Executable or raw binary to decompile (omit when --project supplies the target).
        #[arg(required_unless_present = "project")]
        file: Option<PathBuf>,
        /// Use a saved project for target verification, analysis options, names, and prototypes.
        #[arg(long)]
        project: Option<PathBuf>,
        /// Override or define the instruction-set architecture for raw input.
        #[arg(long, value_enum)]
        arch: Option<DisasmArch>,
        /// Override byte order for raw input.
        #[arg(long, value_enum)]
        endian: Option<Endian>,
        /// Base virtual address for raw input.
        #[arg(long, value_parser = parse_number)]
        base_address: Option<u64>,
        /// Explicit function address to discover and decompile.
        #[arg(long, value_parser = parse_number)]
        address: Option<u64>,
        /// Start file offset for raw or executable input.
        #[arg(long, value_parser = parse_number)]
        offset: Option<u64>,
        /// Maximum input range in bytes.
        #[arg(long, value_parser = parse_number)]
        length: Option<u64>,
        /// Architecture slice index for a universal Mach-O binary.
        #[arg(long, default_value_t = 0)]
        slice_index: usize,
        /// Maximum functions to analyze.
        #[arg(long, default_value_t = 512)]
        max_functions: usize,
        /// Maximum basic blocks to retain.
        #[arg(long, default_value_t = 8192)]
        max_blocks: usize,
        /// Maximum instructions to decode.
        #[arg(long, default_value_t = 250000)]
        max_instructions: usize,
        /// Decompilation backend: auto uses Ghidra when available, otherwise native.
        #[arg(long, value_enum, default_value = "auto")]
        engine: DecompilerEngineChoice,
        /// Ghidra analyzeHeadless launcher or Ghidra installation root.
        #[arg(long)]
        ghidra_headless: Option<PathBuf>,
        /// Maximum Ghidra process runtime in seconds (1-600).
        #[arg(long, default_value_t = 120, value_parser = clap::value_parser!(u64).range(1..=600))]
        timeout_seconds: u64,
        /// Emit C-like pseudocode or an individual intermediate-IL stage.
        #[arg(long, value_enum, default_value = "c")]
        output: DecompileOutput,
    },

    /// Display a file as hexadecimal, decimal, binary, and ASCII bytes.
    Inspect {
        /// File to inspect.
        file: PathBuf,
        /// Starting byte offset (decimal or 0x-prefixed hexadecimal).
        #[arg(long, value_parser = parse_number, default_value = "0")]
        offset: u64,
        /// Maximum number of bytes to display.
        #[arg(long, value_parser = parse_number)]
        length: Option<u64>,
        /// Number of bytes per row (1-64).
        #[arg(long, default_value_t = 16)]
        width: usize,
        /// Byte representation to display.
        #[arg(long, value_enum, default_value = "hex")]
        format: OutputFormat,
    },

    /// Search a file for a hexadecimal, ASCII, or byte-aligned binary pattern.
    Search(SearchArgs),

    /// Compare files byte by byte or compare executable disassembly structure.
    Compare {
        /// Original file.
        original: PathBuf,
        /// File to compare against the original.
        modified: PathBuf,
        /// Maximum number of difference rows to print.
        #[arg(long, default_value_t = 100)]
        max_diffs: usize,
        /// Compare discovered functions, instructions, and control-flow graphs instead of bytes.
        #[arg(long)]
        disasm: bool,
        /// Return exit code 3 when any differences are found (useful in scripts).
        #[arg(long)]
        fail_on_diff: bool,
    },

    /// Apply a bounded byte, bit, integer, text, or fill edit to a copy of a binary file.
    #[command(aliases = ["patch", "spoof"])]
    Edit {
        /// Input file to edit.
        file: PathBuf,
        /// Byte offset for byte, integer, text, or fill edits (decimal or 0x-prefixed hexadecimal).
        #[arg(long, value_parser = parse_number, conflicts_with_all = ["bit_offset", "field"])]
        offset: Option<u64>,
        /// Hexadecimal bytes to write, e.g. "90 90 C3" or "9090C3".
        #[arg(
            long,
            conflicts_with_all = ["bits", "integer", "text", "fill_byte", "field"],
            required_unless_present_any = ["bits", "integer", "text", "fill_byte", "field"]
        )]
        bytes: Option<String>,
        /// MSB-first bit sequence to write, e.g. "10110010".
        #[arg(long, conflicts_with_all = ["bytes", "integer", "text", "fill_byte", "field"])]
        bits: Option<String>,
        /// Integer value to encode using --type and --endian (decimal or 0x-prefixed hexadecimal).
        #[arg(
            long,
            allow_hyphen_values = true,
            conflicts_with_all = ["bytes", "bits", "text", "fill_byte", "field"]
        )]
        integer: Option<String>,
        /// Integer width and signedness for --integer.
        #[arg(long = "type", value_enum, default_value = "u32", requires = "integer")]
        integer_type: IntegerType,
        /// Byte order for --integer.
        #[arg(long, value_enum, default_value = "little", requires = "integer")]
        endian: Endian,
        /// UTF-8 or UTF-16 text to encode without an automatic terminator.
        #[arg(long, conflicts_with_all = ["bytes", "bits", "integer", "fill_byte", "field"])]
        text: Option<String>,
        /// Encoding used by --text.
        #[arg(long, value_enum, default_value = "utf8", requires = "text")]
        text_encoding: EditTextEncoding,
        /// Repeat this byte value for --fill-count bytes.
        #[arg(long, value_parser = parse_number, conflicts_with_all = ["bytes", "bits", "integer", "text", "field"])]
        fill_byte: Option<u64>,
        /// Number of bytes to fill.
        #[arg(long, value_parser = parse_number, requires = "fill_byte")]
        fill_count: Option<u64>,
        /// Format-aware metadata field to spoof in a copied file.
        #[arg(long, value_enum, conflicts_with_all = ["bytes", "bits", "integer", "text", "fill_byte"], requires = "value")]
        field: Option<SpoofField>,
        /// Replacement value for --field (integer, or 32 hexadecimal digits for macho.uuid).
        #[arg(long, requires = "field")]
        value: Option<String>,
        /// Starting bit offset for --bits mode (bit zero is the high bit of byte zero).
        #[arg(long, value_parser = parse_number, requires = "bits")]
        bit_offset: Option<u64>,
        /// Require the existing affected bytes to match this hex sequence before editing.
        #[arg(long)]
        expect: Option<String>,
        /// New destination path. Existing files are never overwritten.
        #[arg(short, long, required_unless_present = "dry_run")]
        output: Option<PathBuf>,
        /// Validate the edit and report the diff without writing an output file.
        #[arg(long)]
        dry_run: bool,
    },

    /// Identify common file types using their magic-byte signatures.
    Signatures {
        /// File to inspect.
        file: PathBuf,
    },

    /// Calculate Shannon entropy for a file.
    Entropy {
        /// File to analyze.
        file: PathBuf,
    },

    /// Calculate byte frequencies and file-level byte statistics.
    Stats {
        /// File to analyze.
        file: PathBuf,
    },

    /// Interpret bytes at an offset as a signed or unsigned integer.
    Endian {
        /// File to read.
        file: PathBuf,
        /// Starting byte offset (decimal or 0x-prefixed hexadecimal).
        #[arg(long, value_parser = parse_number, default_value = "0")]
        offset: u64,
        /// Integer width and signedness.
        #[arg(long = "type", value_enum, default_value = "u32")]
        integer_type: IntegerType,
        /// Byte order used to interpret the selected bytes.
        #[arg(long, value_enum, default_value = "little")]
        endian: Endian,
    },

    /// Export file analysis as JSON or plain text.
    Export {
        /// File to analyze.
        file: PathBuf,
        /// Analysis to include in the export.
        #[arg(long, value_enum, default_value = "all")]
        analysis: AnalysisType,
        /// Export format.
        #[arg(long, value_enum, default_value = "json")]
        format: ExportFormat,
        /// Destination file. Existing files are not overwritten.
        #[arg(short, long)]
        output: PathBuf,
    },

    /// Extract printable ASCII, UTF-16LE, and UTF-16BE strings.
    Strings {
        /// File to scan.
        file: PathBuf,
        /// String encoding to scan.
        #[arg(long, value_enum, default_value = "all")]
        encoding: StringEncoding,
        /// Minimum decoded character count.
        #[arg(long, default_value_t = 4)]
        min_length: usize,
        /// Maximum number of extracted strings to display.
        #[arg(long, default_value_t = 1000)]
        max_strings: usize,
        /// Maximum bytes retained for one string.
        #[arg(long, default_value_t = 1_048_576)]
        max_string_bytes: usize,
    },

    /// Find contiguous regions of zero bytes.
    Nulls {
        /// File to scan.
        file: PathBuf,
        /// Minimum zero-run length to report.
        #[arg(long, default_value_t = 1)]
        min_run: u64,
        /// Maximum zero-byte regions to display.
        #[arg(long, default_value_t = 100)]
        max_regions: usize,
    },

    /// Find repeated fixed-length byte sequences.
    Patterns {
        /// File to scan.
        file: PathBuf,
        /// Length of each candidate byte sequence (2-64).
        #[arg(long, default_value_t = 4)]
        pattern_length: usize,
        /// Minimum number of occurrences to report.
        #[arg(long, default_value_t = 2)]
        min_occurrences: u64,
        /// Maximum repeated sequences to display.
        #[arg(long, default_value_t = 100)]
        max_patterns: usize,
    },

    /// Render a text histogram of byte frequencies.
    Histogram {
        /// File to analyze.
        file: PathBuf,
        /// Maximum bar width in terminal characters (1-120).
        #[arg(long, default_value_t = 40)]
        width: usize,
        /// Include byte values that do not occur in the file.
        #[arg(long)]
        all_values: bool,
    },

    /// Divide a file into fixed-size regions and calculate per-region statistics.
    #[command(name = "map")]
    OffsetMap {
        /// File to map.
        file: PathBuf,
        /// Region size in bytes (1-16777216).
        #[arg(long, default_value_t = 4096)]
        segment_size: usize,
        /// Maximum number of region rows to display.
        #[arg(long, default_value_t = 256)]
        max_segments: usize,
    },

    /// Calculate CRC32 and SHA-256 checksums using streaming reads.
    Checksum {
        /// File to hash.
        file: PathBuf,
    },

    /// Compare byte distributions, sampled shingles, and parsed structure features.
    Similarity {
        /// Original file.
        original: PathBuf,
        /// File to compare with the original.
        modified: PathBuf,
    },

    /// Recursively inspect ZIP members without extracting or executing them.
    Archive {
        /// ZIP archive to inspect.
        file: PathBuf,
    },

    /// Summarize a user-supplied Chrome Trace Event JSON or JSONL file.
    Trace {
        /// Trace file.
        file: PathBuf,
    },

    /// Inspect a Windows minidump without launching the crashed process.
    Dump {
        /// Minidump file.
        file: PathBuf,
    },

    /// Inspect an ELF and optionally run it under an isolated QEMU user-mode sandbox.
    Emulate {
        /// ELF executable to inspect or emulate.
        file: PathBuf,
        /// Guest Linux sysroot (required for --execute).
        #[arg(long)]
        sysroot: Option<PathBuf>,
        /// Explicitly execute under QEMU inside bubblewrap/prlimit isolation.
        #[arg(long)]
        execute: bool,
        /// Maximum wall-clock time in seconds (1-30).
        #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..=30))]
        timeout_seconds: u64,
    },

    /// Inspect an existing core dump with GDB or LLDB without launching the target.
    Debug {
        /// Executable image used for symbols and address mapping.
        executable: PathBuf,
        /// Existing core file or supported minidump.
        #[arg(long)]
        core: PathBuf,
        /// Optional external debugger adapter.
        #[arg(long, value_enum, default_value = "gdb")]
        engine: DebugEngine,
        /// Debugger executable name or explicit path.
        #[arg(long)]
        engine_path: Option<PathBuf>,
        /// Maximum adapter runtime in seconds (1-60).
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=60))]
        timeout_seconds: u64,
    },

    /// Scan a file with an optional external YARA CLI installation.
    Yara {
        /// File to scan.
        file: PathBuf,
        /// YARA rules file.
        #[arg(long)]
        rules: PathBuf,
        /// YARA executable or explicit path (default: yara).
        #[arg(long, default_value = "yara")]
        engine: String,
    },

    /// Analyze executable code with recursive disassembly, function discovery, CFGs, and cross-references.
    Disasm {
        /// Executable or raw binary file to analyze.
        file: PathBuf,
        /// Override or define the instruction-set architecture for raw input.
        #[arg(long, value_enum)]
        arch: Option<DisasmArch>,
        /// Override byte order for raw input or an executable image.
        #[arg(long, value_enum)]
        endian: Option<Endian>,
        /// Base virtual address for raw input. Defaults to its selected file offset.
        #[arg(long, value_parser = parse_number)]
        base_address: Option<u64>,
        /// Additional function entry address; may be supplied more than once.
        #[arg(long = "entry", value_parser = parse_number, action = clap::ArgAction::Append)]
        entries: Vec<u64>,
        /// Start file offset for raw or executable input.
        #[arg(long, value_parser = parse_number)]
        offset: Option<u64>,
        /// Maximum input range in bytes.
        #[arg(long, value_parser = parse_number)]
        length: Option<u64>,
        /// Architecture slice index for a universal Mach-O binary.
        #[arg(long, default_value_t = 0)]
        slice_index: usize,
        /// Maximum functions to discover.
        #[arg(long, default_value_t = 512)]
        max_functions: usize,
        /// Maximum basic blocks to retain.
        #[arg(long, default_value_t = 8192)]
        max_blocks: usize,
        /// Maximum instructions to decode.
        #[arg(long, default_value_t = 250000)]
        max_instructions: usize,
        /// Emit a Graphviz DOT control-flow graph instead of text or JSON.
        #[arg(long, conflicts_with_all = ["json", "asm", "call_graph_dot"])]
        dot: bool,
        /// Emit a GNU-style assembly listing.
        #[arg(long, conflicts_with_all = ["json", "dot", "call_graph_dot"])]
        asm: bool,
        /// Emit a function call-graph DOT document.
        #[arg(long, conflicts_with_all = ["json", "dot", "asm"])]
        call_graph_dot: bool,
    },

    /// Perform an offline intrusion-surface audit of imports and memory permissions.
    #[command(aliases = ["attack-surface", "intrusion", "intrusion-audit"])]
    Surface {
        /// Executable or object file to assess.
        file: PathBuf,
    },

    /// Analyze PE, ELF, Mach-O, PNG, ZIP, and PDF structure, including executable tables.
    Structure {
        /// File to inspect.
        file: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
pub enum ProjectCommands {
    /// Create a project bound to a binary's size and SHA-256 fingerprint.
    Create {
        /// Human-readable project name.
        #[arg(long)]
        name: String,
        /// Binary artifact to analyze.
        file: PathBuf,
        /// Optional instruction-set architecture for raw code files (for example x86-64 or AArch64).
        #[arg(long)]
        architecture: Option<String>,
        /// Optional base virtual address for raw code files.
        #[arg(long, value_parser = parse_number)]
        base_address: Option<u64>,
        /// File offset from which analysis begins, if a range is selected.
        #[arg(long, value_parser = parse_number)]
        file_offset: Option<u64>,
        /// Maximum input range in bytes.
        #[arg(long, value_parser = parse_number)]
        length: Option<u64>,
        /// Byte order override for raw input or an executable.
        #[arg(long)]
        endianness: Option<String>,
        /// Universal Mach-O slice index.
        #[arg(long, default_value_t = 0)]
        slice_index: usize,
        /// Maximum functions to discover.
        #[arg(long, default_value_t = 512)]
        max_functions: usize,
        /// Maximum basic blocks to retain.
        #[arg(long, default_value_t = 8192)]
        max_blocks: usize,
        /// Maximum instructions to decode.
        #[arg(long, default_value_t = 250000)]
        max_instructions: usize,
        /// Additional analysis entry point (repeatable).
        #[arg(long = "entry", value_parser = parse_number, action = clap::ArgAction::Append)]
        entries: Vec<u64>,
        /// New project file path. Existing files are never overwritten.
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Relink the target to a moved copy with the exact same fingerprint.
    Relink {
        /// Project file.
        project: PathBuf,
        /// Moved binary to relink.
        file: PathBuf,
    },
    /// Explicitly accept a changed binary as the new project target.
    AcceptTarget {
        /// Project file.
        project: PathBuf,
        /// New binary target.
        file: PathBuf,
    },
    /// Add or replace a user-supplied function prototype.
    PrototypeSet {
        /// Project file.
        project: PathBuf,
        /// Function virtual address.
        #[arg(long, value_parser = parse_number)]
        address: u64,
        /// Calling convention, for example sysv64 or cdecl.
        #[arg(long)]
        calling_convention: String,
        /// Return type text.
        #[arg(long)]
        return_type: String,
        /// Parameter definition in name:type form; repeat as needed.
        #[arg(long = "parameter", action = clap::ArgAction::Append)]
        parameters: Vec<String>,
    },
    /// Remove a function prototype.
    PrototypeRemove {
        /// Project file.
        project: PathBuf,
        /// Function virtual address.
        #[arg(long, value_parser = parse_number)]
        address: u64,
    },
    /// Add or replace a user-defined structure from a JSON definition file.
    StructureSet {
        /// Project file.
        project: PathBuf,
        /// JSON file containing name, size_bytes, and fields.
        definition: PathBuf,
    },
    /// Remove a user-defined structure by name.
    StructureRemove {
        /// Project file.
        project: PathBuf,
        /// Structure name.
        name: String,
    },
    /// Add a manual cross-reference, kept separate from parser-derived references.
    XrefAdd {
        /// Project file.
        project: PathBuf,
        /// Source virtual address.
        #[arg(long, value_parser = parse_number)]
        from: u64,
        /// Target virtual address.
        #[arg(long, value_parser = parse_number)]
        to: u64,
        /// Relationship kind, e.g. call, data, or manually-confirmed.
        #[arg(long)]
        kind: String,
        /// Evidence or explanation.
        #[arg(long, default_value = "")]
        note: String,
    },
    /// Remove a manual cross-reference.
    XrefRemove {
        /// Project file.
        project: PathBuf,
        /// Source virtual address.
        #[arg(long, value_parser = parse_number)]
        from: u64,
        /// Target virtual address.
        #[arg(long, value_parser = parse_number)]
        to: u64,
        /// Relationship kind.
        #[arg(long)]
        kind: String,
    },
    /// Show project metadata, annotations, and saved analysis status.
    Show {
        /// Project file.
        project: PathBuf,
    },
    /// Verify that the current target still matches the project fingerprint.
    Verify {
        /// Project file.
        project: PathBuf,
    },
    /// Analyze the exact project target and persist the report snapshot.
    Analyze {
        /// Project file.
        project: PathBuf,
    },
    /// Add/update or remove a function label.
    Label {
        /// Project file.
        project: PathBuf,
        /// Virtual address.
        #[arg(long, value_parser = parse_number)]
        address: u64,
        /// Label text; required unless --remove is used.
        #[arg(long, required_unless_present = "remove", conflicts_with = "remove")]
        name: Option<String>,
        /// Remove the label at this address.
        #[arg(long)]
        remove: bool,
    },
    /// Add a comment at a virtual address or file offset.
    CommentAdd {
        /// Project file.
        project: PathBuf,
        /// Address or file offset.
        #[arg(long, value_parser = parse_number)]
        location: u64,
        /// Store the location as a file offset instead of a virtual address.
        #[arg(long)]
        file_offset: bool,
        /// Comment text.
        #[arg(long)]
        text: String,
    },
    /// Remove a comment by its ID.
    CommentRemove {
        /// Project file.
        project: PathBuf,
        /// Comment ID printed by project show --json.
        id: String,
    },
    /// Add/update or remove a bookmark.
    Bookmark {
        /// Project file.
        project: PathBuf,
        /// Virtual address.
        #[arg(long, value_parser = parse_number)]
        address: u64,
        /// Bookmark title; required unless --remove is used.
        #[arg(long, required_unless_present = "remove", conflicts_with = "remove")]
        title: Option<String>,
        /// Optional bookmark note.
        #[arg(long, default_value = "")]
        note: String,
        /// Remove the bookmark at this address.
        #[arg(long)]
        remove: bool,
    },
}

#[derive(Debug, Args)]
pub struct SearchArgs {
    /// File to search.
    pub file: PathBuf,
    /// Hexadecimal bytes, e.g. "48 8B FF" or "488BFF".
    #[arg(long)]
    pub hex: Option<String>,
    /// UTF-8 text to search for.
    #[arg(long)]
    pub ascii: Option<String>,
    /// Binary pattern made of complete bytes, e.g. "01001000 10001011".
    #[arg(long)]
    pub binary: Option<String>,
    /// Maximum number of matching offsets to display.
    #[arg(long, default_value_t = 1000)]
    pub max_matches: usize,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum OutputFormat {
    Hex,
    Decimal,
    Binary,
    All,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum IntegerType {
    U8,
    U16,
    U32,
    U64,
    I8,
    I16,
    I32,
    I64,
}

impl IntegerType {
    pub fn byte_width(self) -> usize {
        match self {
            Self::U8 | Self::I8 => 1,
            Self::U16 | Self::I16 => 2,
            Self::U32 | Self::I32 => 4,
            Self::U64 | Self::I64 => 8,
        }
    }

    pub fn is_signed(self) -> bool {
        matches!(self, Self::I8 | Self::I16 | Self::I32 | Self::I64)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::U8 => "u8",
            Self::U16 => "u16",
            Self::U32 => "u32",
            Self::U64 => "u64",
            Self::I8 => "i8",
            Self::I16 => "i16",
            Self::I32 => "i32",
            Self::I64 => "i64",
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum Endian {
    Little,
    Big,
}

impl Endian {
    pub fn label(self) -> &'static str {
        match self {
            Self::Little => "little",
            Self::Big => "big",
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum DebugEngine {
    Gdb,
    Lldb,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum DecompilerEngineChoice {
    Auto,
    Native,
    Ghidra,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum DecompileOutput {
    C,
    Llil,
    Mlil,
    Hlil,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum SpoofField {
    #[value(name = "pe.timestamp")]
    PeTimestamp,
    #[value(name = "pe.subsystem")]
    PeSubsystem,
    #[value(name = "pe.dll-characteristics")]
    PeDllCharacteristics,
    #[value(name = "elf.osabi")]
    ElfOsAbi,
    #[value(name = "elf.abi-version")]
    ElfAbiVersion,
    #[value(name = "macho.uuid")]
    MachoUuid,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum EditTextEncoding {
    Utf8,
    #[value(name = "utf16le")]
    Utf16Le,
    #[value(name = "utf16be")]
    Utf16Be,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum AnalysisType {
    All,
    Stats,
    Entropy,
    Signatures,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum ExportFormat {
    Json,
    Text,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum DisasmArch {
    #[value(name = "x86-16")]
    X86_16,
    #[value(name = "x86-32")]
    X86_32,
    #[value(name = "x86-64")]
    X86_64,
    Arm,
    Thumb,
    Aarch64,
    Mips32,
    Mips64,
    #[value(name = "mips32r6")]
    Mips32R6,
    #[value(name = "mips64r6")]
    Mips64R6,
    #[value(name = "powerpc32")]
    PowerPc32,
    #[value(name = "powerpc64")]
    PowerPc64,
    Riscv32,
    Riscv64,
}

impl From<DisasmArch> for crate::disasm::model::DisasmArchitecture {
    fn from(value: DisasmArch) -> Self {
        match value {
            DisasmArch::X86_16 => Self::X86_16,
            DisasmArch::X86_32 => Self::X86_32,
            DisasmArch::X86_64 => Self::X86_64,
            DisasmArch::Arm => Self::Arm,
            DisasmArch::Thumb => Self::Thumb,
            DisasmArch::Aarch64 => Self::Aarch64,
            DisasmArch::Mips32 => Self::Mips32,
            DisasmArch::Mips64 => Self::Mips64,
            DisasmArch::Mips32R6 => Self::Mips32R6,
            DisasmArch::Mips64R6 => Self::Mips64R6,
            DisasmArch::PowerPc32 => Self::PowerPc32,
            DisasmArch::PowerPc64 => Self::PowerPc64,
            DisasmArch::Riscv32 => Self::RiscV32,
            DisasmArch::Riscv64 => Self::RiscV64,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum StringEncoding {
    Ascii,
    #[value(name = "utf16le")]
    Utf16Le,
    #[value(name = "utf16be")]
    Utf16Be,
    All,
}

pub fn parse_number(value: &str) -> Result<u64, String> {
    if let Some(hex_value) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        u64::from_str_radix(hex_value, 16)
            .map_err(|_| format!("invalid hexadecimal value: {value}"))
    } else {
        value
            .parse::<u64>()
            .map_err(|_| format!("invalid decimal value: {value}"))
    }
}

#[cfg(test)]
mod tests {
    use super::parse_number;

    #[test]
    fn parses_decimal_offsets() {
        assert_eq!(parse_number("255").unwrap(), 255);
    }

    #[test]
    fn parses_hexadecimal_offsets() {
        assert_eq!(parse_number("0xFF").unwrap(), 255);
        assert_eq!(parse_number("0X10").unwrap(), 16);
    }

    #[test]
    fn rejects_invalid_offsets() {
        assert!(parse_number("not-a-number").is_err());
        assert!(parse_number("0xGG").is_err());
    }
}

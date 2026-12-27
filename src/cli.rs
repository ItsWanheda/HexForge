use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "hexforge",
    version,
    about = "A fast, read-only binary inspection toolkit."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,

    #[arg(value_name = "FILE")]
    pub file: Option<PathBuf>,

    #[arg(long, value_parser = parse_number, default_value = "0", help = "Starting byte offset (decimal or 0x-prefixed hexadecimal)")]
    pub offset: u64,

    #[arg(long, value_parser = parse_number, help = "Maximum number of bytes to inspect")]
    pub length: Option<u64>,

    #[arg(long, default_value_t = 16, help = "Bytes per row (1-64)")]
    pub width: usize,

    #[arg(long, value_enum, default_value = "hex", help = "Byte representation")]
    pub format: OutputFormat,

    #[arg(long, value_enum, default_value = "hex", help = "Display offsets in hexadecimal or decimal")]
    pub offset_base: OffsetBase,

    #[arg(long, value_enum, default_value = "auto", help = "Color policy: auto, always, or never")]
    pub color: ColorChoice,

    #[arg(long, default_value_t = 1, help = "Add a visual separator after each N bytes")]
    pub group_size: usize,

    #[arg(long, conflicts_with = "find_text", help = "Find a hexadecimal byte pattern, e.g. 'DE AD BE EF'")]
    pub find: Option<String>,

    #[arg(long, conflicts_with = "find", help = "Find an exact UTF-8 string (ASCII is supported naturally)")]
    pub find_text: Option<String>,

    #[arg(long, requires = "find_text", help = "ASCII case-insensitive text search")]
    pub ignore_case: bool,

    #[arg(long, value_enum, help = "Interpret bytes as a multi-byte integer or float")]
    pub interpret: Option<InterpretType>,

    #[arg(long, value_enum, default_value = "little", help = "Byte order for --interpret")]
    pub endian: Endian,

    #[arg(long, help = "Identify a file using its leading signature bytes")]
    pub identify: bool,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Compare two files byte by byte.
    Diff(DiffArgs),
    /// Open a read-only interactive terminal viewer.
    Tui(TuiArgs),
}

#[derive(Debug, Args)]
pub struct DiffArgs {
    #[arg(value_name = "LEFT")]
    pub left: PathBuf,

    #[arg(value_name = "RIGHT")]
    pub right: PathBuf,

    #[arg(long, default_value_t = 100, help = "Maximum differences to print; 0 means unlimited")]
    pub max_diffs: usize,
}

#[derive(Debug, Args)]
pub struct TuiArgs {
    #[arg(value_name = "FILE")]
    pub file: PathBuf,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum OutputFormat {
    Hex,
    Decimal,
    Binary,
    All,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum OffsetBase {
    Hex,
    Dec,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum ColorChoice {
    Auto,
    Always,
    Never,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum InterpretType {
    U16,
    U32,
    U64,
    I16,
    I32,
    I64,
    F32,
    F64,
}

impl InterpretType {
    pub fn byte_width(self) -> usize {
        match self {
            Self::U16 | Self::I16 => 2,
            Self::U32 | Self::I32 | Self::F32 => 4,
            Self::U64 | Self::I64 | Self::F64 => 8,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::U16 => "u16",
            Self::U32 => "u32",
            Self::U64 => "u64",
            Self::I16 => "i16",
            Self::I32 => "i32",
            Self::I64 => "i64",
            Self::F32 => "f32",
            Self::F64 => "f64",
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum Endian {
    Little,
    Big,
}

pub fn parse_number(value: &str) -> Result<u64, String> {
    if let Some(hex_value) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        if hex_value.is_empty() {
            return Err("hexadecimal value cannot be empty".to_owned());
        }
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
    fn parses_decimal_and_hexadecimal_offsets() {
        assert_eq!(parse_number("255").unwrap(), 255);
        assert_eq!(parse_number("0xFF").unwrap(), 255);
        assert_eq!(parse_number("0X10").unwrap(), 16);
    }

    #[test]
    fn rejects_invalid_numbers() {
        assert!(parse_number("").is_err());
        assert!(parse_number("0x").is_err());
        assert!(parse_number("0xGG").is_err());
        assert!(parse_number("-1").is_err());
    }
}

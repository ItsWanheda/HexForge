use crate::io_utils::{open_read, read_retry, read_up_to};
use crate::output::JsonValue;
use std::error::Error;
use std::path::Path;

const CHUNK_SIZE: usize = 64 * 1024;
const SIGNATURE_PREFIX_SIZE: usize = 64;

#[derive(Clone, Debug)]
pub struct ByteFrequency {
    pub value: u8,
    pub count: u64,
    pub percentage: f64,
}

#[derive(Clone, Debug)]
pub struct ByteStatistics {
    pub unique_values: usize,
    pub zero_bytes: u64,
    pub printable_ascii_bytes: u64,
    pub frequencies: Vec<ByteFrequency>,
}

#[derive(Clone, Debug)]
pub struct SignatureMatch {
    pub format: &'static str,
    pub description: &'static str,
    pub offset: u64,
}

#[derive(Clone, Debug)]
pub struct FileAnalysis {
    pub file: String,
    pub size_bytes: u64,
    pub entropy_bits_per_byte: f64,
    pub statistics: ByteStatistics,
    pub signatures: Vec<SignatureMatch>,
}

pub fn analyze_file(path: &Path) -> Result<FileAnalysis, Box<dyn Error>> {
    let mut file = open_read(path)?;
    let mut counts = [0_u64; 256];
    let mut prefix = Vec::with_capacity(SIGNATURE_PREFIX_SIZE);
    let mut buffer = vec![0_u8; CHUNK_SIZE];
    let mut total = 0_u64;
    let mut printable_ascii_bytes = 0_u64;

    loop {
        let count = read_retry(&mut file, &mut buffer)?;
        if count == 0 {
            break;
        }
        if prefix.len() < SIGNATURE_PREFIX_SIZE {
            let needed = SIGNATURE_PREFIX_SIZE - prefix.len();
            prefix.extend_from_slice(&buffer[..count.min(needed)]);
        }
        for byte in &buffer[..count] {
            counts[*byte as usize] = counts[*byte as usize].saturating_add(1);
            if byte.is_ascii_graphic() || *byte == b' ' {
                printable_ascii_bytes = printable_ascii_bytes.saturating_add(1);
            }
        }
        total = total.saturating_add(count as u64);
    }

    let unique_values = counts.iter().filter(|count| **count > 0).count();
    let entropy = if total == 0 {
        0.0
    } else {
        counts
            .iter()
            .filter(|count| **count > 0)
            .map(|count| {
                let probability = *count as f64 / total as f64;
                -probability * probability.log2()
            })
            .sum()
    };

    let frequencies = counts
        .iter()
        .enumerate()
        .map(|(value, count)| ByteFrequency {
            value: value as u8,
            count: *count,
            percentage: if total == 0 {
                0.0
            } else {
                (*count as f64 / total as f64) * 100.0
            },
        })
        .collect();

    Ok(FileAnalysis {
        file: path.display().to_string(),
        size_bytes: total,
        entropy_bits_per_byte: entropy,
        statistics: ByteStatistics {
            unique_values,
            zero_bytes: counts[0],
            printable_ascii_bytes,
            frequencies,
        },
        signatures: detect_signatures(&prefix),
    })
}

pub fn detect_signatures(prefix: &[u8]) -> Vec<SignatureMatch> {
    let mut matches = Vec::new();
    let rar5 = b"Rar!\x1A\x07\x01\x00";
    let signatures: &[(&str, &str, &[u8])] = &[
        (
            "PNG",
            "Portable Network Graphics image",
            &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A],
        ),
        ("JPEG", "JPEG image", &[0xFF, 0xD8, 0xFF]),
        ("GIF87a", "GIF image (87a)", b"GIF87a"),
        ("GIF89a", "GIF image (89a)", b"GIF89a"),
        ("PDF", "PDF document", b"%PDF-"),
        ("ZIP", "ZIP archive", &[b'P', b'K', 0x03, 0x04]),
        (
            "ZIP (empty archive)",
            "ZIP end-of-central-directory record",
            &[b'P', b'K', 0x05, 0x06],
        ),
        ("GZIP", "GZIP compressed data", &[0x1F, 0x8B]),
        (
            "ELF",
            "Executable and Linkable Format",
            &[0x7F, b'E', b'L', b'F'],
        ),
        (
            "Mach-O 32-bit little-endian",
            "Mach-O executable",
            &[0xCE, 0xFA, 0xED, 0xFE],
        ),
        (
            "Mach-O 32-bit big-endian",
            "Mach-O executable",
            &[0xFE, 0xED, 0xFA, 0xCE],
        ),
        (
            "Mach-O 64-bit little-endian",
            "Mach-O executable",
            &[0xCF, 0xFA, 0xED, 0xFE],
        ),
        (
            "Mach-O 64-bit big-endian",
            "Mach-O executable",
            &[0xFE, 0xED, 0xFA, 0xCF],
        ),
        (
            "Mach-O Universal",
            "Universal Mach-O binary",
            &[0xCA, 0xFE, 0xBA, 0xBE],
        ),
        (
            "Mach-O Universal 64-bit",
            "Universal Mach-O binary",
            &[0xCA, 0xFE, 0xBA, 0xBF],
        ),
        ("MZ", "DOS/Windows executable candidate", b"MZ"),
        (
            "7-Zip",
            "7-Zip archive",
            &[b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C],
        ),
        ("RAR5", "RAR 5 archive", rar5),
        ("RAR", "RAR archive", &[b'R', b'a', b'r', b'!', 0x1A, 0x07]),
        ("BMP", "Bitmap image", b"BM"),
        ("SQLite", "SQLite 3 database", b"SQLite format 3\0"),
        (
            "OLE",
            "OLE compound document",
            &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1],
        ),
        ("TIFF (little-endian)", "TIFF image", &[b'I', b'I', 0x2A, 0]),
        ("TIFF (big-endian)", "TIFF image", &[b'M', b'M', 0, 0x2A]),
        ("MP3/ID3", "MP3 audio with ID3 metadata", b"ID3"),
        ("OGG", "Ogg container", b"OggS"),
        ("FLAC", "FLAC audio", b"fLaC"),
    ];

    for (format, description, signature) in signatures {
        if *format == "RAR" && prefix.starts_with(rar5) {
            continue;
        }
        if prefix.starts_with(signature) {
            matches.push(SignatureMatch {
                format,
                description,
                offset: 0,
            });
        }
    }

    if prefix.len() >= 12 && prefix.starts_with(b"RIFF") {
        if &prefix[8..12] == b"WAVE" {
            matches.push(SignatureMatch {
                format: "WAV",
                description: "RIFF/WAVE audio",
                offset: 0,
            });
        } else if &prefix[8..12] == b"WEBP" {
            matches.push(SignatureMatch {
                format: "WebP",
                description: "WebP image",
                offset: 0,
            });
        } else if &prefix[8..12] == b"AVI " {
            matches.push(SignatureMatch {
                format: "AVI",
                description: "RIFF/AVI video",
                offset: 0,
            });
        }
    }

    if prefix.len() >= 8 && &prefix[4..8] == b"ftyp" {
        matches.push(SignatureMatch {
            format: "ISO BMFF",
            description: "ISO Base Media File Format (e.g. MP4) container",
            offset: 4,
        });
    }
    matches
}

pub fn run_signatures(path: &Path, json: bool) -> Result<(), Box<dyn Error>> {
    let mut file = open_read(path)?;
    let size = file.metadata()?.len();
    let mut prefix = vec![0_u8; SIGNATURE_PREFIX_SIZE];
    let count = read_up_to(&mut file, &mut prefix)?;
    prefix.truncate(count);
    let signatures = detect_signatures(&prefix);

    if json {
        let matches = signatures.iter().map(|item| {
            JsonValue::object([
                ("format", JsonValue::string(item.format)),
                ("description", JsonValue::string(item.description)),
                ("offset", JsonValue::U64(item.offset)),
            ])
        });
        println!(
            "{}",
            JsonValue::object([
                ("schema_version", JsonValue::string("1")),
                ("command", JsonValue::string("signatures")),
                ("file", JsonValue::string(path.display().to_string())),
                ("size_bytes", JsonValue::U64(size)),
                ("matches", JsonValue::array(matches)),
                ("complete_database", JsonValue::Bool(false)),
            ])
            .to_json()
        );
        return Ok(());
    }

    println!("HexForge - File Signatures");
    println!("File: {}", path.display());
    println!("Size: {size} bytes");
    if signatures.is_empty() {
        println!("No known signature matched the beginning of this file.");
    } else {
        for signature in &signatures {
            println!(
                "{} at 0x{:X}: {}",
                signature.format, signature.offset, signature.description
            );
        }
    }
    println!("The curated signature list is not exhaustive; matches do not prove file safety or validity.");
    Ok(())
}

pub fn run_entropy(path: &Path, json: bool) -> Result<(), Box<dyn Error>> {
    let report = analyze_file(path)?;
    if json {
        println!(
            "{}",
            JsonValue::object([
                ("schema_version", JsonValue::string("1")),
                ("command", JsonValue::string("entropy")),
                ("file", JsonValue::string(report.file.clone())),
                ("size_bytes", JsonValue::U64(report.size_bytes)),
                (
                    "entropy_bits_per_byte",
                    JsonValue::F64(report.entropy_bits_per_byte)
                ),
                ("maximum_bits_per_byte", JsonValue::F64(8.0)),
            ])
            .to_json()
        );
        return Ok(());
    }
    println!("HexForge - Shannon Entropy");
    println!("File: {}", report.file);
    println!("Size: {} bytes", report.size_bytes);
    println!("Entropy: {:.6} bits per byte", report.entropy_bits_per_byte);
    println!("Maximum for byte data: 8.000000 bits per byte");
    println!("Entropy alone does not establish encryption or maliciousness.");
    Ok(())
}

pub fn run_stats(path: &Path, json: bool) -> Result<(), Box<dyn Error>> {
    let report = analyze_file(path)?;
    if json {
        let frequencies = report.statistics.frequencies.iter().map(|item| {
            JsonValue::object([
                ("byte", JsonValue::U64(u64::from(item.value))),
                ("hex", JsonValue::string(format!("0x{:02X}", item.value))),
                ("count", JsonValue::U64(item.count)),
                ("percentage", JsonValue::F64(item.percentage)),
            ])
        });
        println!(
            "{}",
            JsonValue::object([
                ("schema_version", JsonValue::string("1")),
                ("command", JsonValue::string("stats")),
                ("file", JsonValue::string(report.file.clone())),
                ("size_bytes", JsonValue::U64(report.size_bytes)),
                (
                    "unique_values",
                    JsonValue::U64(report.statistics.unique_values as u64)
                ),
                ("zero_bytes", JsonValue::U64(report.statistics.zero_bytes)),
                (
                    "printable_ascii_bytes",
                    JsonValue::U64(report.statistics.printable_ascii_bytes)
                ),
                ("frequencies", JsonValue::array(frequencies)),
            ])
            .to_json()
        );
        return Ok(());
    }
    println!("HexForge - Byte Statistics");
    println!("File: {}", report.file);
    println!("Size: {} bytes", report.size_bytes);
    println!("Unique byte values: {}", report.statistics.unique_values);
    println!("Zero bytes: {}", report.statistics.zero_bytes);
    println!(
        "Printable ASCII bytes: {}",
        report.statistics.printable_ascii_bytes
    );

    let mut common: Vec<_> = report
        .statistics
        .frequencies
        .iter()
        .filter(|item| item.count > 0)
        .cloned()
        .collect();
    common.sort_by_key(|item| (std::cmp::Reverse(item.count), item.value));
    println!();
    println!("MOST FREQUENT BYTE VALUES");
    println!("HEX     DECIMAL     COUNT       PERCENT");
    for item in common.iter().take(16) {
        println!(
            "0x{:02X}    {:>3}         {:>8}    {:>8.3}%",
            item.value, item.value, item.count, item.percentage
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::detect_signatures;

    #[test]
    fn detects_common_file_signatures() {
        let found = detect_signatures(&[0x7F, b'E', b'L', b'F', 2, 1]);
        assert!(found.iter().any(|entry| entry.format == "ELF"));
    }

    #[test]
    fn detects_riff_subtypes() {
        let wav = b"RIFF0000WAVE";
        assert!(detect_signatures(wav)
            .iter()
            .any(|entry| entry.format == "WAV"));
        let webp = b"RIFF0000WEBP";
        assert!(detect_signatures(webp)
            .iter()
            .any(|entry| entry.format == "WebP"));
    }

    #[test]
    fn detects_iso_media_containers() {
        let found = detect_signatures(b"\0\0\0\x18ftypisom");
        assert!(found
            .iter()
            .any(|entry| entry.format == "ISO BMFF" && entry.offset == 4));
    }

    #[test]
    fn identifies_rar5_without_duplicate_rar_match() {
        let found = detect_signatures(b"Rar!\x1A\x07\x01\x00");
        assert_eq!(
            found
                .iter()
                .filter(|entry| entry.format.starts_with("RAR"))
                .count(),
            1
        );
        assert!(found.iter().any(|entry| entry.format == "RAR5"));
    }

    #[test]
    fn unknown_prefix_has_no_match() {
        assert!(detect_signatures(b"not a known file format").is_empty());
    }
}

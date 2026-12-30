use crate::formats;
use crate::output::JsonValue;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::error::Error;
use std::fs::File;
use std::io::Read;
use std::path::Path;

const CHUNK_SIZE: usize = 64 * 1024;
const SHINGLE_WIDTH: usize = 4;
const MAX_SHINGLES: usize = 200_000;
const MAX_STRUCTURE_INPUT_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Debug)]
struct Fingerprint {
    size: u64,
    sha256: String,
    histogram: [u64; 256],
    shingles: HashSet<u64>,
    structure: HashSet<String>,
}

#[derive(Debug, Clone, Copy)]
struct SimilarityComponents {
    histogram: f64,
    shingles: f64,
    structure: Option<f64>,
    overall: f64,
}

pub fn run(original: &Path, modified: &Path, json: bool) -> Result<(), Box<dyn Error>> {
    let left = fingerprint(original)?;
    let right = fingerprint(modified)?;
    let components = compare(&left, &right);
    let exact = left.sha256 == right.sha256;

    if json {
        println!(
            "{}",
            JsonValue::object([
                ("schema_version", JsonValue::string("1")),
                ("command", JsonValue::string("similarity")),
                ("original", JsonValue::string(original.display().to_string())),
                ("modified", JsonValue::string(modified.display().to_string())),
                ("original_size_bytes", JsonValue::U64(left.size)),
                ("modified_size_bytes", JsonValue::U64(right.size)),
                ("identical", JsonValue::Bool(exact)),
                ("original_sha256", JsonValue::string(left.sha256)),
                ("modified_sha256", JsonValue::string(right.sha256)),
                ("score_percent", JsonValue::F64(components.overall)),
                (
                    "components",
                    JsonValue::object([
                        ("byte_histogram_cosine_percent", JsonValue::F64(components.histogram)),
                        ("four_byte_shingle_jaccard_percent", JsonValue::F64(components.shingles)),
                        (
                            "structure_feature_jaccard_percent",
                            components.structure.map(JsonValue::F64).unwrap_or(JsonValue::Null),
                        ),
                    ]),
                ),
                (
                    "method",
                    JsonValue::string(
                        "SHA-256 equality, byte-histogram cosine, sampled 4-byte shingle Jaccard, and parsed structure-feature Jaccard",
                    ),
                ),
                (
                    "limitations",
                    JsonValue::array([
                        JsonValue::string("Similarity is a triage metric, not proof of common authorship or behavior."),
                        JsonValue::string("4-byte shingles are deterministic samples capped at 200000 unique hashes per file."),
                        JsonValue::string("Only formats supported by the structural readers contribute structure features."),
                    ]),
                ),
            ])
            .to_json()
        );
    } else {
        println!("HexForge - Binary Similarity");
        println!("Original: {}", original.display());
        println!("Modified: {}", modified.display());
        println!("Original size: {} bytes", left.size);
        println!("Modified size: {} bytes", right.size);
        println!("Identical content: {}", if exact { "yes" } else { "no" });
        println!("SHA-256: {} / {}", left.sha256, right.sha256);
        println!("Byte histogram cosine: {:.2}%", components.histogram);
        println!("4-byte shingle Jaccard: {:.2}%", components.shingles);
        if let Some(structure) = components.structure {
            println!("Structure feature Jaccard: {structure:.2}%");
        } else {
            println!(
                "Structure feature Jaccard: unavailable (no common supported structure reader)"
            );
        }
        println!("Overall similarity: {:.2}%", components.overall);
        println!("Similarity is a triage metric, not proof of common authorship or behavior.");
    }
    Ok(())
}

fn fingerprint(path: &Path) -> Result<Fingerprint, Box<dyn Error>> {
    let mut file = File::open(path)?;
    let size = file.metadata()?.len();
    let stride = (size / MAX_SHINGLES as u64).max(1);
    let mut histogram = [0_u64; 256];
    let capacity = usize::try_from(size)
        .unwrap_or(MAX_SHINGLES)
        .min(MAX_SHINGLES);
    let mut shingles = HashSet::with_capacity(capacity);
    let mut hash = Sha256::new();
    let mut buffer = vec![0_u8; CHUNK_SIZE];
    let mut window = [0_u8; SHINGLE_WIDTH];
    let mut window_len = 0_usize;
    let mut offset = 0_u64;

    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        let chunk = &buffer[..count];
        hash.update(chunk);
        for byte in chunk {
            histogram[*byte as usize] = histogram[*byte as usize].saturating_add(1);
            if window_len < SHINGLE_WIDTH {
                window[window_len] = *byte;
                window_len += 1;
            } else {
                window.rotate_left(1);
                window[SHINGLE_WIDTH - 1] = *byte;
            }
            if window_len == SHINGLE_WIDTH {
                let start = offset + 1 - SHINGLE_WIDTH as u64;
                if start.is_multiple_of(stride) && shingles.len() < MAX_SHINGLES {
                    shingles.insert(stable_shingle_hash(window));
                }
            }
            offset = offset.saturating_add(1);
        }
    }

    let structure = if size <= MAX_STRUCTURE_INPUT_BYTES {
        formats::inspect(path)?
            .into_iter()
            .flat_map(|report| {
                let format = report.format.to_ascii_lowercase();
                std::iter::once(format!("format:{format}")).chain(
                    report.fields.into_iter().flat_map(move |(name, value)| {
                        let field = name.to_ascii_lowercase();
                        let prefix = format!("field:{format}:{field}");
                        let value_features = value
                            .split(|character: char| {
                                !character.is_ascii_alphanumeric()
                                    && character != '_'
                                    && character != '.'
                            })
                            .filter(|token| token.len() >= 2)
                            .map(|token| {
                                format!("value:{format}:{field}:{}", token.to_ascii_lowercase())
                            })
                            .collect::<Vec<_>>();
                        std::iter::once(prefix).chain(value_features)
                    }),
                )
            })
            .collect()
    } else {
        HashSet::new()
    };

    Ok(Fingerprint {
        size,
        sha256: format!("{:x}", hash.finalize()),
        histogram,
        shingles,
        structure,
    })
}

fn stable_shingle_hash(bytes: [u8; SHINGLE_WIDTH]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01B3)
    })
}

fn compare(left: &Fingerprint, right: &Fingerprint) -> SimilarityComponents {
    let histogram = cosine_similarity(&left.histogram, &right.histogram) * 100.0;
    let shingles = jaccard(&left.shingles, &right.shingles) * 100.0;
    let structure = if left.structure.is_empty() || right.structure.is_empty() {
        None
    } else {
        Some(jaccard(&left.structure, &right.structure) * 100.0)
    };
    let overall = if left.sha256 == right.sha256 {
        100.0
    } else if let Some(structure) = structure {
        histogram * 0.25 + shingles * 0.50 + structure * 0.25
    } else {
        histogram * 0.40 + shingles * 0.60
    };
    SimilarityComponents {
        histogram,
        shingles,
        structure,
        overall,
    }
}

fn cosine_similarity(left: &[u64; 256], right: &[u64; 256]) -> f64 {
    if left == right {
        return 1.0;
    }
    let dot = left
        .iter()
        .zip(right)
        .map(|(left, right)| *left as f64 * *right as f64)
        .sum::<f64>();
    let left_norm = left
        .iter()
        .map(|value| (*value as f64).powi(2))
        .sum::<f64>()
        .sqrt();
    let right_norm = right
        .iter()
        .map(|value| (*value as f64).powi(2))
        .sum::<f64>()
        .sqrt();
    if left_norm == 0.0 && right_norm == 0.0 {
        1.0
    } else if left_norm == 0.0 || right_norm == 0.0 {
        0.0
    } else {
        (dot / (left_norm * right_norm)).clamp(0.0, 1.0)
    }
}

fn jaccard<T: Eq + std::hash::Hash>(left: &HashSet<T>, right: &HashSet<T>) -> f64 {
    if left.is_empty() && right.is_empty() {
        return 1.0;
    }
    let intersection = left.intersection(right).count() as f64;
    let union = left.union(right).count() as f64;
    if union == 0.0 {
        1.0
    } else {
        intersection / union
    }
}

#[cfg(test)]
mod tests {
    use super::{cosine_similarity, jaccard, stable_shingle_hash, SHINGLE_WIDTH};
    use std::collections::HashSet;

    #[test]
    fn identical_histograms_have_full_cosine_similarity() {
        let mut left = [0_u64; 256];
        left[0] = 4;
        left[42] = 8;
        assert_eq!(cosine_similarity(&left, &left), 1.0);
    }

    #[test]
    fn empty_and_nonempty_histograms_are_not_similar() {
        assert_eq!(cosine_similarity(&[0_u64; 256], &[1_u64; 256]), 0.0);
        assert_eq!(cosine_similarity(&[0_u64; 256], &[0_u64; 256]), 1.0);
    }

    #[test]
    fn jaccard_score_is_symmetric_and_bounded() {
        let left = HashSet::from([1_u32, 2, 3]);
        let right = HashSet::from([2_u32, 3, 4]);
        assert!((jaccard(&left, &right) - 0.5).abs() < f64::EPSILON);
        assert_eq!(jaccard(&left, &right), jaccard(&right, &left));
    }

    #[test]
    fn shingle_hash_is_stable_and_uses_four_bytes() {
        let bytes = *b"ELF!";
        assert_eq!(bytes.len(), SHINGLE_WIDTH);
        assert_eq!(stable_shingle_hash(bytes), stable_shingle_hash(*b"ELF!"));
        assert_ne!(stable_shingle_hash(bytes), stable_shingle_hash(*b"PE!!"));
    }
}

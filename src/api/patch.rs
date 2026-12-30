//! Safe, copy-only binary patch operations for library consumers.

use crate::api::report::WorkbenchReport;
use crate::io_utils::read_retry;
use crate::output::JsonValue;
use sha2::{Digest, Sha256};
use std::error::Error;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const MAX_PATCH_OPERATIONS: usize = 4096;
const MAX_PATCH_PAYLOAD_BYTES: usize = 1024 * 1024;
const COPY_BUFFER_SIZE: usize = 64 * 1024;

/// Error from validation, writing, or verifying a copy-only patch operation.
#[derive(Debug)]
pub enum PatchError {
    Invalid(String),
    Io(io::Error),
    Verification(String),
}

impl fmt::Display for PatchError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(message) => formatter.write_str(message),
            Self::Io(error) => write!(formatter, "patch I/O failed: {error}"),
            Self::Verification(message) => {
                write!(formatter, "patch verification failed: {message}")
            }
        }
    }
}

impl Error for PatchError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Invalid(_) | Self::Verification(_) => None,
        }
    }
}

impl From<io::Error> for PatchError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// A same-length replacement at a byte offset.
///
/// Expected bytes are optional. Guarded operations fail before creating an output
/// file when the source bytes differ from the expected value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PatchOperation {
    offset: u64,
    expected: Option<Vec<u8>>,
    replacement: Vec<u8>,
}

impl PatchOperation {
    pub fn replace(offset: u64, replacement: Vec<u8>) -> Result<Self, PatchError> {
        Self::build(offset, None, replacement)
    }

    pub fn replace_guarded(
        offset: u64,
        expected: Vec<u8>,
        replacement: Vec<u8>,
    ) -> Result<Self, PatchError> {
        Self::build(offset, Some(expected), replacement)
    }

    fn build(
        offset: u64,
        expected: Option<Vec<u8>>,
        replacement: Vec<u8>,
    ) -> Result<Self, PatchError> {
        if replacement.is_empty() {
            return Err(PatchError::Invalid(
                "patch replacements must contain at least one byte".to_string(),
            ));
        }
        if expected
            .as_ref()
            .is_some_and(|bytes| bytes.len() != replacement.len())
        {
            return Err(PatchError::Invalid(
                "expected-byte guards must have the same length as the replacement".to_string(),
            ));
        }
        offset
            .checked_add(replacement.len() as u64)
            .ok_or_else(|| PatchError::Invalid("patch byte range overflows".to_string()))?;
        Ok(Self {
            offset,
            expected,
            replacement,
        })
    }

    pub fn offset(&self) -> u64 {
        self.offset
    }

    pub fn expected(&self) -> Option<&[u8]> {
        self.expected.as_deref()
    }

    pub fn replacement(&self) -> &[u8] {
        &self.replacement
    }

    pub fn len(&self) -> usize {
        self.replacement.len()
    }

    pub fn is_empty(&self) -> bool {
        self.replacement.is_empty()
    }
}

/// An ordered collection of bounded, non-resizing byte replacements.
#[derive(Clone, Debug, Default)]
pub struct PatchSet {
    operations: Vec<PatchOperation>,
    payload_bytes: usize,
}

impl PatchSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, operation: PatchOperation) -> Result<(), PatchError> {
        if self.operations.len() >= MAX_PATCH_OPERATIONS {
            return Err(PatchError::Invalid(format!(
                "patch operation count exceeds the {MAX_PATCH_OPERATIONS} operation limit"
            )));
        }
        let next_payload = self
            .payload_bytes
            .checked_add(operation.len())
            .ok_or_else(|| PatchError::Invalid("patch payload size overflows".to_string()))?;
        if next_payload > MAX_PATCH_PAYLOAD_BYTES {
            return Err(PatchError::Invalid(format!(
                "combined patch payload exceeds the {}-byte limit",
                MAX_PATCH_PAYLOAD_BYTES
            )));
        }
        self.payload_bytes = next_payload;
        self.operations.push(operation);
        Ok(())
    }

    pub fn operations(&self) -> &[PatchOperation] {
        &self.operations
    }

    pub fn is_empty(&self) -> bool {
        self.operations.is_empty()
    }

    pub fn len(&self) -> usize {
        self.operations.len()
    }

    /// Apply this patch set to a new file, never modifying or overwriting the input.
    pub fn apply_copy(
        &self,
        input_path: &Path,
        output_path: &Path,
    ) -> Result<PatchReport, PatchError> {
        apply_patch_copy(input_path, output_path, self)
    }
}

/// Evidence returned after the output copy has been re-read and hash-verified.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PatchReport {
    pub input_path: PathBuf,
    pub output_path: PathBuf,
    pub input_size_bytes: u64,
    pub output_size_bytes: u64,
    pub operation_count: usize,
    pub changed_bytes: u64,
    pub sha256_before: String,
    pub sha256_after: String,
}

/// Apply same-length patches to a new copy of an input file.
///
/// Operations are sorted by offset before application. Overlapping, out-of-bounds,
/// overflowed, empty, or mismatched guarded ranges are rejected. The output is
/// exclusively created, flushed, synced, and re-read for SHA-256 verification.
pub fn apply_patch_copy(
    input_path: &Path,
    output_path: &Path,
    patch_set: &PatchSet,
) -> Result<PatchReport, PatchError> {
    if patch_set.is_empty() {
        return Err(PatchError::Invalid(
            "patch set must contain at least one operation".to_string(),
        ));
    }

    let mut input = File::open(input_path)?;
    let input_metadata = input.metadata()?;
    if !input_metadata.is_file() {
        return Err(PatchError::Invalid(
            "patch input must be a regular file".to_string(),
        ));
    }
    let input_size = input_metadata.len();
    let operations = validate_operations(patch_set, &mut input, input_size)?;
    input.seek(SeekFrom::Start(0))?;

    let output_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output_path)?;
    let mut cleanup = OutputCleanup {
        path: output_path.to_path_buf(),
        armed: true,
    };

    let mut reader = BufReader::new(input);
    let mut writer = BufWriter::new(output_file);
    let mut input_hasher = Sha256::new();
    let mut output_hasher = Sha256::new();
    let mut cursor = 0_u64;
    let mut changed_bytes = 0_u64;

    for operation in &operations {
        let unchanged_length = operation.offset - cursor;
        copy_exact(
            &mut reader,
            &mut writer,
            unchanged_length,
            &mut input_hasher,
            &mut output_hasher,
        )?;
        cursor = cursor.saturating_add(unchanged_length);

        let mut original = vec![0_u8; operation.replacement.len()];
        reader.read_exact(&mut original)?;
        if operation
            .expected
            .as_ref()
            .is_some_and(|expected| *expected != original)
        {
            return Err(PatchError::Verification(format!(
                "source bytes changed after guard validation at offset 0x{:X}",
                operation.offset
            )));
        }
        input_hasher.update(&original);
        changed_bytes = changed_bytes.saturating_add(
            original
                .iter()
                .zip(&operation.replacement)
                .filter(|(before, after)| before != after)
                .count() as u64,
        );

        writer.write_all(&operation.replacement)?;
        output_hasher.update(&operation.replacement);
        cursor = cursor.saturating_add(operation.replacement.len() as u64);
    }

    let remaining = input_size
        .checked_sub(cursor)
        .ok_or_else(|| PatchError::Invalid("patch cursor exceeds input length".to_string()))?;
    copy_exact(
        &mut reader,
        &mut writer,
        remaining,
        &mut input_hasher,
        &mut output_hasher,
    )?;

    let mut extra = [0_u8; 1];
    if read_retry(&mut reader, &mut extra)? != 0 {
        return Err(PatchError::Verification(
            "input size changed while the copy was being written".to_string(),
        ));
    }

    let input_hash = digest_hex(input_hasher.finalize());
    let expected_output_hash = digest_hex(output_hasher.finalize());
    writer.flush()?;
    writer.get_ref().sync_all()?;
    drop(writer);

    let output_size = fs::metadata(output_path)?.len();
    if output_size != input_size {
        return Err(PatchError::Verification(format!(
            "output length changed from {input_size} to {output_size} bytes"
        )));
    }
    let actual_output_hash = hash_file(output_path)?;
    if actual_output_hash != expected_output_hash {
        return Err(PatchError::Verification(
            "the output SHA-256 differs from the bytes written".to_string(),
        ));
    }

    let current_input_size = fs::metadata(input_path)?.len();
    if current_input_size != input_size {
        return Err(PatchError::Verification(
            "input length changed while the output copy was being written".to_string(),
        ));
    }

    cleanup.armed = false;
    Ok(PatchReport {
        input_path: input_path.to_path_buf(),
        output_path: output_path.to_path_buf(),
        input_size_bytes: input_size,
        output_size_bytes: output_size,
        operation_count: operations.len(),
        changed_bytes,
        sha256_before: input_hash,
        sha256_after: actual_output_hash,
    })
}

fn validate_operations<'a>(
    patch_set: &'a PatchSet,
    input: &mut File,
    input_size: u64,
) -> Result<Vec<&'a PatchOperation>, PatchError> {
    let mut operations = patch_set.operations.iter().collect::<Vec<_>>();
    operations.sort_by_key(|operation| operation.offset);

    let mut previous_end = 0_u64;
    for (index, operation) in operations.iter().enumerate() {
        let end = operation
            .offset
            .checked_add(operation.replacement.len() as u64)
            .ok_or_else(|| PatchError::Invalid("patch byte range overflows".to_string()))?;
        if end > input_size {
            return Err(PatchError::Invalid(format!(
                "patch range 0x{:X}..0x{end:X} exceeds input size 0x{input_size:X}",
                operation.offset
            )));
        }
        if index > 0 && operation.offset < previous_end {
            return Err(PatchError::Invalid(format!(
                "patch at 0x{:X} overlaps an earlier operation",
                operation.offset
            )));
        }
        previous_end = end;

        if let Some(expected) = &operation.expected {
            input.seek(SeekFrom::Start(operation.offset))?;
            let mut actual = vec![0_u8; expected.len()];
            input.read_exact(&mut actual)?;
            if actual != *expected {
                return Err(PatchError::Invalid(format!(
                    "expected-byte guard failed at offset 0x{:X}; source was not modified",
                    operation.offset
                )));
            }
        }
    }

    Ok(operations)
}

fn copy_exact<R, W>(
    reader: &mut R,
    writer: &mut W,
    mut remaining: u64,
    input_hasher: &mut Sha256,
    output_hasher: &mut Sha256,
) -> Result<(), PatchError>
where
    R: Read,
    W: Write,
{
    let mut buffer = [0_u8; COPY_BUFFER_SIZE];
    while remaining > 0 {
        let requested =
            usize::try_from(remaining.min(COPY_BUFFER_SIZE as u64)).unwrap_or(COPY_BUFFER_SIZE);
        let count = read_retry(reader, &mut buffer[..requested])?;
        if count == 0 {
            return Err(PatchError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "input ended before its recorded length",
            )));
        }
        input_hasher.update(&buffer[..count]);
        output_hasher.update(&buffer[..count]);
        writer.write_all(&buffer[..count])?;
        remaining -= count as u64;
    }
    Ok(())
}

fn hash_file(path: &Path) -> Result<String, PatchError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; COPY_BUFFER_SIZE];
    loop {
        let count = read_retry(&mut file, &mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(digest_hex(hasher.finalize()))
}

fn digest_hex(digest: impl AsRef<[u8]>) -> String {
    digest
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

struct OutputCleanup {
    path: PathBuf,
    armed: bool,
}

impl Drop for OutputCleanup {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

impl WorkbenchReport for PatchReport {
    fn to_json(&self) -> String {
        JsonValue::object([
            (
                "schema_version",
                JsonValue::U64(u64::from(self.schema_version())),
            ),
            (
                "operation_count",
                JsonValue::U64(self.operation_count as u64),
            ),
            ("changed_bytes", JsonValue::U64(self.changed_bytes)),
            (
                "input",
                JsonValue::string(self.input_path.display().to_string()),
            ),
            (
                "output",
                JsonValue::string(self.output_path.display().to_string()),
            ),
            ("input_size_bytes", JsonValue::U64(self.input_size_bytes)),
            ("output_size_bytes", JsonValue::U64(self.output_size_bytes)),
            (
                "sha256_before",
                JsonValue::string(self.sha256_before.clone()),
            ),
            ("sha256_after", JsonValue::string(self.sha256_after.clone())),
            ("verified", JsonValue::Bool(true)),
        ])
        .to_json()
    }

    fn to_text(&self) -> String {
        format!(
            "Patched copy: {}\nInput: {}\nOperations: {} | changed bytes: {}\nSHA-256 before: {}\nSHA-256 after: {}\nVerified: yes\n",
            self.output_path.display(),
            self.input_path.display(),
            self.operation_count,
            self.changed_bytes,
            self.sha256_before,
            self.sha256_after
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{apply_patch_copy, PatchError, PatchOperation, PatchSet};
    use crate::api::report::WorkbenchReport;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let suffix = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "hexforge-api-patch-{}-{suffix}",
                std::process::id()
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

    #[test]
    fn guarded_patch_writes_and_verifies_a_copy() {
        let directory = TestDirectory::new();
        let input = directory.path("input.bin");
        let output = directory.path("patched.bin");
        fs::write(&input, b"abcdefghij").unwrap();

        let mut patches = PatchSet::new();
        patches
            .push(PatchOperation::replace_guarded(2, b"cd".to_vec(), b"XY".to_vec()).unwrap())
            .unwrap();
        patches
            .push(PatchOperation::replace_guarded(8, b"ij".to_vec(), b"ZZ".to_vec()).unwrap())
            .unwrap();

        let report = apply_patch_copy(&input, &output, &patches).unwrap();
        assert_eq!(fs::read(&input).unwrap(), b"abcdefghij");
        assert_eq!(fs::read(&output).unwrap(), b"abXYefghZZ");
        assert_eq!(report.operation_count, 2);
        assert_eq!(report.changed_bytes, 4);
        assert_eq!(report.input_size_bytes, 10);
        assert_eq!(report.output_size_bytes, 10);
        assert_ne!(report.sha256_before, report.sha256_after);
        assert!(report.to_json().contains("\"verified\":true"));
    }

    #[test]
    fn a_failed_expected_byte_guard_creates_no_output() {
        let directory = TestDirectory::new();
        let input = directory.path("input.bin");
        let output = directory.path("patched.bin");
        fs::write(&input, b"original").unwrap();

        let mut patches = PatchSet::new();
        patches
            .push(PatchOperation::replace_guarded(0, b"wrong".to_vec(), b"right".to_vec()).unwrap())
            .unwrap();

        let error = apply_patch_copy(&input, &output, &patches).unwrap_err();
        assert!(matches!(error, PatchError::Invalid(_)));
        assert!(!output.exists());
        assert_eq!(fs::read(input).unwrap(), b"original");
    }

    #[test]
    fn overlapping_and_out_of_bounds_patches_are_rejected() {
        let directory = TestDirectory::new();
        let input = directory.path("input.bin");
        let overlap_output = directory.path("overlap.bin");
        let bounds_output = directory.path("bounds.bin");
        fs::write(&input, b"0123456789").unwrap();

        let mut overlap = PatchSet::new();
        overlap
            .push(PatchOperation::replace(2, b"abc".to_vec()).unwrap())
            .unwrap();
        overlap
            .push(PatchOperation::replace(4, b"XY".to_vec()).unwrap())
            .unwrap();
        assert!(apply_patch_copy(&input, &overlap_output, &overlap).is_err());
        assert!(!overlap_output.exists());

        let mut out_of_bounds = PatchSet::new();
        out_of_bounds
            .push(PatchOperation::replace(9, b"XX".to_vec()).unwrap())
            .unwrap();
        assert!(apply_patch_copy(&input, &bounds_output, &out_of_bounds).is_err());
        assert!(!bounds_output.exists());
    }

    #[test]
    fn existing_output_is_never_overwritten() {
        let directory = TestDirectory::new();
        let input = directory.path("input.bin");
        let output = directory.path("output.bin");
        fs::write(&input, b"abc").unwrap();
        fs::write(&output, b"keep").unwrap();

        let mut patches = PatchSet::new();
        patches
            .push(PatchOperation::replace(1, b"Z".to_vec()).unwrap())
            .unwrap();
        assert!(apply_patch_copy(&input, &output, &patches).is_err());
        assert_eq!(fs::read(output).unwrap(), b"keep");
    }

    #[test]
    fn rejects_empty_patch_sets_and_zero_length_replacements() {
        assert!(PatchOperation::replace(0, Vec::new()).is_err());
        let directory = TestDirectory::new();
        let input = directory.path("input.bin");
        let output = directory.path("output.bin");
        fs::write(&input, b"abc").unwrap();
        assert!(apply_patch_copy(&input, &output, &PatchSet::new()).is_err());
    }
}

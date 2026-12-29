//! Architecture metadata resolution contracts.

use crate::api::error::WorkbenchError;
use crate::disasm::model::{DisasmArchitecture, ExecutableImage};
use crate::formats::model::Endianness;

/// Normalized architecture information for a loaded image.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArchitectureProfile {
    /// Instruction set used by the image's primary executable regions.
    pub architecture: DisasmArchitecture,
    /// Optional instruction-set override recorded for the image entry point.
    pub entrypoint_architecture: Option<DisasmArchitecture>,
    pub endianness: Endianness,
    /// Address width in bits, not the size of every addressable object.
    pub pointer_width: u8,
}

impl ArchitectureProfile {
    pub fn new(
        architecture: DisasmArchitecture,
        entrypoint_architecture: Option<DisasmArchitecture>,
        endianness: Endianness,
    ) -> Self {
        Self {
            architecture,
            entrypoint_architecture,
            endianness,
            pointer_width: architecture.pointer_width(),
        }
    }

    pub fn label(self) -> &'static str {
        self.architecture.label()
    }
}

/// Resolves normalized architecture metadata from a loaded image.
///
/// Future providers can supplement container metadata with user configuration or
/// additional object-format metadata without changing analysis passes.
pub trait ArchitectureProvider: Send + Sync {
    fn resolve(
        &self,
        image: &ExecutableImage,
    ) -> Result<ArchitectureProfile, WorkbenchError>;
}

/// Uses the architecture, byte order, and entry-point mode supplied by the loader.
#[derive(Clone, Copy, Debug, Default)]
pub struct ImageMetadataArchitectureProvider;

impl ArchitectureProvider for ImageMetadataArchitectureProvider {
    fn resolve(
        &self,
        image: &ExecutableImage,
    ) -> Result<ArchitectureProfile, WorkbenchError> {
        Ok(ArchitectureProfile::new(
            image.architecture,
            image.entrypoint_architecture,
            image.endianness,
        ))
    }
}

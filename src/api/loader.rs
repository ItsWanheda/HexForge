//! Public executable-image loading contracts.

use crate::api::error::WorkbenchError;
use crate::disasm::image;
use crate::disasm::model::ExecutableImage;
use std::path::Path;

/// Options shared by path-backed and in-memory image loading.
pub use crate::disasm::image::ImageOptions as ImageLoadOptions;

/// Loads an executable image from an on-disk artifact or caller-owned bytes.
///
/// Implement this trait to add an alternate image source or a custom loader.
/// Returned images use HexForge's common executable-image and address model.
pub trait ImageLoader: Send + Sync {
    fn load_path(
        &self,
        path: &Path,
        options: &ImageLoadOptions,
    ) -> Result<ExecutableImage, WorkbenchError>;

    fn load_bytes(
        &self,
        source_name: &Path,
        bytes: &[u8],
        options: &ImageLoadOptions,
    ) -> Result<ExecutableImage, WorkbenchError>;
}

/// Built-in PE, ELF, Mach-O, and caller-described raw-image loader.
#[derive(Clone, Copy, Debug, Default)]
pub struct ExecutableImageLoader;

impl ImageLoader for ExecutableImageLoader {
    fn load_path(
        &self,
        path: &Path,
        options: &ImageLoadOptions,
    ) -> Result<ExecutableImage, WorkbenchError> {
        image::load_image(path, options).map_err(WorkbenchError::ImageLoad)
    }

    fn load_bytes(
        &self,
        source_name: &Path,
        bytes: &[u8],
        options: &ImageLoadOptions,
    ) -> Result<ExecutableImage, WorkbenchError> {
        image::load_image_from_bytes(source_name, bytes, options)
            .map_err(WorkbenchError::ImageLoad)
    }
}

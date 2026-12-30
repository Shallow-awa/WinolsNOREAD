//! Inspection and removal of protection signatures embedded in ECU data.
//!
//! The crate works on files only. It does not attach to processes, patch
//! applications, call WinOLS, or depend on a running Windows environment.

pub mod container;
pub mod file_ops;
pub mod signatures;

use std::error::Error;
use std::fmt;

pub use container::{ContainerFormat, FirmwareImage, FormatChoice, Segment};
pub use signatures::{CleanResult, ScanReport, Signature, SignatureKind};

#[derive(Debug)]
pub struct ToolError {
    message: String,
}

impl ToolError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for ToolError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl Error for ToolError {}

pub type Result<T> = std::result::Result<T, ToolError>;

pub fn parse_image(name: &str, bytes: &[u8], choice: FormatChoice) -> Result<FirmwareImage> {
    container::parse(name, bytes, choice)
}

pub fn inspect(image: &FirmwareImage) -> ScanReport {
    signatures::scan(image)
}

pub fn clean(
    image: &mut FirmwareImage,
    report: &ScanReport,
    keep_hidden: bool,
) -> Result<CleanResult> {
    signatures::clean(image, report, keep_hidden)
}

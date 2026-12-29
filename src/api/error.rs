//! Errors returned by the public workbench API.

use std::error::Error;
use std::fmt;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WorkbenchError {
    ImageLoad(String),
    Architecture(String),
    Analysis(String),
    DuplicatePass(String),
    PassFailed { pass: String, message: String },
}

impl fmt::Display for WorkbenchError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ImageLoad(message) => write!(formatter, "image loading failed: {message}"),
            Self::Architecture(message) => {
                write!(formatter, "architecture resolution failed: {message}")
            }
            Self::Analysis(message) => write!(formatter, "analysis failed: {message}"),
            Self::DuplicatePass(pass) => {
                write!(formatter, "analysis pass '{pass}' is already registered")
            }
            Self::PassFailed { pass, message } => {
                write!(formatter, "analysis pass '{pass}' failed: {message}")
            }
        }
    }
}

impl Error for WorkbenchError {}

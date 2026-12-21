//! Error types shared by all layers. CLI exit-code mapping lives here so that
//! platform adapters and scanner code never call `std::process::exit`.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreError {
    /// Invalid command-line usage, path syntax, or output setup (exit 2).
    Usage(String),
    /// Safety-policy refusal (exit 1).
    Safety(String),
    /// Missing or invalid rule configuration (exit 2).
    Config(String),
    /// Invalid, missing, expired or non-interactive approval (exit 4).
    Approval(String),
    /// Precheck passed but one or more apply items failed (exit 3).
    Execution(String),
    /// I/O failure while producing output (exit 2).
    Io(String),
}

impl CoreError {
    pub fn code(&self) -> i32 {
        match self {
            CoreError::Safety(_) => 1,
            CoreError::Usage(_) | CoreError::Config(_) | CoreError::Io(_) => 2,
            CoreError::Execution(_) => 3,
            CoreError::Approval(_) => 4,
        }
    }

    pub fn approval(msg: impl Into<String>) -> Self {
        Self::Approval(msg.into())
    }

    pub fn execution(msg: impl Into<String>) -> Self {
        Self::Execution(msg.into())
    }

    pub fn usage(msg: impl Into<String>) -> Self {
        Self::Usage(msg.into())
    }

    pub fn safety(msg: impl Into<String>) -> Self {
        Self::Safety(msg.into())
    }

    pub fn config(msg: impl Into<String>) -> Self {
        Self::Config(msg.into())
    }

    pub fn io(msg: impl Into<String>) -> Self {
        Self::Io(msg.into())
    }
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CoreError::Usage(m) => write!(f, "{m}"),
            CoreError::Safety(m) => write!(f, "{m}"),
            CoreError::Config(m) => write!(f, "{m}"),
            CoreError::Approval(m) => write!(f, "{m}"),
            CoreError::Execution(m) => write!(f, "{m}"),
            CoreError::Io(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for CoreError {}

pub type CoreResult<T> = Result<T, CoreError>;
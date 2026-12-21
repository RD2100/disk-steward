//! Scanner abstraction. R1 ships only `WalkerBackend`; future NTFS/MFT or
//! parallel backends implement `ScanBackend` without touching CLI or output.

pub mod walker;

pub use walker::WalkerBackend;

use crate::error::CoreResult;
use crate::model::{ScanOptions, ScanOutcome};
use crate::policy::ProtectionPolicy;
use crate::rules::RuleSet;

#[derive(Debug, Clone)]
pub struct ScanRequest {
    pub root: String,
    pub out_dir: String,
    pub options: ScanOptions,
    pub rule_version: String,
}

pub trait ScanBackend {
    fn name(&self) -> &'static str;
    fn scan(
        &self,
        request: &ScanRequest,
        policy: &dyn ProtectionPolicy,
        rules: &RuleSet,
    ) -> CoreResult<ScanOutcome>;
}
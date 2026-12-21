//! External rule configuration (`config/rules.json`) loading and validation.
//!
//! This file is the single runtime source of protection and candidate rules
//! for both the Rust core and the Python workflow. Invalid or missing config
//! is always a hard Config error (exit code 2); no embedded fallback exists.

use crate::error::{CoreError, CoreResult};
use crate::path::{canonical_key, parse_abs_path};
use serde::Deserialize;
use std::collections::HashSet;
use std::path::Path;

pub const CONFIG_ENV: &str = "DISK_STEWARD_RULES";
pub const HARD_CAP_ENTRIES: u64 = 4_000_000;
pub const HARD_CAP_SECONDS: f64 = 14_400.0;
pub const SUPPORTED_BACKEND: &str = "walker";

#[derive(Debug, Clone, Deserialize)]
struct RawConfig {
    schema_version: String,
    rule_version: String,
    scan: RawScanConfig,
    protected: RawProtectedConfig,
    candidate_rules: Vec<RawCandidateRule>,
}

#[derive(Debug, Clone, Deserialize)]
struct RawScanConfig {
    default_backend: String,
    default_max_entries: u64,
    default_max_seconds: f64,
    hard_max_entries: u64,
    hard_max_seconds: f64,
}

#[derive(Debug, Clone, Deserialize)]
struct RawProtectedConfig {
    #[serde(default)]
    subtree: Vec<String>,
    #[serde(default)]
    exact: Vec<String>,
    #[serde(default)]
    forbidden_components: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct RawCandidateRule {
    name: String,
    risk: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ScanConfig {
    pub default_backend: String,
    pub default_max_entries: u64,
    pub default_max_seconds: f64,
    pub hard_max_entries: u64,
    pub hard_max_seconds: f64,
}

#[derive(Debug, Clone)]
pub struct CandidateRule {
    pub name: String,
    /// Either "safe" or "review".
    pub risk: String,
}

#[derive(Debug, Clone)]
pub struct RulesConfig {
    pub schema_version: String,
    pub rule_version: String,
    pub scan: ScanConfig,
    pub protected_subtree: Vec<String>,
    pub protected_exact: Vec<String>,
    pub forbidden_components: Vec<String>,
    pub candidate_rules: Vec<CandidateRule>,
    pub source_path: String,
}

/// Load and validate rules from `--config`, then env `DISK_STEWARD_RULES`.
pub fn load_config(
    explicit: Option<&str>,
    skill_dir: &Path,
    default_env: Option<&str>,
) -> CoreResult<RulesConfig> {
    let path = match explicit {
        Some(p) if !p.trim().is_empty() => p.to_string(),
        _ => match default_env {
            Some(p) if !p.trim().is_empty() => p.to_string(),
            _ => {
                return Err(CoreError::config(
                    "rules config is required: pass --config <rules.json> or set DISK_STEWARD_RULES",
                ))
            }
        },
    };
    let raw = std::fs::read_to_string(&path)
        .map_err(|e| CoreError::config(format!("cannot read rules config {path}: {e}")))?;
    parse_config_str(&raw, skill_dir, &path)
}

pub fn parse_config_str(raw: &str, skill_dir: &Path, source_path: &str) -> CoreResult<RulesConfig> {
    let cfg: RawConfig = serde_json::from_str(raw)
        .map_err(|e| CoreError::config(format!("invalid rules JSON: {e}")))?;
    validate_raw(cfg, skill_dir, source_path)
}

fn validate_raw(cfg: RawConfig, skill_dir: &Path, source_path: &str) -> CoreResult<RulesConfig> {
    if cfg.schema_version != "1" {
        return Err(CoreError::config(format!(
            "unsupported rules schema_version: {}",
            cfg.schema_version
        )));
    }
    if cfg.rule_version.trim().is_empty() {
        return Err(CoreError::config("rule_version must not be empty"));
    }
    if cfg.scan.default_backend != SUPPORTED_BACKEND {
        return Err(CoreError::config(format!(
            "unsupported scan backend: {}",
            cfg.scan.default_backend
        )));
    }
    if cfg.scan.hard_max_entries == 0
        || cfg.scan.hard_max_entries > HARD_CAP_ENTRIES
        || cfg.scan.hard_max_seconds <= 0.0
        || !cfg.scan.hard_max_seconds.is_finite()
        || cfg.scan.hard_max_seconds > HARD_CAP_SECONDS
    {
        return Err(CoreError::config(format!(
            "hard_max_entries/hard_max_seconds exceed safety caps ({HARD_CAP_ENTRIES} / {HARD_CAP_SECONDS})"
        )));
    }
    if cfg.scan.default_max_entries == 0
        || cfg.scan.default_max_entries > cfg.scan.hard_max_entries
        || cfg.scan.default_max_seconds <= 0.0
        || !cfg.scan.default_max_seconds.is_finite()
        || cfg.scan.default_max_seconds > cfg.scan.hard_max_seconds
    {
        return Err(CoreError::config(
            "default scan limits must be positive and not exceed hard caps",
        ));
    }

    let mut subtree = Vec::new();
    let mut seen = HashSet::new();
    for raw in &cfg.protected.subtree {
        if let Some(p) = resolve_path(raw, skill_dir)? {
            let key = canonical_key(&p).map_err(|e| {
                CoreError::config(format!("cannot canonicalize protected path '{p}': {e}"))
            })?;
            if seen.insert(key) {
                subtree.push(p);
            }
        }
    }
    let mut exact = Vec::new();
    let mut seen_exact = HashSet::new();
    for raw in &cfg.protected.exact {
        if let Some(p) = resolve_path(raw, skill_dir)? {
            let key = canonical_key(&p).map_err(|e| {
                CoreError::config(format!("cannot canonicalize protected path '{p}': {e}"))
            })?;
            if seen_exact.insert(key) {
                exact.push(p);
            }
        }
    }
    let mut forbidden = Vec::new();
    for c in &cfg.protected.forbidden_components {
        let t = c.trim();
        if !t.is_empty() {
            forbidden.push(t.to_lowercase());
        }
    }
    if subtree.is_empty() && exact.is_empty() && forbidden.is_empty() {
        return Err(CoreError::config("protected policy must not be empty"));
    }

    if cfg.candidate_rules.is_empty() {
        return Err(CoreError::config("candidate_rules must not be empty"));
    }
    let mut rules = Vec::new();
    let mut names = HashSet::new();
    for rule in cfg.candidate_rules {
        let name = rule.name.trim().to_string();
        if name.is_empty() {
            return Err(CoreError::config("candidate rule name must not be empty"));
        }
        if rule.risk != "safe" && rule.risk != "review" {
            return Err(CoreError::config(format!(
                "invalid candidate risk for {name}: {} (expected safe or review)",
                rule.risk
            )));
        }
        if !names.insert(name.to_lowercase()) {
            return Err(CoreError::config(format!(
                "duplicate candidate rule name: {name}"
            )));
        }
        rules.push(CandidateRule {
            name,
            risk: rule.risk,
        });
    }

    Ok(RulesConfig {
        schema_version: cfg.schema_version,
        rule_version: cfg.rule_version,
        scan: ScanConfig {
            default_backend: cfg.scan.default_backend,
            default_max_entries: cfg.scan.default_max_entries,
            default_max_seconds: cfg.scan.default_max_seconds,
            hard_max_entries: cfg.scan.hard_max_entries,
            hard_max_seconds: cfg.scan.hard_max_seconds,
        },
        protected_subtree: subtree,
        protected_exact: exact,
        forbidden_components: forbidden,
        candidate_rules: rules,
        source_path: source_path.to_string(),
    })
}

/// Expand `%NAME%` placeholders. Returns `None` when a placeholder has no
/// value so the whole optional rule is skipped instead of producing a broken
/// partial path.
fn resolve_path(raw: &str, skill_dir: &Path) -> CoreResult<Option<String>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let mut out = String::new();
    let mut rest = trimmed;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('%') else {
            return Err(CoreError::config(format!(
                "unterminated placeholder in protected path: {trimmed}"
            )));
        };
        let name = &after[..end];
        let value = if name.eq_ignore_ascii_case("SKILL_DIR") {
            Some(skill_dir.to_string_lossy().to_string())
        } else {
            std::env::var(name).ok()
        };
        let Some(value) = value else {
            return Ok(None);
        };
        if value.trim().is_empty() {
            return Ok(None);
        }
        out.push_str(value.trim_end_matches(['\\', '/']));
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    if out.trim().is_empty() {
        return Ok(None);
    }
    let normalized = parse_abs_path(&out)
        .map_err(|e| CoreError::config(format!("invalid protected path '{trimmed}': {e}")))?;
    Ok(Some(normalized))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = r#"{
      "schema_version":"1",
      "rule_version":"test-1",
      "scan":{"default_backend":"walker","default_max_entries":100,"default_max_seconds":30,
              "hard_max_entries":500000,"hard_max_seconds":1800},
      "protected":{"subtree":["D:\\ProtectedX"],"exact":[],"forbidden_components":["$RECYCLE.BIN"]},
      "candidate_rules":[{"name":"__pycache__","risk":"safe"},{"name":"node_modules","risk":"review"}]
    }"#;

    #[test]
    fn parses_valid_config_and_expands_skill_dir() {
        let cfg = parse_config_str(BASE, Path::new(r"C:\SkillRoot"), "test").unwrap();
        assert_eq!(cfg.rule_version, "test-1");
        assert_eq!(cfg.protected_subtree, vec![r"D:\ProtectedX".to_string()]);
        assert_eq!(cfg.candidate_rules.len(), 2);
    }

    #[test]
    fn expands_skill_dir_placeholder() {
        let raw = BASE.replace(r"D:\\ProtectedX", r"%SKILL_DIR%\\protected");
        let cfg = parse_config_str(&raw, Path::new(r"C:\SkillRoot"), "test").unwrap();
        assert_eq!(cfg.protected_subtree, vec![r"C:\SkillRoot\protected".to_string()]);
    }

    #[test]
    fn rejects_invalid_configs() {
        let missing = BASE.replace(r#""rule_version":"test-1","#, "");
        assert_eq!(parse_config_str(&missing, Path::new(r"C:\S"), "t").unwrap_err().code(), 2);
        let bad_risk = BASE.replace(r#""risk":"review""#, r#""risk":"weird""#);
        assert_eq!(parse_config_str(&bad_risk, Path::new(r"C:\S"), "t").unwrap_err().code(), 2);
        let over_cap = BASE.replace(r#""hard_max_entries":500000"#, r#""hard_max_entries":4000001"#);
        assert_eq!(parse_config_str(&over_cap, Path::new(r"C:\S"), "t").unwrap_err().code(), 2);
        let over_time = BASE.replace(r#""hard_max_seconds":1800"#, r#""hard_max_seconds":14401"#);
        assert_eq!(parse_config_str(&over_time, Path::new(r"C:\S"), "t").unwrap_err().code(), 2);
        let at_cap = BASE
            .replace(r#""hard_max_entries":500000"#, r#""hard_max_entries":4000000"#)
            .replace(r#""hard_max_seconds":1800"#, r#""hard_max_seconds":14400"#);
        let cfg = parse_config_str(&at_cap, Path::new(r"C:\S"), "t").unwrap();
        assert_eq!(cfg.scan.hard_max_entries, HARD_CAP_ENTRIES);
        assert_eq!(cfg.scan.hard_max_seconds, HARD_CAP_SECONDS);
        let bad_default = at_cap.replace(r#""default_max_entries":100"#, r#""default_max_entries":4000001"#);
        assert_eq!(parse_config_str(&bad_default, Path::new(r"C:\S"), "t").unwrap_err().code(), 2);
        let bad_backend = BASE.replace(r#""default_backend":"walker""#, r#""default_backend":"ntfs""#);
        assert_eq!(parse_config_str(&bad_backend, Path::new(r"C:\S"), "t").unwrap_err().code(), 2);
        assert_eq!(parse_config_str("{not json", Path::new(r"C:\S"), "t").unwrap_err().code(), 2);
    }

    #[test]
    fn missing_placeholder_value_skips_optional_rule() {
        let raw = BASE.replace(r"D:\\ProtectedX", r"%DISK_STEWARD_TEST_MISSING_VAR%\\x");
        let cfg = parse_config_str(&raw, Path::new(r"C:\SkillRoot"), "test").unwrap();
        assert!(cfg.protected_subtree.is_empty());
    }
}
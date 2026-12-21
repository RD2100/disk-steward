//! Protection policy trait and config-driven implementation.
//!
//! Two protection categories mirror `references/safety-model.md`:
//! - subtree: candidate equal to / inside / ancestor of a protected path is refused
//! - exact: candidate equal to or ancestor of the protected path is refused;
//!   children below an exact-protected path remain allowed unless another rule
//!   catches them
//! Forbidden path components (`$RECYCLE.BIN`, `System Volume Information`) are
//! refused anywhere in the path.

use crate::config::RulesConfig;
use crate::error::{CoreError, CoreResult};
use crate::path::{canonical_key, components, is_within, parse_abs_path};
use std::collections::HashSet;

pub trait ProtectionPolicy {
    /// Refuse any path that overlaps protected rules; return a Safety error.
    fn check(&self, path: &str) -> CoreResult<()>;
}

#[derive(Debug, Clone)]
pub struct ConfigPolicy {
    subtree_keys: Vec<String>,
    exact_keys: Vec<String>,
    forbidden_components: HashSet<String>,
}

impl ConfigPolicy {
    pub fn from_config(cfg: &RulesConfig) -> CoreResult<Self> {
        Ok(Self {
            subtree_keys: cfg
                .protected_subtree
                .iter()
                .map(|p| canonical_key(p))
                .collect::<CoreResult<Vec<_>>>()?,
            exact_keys: cfg
                .protected_exact
                .iter()
                .map(|p| canonical_key(p))
                .collect::<CoreResult<Vec<_>>>()?,
            forbidden_components: cfg
                .forbidden_components
                .iter()
                .map(|c| c.to_lowercase())
                .collect(),
        })
    }

    #[cfg(test)]
    pub fn from_lists(
        subtree: &[&str],
        exact: &[&str],
        forbidden: &[&str],
    ) -> Self {
        Self {
            subtree_keys: subtree
                .iter()
                .map(|p| canonical_key(p).expect("test subtree path must canonicalize"))
                .collect(),
            exact_keys: exact
                .iter()
                .map(|p| canonical_key(p).expect("test exact path must canonicalize"))
                .collect(),
            forbidden_components: forbidden.iter().map(|c| c.to_lowercase()).collect(),
        }
    }
}

impl ProtectionPolicy for ConfigPolicy {
    fn check(&self, path: &str) -> CoreResult<()> {
        let normalized = parse_abs_path(path)?;
        let key = canonical_key(&normalized)?;
        for comp in components(&key) {
            if self.forbidden_components.contains(&comp) {
                return Err(CoreError::safety(format!(
                    "protected path component: {normalized}"
                )));
            }
        }
        for pk in &self.subtree_keys {
            if is_within(&key, pk) || is_within(pk, &key) {
                return Err(CoreError::safety(format!("protected path overlap: {normalized}")));
            }
        }
        for pk in &self.exact_keys {
            if key == *pk || is_within(pk, &key) {
                return Err(CoreError::safety(format!(
                    "protected exact path overlap: {normalized}"
                )));
            }
        }
        Ok(())
    }
}

/// Convenience for code that has not parsed a path yet.
pub fn check_path(policy: &dyn ProtectionPolicy, path: &str) -> CoreResult<()> {
    let parsed = parse_abs_path(path)?;
    policy.check(&parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subtree_blocks_equal_descendant_and_ancestor() {
        let p = ConfigPolicy::from_lists(&[r"D:\ProtectedX"], &[], &[]);
        assert!(p.check(r"D:\ProtectedX").is_err());
        assert!(p.check(r"D:\ProtectedX\child").is_err());
        assert!(p.check(r"D:\").is_err());
        assert!(p.check(r"D:\Other").is_ok());
        let e = p.check(r"D:\ProtectedX\child").unwrap_err();
        assert_eq!(e.code(), 1);
    }

    #[test]
    fn exact_allows_children_but_blocks_self_and_ancestor() {
        let p = ConfigPolicy::from_lists(&[], &[r"D:\ExactP"], &[]);
        assert!(p.check(r"D:\ExactP").is_err());
        assert!(p.check(r"D:\ExactP\child").is_ok());
        assert!(p.check(r"D:\").is_err());
    }

    #[test]
    fn forbidden_components_are_case_insensitive() {
        let p = ConfigPolicy::from_lists(&[], &[], &["$RECYCLE.BIN", "System Volume Information"]);
        assert!(p.check(r"D:\$Recycle.Bin\x").is_err());
        assert!(p.check(r"D:\System Volume Information").is_err());
        assert!(p.check(r"D:\normal").is_ok());
    }

    #[test]
    fn invalid_path_is_usage_error() {
        let p = ConfigPolicy::from_lists(&[], &[], &[]);
        assert_eq!(p.check("relative").unwrap_err().code(), 2);
    }

    #[cfg(windows)]
    #[test]
    fn short_and_long_protected_paths_are_equivalent() {
        use crate::path::short_path_for_test;
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "ds-rs-policy-{}-{stamp}",
            std::process::id()
        ));
        let prot = base.join("protected-long-directory");
        let sub = prot.join("sub");
        fs::create_dir_all(&sub).unwrap();
        let prot_s = prot.to_string_lossy().to_string();
        let sub_s = sub.to_string_lossy().to_string();
        let prot_short = short_path_for_test(&prot_s);
        let sub_short = short_path_for_test(&sub_s);

        let short_subtree = ConfigPolicy::from_lists(&[prot_short.as_str()], &[], &[]);
        let err = short_subtree.check(&sub_s).unwrap_err();
        assert!(err.to_string().contains("protected path overlap"), "{err}");
        let long_subtree = ConfigPolicy::from_lists(&[prot_s.as_str()], &[], &[]);
        let err = long_subtree.check(&sub_short).unwrap_err();
        assert!(err.to_string().contains("protected path overlap"), "{err}");

        let short_exact = ConfigPolicy::from_lists(&[], &[prot_short.as_str()], &[]);
        assert!(short_exact.check(&prot_s).is_err());
        let long_exact = ConfigPolicy::from_lists(&[], &[prot_s.as_str()], &[]);
        assert!(long_exact.check(&prot_short).is_err());

        let _ = fs::remove_dir_all(&base);
    }
}
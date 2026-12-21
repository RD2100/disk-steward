//! Thin CLI adapter: parse arguments, assemble concrete adapters, call the
//! library facade, and map errors to stdout/stderr plus exit codes.

use crate::apply::run_apply;
use crate::approve::run_approve;
use crate::clock::utc_now_seconds;
use crate::config::{self, RulesConfig, CONFIG_ENV};
use crate::error::{CoreError, CoreResult};
use crate::fs::{FsProbe, WindowsFs};
use crate::ledger::export_ledger;
use crate::model::ScanOptions;
use crate::output;
use crate::path::{canonical_key, parse_abs_path};
use crate::plan::{create_plan, load_plan, write_plan};
use crate::policy::{ConfigPolicy, ProtectionPolicy};
use crate::precheck::{build_precheck_result, parse_ids, run_precheck};
use crate::recycle::PowerShellRecycler;
use crate::rules::RuleSet;
use crate::scanner::{ScanBackend, ScanRequest, WalkerBackend};
use std::path::{Path, PathBuf};

pub const CORE_VERSION: &str = env!("CARGO_PKG_VERSION");

const USAGE: &str = "usage: disk-steward-core <command> [options]\n\
commands:\n  \
  scan <root> --out <dir> [--max-entries N] [--max-seconds S] [--config <rules.json>]\n  \
  plan <inventory.json> --out <dir> [--config <rules.json>]\n  \
  precheck <plan.json> --ids id1,id2 [--out precheck.json] [--config <rules.json>]\n  \
  approve <plan.json> --ids id1,id2 --confirmation <confirmation.json> [--out approval.json] [--config <rules.json>]\n  \
  apply <plan.json> --ids id1,id2 [--dry-run | --approval <file> --execute] [--ledger ledger.jsonl] [--config <rules.json>]\n  \
  ledger <ledger.jsonl> --out <csv> [--config <rules.json>]\n  \
  version | --version | --help";

pub fn run(args: &[String]) -> i32 {
    match dispatch(args) {
        Ok(code) => code,
        Err(err) => {
            let payload = serde_json::json!({
                "ok": false,
                "error": err.to_string(),
                "code": err.code(),
            });
            eprintln!(
                "{}",
                serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string())
            );
            err.code()
        }
    }
}

fn dispatch(args: &[String]) -> CoreResult<i32> {
    let command = args.get(1).map(String::as_str).unwrap_or("");
    if command == "--help" || command == "-h" || command == "help" {
        println!("{USAGE}");
        return Ok(0);
    }
    let rest: &[String] = if args.len() > 2 { &args[2..] } else { &[] };
    if rest.iter().any(|a| a == "--help" || a == "-h") {
        println!("{USAGE}");
        return Ok(0);
    }
    match command {
        "version" | "--version" => {
            println!("disk-steward-core {CORE_VERSION}");
            Ok(0)
        }
        "scan" => run_scan(parse_scan_args(rest)?),
        "plan" => run_plan_cmd(rest),
        "precheck" => run_precheck_cmd(rest),
        "approve" => run_approve_cmd(rest),
        "apply" => run_apply_cmd(rest),
        "ledger" => run_ledger_cmd(rest),
        _ => Err(CoreError::usage(USAGE)),
    }
}

#[derive(Debug, Clone, PartialEq)]
struct ScanArgs {
    root: String,
    out: String,
    max_entries: Option<u64>,
    max_seconds: Option<f64>,
    config: Option<String>,
}

fn parse_scan_args(args: &[String]) -> CoreResult<ScanArgs> {
    let mut root: Option<String> = None;
    let mut out: Option<String> = None;
    let mut max_entries: Option<u64> = None;
    let mut max_seconds: Option<f64> = None;
    let mut config: Option<String> = None;
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--out" => {
                i += 1;
                out = Some(take_value(args, i, "--out")?);
            }
            "--max-entries" => {
                i += 1;
                let raw = take_value(args, i, "--max-entries")?;
                let value: u64 = raw
                    .parse()
                    .map_err(|_| CoreError::usage(format!("invalid --max-entries: {raw}")))?;
                max_entries = Some(value);
            }
            "--max-seconds" => {
                i += 1;
                let raw = take_value(args, i, "--max-seconds")?;
                let value: f64 = raw
                    .parse()
                    .map_err(|_| CoreError::usage(format!("invalid --max-seconds: {raw}")))?;
                if !value.is_finite() {
                    return Err(CoreError::usage("invalid --max-seconds: not finite"));
                }
                max_seconds = Some(value);
            }
            "--config" => {
                i += 1;
                config = Some(take_value(args, i, "--config")?);
            }
            other if other.starts_with('-') => {
                return Err(CoreError::usage(format!("unknown option: {other}")));
            }
            other => {
                if root.is_some() {
                    return Err(CoreError::usage(format!("unexpected argument: {other}")));
                }
                root = Some(other.to_string());
            }
        }
        i += 1;
    }
    let root = root.ok_or_else(|| CoreError::usage("scan root is required"))?;
    let out = out.ok_or_else(|| CoreError::usage("--out is required"))?;
    Ok(ScanArgs {
        root,
        out,
        max_entries,
        max_seconds,
        config,
    })
}

fn take_value(args: &[String], index: usize, flag: &str) -> CoreResult<String> {
    args.get(index)
        .cloned()
        .ok_or_else(|| CoreError::usage(format!("{flag} requires a value")))
}

/// Generic named-option parser for workflow commands.
#[derive(Debug)]
struct ParsedArgs {
    positional: Vec<String>,
    values: std::collections::HashMap<String, String>,
    bools: std::collections::HashSet<String>,
}

impl ParsedArgs {
    fn value(&self, flag: &str) -> Option<&str> {
        self.values.get(flag).map(String::as_str)
    }
    fn has(&self, flag: &str) -> bool {
        self.bools.contains(flag)
    }
    fn positional_one(&self, name: &str) -> CoreResult<String> {
        match self.positional.as_slice() {
            [one] => Ok(one.clone()),
            [] => Err(CoreError::usage(format!("{name} is required"))),
            _ => Err(CoreError::usage(format!("unexpected argument: {}", self.positional[1]))),
        }
    }
}

fn parse_command_args(
    args: &[String],
    value_flags: &[&str],
    bool_flags: &[&str],
) -> CoreResult<ParsedArgs> {
    let mut positional = Vec::new();
    let mut values = std::collections::HashMap::new();
    let mut bools = std::collections::HashSet::new();
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg.starts_with('-') {
            if bool_flags.contains(&arg) {
                bools.insert(arg.to_string());
                i += 1;
                continue;
            }
            if value_flags.contains(&arg) {
                i += 1;
                let value = take_value(args, i, arg)?;
                values.insert(arg.to_string(), value);
                i += 1;
                continue;
            }
            return Err(CoreError::usage(format!("unknown option: {arg}")));
        }
        positional.push(arg.to_string());
        i += 1;
    }
    Ok(ParsedArgs {
        positional,
        values,
        bools,
    })
}

fn skill_dir_from_exe() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(skill) = exe.parent().and_then(|p| p.parent()).and_then(|p| p.parent()) {
            return skill.to_path_buf();
        }
    }
    PathBuf::from(".")
}

fn load_runtime(config_arg: Option<&str>) -> CoreResult<(RulesConfig, ConfigPolicy, RuleSet)> {
    let skill_dir = skill_dir_from_exe();
    let env_config = std::env::var(CONFIG_ENV).ok();
    let cfg = config::load_config(config_arg, &skill_dir, env_config.as_deref())?;
    let policy = ConfigPolicy::from_config(&cfg)?;
    let rules = RuleSet::from_config(&cfg);
    Ok((cfg, policy, rules))
}

fn run_scan(args: ScanArgs) -> CoreResult<i32> {
    let root = parse_abs_path(&args.root)?;
    let (cfg, policy, rules) = load_runtime(args.config.as_deref())?;
    policy.check(&root)?;

    let out_path = parse_abs_path(&args.out)?;
    if canonical_key(&root)? == canonical_key(&out_path)? {
        return Err(CoreError::usage("output directory must not equal scan root"));
    }

    let fs = WindowsFs::new();
    let root_meta = fs
        .metadata(Path::new(&root))
        .map_err(|e| CoreError::usage(format!("scan root is not accessible: {e}")))?;
    if root_meta.is_reparse {
        return Err(CoreError::safety("scan root is a reparse point"));
    }
    if !root_meta.is_dir {
        return Err(CoreError::usage(format!(
            "scan root is not a directory: {root}"
        )));
    }
    let out_dir = Path::new(&out_path);
    if out_dir.exists() && !out_dir.is_dir() {
        return Err(CoreError::usage(format!(
            "--out exists and is not a directory: {out_path}"
        )));
    }

    let max_entries = args.max_entries.unwrap_or(cfg.scan.default_max_entries);
    if max_entries == 0 || max_entries > cfg.scan.hard_max_entries {
        return Err(CoreError::usage(format!(
            "--max-entries out of range (1..={})",
            cfg.scan.hard_max_entries
        )));
    }
    let max_seconds = args.max_seconds.unwrap_or(cfg.scan.default_max_seconds);
    if max_seconds <= 0.0 || !max_seconds.is_finite() || max_seconds > cfg.scan.hard_max_seconds {
        return Err(CoreError::usage(format!(
            "--max-seconds out of range (0..={})",
            cfg.scan.hard_max_seconds
        )));
    }
    std::fs::create_dir_all(out_dir)
        .map_err(|e| CoreError::usage(format!("cannot create output directory: {e}")))?;

    let backend = WalkerBackend::new(fs);
    let request = ScanRequest {
        root: root.clone(),
        out_dir: out_path.clone(),
        options: ScanOptions {
            max_entries,
            max_seconds,
        },
        rule_version: cfg.rule_version.clone(),
    };
    let outcome = backend.scan(&request, &policy, &rules)?;
    let _sha = output::write_scan_outputs(out_dir, &outcome)?;
    let line = serde_json::json!({
        "ok": true,
        "out_dir": out_path,
        "truncated": outcome.inventory.truncated,
        "entries": outcome.inventory.entries_scanned,
        "candidates": outcome.candidates_count,
        "locked": outcome.locked_count,
    });
    println!(
        "{}",
        serde_json::to_string(&line).unwrap_or_else(|_| "{}".to_string())
    );
    Ok(0)
}

fn run_plan_cmd(args: &[String]) -> CoreResult<i32> {
    let parsed = parse_command_args(args, &["--out", "--config"], &[])?;
    let inventory = parsed.positional_one("inventory path")?;
    let out = parsed
        .value("--out")
        .ok_or_else(|| CoreError::usage("--out is required"))?
        .to_string();
    let (cfg, policy, rules) = load_runtime(parsed.value("--config"))?;
    let now = utc_now_seconds();
    let (doc, counts) = create_plan(&inventory, &cfg, &policy, &rules, now)?;
    let plan_path = write_plan(&out, &doc)?;
    let line = serde_json::json!({
        "ok": true,
        "plan": plan_path.to_string_lossy(),
        "candidates": doc.candidates.len(),
        "locked": doc.locked_items.len(),
        "risk_counts": counts,
    });
    println!(
        "{}",
        serde_json::to_string(&line).unwrap_or_else(|_| "{}".to_string())
    );
    Ok(0)
}

fn run_precheck_cmd(args: &[String]) -> CoreResult<i32> {
    let parsed = parse_command_args(args, &["--ids", "--out", "--config"], &[])?;
    let plan_arg = parsed.positional_one("plan path")?;
    let (_cfg, policy, _rules) = load_runtime(parsed.value("--config"))?;
    let loaded = load_plan(&plan_arg)?;
    let ids = parse_ids(parsed.value("--ids"))?;
    let fs = WindowsFs::new();
    let now = utc_now_seconds();
    let (ok, items, errors) = run_precheck(&loaded.doc, &loaded.hash, &ids, &fs, &policy, now);
    let result = build_precheck_result(&loaded.hash, &ids, ok, items, errors, now);
    let out_path = match parsed.value("--out") {
        Some(raw) if !raw.trim().is_empty() => PathBuf::from(parse_abs_path(raw)?),
        _ => loaded
            .path
            .parent()
            .map(|p| p.join("precheck.json"))
            .unwrap_or_else(|| PathBuf::from("precheck.json")),
    };
    output::write_json_file(&out_path, &result)?;
    let line = serde_json::json!({
        "ok": result.ok,
        "out": out_path.to_string_lossy(),
        "errors": result.errors,
    });
    println!(
        "{}",
        serde_json::to_string(&line).unwrap_or_else(|_| "{}".to_string())
    );
    Ok(if result.ok { 0 } else { 1 })
}

fn run_approve_cmd(args: &[String]) -> CoreResult<i32> {
    let parsed = parse_command_args(
        args,
        &["--ids", "--confirmation", "--out", "--config"],
        &[],
    )?;
    let plan_arg = parsed.positional_one("plan path")?;
    let (_cfg, _policy, _rules) = load_runtime(parsed.value("--config"))?;
    let loaded = load_plan(&plan_arg)?;
    let ids = parse_ids(parsed.value("--ids"))?;
    let now = utc_now_seconds();
    let written = run_approve(
        &loaded,
        &ids,
        parsed.value("--confirmation"),
        parsed.value("--out"),
        now,
    )?;
    let line = serde_json::json!({
        "ok": true,
        "approval": written.to_string_lossy(),
        "plan_hash": loaded.hash,
        "schema_version": "2",
        "approval_source": "chat",
    });
    println!(
        "{}",
        serde_json::to_string(&line).unwrap_or_else(|_| "{}".to_string())
    );
    Ok(0)
}

fn run_apply_cmd(args: &[String]) -> CoreResult<i32> {
    let parsed = parse_command_args(
        args,
        &["--ids", "--approval", "--ledger", "--config"],
        &["--dry-run", "--execute"],
    )?;
    let plan_arg = parsed.positional_one("plan path")?;
    let dry_flag = parsed.has("--dry-run");
    let execute_flag = parsed.has("--execute");
    if dry_flag && execute_flag {
        return Err(CoreError::usage("--dry-run and --execute are mutually exclusive"));
    }
    let execute = execute_flag;
    let (_cfg, policy, _rules) = load_runtime(parsed.value("--config"))?;
    let loaded = load_plan(&plan_arg)?;
    let ids = parse_ids(parsed.value("--ids"))?;
    let fs = WindowsFs::new();
    let recycler = PowerShellRecycler::from_skill_dir(&skill_dir_from_exe());
    let now = utc_now_seconds();
    let report = run_apply(
        &loaded,
        &ids,
        parsed.value("--approval"),
        execute,
        parsed.value("--ledger"),
        now,
        &fs,
        &policy,
        &recycler,
    )?;
    let failed = report.failed > 0;
    let line = serde_json::json!({
        "ok": !failed,
        "dry_run": report.dry_run,
        "recycled": report.recycled,
        "failed": report.failed,
        "ledger": report.ledger.to_string_lossy(),
    });
    println!(
        "{}",
        serde_json::to_string(&line).unwrap_or_else(|_| "{}".to_string())
    );
    Ok(if failed { 3 } else { 0 })
}

fn run_ledger_cmd(args: &[String]) -> CoreResult<i32> {
    let parsed = parse_command_args(args, &["--out", "--config"], &[])?;
    let ledger_arg = parsed.positional_one("ledger path")?;
    let out = parsed
        .value("--out")
        .ok_or_else(|| CoreError::usage("--out is required"))?
        .to_string();
    let (_cfg, _policy, _rules) = load_runtime(parsed.value("--config"))?;
    let rows = export_ledger(&ledger_arg, &out)?;
    let line = serde_json::json!({
        "ok": true,
        "rows": rows,
        "out": out,
    });
    println!(
        "{}",
        serde_json::to_string(&line).unwrap_or_else(|_| "{}".to_string())
    );
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn parses_scan_flags() {
        let args = parse_scan_args(&s(&[
            r"D:\scan", "--out", r"D:\out", "--max-entries", "10", "--max-seconds", "2.5",
            "--config", r"D:\rules.json",
        ]))
        .unwrap();
        assert_eq!(args.root, r"D:\scan");
        assert_eq!(args.out, r"D:\out");
        assert_eq!(args.max_entries, Some(10));
        assert_eq!(args.max_seconds, Some(2.5));
        assert_eq!(args.config.as_deref(), Some(r"D:\rules.json"));
    }

    #[test]
    fn rejects_bad_scan_args() {
        assert_eq!(parse_scan_args(&s(&[r"D:\scan"])).unwrap_err().code(), 2);
        assert_eq!(
            parse_scan_args(&s(&[r"D:\scan", "--out", r"D:\out", "--bad"]))
                .unwrap_err()
                .code(),
            2
        );
        assert_eq!(
            parse_scan_args(&s(&[r"D:\scan", "--out"])).unwrap_err().code(),
            2
        );
        assert_eq!(
            parse_scan_args(&s(&[r"D:\scan", "--out", r"D:\out", "--max-entries", "x"]))
                .unwrap_err()
                .code(),
            2
        );
    }

    #[test]
    fn unknown_command_and_missing_root_are_usage_errors() {
        assert_eq!(dispatch(&s(&["prog", "x"])).unwrap_err().code(), 2);
        assert_eq!(
            dispatch(&s(&["prog", "scan", "--out", r"D:\out"])).unwrap_err().code(),
            2
        );
    }

    #[test]
    fn help_and_version_exit_zero() {
        assert_eq!(dispatch(&s(&["prog", "--help"])).unwrap(), 0);
        assert_eq!(dispatch(&s(&["prog", "version"])).unwrap(), 0);
        assert_eq!(dispatch(&s(&["prog", "apply", "--help"])).unwrap(), 0);
        assert_eq!(dispatch(&s(&["prog", "scan", "--help"])).unwrap(), 0);
    }

    #[test]
    fn workflow_command_parsers_and_conflicts() {
        let p = parse_command_args(
            &s(&[r"D:\p\plan.json", "--ids", "a,b", "--dry-run", "--ledger", r"D:\l.jsonl"]),
            &["--ids", "--approval", "--ledger", "--config"],
            &["--dry-run", "--execute"],
        )
        .unwrap();
        assert_eq!(p.positional_one("plan path").unwrap(), r"D:\p\plan.json");
        assert_eq!(p.value("--ids"), Some("a,b"));
        assert!(p.has("--dry-run"));
        let ap = parse_command_args(
            &s(&[r"D:\p\plan.json", "--ids", "a,b", "--confirmation", r"D:\p\confirmation.json", "--out", r"D:\p\approval.json"]),
            &["--ids", "--confirmation", "--out", "--config"],
            &[],
        )
        .unwrap();
        assert_eq!(ap.positional_one("plan path").unwrap(), r"D:\p\plan.json");
        assert_eq!(ap.value("--ids"), Some("a,b"));
        assert_eq!(ap.value("--confirmation"), Some(r"D:\p\confirmation.json"));
        assert_eq!(ap.value("--out"), Some(r"D:\p\approval.json"));
        assert_eq!(
            parse_command_args(&s(&["--bad"]), &[], &[]).unwrap_err().code(),
            2
        );
        // dry-run + execute conflict checked in run_apply_cmd (returns 2 before config/plan)
        assert_eq!(
            run_apply_cmd(&s(&[r"D:\p\plan.json", "--ids", "a", "--dry-run", "--execute"]))
                .unwrap_err()
                .code(),
            2
        );
    }
}
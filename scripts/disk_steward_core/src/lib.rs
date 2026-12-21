//! Public facade for disk-steward-core.
//!
//! Layering: `model` (data) ← `path`/`clock`/`rules`/`policy` (pure logic) ←
//! `fs` (platform adapter behind `FsProbe`) ← `scanner` (`ScanBackend`) ←
//! `inventory`/`plan`/`precheck`/`approve`/`recycle`/`apply`/`ledger`
//! (workflow facade) ← `output`/`cli` (adapters).
//! No module calls `std::process::exit` except `main.rs`.

pub mod apply;
pub mod approve;
pub mod cli;
pub mod clock;
pub mod config;
pub mod error;
pub mod fs;
pub mod inventory;
pub mod ledger;
pub mod model;
pub mod output;
pub mod path;
pub mod plan;
pub mod policy;
pub mod precheck;
pub mod recycle;
pub mod rules;
pub mod scanner;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
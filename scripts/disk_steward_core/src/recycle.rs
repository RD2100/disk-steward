//! Recycle abstraction. Production implementation delegates to the existing
//! PowerShell exact-path recycle script; future Win32 implementation can
//! replace it without changing apply/precheck/ledger logic.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub trait Recycler {
    /// Move exactly one path to the recycle bin. Must never permanently delete.
    fn recycle(&self, path: &str) -> Result<String, String>;
}

pub const RECYCLE_TIMEOUT: Duration = Duration::from_secs(120);

pub struct PowerShellRecycler {
    script: PathBuf,
    timeout: Duration,
}

impl PowerShellRecycler {
    pub fn from_skill_dir(skill_dir: &Path) -> Self {
        Self {
            script: skill_dir.join("scripts").join("recycle_exact.ps1"),
            timeout: RECYCLE_TIMEOUT,
        }
    }

    pub fn new(script: PathBuf, timeout: Duration) -> Self {
        Self { script, timeout }
    }
}

impl Recycler for PowerShellRecycler {
    fn recycle(&self, path: &str) -> Result<String, String> {
        if !self.script.is_file() {
            return Err(format!("recycle script missing: {}", self.script.display()));
        }
        let mut child = match Command::new("pwsh")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-File",
                self.script.to_string_lossy().as_ref(),
                "-LiteralPath",
                path,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => return Err(format!("pwsh failed: {e}")),
        };
        let mut stdout_pipe = child.stdout.take();
        let mut stderr_pipe = child.stderr.take();
        let out_handle = std::thread::spawn(move || {
            let mut s = String::new();
            if let Some(p) = stdout_pipe.as_mut() {
                let mut buf = Vec::new();
                let _ = p.read_to_end(&mut buf);
                s = String::from_utf8_lossy(&buf).to_string();
            }
            s
        });
        let err_handle = std::thread::spawn(move || {
            let mut s = String::new();
            if let Some(p) = stderr_pipe.as_mut() {
                let mut buf = Vec::new();
                let _ = p.read_to_end(&mut buf);
                s = String::from_utf8_lossy(&buf).to_string();
            }
            s
        });
        let mut out_handle = Some(out_handle);
        let mut err_handle = Some(err_handle);
        let start = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break Ok(st),
                Ok(None) => {
                    if start.elapsed() >= self.timeout {
                        let _ = child.kill();
                        let _ = child.wait();
                        if let Some(h) = out_handle.take() {
                            let _ = h.join();
                        }
                        if let Some(h) = err_handle.take() {
                            let _ = h.join();
                        }
                        return Err(format!(
                            "pwsh timed out after {}s",
                            self.timeout.as_secs()
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(h) = out_handle.take() {
                        let _ = h.join();
                    }
                    if let Some(h) = err_handle.take() {
                        let _ = h.join();
                    }
                    break Err(e);
                }
            }
        };
        let stdout = out_handle
            .take()
            .map(|h| h.join().unwrap_or_default())
            .unwrap_or_default();
        let stderr = err_handle
            .take()
            .map(|h| h.join().unwrap_or_default())
            .unwrap_or_default();
        let status = match status {
            Ok(s) => s,
            Err(e) => return Err(format!("pwsh wait failed: {e}")),
        };
        let out = stdout.trim().trim_start_matches('\u{feff}');
        let mut payload = None;
        for line in out.lines().rev() {
            let line = line.trim();
            if line.starts_with('{') && line.ends_with('}') {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
                    payload = Some(v);
                    break;
                }
            }
        }
        if status.success()
            && payload
                .as_ref()
                .and_then(|v| v.get("status"))
                .and_then(|v| v.as_str())
                == Some("recycled")
        {
            return Ok("recycled".to_string());
        }
        let mut msg = payload
            .as_ref()
            .and_then(|v| v.get("message"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if msg.is_empty() {
            msg = if !stderr.trim().is_empty() {
                stderr.trim().to_string()
            } else if !out.is_empty() {
                out.to_string()
            } else {
                format!("exit {}", status.code().unwrap_or(-1))
            };
        }
        if msg.chars().count() > 500 {
            msg = msg.chars().take(500).collect();
        }
        Err(msg)
    }
}
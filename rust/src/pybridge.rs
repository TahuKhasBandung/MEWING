//! Bridge to Python for the parts that stay Python (the kyt Telegram bot in
//! `bot/kyt.zip`, pyarmor-protected modules, and any helper script).
//!
//! Two integration options exist in Rust:
//!   1. spawn `python3` (this module) — no build deps, works with the vendor
//!      `.so`/`pytransform` runtime as-is;
//!   2. embed via pyo3 — needs `python3-dev` headers and an extension linking
//!      against the same interpreter. Not worth it for a bot that runs as its
//!      own systemd service (`python3 -m kyt`).
//!
//! `vpnctl py <module|file.py> [args...]` is the spawn variant.

use std::process::Command;

#[derive(Debug)]
pub struct PyResult {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

pub fn python_bin() -> String {
    std::env::var("VPNCTL_PYTHON").unwrap_or_else(|_| "python3".to_string())
}

fn run(mut cmd: Command) -> Result<PyResult, String> {
    let out = cmd.output().map_err(|e| format!("gagal menjalankan python: {e}"))?;
    Ok(PyResult {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).to_string(),
        stderr: String::from_utf8_lossy(&out.stderr).to_string(),
    })
}

/// `python3 -m <module> args...` (e.g. `kyt` -> the MEWING Telegram bot).
pub fn run_module(module: &str, args: &[String]) -> Result<PyResult, String> {
    let mut c = Command::new(python_bin());
    c.arg("-m").arg(module);
    for a in args {
        c.arg(a);
    }
    run(c)
}

/// `python3 file.py args...`
pub fn run_file(path: &str, args: &[String]) -> Result<PyResult, String> {
    let mut c = Command::new(python_bin());
    c.arg(path);
    for a in args {
        c.arg(a);
    }
    run(c)
}

/// Dispatch: a name ending in `.py` runs as a file, anything else as a module.
pub fn run_target(target: &str, args: &[String]) -> Result<PyResult, String> {
    if target.ends_with(".py") || target.contains('/') {
        run_file(target, args)
    } else {
        run_module(target, args)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs_stdlib_module() {
        let r = run_module("platform", &[]).unwrap();
        assert_eq!(r.code, 0, "stderr: {}", r.stderr);
        assert!(r.stdout.to_lowercase().contains("linux"), "out: {}", r.stdout);
    }

    #[test]
    fn reports_nonzero_exit() {
        let r = run_module("no_such_module_xyz", &[]).unwrap();
        assert_ne!(r.code, 0);
        assert!(!r.stderr.is_empty());
    }

    #[test]
    fn runs_py_file() {
        let f = std::env::temp_dir().join(format!("vpnctl-py-{}.py", std::process::id()));
        std::fs::write(&f, "import sys; print('argv', sys.argv[1:])").unwrap();
        let r = run_target(&f.to_string_lossy(), &["a".to_string(), "b".to_string()]).unwrap();
        assert_eq!(r.code, 0);
        assert!(r.stdout.contains("['a', 'b']"), "{}", r.stdout);
        let _ = std::fs::remove_file(&f);
    }
}

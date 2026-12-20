//! AAA integration tests for SigmaOS-suspicious-source.

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_suspicious-source"))
}

fn fixture(name: &str) -> PathBuf {
    let dir = env::temp_dir().join(format!("ss-test-{}-{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run(dir: &PathBuf, args: &[&str]) -> (String, i32) {
    let out = Command::new(bin())
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    (s, out.status.code().unwrap_or(-1))
}

#[test]
fn flags_suspicious_files_only() {
    let d = fixture("basic");
    fs::write(d.join("code.c"), "int main(){}\n").unwrap();
    fs::write(d.join("bin.dat"), b"PK\x03\x04binary").unwrap();
    fs::write(d.join("readme.txt"), "plain\n").unwrap();
    let (out, rc) = run(&d, &["-d", "."]);
    assert!(out.contains("./bin.dat"));
    assert!(!out.contains("code.c"));
    assert!(!out.contains("readme.txt"));
    assert_eq!(rc, 0);
}

#[test]
fn verbose_shows_mimetype() {
    let d = fixture("verbose");
    fs::write(d.join("bin.dat"), b"PK\x03\x04binary").unwrap();
    let (out, _) = run(&d, &["-d", ".", "-v"]);
    assert!(out.contains("./bin.dat (application/octet-stream)"));
}

#[test]
fn whitelisted_mimetype_and_extension() {
    let d = fixture("wl");
    fs::write(d.join("bin.dat"), b"PK\x03\x04binary").unwrap();
    // -m whitelists the mimetype; -e whitelists the extension.
    let (out, _) = run(&d, &["-d", ".", "-m", "application/octet-stream"]);
    assert!(!out.contains("bin.dat"));
    let (out, _) = run(&d, &["-d", ".", "-e", ".dat"]);
    assert!(!out.contains("bin.dat"));
}

#[test]
fn vcs_dirs_pruned() {
    let d = fixture("vcs");
    fs::create_dir_all(d.join(".git")).unwrap();
    fs::write(d.join(".git/hidden.bin"), b"PK\x03\x04").unwrap();
    fs::write(d.join("top.bin"), b"PK\x03\x04").unwrap();
    let (out, _) = run(&d, &["-d", "."]);
    assert!(out.contains("./top.bin"));
    assert!(!out.contains("hidden"));
}

#[test]
fn nonexistent_dir_is_silent() {
    let d = fixture("nonexist");
    let (out, rc) = run(&d, &["-d", "/nonexistent-xyz"]);
    assert_eq!(out, "");
    assert_eq!(rc, 0);
}

#[test]
fn argparse_errors_exit_two() {
    let d = fixture("args");
    let (out, rc) = run(&d, &["--bogus"]);
    assert!(out.contains("unrecognized arguments: --bogus"));
    assert_eq!(rc, 2);
    let (out, rc) = run(&d, &["-d"]);
    assert!(out.contains("argument -d/--directory: expected one argument"));
    assert_eq!(rc, 2);
}

#[test]
fn help_exits_zero() {
    let d = fixture("help");
    let (out, rc) = run(&d, &["--help"]);
    assert!(out.contains("usage: suspicious-source"));
    assert!(out.contains("See suspicious-source(1) for more info."));
    assert_eq!(rc, 0);
}

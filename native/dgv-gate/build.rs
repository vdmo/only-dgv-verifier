//! Stamp the binary with a fingerprint of the source that decides verdicts: this gate, the policy language and the
//! crates it evaluates with, and the locked dependency versions. Every recorded decision carries it, so replay can
//! tell whether it is running the code that decided. Line endings are ignored.

use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

const CRATES: [&str; 5] = ["dgv-gate", "only-core", "only-evolution", "only-lang", "only-memory"];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("a source folder is missing") {
        let path = entry.expect("cannot list a source folder").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

fn main() {
    let workspace = Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap()).parent().unwrap().to_path_buf();
    let mut files = vec![workspace.join("Cargo.lock")];
    for name in CRATES {
        let src = workspace.join(name).join("src");
        println!("cargo:rerun-if-changed={}", src.display());
        files.push(workspace.join(name).join("Cargo.toml"));
        rust_files(&src, &mut files);
    }
    let mut named: Vec<(String, PathBuf)> = files
        .into_iter()
        .map(|p| (p.strip_prefix(&workspace).unwrap().to_string_lossy().replace('\\', "/"), p))
        .collect();
    named.sort();
    let mut all = Sha256::new();
    for (name, path) in named {
        println!("cargo:rerun-if-changed={}", path.display());
        let mut bytes = std::fs::read(&path).expect("cannot read a source file");
        bytes.retain(|b| *b != b'\r');
        all.update(name.as_bytes());
        all.update([0]);
        all.update((bytes.len() as u64).to_le_bytes());
        all.update(&bytes);
    }
    let hex: String = all.finalize().iter().map(|b| format!("{:02x}", b)).collect();
    println!("cargo:rustc-env=DGV_SOURCE_SHA256={}", hex);
}

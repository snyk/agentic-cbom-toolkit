// Records the toolchain and the locked crate versions in the binary so the probe can report them.
use std::{fs, process::Command};

fn locked(lock: &str, name: &str) -> String {
    let mut it = lock.lines();
    while let Some(l) = it.next() {
        if l == format!("name = \"{name}\"") {
            if let Some(v) = it.next() {
                return v.trim_start_matches("version = ").trim_matches('"').to_string();
            }
        }
    }
    "unknown".into()
}

fn main() {
    let lock = fs::read_to_string("Cargo.lock").unwrap_or_default();
    let rustc = Command::new(std::env::var("RUSTC").unwrap_or("rustc".into()))
        .arg("--version")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    println!("cargo:rustc-env=PROBE_RUSTC={rustc}");
    println!("cargo:rustc-env=PROBE_RUSTLS={}", locked(&lock, "rustls"));
    println!("cargo:rustc-env=PROBE_RING={}", locked(&lock, "ring"));
    println!("cargo:rerun-if-changed=Cargo.lock");
}

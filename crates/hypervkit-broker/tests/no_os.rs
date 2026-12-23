//! H3 is green with no operating-system call: a text-level check that the two OS-free crates reach for no process,
//! file, socket, thread, clock or foreign function, and depend on nothing but each other and `hypervkit-protocol`.

use std::fs;
use std::path::{Path, PathBuf};

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn the_os_free_crates_call_nothing_of_the_os() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let forbidden = [
        "std::process",
        "std::fs",
        "std::net",
        "std::thread",
        "std::env",
        "std::io",
        "std::time",
        "SystemTime",
        "Instant",
        "extern \"",
        "windows",
        "winapi",
        "libc",
        "unsafe ",
        "File::",
    ];
    let mut checked = 0;
    for name in ["hypervkit-supervisor", "hypervkit-broker"] {
        let mut files = Vec::new();
        sources(&crates.join(name).join("src"), &mut files);
        assert!(files.len() >= 4, "{name}");
        for f in files {
            let text = fs::read_to_string(&f).unwrap();
            for line in text.lines().filter(|l| !l.trim_start().starts_with("//")) {
                for word in forbidden {
                    assert!(
                        !line.contains(word),
                        "{}: `{word}` in `{line}`",
                        f.display()
                    );
                }
            }
            checked += 1;
        }
        let manifest = fs::read_to_string(crates.join(name).join("Cargo.toml")).unwrap();
        let deps: Vec<&str> = manifest
            .split("[dependencies]")
            .nth(1)
            .unwrap()
            .lines()
            .filter(|l| l.contains('='))
            .map(|l| l.split('=').next().unwrap().trim())
            .collect();
        let allowed: &[&str] = if name == "hypervkit-broker" {
            &["hypervkit-protocol", "hypervkit-supervisor"]
        } else {
            &["hypervkit-protocol"]
        };
        assert_eq!(deps, allowed, "{name}");
    }
    assert!(checked >= 8);
}

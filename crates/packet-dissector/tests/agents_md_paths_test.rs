//! Checks that the last identifier of every backticked `::` path in `AGENTS.md`
//! appears as a token under `crates/`.

use std::fs;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root")
}

fn rust_sources(root: &Path) -> String {
    let mut out = String::new();
    let mut stack = vec![root.join("crates")];
    while let Some(dir) = stack.pop() {
        let entries = fs::read_dir(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
        for entry in entries {
            let entry = entry.expect("dir entry");
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
                out.push_str(&fs::read_to_string(&path).unwrap_or_else(|err| {
                    panic!("{}: {err}", path.display());
                }));
                out.push('\n');
            }
        }
    }
    out
}

fn named_rust_paths(agents: &str) -> Vec<String> {
    let mut paths = Vec::new();
    let bytes = agents.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'`' {
            i += 1;
            continue;
        }
        let start = i + 1;
        let Some(rel_end) = agents[start..].find('`') else {
            break;
        };
        let span = &agents[start..start + rel_end];
        let ident = span.split('(').next().unwrap_or(span);
        if ident.contains("::")
            && ident
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
        {
            paths.push(ident.to_string());
        }
        i = start + rel_end + 1;
    }
    paths
}

#[test]
fn agents_md_rust_paths_exist() {
    let root = repo_root();
    let agents = fs::read_to_string(root.join("AGENTS.md")).expect("AGENTS.md");
    let sources = rust_sources(&root);
    let mut missing = Vec::new();
    for path in named_rust_paths(&agents) {
        let name = path.rsplit("::").next().expect("path segment");
        let found = sources
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .any(|token| token == name);
        if !found {
            missing.push(path);
        }
    }
    assert!(
        missing.is_empty(),
        "AGENTS.md names Rust paths whose last identifier is missing from crates: {missing:?}"
    );
}

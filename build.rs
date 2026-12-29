//! Compiles the Socialbox Cap'n Proto schemas (the `capnp` submodule) with the `capnp` compiler
//! every schema into one `CodeGeneratorRequest` (`schemas.bin`) that the codec reads at run time.
//! and Cap'n Proto's own `rpc.capnp` into typed Rust for the RPC messages.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    // SOCIALBOX_SCHEMAS builds against another checkout of the schemas, such as one with changes not yet committed
    println!("cargo:rerun-if-env-changed=SOCIALBOX_SCHEMAS");
    let schemas =
        env::var_os("SOCIALBOX_SCHEMAS").map_or_else(|| PathBuf::from("capnp"), PathBuf::from);
    let schemas = schemas.as_path();

    if !schemas.join("core.capnp").is_file() {
        panic!(
            "the schema submodule is missing: run `git submodule update --init` (capnp/ holds Socialbox-CapnProto)"
        );
    }

    println!("cargo:rerun-if-changed={}", schemas.display());
    println!("cargo:rerun-if-env-changed=CAPNP");
    println!("cargo:rerun-if-env-changed=CAPNP_INCLUDE");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let capnp = env::var("CAPNP").unwrap_or_else(|_| "capnp".into());

    let include = include_dir()
        .expect("cannot find Cap'n Proto's standard schemas (capnp/rpc.capnp); set CAPNP_INCLUDE");

    // The schemas in a fixed order, as the schema repository's Makefile compiles them
    let mut files = Vec::new();
    collect(schemas, schemas, &mut files);
    files.sort();
    let output = Command::new(&capnp)
        .current_dir(schemas)
        .args(["compile", "-o-", "-I", "."])
        .arg("-I")
        .arg(&include)
        .args(&files)
        .output()
        .unwrap_or_else(|e| panic!("cannot run `{capnp}` (install Cap'n Proto, e.g. `apt install capnproto libcapnp-dev`): {e}"));

    if !output.status.success() {
        panic!(
            "capnp failed to compile the schemas:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    std::fs::write(out.join("schemas.bin"), output.stdout).expect("cannot write schemas.bin");

    capnpc::CompilerCommand::new()
        .capnp_executable(&capnp)
        .import_path(&include)
        .src_prefix(include.join("capnp"))
        .file(include.join("capnp/rpc.capnp"))
        .default_parent_module(vec!["encoding".into(), "schema".into()])
        .output_path(&out)
        .run()
        .expect("capnp failed to compile rpc.capnp");
}

fn collect(root: &Path, dir: &Path, files: &mut Vec<String>) {
    for entry in std::fs::read_dir(dir).expect("cannot read the schema directory") {
        let path = entry.unwrap().path();
        if path.is_dir() {
            if path
                .file_name()
                .is_some_and(|n| n != "build" && !n.to_string_lossy().starts_with('.'))
            {
                collect(root, &path, files);
            }
        } else if path.extension().is_some_and(|e| e == "capnp") {
            files.push(
                path.strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/"),
            );
        }
    }
}

fn include_dir() -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = env::var_os("CAPNP_INCLUDE")
        .map(PathBuf::from)
        .into_iter()
        .collect();
    candidates.extend(
        [
            "/usr/include",
            "/usr/local/include",
            "/opt/homebrew/include",
        ]
        .map(PathBuf::from),
    );
    candidates
        .into_iter()
        .find(|dir| dir.join("capnp/rpc.capnp").is_file())
}

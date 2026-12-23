//! Holds the descriptor sets this build compiled from `proto/` to the pinned
//! buf's (#4950).
//!
//! The proto crates' build scripts compile their descriptor sets with a Rust
//! compiler, so nothing checked in can drift from the protos. What can still
//! go wrong is that compiler and the pinned toolchain, which generates the
//! other languages, disagreeing about a proto. Its first case: taken through
//! the compiler's typed form, `debug_redact` is dropped, and the generated
//! `Debug` prints the 39 fields it marks.
//!
//! CI's contracts job builds the reference set and runs these:
//! `CODEWIRE_BUF_DESCRIPTOR_SET=FILE cargo test -p codewire-admin-proto
//! --test descriptor_parity -- --ignored`. They live in this crate because
//! it is the one contract crate that may depend on the other.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use prost_reflect::{DescriptorPool, DynamicMessage, Value};

// Reuse codewire-proto's build script directly so Contracts verification tests
// the exact protox compilation without compiling codewire-proto's generated
// Rust types (~80 s local / ~2-5 m on CI).
#[allow(dead_code)]
mod customer_proto_build {
    include!("../../codewire-proto/build.rs");
}

struct BuiltContract {
    crate_name: &'static str,
    descriptor_set: Vec<u8>,
    proto_files: Vec<String>,
}

fn built_contracts() -> [BuiltContract; 2] {
    let proto_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../proto");
    let (customer_descriptor_set, _) = customer_proto_build::compile_descriptor_set(&proto_root);
    [
        BuiltContract {
            crate_name: "codewire-proto",
            descriptor_set: customer_descriptor_set,
            proto_files: customer_proto_build::PROTOS
                .iter()
                .map(|file| (*file).to_owned())
                .collect(),
        },
        BuiltContract {
            crate_name: "codewire-admin-proto",
            descriptor_set: codewire_admin_proto::FILE_DESCRIPTOR_SET.to_vec(),
            proto_files: codewire_admin_proto::PROTO_FILES
                .split(',')
                .map(str::to_owned)
                .collect(),
        },
    ]
}

const REFERENCE: &str = "CODEWIRE_BUF_DESCRIPTOR_SET";

fn reference() -> Vec<u8> {
    let path = std::env::var_os(REFERENCE).unwrap_or_else(|| {
        panic!("{REFERENCE} must name a descriptor set built by the pinned buf")
    });
    std::fs::read(&path).expect("read the reference descriptor set")
}

/// A set's files by name, without their source positions and comments.
fn files(set: &[u8]) -> BTreeMap<String, DynamicMessage> {
    let descriptor = DescriptorPool::global()
        .get_message_by_name("google.protobuf.FileDescriptorSet")
        .expect("the descriptor of a descriptor set");
    let set = DynamicMessage::decode(descriptor, set).expect("decode a descriptor set");
    let files = set.get_field_by_name("file").expect("a set has files");
    files
        .as_list()
        .expect("files are a list")
        .iter()
        .map(|file| {
            let mut file = file.as_message().expect("a file is a message").clone();
            file.clear_field_by_name("source_code_info");
            let name = match file
                .get_field_by_name("name")
                .expect("a file has a name")
                .as_ref()
            {
                Value::String(name) => name.clone(),
                other => panic!("a file's name is {other:?}"),
            };
            (name, file)
        })
        .collect()
}

/// The Rust `connectrpc-build` generates from `set` for `names`, with the
/// options the crates' build scripts give it, by generated file name.
fn generated(set: &[u8], names: &[&str]) -> BTreeMap<String, String> {
    let directory = tempfile::tempdir().expect("a scratch directory");
    let descriptor_set = directory.path().join("set.bin");
    std::fs::write(&descriptor_set, set).expect("write a descriptor set");
    let out = directory.path().join("out");
    std::fs::create_dir(&out).expect("an output directory");
    connectrpc_build::Config::new()
        .files(names)
        .descriptor_set(&descriptor_set)
        .include_file("_connectrpc.rs")
        .gate_client_feature(true)
        .emit_rerun_directives(false)
        .out_dir(&out)
        .compile()
        .expect("generate from a descriptor set");
    read_all(&out)
}

fn read_all(directory: &Path) -> BTreeMap<String, String> {
    std::fs::read_dir(directory)
        .expect("list the generated files")
        .map(|entry| {
            let entry = entry.expect("a generated file");
            let name = entry.file_name().to_string_lossy().into_owned();
            let text = std::fs::read_to_string(entry.path()).expect("read a generated file");
            (name, text)
        })
        .collect()
}

/// The first line on which two texts differ, for a failure a reader can act
/// on.
fn first_difference(built: &str, pinned: &str) -> String {
    let mut pinned_lines = pinned.lines();
    for (number, line) in built.lines().enumerate() {
        match pinned_lines.next() {
            Some(other) if other == line => {}
            other => {
                return format!(
                    "line {}: built `{line}`, pinned buf `{}`",
                    number + 1,
                    other.unwrap_or("<no such line>")
                );
            }
        }
    }
    "the pinned buf's has more lines".to_owned()
}

#[test]
#[ignore = "needs a descriptor set built by the pinned buf; CI's contracts job runs it"]
fn the_built_descriptor_sets_equal_the_pinned_bufs_once_source_positions_are_dropped() {
    let reference = files(&reference());
    for contract in built_contracts() {
        let built = files(&contract.descriptor_set);
        assert!(
            !built.is_empty(),
            "{}: the built set is empty",
            contract.crate_name
        );
        for (name, file) in built {
            let pinned = reference
                .get(&name)
                .unwrap_or_else(|| panic!("{}: the pinned buf has no {name}", contract.crate_name));
            assert!(
                &file == pinned,
                "{}: {name} differs from the pinned buf's descriptor",
                contract.crate_name
            );
        }
    }
}

#[test]
#[ignore = "needs a descriptor set built by the pinned buf; CI's contracts job runs it"]
fn the_built_descriptor_sets_generate_the_same_rust_as_the_pinned_bufs() {
    let reference = reference();
    let contracts = built_contracts();
    let names_per_contract: Vec<Vec<&str>> = contracts
        .iter()
        .map(|contract| contract.proto_files.iter().map(String::as_str).collect())
        .collect();
    let results: Vec<_> = std::thread::scope(|scope| {
        let handles: Vec<_> = contracts
            .iter()
            .zip(names_per_contract.iter())
            .map(|(contract, names)| {
                let reference = &reference;
                let built_handle = scope.spawn(|| generated(&contract.descriptor_set, names));
                let pinned_handle = scope.spawn(|| generated(reference, names));
                (contract, names, built_handle, pinned_handle)
            })
            .collect();
        handles
            .into_iter()
            .map(|(contract, names, built_handle, pinned_handle)| {
                (
                    contract,
                    names,
                    built_handle
                        .join()
                        .expect("generate from built descriptor set"),
                    pinned_handle
                        .join()
                        .expect("generate from pinned buf descriptor set"),
                )
            })
            .collect()
    });
    for (contract, names, from_built, from_pinned) in results {
        assert!(
            from_built.len() > names.len(),
            "{}: {} files were generated for {} protos",
            contract.crate_name,
            from_built.len(),
            names.len()
        );
        assert_eq!(
            from_built.keys().collect::<Vec<_>>(),
            from_pinned.keys().collect::<Vec<_>>(),
            "{}: the two sets generate different files",
            contract.crate_name
        );
        for (file, text) in &from_built {
            assert!(
                text == &from_pinned[file],
                "{}: {file} is generated differently from the pinned buf's descriptor: {}",
                contract.crate_name,
                first_difference(text, &from_pinned[file])
            );
        }
    }
}

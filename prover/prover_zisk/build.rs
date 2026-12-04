// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

use std::path::Path;

fn main() {
    // service.rs include_bytes! this ELF.
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let elf_path = Path::new(&manifest_dir)
        .join("../guest_zisk/build/z6m_guest.elf")
        .canonicalize()
        .expect("ZisK guest ELF not found – run `make z6m_guest_zisk` first");
    // Re-run this build script (and recompile) when the ELF changes.
    println!("cargo:rerun-if-changed={}", elf_path.display());
    println!("cargo:rustc-env=Z6M_ZISK_ELF={}", elf_path.display());
    let lock_path = Path::new(&manifest_dir).join("Cargo.lock");
    println!("cargo:rerun-if-changed={}", lock_path.display());
    let lock = std::fs::read_to_string(&lock_path).expect("Cargo.lock");
    let sdk = lock
        .split("[[package]]")
        .find(|p| p.contains("\nname = \"zisk-sdk\"\n"))
        .and_then(|p| p.lines().find_map(|l| l.strip_prefix("version = \"")))
        .and_then(|v| v.strip_suffix('"'))
        .expect("zisk-sdk not in Cargo.lock");
    println!("cargo:rustc-env=Z6M_ZISK_SDK_VERSION={sdk}");
    // --version marker the C++ client checks for --zisk-resident.
    let resident = if std::env::var_os("CARGO_FEATURE_RESIDENT").is_some() { "resident" } else { "no-resident" };
    println!("cargo:rustc-env=Z6M_RESIDENT={resident}");
}

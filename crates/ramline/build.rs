//! Compiles the ramline-ebpf crate into an eBPF object (Linux targets only)
//! and places it in OUT_DIR, where `src/monitor/linux.rs` embeds it.
//! Requires a nightly toolchain with rust-src and the `bpf-linker` binary.

use anyhow::Context as _;

fn main() -> anyhow::Result<()> {
    // Only Linux builds embed the eBPF object. Other targets skip the
    // workspace metadata query entirely (it is unnecessary outside a
    // workspace layout).
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        return Ok(());
    }
    let cargo_metadata::Metadata { packages, .. } = cargo_metadata::MetadataCommand::new()
        .no_deps()
        .exec()
        .context(
            "failed to query workspace metadata for the ramline-ebpf crate; build ramline inside \
             its workspace so the eBPF crates can be located",
        )?;
    // Resolve the eBPF crates through the workspace metadata instead of
    // hardcoding paths relative to this crate.
    let ebpf_root = package_root(&packages, "ramline-ebpf")?;
    let ebpf_common_root = package_root(&packages, "ramline-ebpf-common")?;
    for root in [ebpf_root, ebpf_common_root] {
        println!("cargo:rerun-if-changed={}", root.as_str());
    }
    let ebpf_package = aya_build::Package {
        name: "ramline-ebpf",
        root_dir: ebpf_root.as_str(),
        ..Default::default()
    };
    aya_build::build_ebpf([ebpf_package], aya_build::Toolchain::default())
}

/// Root directory of workspace package `name`.
fn package_root<'a>(
    packages: &'a [cargo_metadata::Package],
    name: &str,
) -> anyhow::Result<&'a cargo_metadata::camino::Utf8Path> {
    packages
        .iter()
        .find(|cargo_metadata::Package { name: n, .. }| n.as_str() == name)
        .and_then(|cargo_metadata::Package { manifest_path, .. }| manifest_path.parent())
        .with_context(|| {
            format!(
                "{name} package not found in workspace metadata; the Linux build needs the \
                 ramline-ebpf and ramline-ebpf-common workspace members"
            )
        })
}

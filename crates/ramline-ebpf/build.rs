use which::which;

/// Building this crate has an undeclared dependency on the `bpf-linker` binary. This would be
/// better expressed by [artifact-dependencies][bindeps] but issues such as
/// <https://github.com/rust-lang/cargo/issues/12385> make their use impractical for the time being.
///
/// This file implements an imperfect solution: it causes cargo to rebuild the crate whenever the
/// mtime of `which bpf-linker` changes.
///
/// [bindeps]: https://doc.rust-lang.org/nightly/cargo/reference/unstable.html#artifact-dependencies
fn main() {
    let bpf_linker = match which("bpf-linker") {
        Ok(path) => path,
        Err(e) => {
            eprintln!(
                "error: `bpf-linker` not found in PATH ({e}); install it with `cargo install \
                 bpf-linker --locked --version 0.13.0 --no-default-features --features llvm-23`"
            );
            std::process::exit(1);
        },
    };
    let Some(path) = bpf_linker.to_str() else {
        eprintln!(
            "error: bpf-linker path {} is not valid UTF-8",
            bpf_linker.display()
        );
        std::process::exit(1);
    };
    println!("cargo:rerun-if-changed={path}");
}

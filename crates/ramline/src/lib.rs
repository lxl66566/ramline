//! Core of ramline, shared by the `ramline` CLI and the Windows
//! `ramline-etw-helper` binary.

pub mod cli;
#[cfg(all(test, target_os = "linux", feature = "admin-tests"))]
mod ebpf_tests;
pub mod engine;
#[cfg(all(test, windows, feature = "admin-tests"))]
mod etw_tests;
pub mod model;
pub mod monitor;
pub mod output;

/// Entry point of the `ramline-etw-helper` binary.
#[cfg(windows)]
pub mod etw_helper;

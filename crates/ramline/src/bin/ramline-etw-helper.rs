//! The elevated ETW helper binary (see `src/etw_helper.rs`). Spawned by
//! ramline through a UAC prompt. GUI subsystem: it owns no console, so a
//! UAC approval flashes no console window. Gated behind the `etw-helper`
//! feature so non-Windows builds do not ship it.

#![cfg_attr(windows, windows_subsystem = "windows")]

fn main() -> std::process::ExitCode {
    #[cfg(windows)]
    {
        std::process::ExitCode::from(ramline::etw_helper::run())
    }
    #[cfg(not(windows))]
    {
        // The feature can still be enabled on other targets; fail loudly
        // instead of pretending success.
        eprintln!("ramline-etw-helper is only available on Windows");
        std::process::ExitCode::from(2)
    }
}

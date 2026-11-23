//! ETW session machinery shared by the elevated in-process path and the
//! ramline-etw-helper binary.
//!
//! A `UserTrace` session on the manifest provider Microsoft-Windows-Kernel-Process,
//! keyword `WINEVENT_KEYWORD_PROCESS`, delivers process lifecycle events
//! (1=Start, 2=Stop, 15=Rundown). Events arrive up to ~1 s late: the session
//! flush timer has 1 s granularity and a low-rate stream never fills a buffer.
//! The engine's grace window and the sampler-based liveness probe absorb that
//! delay.

use std::{panic::AssertUnwindSafe, thread::JoinHandle};

use anyhow::{Result, anyhow};
use ferrisetw2::{
    EventRecord,
    native::time::FileTime,
    parser::Parser,
    provider::Provider,
    schema_locator::SchemaLocator,
    trace::{TraceTrait as _, UserTrace},
};
use serde::{Deserialize, Serialize};

use super::super::tree;

/// Microsoft-Windows-Kernel-Process.
const KERNEL_PROCESS_PROVIDER: u128 = 0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716;
/// `WINEVENT_KEYWORD_PROCESS`: selects only the process lifecycle events.
const KEYWORD_PROCESS: u64 = 0x10;
const EVENT_PROCESS_START: u16 = 1;
const EVENT_PROCESS_STOP: u16 = 2;
const EVENT_PROCESS_RUNDOWN: u16 = 15;

const SECONDS_BETWEEN_1601_AND_1970: i64 = 11_644_473_600;

/// A process lifecycle event straight from the ETW callback, before tree
/// filtering. Serialized for the helper pipe, so it stays plain data.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) enum RawEvent {
    Start {
        pid: u32,
        ppid: u32,
        /// Raw Windows filetime of process creation, when the event carries it.
        create_time: Option<u64>,
        /// NT device path (`\Device\HarddiskVolumeX\...`).
        image: String,
    },
    Stop {
        pid: u32,
        exit_code: Option<i32>,
        commit_peak_bytes: Option<u64>,
    },
}

impl tree::Event for RawEvent {
    fn pid(&self) -> u32 {
        match self {
            Self::Start { pid, .. } | Self::Stop { pid, .. } => *pid,
        }
    }

    fn parent_pid(&self) -> Option<u32> {
        match self {
            Self::Start { ppid, .. } => Some(*ppid),
            Self::Stop { .. } => None,
        }
    }
}

/// Owns the ETW session. Dropping the trace stops the session (ferrisetw2
/// Drop = CloseTrace + ControlTrace STOP), which unblocks the processing
/// thread; the thread is then joined.
pub(crate) struct EtwTrace {
    trace: Option<UserTrace>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for EtwTrace {
    fn drop(&mut self) {
        log::info!("stopping the ETW session");
        drop(self.trace.take());
        log::info!("ETW session stopped");
        // No let-chains: rust-version is 1.85.
        if let Some(thread) = self.thread.take() {
            log::info!("joining the ETW processing thread");
            if let Err(e) = thread.join() {
                log::error!("ETW processing thread panicked: {e:?}");
            }
            log::info!("ETW processing thread joined");
        }
    }
}

/// Start an ETW session named `session` on the Kernel-Process provider,
/// forwarding parsed lifecycle events into `tx`.
///
/// Requires elevation: a manifest-provider UserTrace session is admin-only.
///
/// # Errors
/// Returns an error if the session cannot be created or started.
pub(crate) fn start_session(
    session: &str,
    tx: crossfire::MTx<crossfire::mpsc::List<RawEvent>>,
) -> Result<EtwTrace> {
    let callback = move |record: &EventRecord, locator: &SchemaLocator| {
        // Keep the callback cheap (TDH parsing + channel send): ProcessTrace
        // delivery is serialized, so a slow callback loses buffers. A panic
        // would unwind across the FFI boundary (abort); log it instead.
        if let Err(e) = std::panic::catch_unwind(AssertUnwindSafe(|| {
            if let Some(raw) = parse_event(record, locator) {
                let _ = tx.send(raw);
            }
        })) {
            log::error!("ETW callback panicked: {e:?}");
        }
    };
    let builder = Provider::by_guid(KERNEL_PROCESS_PROVIDER)
        .any(KEYWORD_PROCESS)
        .add_callback(callback);
    // Always request a capture-state rundown at trace start: in attach
    // mode it discovers already-running descendants, in spawn mode it
    // picks up children spawned between process creation and session
    // start. Event 15 feeds the same Start path; the TreeFilter dedups
    // rundown Starts against live ones.
    let builder = builder.request_capture_state();
    let (trace, handle) = UserTrace::new()
        .named(session.to_owned())
        .enable(builder.build())
        .start()
        .map_err(|e| anyhow!("failed to start ETW session `{session}`: {e:?}"))?;
    let thread = std::thread::spawn(move || {
        if let Err(e) = UserTrace::process_from_handle(handle) {
            log::error!("ETW processing thread failed: {e:?}");
        }
        log::info!("ETW processing thread exited");
    });
    Ok(EtwTrace {
        trace: Some(trace),
        thread: Some(thread),
    })
}

fn parse_event(record: &EventRecord, locator: &SchemaLocator) -> Option<RawEvent> {
    match record.event_id() {
        EVENT_PROCESS_START | EVENT_PROCESS_RUNDOWN => {
            let schema = locator.event_schema(record).ok()?;
            let parser = Parser::create(record, &schema);
            Some(RawEvent::Start {
                pid: parser.try_parse("ProcessID").unwrap_or(0),
                ppid: parser.try_parse("ParentProcessID").unwrap_or(0),
                create_time: parse_create_time(&parser),
                image: parser.try_parse("ImageName").unwrap_or_default(),
            })
        },
        EVENT_PROCESS_STOP => {
            let schema = locator.event_schema(record).ok()?;
            let parser = Parser::create(record, &schema);
            Some(RawEvent::Stop {
                pid: parser.try_parse("ProcessID").unwrap_or(0),
                exit_code: parser
                    .try_parse::<u32>("ExitCode")
                    .ok()
                    .map(|c| i32::from_ne_bytes(c.to_ne_bytes())),
                commit_peak_bytes: parser.try_parse("CommitPeak").ok(),
            })
        },
        _ => None,
    }
}

/// `CreateTime` is a FILETIME field; accept a plain integer too in case a
/// schema version reports it as one.
fn parse_create_time(parser: &Parser) -> Option<u64> {
    if let Ok(t) = parser.try_parse::<u64>("CreateTime") {
        return Some(t);
    }
    let ft = parser.try_parse::<FileTime>("CreateTime").ok()?;
    // Exact roundtrip: unix nanos = raw filetime * 100 - epoch offset.
    let nanos =
        ft.as_unix_timestamp_nanos() + i128::from(SECONDS_BETWEEN_1601_AND_1970) * 1_000_000_000;
    u64::try_from(nanos / 100).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(clippy::similar_names)]
    fn raw_event_json_roundtrip() {
        // The helper pipe serializes these as JSON lines; a byte-identical
        // re-encode proves the roundtrip keeps every field.
        let events = [
            RawEvent::Start {
                pid: 1,
                ppid: 0,
                create_time: Some(123),
                image: r"\Device\HarddiskVolume3\cmd.exe".to_owned(),
            },
            RawEvent::Start {
                pid: 2,
                ppid: 1,
                create_time: None,
                image: String::new(),
            },
            RawEvent::Stop {
                pid: 3,
                exit_code: Some(255),
                commit_peak_bytes: Some(1 << 20),
            },
            RawEvent::Stop {
                pid: 4,
                exit_code: None,
                commit_peak_bytes: None,
            },
        ];
        for raw in events {
            let json = serde_json::to_string(&raw).unwrap();
            let back: RawEvent = serde_json::from_str(&json).unwrap();
            assert_eq!(serde_json::to_string(&back).unwrap(), json);
        }
    }
}

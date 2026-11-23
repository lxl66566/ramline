//! Parent side of the elevated ETW helper.
//!
//! ETW trace sessions are admin-only, so process discovery needs elevation
//! while the monitored command (and ramline itself) should keep running with
//! the user's normal token and environment. Wireshark-style split: ramline
//! launches `ramline-etw-helper.exe` through one UAC prompt; the helper only
//! runs the ETW session and streams the parsed lifecycle events back over a
//! named pipe. ramline remains the process that spawns, samples and kills
//! the monitored tree. When ramline itself is already elevated, the backend
//! skips this and runs the session in-process.

use std::{
    ffi::OsStr,
    iter::once,
    mem::size_of,
    os::windows::ffi::OsStrExt as _,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::JoinHandle,
    time::Duration,
};

use anyhow::{Context as _, Result, anyhow, bail};
use crossfire::{MTx, mpsc::List};
use log::info;
use windows::{
    Win32::{
        System::Threading::TerminateProcess,
        UI::{
            Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW},
            WindowsAndMessaging::SW_HIDE,
        },
    },
    core::PCWSTR,
};

use super::{
    etw::RawEvent,
    pipe::{self, Message, MessageReader, NextMessage, OwnedHandle},
};

/// How often the reader thread polls for cancellation while waiting for pipe
/// data. Bounds the join in [`EtwHelper::drop`] and failed launches.
const READER_POLL_INTERVAL: Duration = Duration::from_millis(100);
/// How long shutdown waits for the helper to exit on its own after `Stop`
/// and the client pipe ends are closed.
const CHILD_EXIT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long shutdown waits after a best-effort `TerminateProcess`.
const CHILD_TERMINATE_WAIT: Duration = Duration::from_secs(2);

/// The running helper connection: the elevated child process plus the pipe.
pub(crate) struct EtwHelper {
    /// Client end of the helper pipe; kept for the shutdown message.
    pipe: Option<OwnedHandle>,
    /// Forwards the helper's messages into the backend's event channel.
    reader: Option<JoinHandle<()>>,
    /// Signals the reader thread to exit its polling loop.
    cancel: Arc<AtomicBool>,
    /// The elevated helper process.
    child: OwnedHandle,
}

/// Launch the elevated helper and wait until its ETW session is live.
///
/// On any failure the client pipe ends are closed (so the helper observes
/// EOF if it is still alive), the reader thread is joined, and the helper is
/// waited for and terminated if needed.
///
/// # Errors
/// Returns an error when the helper binary is missing, the UAC prompt is
/// declined, or the helper fails to report a live session.
pub(crate) fn launch(raw_tx: &MTx<List<RawEvent>>) -> Result<EtwHelper> {
    let pid = std::process::id();
    let pipe_name = format!(r"\\.\pipe\ramline-etw-{pid}");
    let exe = helper_exe()?;
    let params = format!("--pipe {pipe_name} --parent {pid}");
    let child = runas_launch(&exe, &params)?;
    info!("launched the ETW helper `{}`", exe.display());

    let pipe = match pipe::connect(&pipe_name, child.raw()) {
        Ok(pipe) => pipe,
        Err(e) => {
            // The helper may still be waiting in accept; do not leak it.
            stop_child(child.raw(), Duration::ZERO);
            return Err(e);
        },
    };
    let reader_pipe = match pipe::duplicate(pipe.raw()) {
        Ok(handle) => handle,
        Err(e) => {
            drop(pipe);
            stop_child(child.raw(), Duration::ZERO);
            return Err(e);
        },
    };
    let cancel = Arc::new(AtomicBool::new(false));
    let (hs_tx, hs_rx) = mpsc::channel::<Result<()>>();
    let reader = spawn_reader(reader_pipe, raw_tx.clone(), hs_tx, cancel.clone());
    let err = match hs_rx.recv_timeout(pipe::HANDSHAKE_TIMEOUT) {
        Ok(Ok(())) => {
            info!("the ETW helper session is live");
            return Ok(EtwHelper {
                pipe: Some(pipe),
                reader: Some(reader),
                cancel,
                child,
            });
        },
        Ok(Err(e)) => e,
        Err(_) => anyhow!("the ETW helper did not report its session in time"),
    };
    // Failed handshake: stop the reader, close both client pipe ends so the
    // helper sees EOF, then reap the process.
    cancel.store(true, Ordering::SeqCst);
    drop(pipe);
    let _ = reader.join();
    let _ = stop_child(child.raw(), CHILD_EXIT_TIMEOUT);
    Err(err)
}

/// Spawn the thread that performs the handshake and forwards events.
fn spawn_reader(
    reader_pipe: OwnedHandle,
    raw_tx: MTx<List<RawEvent>>,
    hs_tx: mpsc::Sender<Result<()>>,
    cancel: Arc<AtomicBool>,
) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let mut reader = MessageReader::new(&reader_pipe);
        // Handshake phase: the first message is Hello or Fatal.
        loop {
            if cancel.load(Ordering::SeqCst) {
                return;
            }
            match reader.next(Some(READER_POLL_INTERVAL)) {
                NextMessage::Timeout => {},
                NextMessage::Eof => {
                    let _ = hs_tx.send(Err(anyhow!(
                        "the ETW helper closed the pipe before the session was up"
                    )));
                    return;
                },
                NextMessage::Message(Ok(Message::Hello)) => {
                    let _ = hs_tx.send(Ok(()));
                    break;
                },
                NextMessage::Message(Ok(Message::Fatal(e))) => {
                    let _ = hs_tx.send(Err(anyhow!(
                        "the ETW helper failed to start its session: {e}"
                    )));
                    return;
                },
                NextMessage::Message(Ok(_)) => {
                    let _ =
                        hs_tx.send(Err(anyhow!("unexpected first message from the ETW helper")));
                    return;
                },
                NextMessage::Message(Err(e)) => {
                    let _ = hs_tx.send(Err(e.context("bad handshake from the ETW helper")));
                    return;
                },
            }
        }
        // Event phase: forward lifecycle events until EOF or cancellation.
        loop {
            if cancel.load(Ordering::SeqCst) {
                return;
            }
            match reader.next(Some(READER_POLL_INTERVAL)) {
                NextMessage::Timeout => {},
                NextMessage::Message(Ok(Message::Event(raw))) => {
                    let _ = raw_tx.send(raw);
                },
                // EOF, a decode error or an unexpected control message ends
                // the stream.
                NextMessage::Eof | NextMessage::Message(_) => return,
            }
        }
    })
}

impl Drop for EtwHelper {
    fn drop(&mut self) {
        info!("stopping the ETW helper");
        // Ask the helper to stop its ETW session. The write is bounded by
        // the pipe write timeout.
        if let Some(pipe) = &self.pipe {
            match pipe::write_message(pipe.raw(), &Message::Stop) {
                Ok(()) => info!("stop message sent"),
                Err(e) => info!("stop message failed: {e:#}"),
            }
        }
        // Cancel the reader before joining: its reads use a short timeout,
        // so the join is bounded even if the helper is wedged.
        self.cancel.store(true, Ordering::SeqCst);
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        info!("helper reader thread joined");
        // Close the client pipe ends so a helper still running observes EOF
        // on its read loop and exits on its own.
        drop(self.pipe.take());
        if stop_child(self.child.raw(), CHILD_EXIT_TIMEOUT) {
            info!("the ETW helper exited");
        } else {
            info!("the ETW helper did not exit after stop and terminate");
        }
    }
}

/// Wait up to `wait` for the helper to exit, then terminate it best-effort
/// and wait briefly for the termination to take effect.
fn stop_child(child: windows::Win32::Foundation::HANDLE, wait: Duration) -> bool {
    if pipe::wait_process(child, wait) {
        return true;
    }
    // An unelevated ramline may not hold PROCESS_TERMINATE on the elevated
    // helper; closing the client pipe ends already makes a healthy helper
    // exit on EOF.
    // Safety: child is a live process handle owned by the caller.
    let _ = unsafe { TerminateProcess(child, 1) };
    pipe::wait_process(child, CHILD_TERMINATE_WAIT)
}

/// The helper binary ships next to the ramline executable.
fn helper_exe() -> Result<PathBuf> {
    let exe = std::env::current_exe().context("failed to locate the ramline executable")?;
    let dir = exe
        .parent()
        .context("the ramline executable has no parent directory")?;
    let helper = dir.join("ramline-etw-helper.exe");
    if !helper.is_file() {
        bail!(
            "the ETW helper binary is missing; expected it next to ramline: `{}`",
            helper.display()
        );
    }
    Ok(helper)
}

/// Start `exe` elevated through a UAC prompt and return its process handle.
fn runas_launch(exe: &Path, params: &str) -> Result<OwnedHandle> {
    let verb = wide(OsStr::new("runas"));
    let exe_w = wide(exe.as_os_str());
    let params_w = wide(OsStr::new(params));
    let mut info = SHELLEXECUTEINFOW {
        cbSize: u32::try_from(size_of::<SHELLEXECUTEINFOW>()).unwrap_or(u32::MAX),
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(exe_w.as_ptr()),
        lpParameters: PCWSTR(params_w.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };
    // Safety: info is a valid in/out struct; the strings outlive the call.
    unsafe { ShellExecuteExW(&raw mut info) }.map_err(|e| {
        if e.code() == windows::Win32::Foundation::ERROR_CANCELLED.to_hresult() {
            anyhow!(
                "the UAC prompt for the ETW helper was declined; process monitoring on Windows \
                 needs one elevated helper, run ramline again and approve it, or run ramline \
                 itself elevated"
            )
        } else {
            anyhow!("failed to start the ETW helper `{}`: {e}", exe.display())
        }
    })?;
    // Safety: the handle was produced by ShellExecuteExW with
    // SEE_MASK_NOCLOSEPROCESS and is owned by the returned guard.
    Ok(OwnedHandle::new(info.hProcess))
}

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(once(0)).collect()
}

//! Entry point of the `ramline-etw-helper` binary (see
//! `monitor/windows/helper.rs` for the parent side).
//!
//! The helper runs elevated and does exactly one privileged thing: own the
//! ETW session on the Kernel-Process provider and stream the parsed lifecycle
//! events to ramline over a named pipe. Everything else - spawning,
//! sampling, killing the monitored tree - stays in the unelevated ramline
//! process.

use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use anyhow::{Context as _, Result, bail};
use crossfire::mpsc;
use log::info;
use spdlog::{Level, LevelFilter, Logger, sink::FileSink};
use windows::Win32::{
    Foundation::WAIT_OBJECT_0,
    System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject},
};

use crate::monitor::windows::{
    etw::{self, RawEvent},
    pipe::{self, Message, MessageReader},
};

/// Helper main: 0 on a clean session lifecycle, 2 on any failure. Errors can
/// only reach the user through the pipe; before the pipe exists, ramline
/// reports the helper as "exited before connecting".
#[must_use]
pub fn run() -> u8 {
    // The binary is a GUI-subsystem process with no console and no stdio,
    // so its only diagnostic channel is a log file. A logging failure must
    // never stop the session serving.
    let log_path = init_logger();
    let code = match serve() {
        Ok(()) => 0,
        Err(e) => {
            // Last-resort trace for anyone running the binary by hand with
            // a console attached.
            eprintln!("ramline-etw-helper: {e:#}");
            2
        },
    };
    spdlog::default_logger().flush();
    if code == 0 {
        if let Some(path) = &log_path {
            let _ = std::fs::remove_file(path);
        }
    }
    code
}

/// Log to `%TEMP%/ramline-etw-helper-<ramline pid>.log`; the file is removed
/// again on a clean exit, so it survives exactly when it is needed for
/// debugging a hung or failed helper.
fn init_logger() -> Option<PathBuf> {
    let args: Vec<String> = std::env::args().collect();
    let parent = args
        .iter()
        .position(|a| a == "--parent")
        .and_then(|i| args.get(i + 1));
    let name = match parent {
        Some(parent) => format!("ramline-etw-helper-{parent}.log"),
        None => format!("ramline-etw-helper-{}.log", std::process::id()),
    };
    let path = std::env::temp_dir().join(name);
    let logger = match FileSink::builder().path(&path).build_arc() {
        Ok(sink) => match Logger::builder()
            .name("ramline-etw-helper")
            .sink(sink)
            .level_filter(LevelFilter::MoreSevereEqual(Level::Debug))
            // The file sink buffers; flush per info-level record so the log
            // survives a hang for post-mortem diagnosis.
            .flush_level_filter(LevelFilter::MoreSevereEqual(Level::Info))
            .build()
        {
            Ok(logger) => logger,
            Err(_) => return None,
        },
        Err(_) => return None,
    };
    spdlog::set_default_logger(Arc::new(logger));
    // Route the `log` crate calls (etw.rs session teardown) into the file.
    let _ = spdlog::init_log_crate_proxy();
    log::set_max_level(log::LevelFilter::Trace);
    Some(path)
}

fn serve() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let pipe_name = arg_value(&args, "--pipe").context("missing --pipe argument")?;
    let parent_pid: u32 = arg_value(&args, "--parent")
        .context("missing --parent argument")?
        .parse()
        .context("bad --parent argument")?;

    let connected = Arc::new(AtomicBool::new(false));
    watch_parent(parent_pid, connected.clone());

    let server = pipe::create_server(pipe_name)?;
    info!("server pipe `{pipe_name}` created");
    pipe::accept(&server)?;
    connected.store(true, Ordering::SeqCst);
    // Spoofing guard: only the ramline process that launched the helper may
    // talk on the pipe (it is named and checked by pid).
    if pipe::client_pid(&server) != Some(parent_pid) {
        bail!("the pipe client is not ramline (pid {parent_pid})");
    }
    info!("ramline (pid {parent_pid}) connected");

    let (tx, rx) = mpsc::unbounded_blocking::<RawEvent>();
    let session = format!("ramline-{parent_pid}");
    let trace = match etw::start_session(&session, tx) {
        Ok(trace) => trace,
        Err(e) => {
            // Report the failure before ramline times out on the handshake.
            let _ = pipe::write_message(server.raw(), &Message::Fatal(format!("{e:#}")));
            return Err(e);
        },
    };
    pipe::write_message(server.raw(), &Message::Hello)
        .context("failed to send the handshake to ramline")?;
    info!("ETW session `{session}` started, handshake sent");

    // Forward events from the ETW callback's channel to the pipe, so the
    // callback never blocks on pipe I/O.
    let write_handle = pipe::duplicate(server.raw())?;
    let writer = thread::spawn(move || {
        let mut count = 0usize;
        while let Ok(raw) = rx.recv() {
            count += 1;
            if pipe::write_message(write_handle.raw(), &Message::Event(raw)).is_err() {
                info!("writer: pipe write failed after {count} events, exiting");
                break; // ramline is gone; the read loop ends too
            }
        }
        info!("writer: channel closed after {count} events");
    });

    // Main loop: run until ramline says stop or the pipe breaks.
    info!("main: entering the client message loop");
    let mut reader = MessageReader::new(&server);
    loop {
        match reader.next_message() {
            Some(Ok(Message::Stop)) => {
                info!("main: stop received");
                break;
            },
            // No other client->server message exists in the protocol.
            Some(Ok(_)) => {},
            Some(Err(e)) => {
                info!("main: bad message from ramline: {e:#}");
                break;
            },
            None => {
                info!("main: ramline closed the pipe");
                break;
            },
        }
    }
    // Stop the ETW session and join the processing thread; dropping the
    // trace also drops the callback's sender, which ends the writer thread.
    info!("main: stopping the ETW session");
    drop(trace);
    info!("main: ETW session stopped");
    let _ = writer.join();
    info!("main: writer joined");
    Ok(())
}

fn arg_value<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    let i = args.iter().position(|a| a == name)?;
    args.get(i + 1).map(String::as_str)
}

/// Exit when the parent dies before the pipe connection is up: the serve
/// loop would otherwise block on accept forever (after the connection, the
/// pipe EOF handles parent death). Exits are safe here: the ETW session is
/// only created after the connection.
fn watch_parent(parent_pid: u32, connected: Arc<AtomicBool>) {
    thread::spawn(move || {
        // Safety: no preconditions.
        let Ok(parent) = (unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, parent_pid) }) else {
            // The parent is already gone.
            std::process::exit(1);
        };
        // Owns the OpenProcess handle so it is closed when this thread exits
        // after the pipe connection is up.
        let parent = pipe::OwnedHandle::new(parent);
        while !connected.load(Ordering::SeqCst) {
            // Safety: parent is a live process handle.
            if unsafe { WaitForSingleObject(parent.raw(), 0) } == WAIT_OBJECT_0 {
                std::process::exit(1);
            }
            thread::sleep(Duration::from_millis(200));
        }
    });
}

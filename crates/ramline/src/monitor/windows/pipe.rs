//! Named-pipe transport between ramline and the elevated ETW helper.
//!
//! Protocol: newline-framed JSON messages. ramline is the client; it only
//! sends [`Message::Stop`] on shutdown (a parent that dies mid-run is covered
//! by the OS closing the pipe ends). The helper is the server; it sends
//! [`Message::Hello`] once its ETW session is live, [`Message::Fatal`] when
//! the session fails to start, then [`Message::Event`]s. Message payloads are
//! process paths and pids, so they never contain newlines.
//!
//! Every pipe end is opened with `FILE_FLAG_OVERLAPPED`. A synchronous named
//! pipe serializes concurrent I/O on the same file object, so a blocking
//! read on one handle blocked writes from a duplicated handle of the same
//! pipe and wedged the protocol (see `docs/etw-helper-hang.md`). Overlapped
//! operations with an explicit event and timeout keep reads and writes
//! independent, and timed-out operations are canceled and reaped before
//! their stack buffers and `OVERLAPPED` go out of scope.

use std::{
    ffi::OsStr,
    iter::once,
    mem::size_of,
    os::windows::ffi::OsStrExt as _,
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result, bail};
use serde::{Deserialize, Serialize};
use windows::{
    Win32::{
        Foundation::{
            CloseHandle, DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_BROKEN_PIPE,
            ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED,
            GENERIC_READ, GENERIC_WRITE, HANDLE, HLOCAL, LocalFree, WAIT_OBJECT_0, WAIT_TIMEOUT,
        },
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            },
            PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
        },
        Storage::FileSystem::{
            CreateFileW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile,
            WriteFile,
        },
        System::{
            IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
            Pipes::{
                ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId,
                PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
            },
            Threading::{CreateEventW, GetCurrentProcess, INFINITE, WaitForSingleObject},
        },
    },
    core::PCWSTR,
};

use super::etw::RawEvent;

/// Pipe buffer size for both directions; process events are tiny.
const PIPE_BUF: u32 = 64 * 1024;

/// How long ramline retries connecting to the helper's pipe after approving
/// the UAC prompt, and how long it then waits for the helper's `Hello`.
pub(super) const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
pub(super) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// Bound for one complete pipe write. A peer that stops draining the pipe
/// must not block the writer (or shutdown) forever.
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Message on the ramline <-> helper pipe.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) enum Message {
    /// The ETW session is live; sent once, before any events.
    Hello,
    /// The session failed to start; the helper exits right after.
    Fatal(String),
    /// The client asks the server to shut down (ramline -> helper).
    Stop,
    Event(RawEvent),
}

/// An owned handle; closed on drop. Safe to move across threads: Windows
/// handles are process-wide and not tied to the creating thread.
#[derive(Debug)]
pub(crate) struct OwnedHandle(HANDLE);

// Safety: a HANDLE is a process-wide kernel object reference.
unsafe impl Send for OwnedHandle {}

impl OwnedHandle {
    pub(crate) fn new(handle: HANDLE) -> Self {
        Self(handle)
    }

    pub(crate) fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // Safety: the handle is owned and closed exactly once.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

/// Duplicate `handle` into an independently owned one (e.g. for a reader
/// thread).
pub(crate) fn duplicate(handle: HANDLE) -> Result<OwnedHandle> {
    let mut dup = HANDLE::default();
    // Safety: a same-process DuplicateHandle call with valid in/out pointers.
    unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            handle,
            GetCurrentProcess(),
            &raw mut dup,
            0,
            false,
            DUPLICATE_SAME_ACCESS,
        )
    }
    .context("DuplicateHandle failed")?;
    Ok(OwnedHandle(dup))
}

fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(once(0)).collect()
}

/// SECURITY_ATTRIBUTES granting everyone access: the helper runs elevated
/// while ramline does not. A local process connecting in ramline's place is
/// rejected by the helper's client-pid check.
fn everyone_security_attributes() -> Result<SECURITY_ATTRIBUTES> {
    let sddl = wide("D:P(A;;GA;;;WD)");
    let mut sd = PSECURITY_DESCRIPTOR(std::ptr::null_mut());
    // Safety: sddl is a null-terminated buffer; sd is a valid out pointer.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl.as_ptr()),
            SDDL_REVISION_1,
            &raw mut sd,
            None,
        )
    }
    .context("failed to build the pipe security descriptor")?;
    Ok(SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(u32::MAX),
        lpSecurityDescriptor: sd.0,
        bInheritHandle: false.into(),
    })
}

/// Create the helper-side single-instance server pipe.
pub(crate) fn create_server(name: &str) -> Result<OwnedHandle> {
    let attrs = everyone_security_attributes()?;
    let name = wide(name);
    // Safety: name is null-terminated; attrs outlives the call.
    let handle = unsafe {
        CreateNamedPipeW(
            PCWSTR(name.as_ptr()),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1,
            PIPE_BUF,
            PIPE_BUF,
            0,
            Some(&raw const attrs),
        )
    };
    // Safety: the descriptor was allocated by
    // ConvertStringSecurityDescriptorToSecurityDescriptorW and is no
    // longer needed after the call.
    let _ = unsafe { LocalFree(Some(HLOCAL(attrs.lpSecurityDescriptor.cast()))) };
    if handle.is_invalid() {
        anyhow::bail!("failed to create pipe `{name:?}`");
    }
    Ok(OwnedHandle(handle))
}

/// An event handle owned by one overlapped operation.
struct EventHandle(HANDLE);

impl Drop for EventHandle {
    fn drop(&mut self) {
        // Safety: the event handle is owned and closed exactly once.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

fn create_event() -> Result<EventHandle> {
    // Manual-reset event: the kernel signals it when the overlapped
    // operation completes; a single operation always resets before reuse.
    let handle = unsafe { CreateEventW(None, true, false, None) }
        .context("CreateEventW failed for a pipe I/O")?;
    Ok(EventHandle(handle))
}

fn wait_ms(timeout: Option<Duration>) -> u32 {
    timeout.map_or(INFINITE, |d| {
        u32::try_from(d.as_millis()).unwrap_or(u32::MAX - 1)
    })
}

fn is_pipe_closed(e: &windows::core::Error) -> bool {
    let code = e.code();
    code == ERROR_BROKEN_PIPE.to_hresult()
        || code == ERROR_PIPE_NOT_CONNECTED.to_hresult()
        || code == ERROR_NO_DATA.to_hresult()
}

/// Finish an overlapped operation that returned `ERROR_IO_PENDING`, waiting
/// at most `timeout`. On timeout the operation is canceled and reaped before
/// returning so the caller's buffers and `OVERLAPPED` can be dropped safely.
///
/// `Ok(None)` means timed out, `Ok(Some(n))` is the transfer count.
fn complete_overlapped(
    handle: HANDLE,
    overlapped: &OVERLAPPED,
    timeout: Option<Duration>,
) -> windows::core::Result<Option<u32>> {
    let waited = unsafe { WaitForSingleObject(overlapped.hEvent, wait_ms(timeout)) };
    if waited == WAIT_TIMEOUT {
        // Safety: handle and overlapped identify the pending operation.
        let _ = unsafe { CancelIoEx(handle, Some(overlapped)) };
        // The kernel may still touch the OVERLAPPED and the I/O buffer until
        // the canceled operation completes; wait for that before returning.
        // Safety: overlapped.hEvent is a valid event handle for this operation.
        let _ = unsafe { WaitForSingleObject(overlapped.hEvent, INFINITE) };
        let mut bytes = 0u32;
        // The operation may have completed between the timeout and the cancel
        // request; in that case report its result instead of dropping data.
        return match unsafe { GetOverlappedResult(handle, overlapped, &raw mut bytes, false) } {
            Ok(()) => Ok(Some(bytes)),
            Err(_) => Ok(None),
        };
    }
    if waited != WAIT_OBJECT_0 {
        let err = windows::core::Error::from_thread();
        // Safety: cancel and reap the operation before the caller's buffers
        // go out of scope.
        let _ = unsafe { CancelIoEx(handle, Some(overlapped)) };
        let _ = unsafe { WaitForSingleObject(overlapped.hEvent, INFINITE) };
        return Err(err);
    }
    let mut bytes = 0u32;
    // Safety: the operation completed; overlapped is initialized and bytes is
    // a valid out pointer.
    unsafe { GetOverlappedResult(handle, overlapped, &raw mut bytes, false) }?;
    Ok(Some(bytes))
}

/// Helper side: accept the ramline client connection (bounded).
pub(crate) fn accept(server: &OwnedHandle) -> Result<()> {
    let event = create_event()?;
    let mut overlapped = OVERLAPPED {
        hEvent: event.0,
        ..Default::default()
    };
    // Safety: server is a live overlapped pipe handle and overlapped is valid
    // for the duration of the call.
    match unsafe { ConnectNamedPipe(server.raw(), Some(&raw mut overlapped)) } {
        Ok(()) => Ok(()),
        // The client connected before ConnectNamedPipe was called: the
        // launch race (ramline connects while the helper is initializing).
        Err(e) if e.code() == ERROR_PIPE_CONNECTED.to_hresult() => Ok(()),
        Err(e) if e.code() == ERROR_IO_PENDING.to_hresult() => {
            match complete_overlapped(server.raw(), &overlapped, Some(CONNECT_TIMEOUT)) {
                Ok(Some(_)) => Ok(()),
                Ok(None) => bail!("timed out waiting for ramline to connect to the ETW pipe"),
                Err(e) if e.code() == ERROR_PIPE_CONNECTED.to_hresult() => Ok(()),
                Err(e) => {
                    Err(anyhow::Error::new(e)
                        .context("failed to accept the ramline pipe connection"))
                },
            }
        },
        Err(e) => {
            Err(anyhow::Error::new(e).context("failed to accept the ramline pipe connection"))
        },
    }
}

/// Pid of the connected client, for the helper's spoofing guard.
pub(crate) fn client_pid(server: &OwnedHandle) -> Option<u32> {
    let mut pid = 0u32;
    // Safety: the server handle is live; pid is a valid out pointer.
    unsafe { GetNamedPipeClientProcessId(server.raw(), &raw mut pid) }
        .ok()
        .map(|()| pid)
}

/// Client side: open the helper's pipe, retrying while the helper has not
/// created it yet. Fails fast if the helper process (`child`) dies first.
pub(super) fn connect(name: &str, child: HANDLE) -> Result<OwnedHandle> {
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    loop {
        // Safety: child is a live process handle.
        if unsafe { WaitForSingleObject(child, 0) } == WAIT_OBJECT_0 {
            bail!("the ETW helper exited before its pipe was available");
        }
        let name = wide(name);
        // Safety: name is null-terminated; no template file is passed.
        let opened = unsafe {
            CreateFileW(
                PCWSTR(name.as_ptr()),
                (GENERIC_READ | GENERIC_WRITE).0,
                windows::Win32::Storage::FileSystem::FILE_SHARE_MODE(0),
                None,
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                None,
            )
        };
        if let Ok(handle) = opened {
            return Ok(OwnedHandle(handle));
        }
        if Instant::now() >= deadline {
            bail!("timed out connecting to the ETW helper");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Outcome of a timed read from the message reader.
#[derive(Debug)]
pub(crate) enum NextMessage {
    Message(Result<Message>),
    Timeout,
    Eof,
}

enum ReadChunk {
    Data(usize),
    Eof,
    Timeout,
}

fn read_pipe(handle: HANDLE, buf: &mut [u8], timeout: Option<Duration>) -> Result<ReadChunk> {
    let event = create_event()?;
    let mut overlapped = OVERLAPPED {
        hEvent: event.0,
        ..Default::default()
    };
    let mut bytes = 0u32;
    // Safety: handle is a live overlapped pipe end; buf is writable for its
    // length; overlapped and bytes are valid out pointers.
    let res = unsafe {
        ReadFile(
            handle,
            Some(buf),
            Some(&raw mut bytes),
            Some(&raw mut overlapped),
        )
    };
    match res {
        Ok(()) => {
            return Ok(if bytes == 0 { ReadChunk::Eof } else { ReadChunk::Data(bytes as usize) });
        },
        Err(e) if e.code() == ERROR_IO_PENDING.to_hresult() => {},
        Err(e) if is_pipe_closed(&e) => return Ok(ReadChunk::Eof),
        Err(e) => return Err(e).context("ReadFile failed on the ETW pipe"),
    }
    match complete_overlapped(handle, &overlapped, timeout) {
        Ok(None) => Ok(ReadChunk::Timeout),
        Ok(Some(n)) => Ok(if n == 0 { ReadChunk::Eof } else { ReadChunk::Data(n as usize) }),
        Err(e) if is_pipe_closed(&e) => Ok(ReadChunk::Eof),
        Err(e) => Err(e).context("ReadFile failed on the ETW pipe"),
    }
}

/// Blocking reader for newline-framed messages; `None` on EOF.
pub(crate) struct MessageReader {
    handle: HANDLE,
    backlog: Vec<u8>,
    /// Start of the unconsumed data in `backlog`; advanced per message and
    /// compacted in bulk instead of draining from the front per message.
    consumed: usize,
}

impl MessageReader {
    /// Borrow `handle` for reading; the handle stays owned by the caller.
    pub(crate) fn new(handle: &OwnedHandle) -> Self {
        Self {
            handle: handle.raw(),
            backlog: Vec::new(),
            consumed: 0,
        }
    }

    fn compact(&mut self) {
        if self.consumed == self.backlog.len() {
            self.backlog.clear();
            self.consumed = 0;
        } else if self.consumed >= 4096 {
            self.backlog.copy_within(self.consumed.., 0);
            let len = self.backlog.len() - self.consumed;
            self.backlog.truncate(len);
            self.consumed = 0;
        }
    }

    /// Read the next message, waiting at most `timeout` for pipe data.
    /// Returns [`NextMessage::Timeout`] if no complete message arrives in
    /// time; partial bytes stay buffered for the next call.
    pub(crate) fn next(&mut self, timeout: Option<Duration>) -> NextMessage {
        loop {
            if let Some(pos) = self.backlog[self.consumed..]
                .iter()
                .position(|b| *b == b'\n')
            {
                let start = self.consumed;
                let end = start + pos;
                let line = String::from_utf8_lossy(&self.backlog[start..end]).into_owned();
                self.consumed = end + 1;
                self.compact();
                return NextMessage::Message(
                    serde_json::from_str(&line)
                        .with_context(|| format!("bad message from the ETW pipe: {line}")),
                );
            }
            let mut chunk = [0u8; 4096];
            match read_pipe(self.handle, &mut chunk, timeout) {
                Ok(ReadChunk::Data(n)) => self.backlog.extend_from_slice(&chunk[..n]),
                Ok(ReadChunk::Eof) | Err(_) => return NextMessage::Eof,
                Ok(ReadChunk::Timeout) => return NextMessage::Timeout,
            }
        }
    }

    /// Read the next message, blocking until one arrives; `None` on EOF.
    pub(crate) fn next_message(&mut self) -> Option<Result<Message>> {
        match self.next(None) {
            NextMessage::Message(message) => Some(message),
            NextMessage::Timeout | NextMessage::Eof => None,
        }
    }
}

fn write_message_timeout(handle: HANDLE, message: &Message, timeout: Duration) -> Result<()> {
    let mut buf = serde_json::to_vec(message).context("failed to encode a pipe message")?;
    buf.push(b'\n');
    let mut written_total = 0;
    while written_total < buf.len() {
        let event = create_event()?;
        let mut overlapped = OVERLAPPED {
            hEvent: event.0,
            ..Default::default()
        };
        let mut written = 0u32;
        // Safety: handle is a live overlapped pipe end; the slice is
        // readable; overlapped and written are valid out pointers.
        let res = unsafe {
            WriteFile(
                handle,
                Some(&buf[written_total..]),
                Some(&raw mut written),
                Some(&raw mut overlapped),
            )
        };
        let n = match res {
            Ok(()) => written,
            Err(e) if e.code() == ERROR_IO_PENDING.to_hresult() => {
                match complete_overlapped(handle, &overlapped, Some(timeout)) {
                    Ok(Some(n)) => n,
                    Ok(None) => bail!("timed out writing to the ETW pipe"),
                    Err(e) if is_pipe_closed(&e) => bail!("the ETW pipe closed mid-write"),
                    Err(e) => return Err(e).context("failed to write to the ETW pipe"),
                }
            },
            Err(e) if is_pipe_closed(&e) => bail!("the ETW pipe closed mid-write"),
            Err(e) => return Err(e).context("failed to write to the ETW pipe"),
        };
        if n == 0 {
            bail!("the ETW pipe closed mid-write");
        }
        written_total += n as usize;
    }
    Ok(())
}

/// Write one message, waiting at most [`WRITE_TIMEOUT`] for the peer to keep
/// draining the pipe.
pub(crate) fn write_message(handle: HANDLE, message: &Message) -> Result<()> {
    write_message_timeout(handle, message, WRITE_TIMEOUT)
}

/// Wait for a process to signal, with a timeout; true when it signaled.
pub(super) fn wait_process(handle: HANDLE, timeout: Duration) -> bool {
    // Safety: handle is a live process handle.
    let wait = unsafe { WaitForSingleObject(handle, wait_ms(Some(timeout))) };
    wait == WAIT_OBJECT_0
}

#[cfg(test)]
mod tests {
    use std::sync::{
        atomic::{AtomicU32, Ordering},
        mpsc,
    };

    use super::*;

    fn test_pipe_name() -> String {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        format!(r"\\.\pipe\ramline-test-{}-{n}", std::process::id())
    }

    fn event_start() -> Message {
        Message::Event(RawEvent::Start {
            pid: 1,
            ppid: 0,
            create_time: None,
            image: String::new(),
        })
    }

    #[test]
    fn messages_roundtrip_through_the_pipe() {
        let name = test_pipe_name();
        let server = create_server(&name).unwrap();
        let events = [
            Message::Hello,
            Message::Event(RawEvent::Start {
                pid: 7,
                ppid: 3,
                create_time: Some(42),
                image: r"\Device\HarddiskVolume1\a b\prog.exe".to_owned(),
            }),
            Message::Event(RawEvent::Stop {
                pid: 7,
                exit_code: Some(-1),
                commit_peak_bytes: None,
            }),
        ];
        let sent = events.clone();
        let writer = std::thread::spawn(move || {
            accept(&server).unwrap();
            // The connected client is this very process.
            assert_eq!(client_pid(&server), Some(std::process::id()));
            for msg in &sent {
                write_message(server.raw(), msg).unwrap();
            }
            drop(server); // EOF
        });
        let client = connect(&name, HANDLE::default()).unwrap();
        let mut reader = MessageReader::new(&client);
        for expected in &events {
            match reader.next_message().unwrap().unwrap() {
                Message::Hello => assert!(matches!(expected, Message::Hello)),
                Message::Event(RawEvent::Start {
                    pid,
                    ppid,
                    create_time,
                    image,
                }) => {
                    let Message::Event(RawEvent::Start { .. }) = expected else {
                        panic!("unexpected variant");
                    };
                    assert_eq!(
                        (pid, ppid, create_time, image),
                        (
                            7,
                            3,
                            Some(42),
                            r"\Device\HarddiskVolume1\a b\prog.exe".to_owned()
                        )
                    );
                },
                Message::Event(RawEvent::Stop { pid, exit_code, .. }) => {
                    assert_eq!((pid, exit_code), (7, Some(-1)));
                },
                other => panic!("unexpected message: {other:?}"),
            }
        }
        // The server side closed; the reader hits EOF.
        assert!(reader.next_message().is_none());
        writer.join().unwrap();
    }

    #[test]
    fn connect_fails_fast_when_the_child_is_dead() {
        // A pre-signaled event stand-in for a dead helper process makes the
        // retry loop bail before its deadline.
        // Safety: no preconditions.
        let dead = unsafe { CreateEventW(None, false, true, None) }.unwrap();
        let name = test_pipe_name(); // no server ever listens on it
        let err = connect(&name, dead).unwrap_err().to_string();
        assert!(err.contains("exited before"), "{err}");
        // Safety: the event handle is owned and closed once.
        let _ = unsafe { CloseHandle(dead) };
    }

    #[test]
    fn read_timeout_keeps_the_pipe_usable() {
        let name = test_pipe_name();
        let server = create_server(&name).unwrap();
        let client = connect(&name, HANDLE::default()).unwrap();
        accept(&server).unwrap();
        let mut reader = MessageReader::new(&client);
        let started = Instant::now();
        let first = reader.next(Some(Duration::from_millis(200)));
        assert!(
            matches!(first, NextMessage::Timeout),
            "expected timeout, got {first:?}"
        );
        assert!(started.elapsed() >= Duration::from_millis(150));
        // The canceled read must not leave the handle/reader unusable.
        write_message(server.raw(), &Message::Hello).unwrap();
        let second = reader.next(Some(Duration::from_secs(2)));
        assert!(
            matches!(second, NextMessage::Message(Ok(Message::Hello))),
            "expected Hello after timeout, got {second:?}"
        );
    }

    #[test]
    fn write_times_out_when_the_peer_stops_draining() {
        let name = test_pipe_name();
        let server = create_server(&name).unwrap();
        let client = connect(&name, HANDLE::default()).unwrap();
        accept(&server).unwrap();
        // Larger than the 64 KiB pipe buffer, with no reader on the server.
        let big = Message::Event(RawEvent::Start {
            pid: 1,
            ppid: 0,
            create_time: None,
            image: "x".repeat(128 * 1024),
        });
        let err = write_message_timeout(client.raw(), &big, Duration::from_millis(200))
            .expect_err("write larger than the pipe buffer must time out");
        assert!(err.to_string().contains("timed out"), "{err:#}");
    }

    /// Mirrors the full ramline <-> helper protocol shape with the readers
    /// and writers actually pending at the same time: the client reader is
    /// blocked when the server writes Hello, the server read loop is blocked
    /// when the writer thread emits events through a duplicated handle, and
    /// the client main thread writes Stop while its reader is blocked.
    #[test]
    fn concurrent_readers_and_writers_do_not_serialize() {
        let name = test_pipe_name();
        let server = create_server(&name).unwrap();
        let client = connect(&name, HANDLE::default()).unwrap();
        accept(&server).unwrap();
        assert_eq!(client_pid(&server), Some(std::process::id()));

        // Client reader thread: enters a blocking read before the server
        // sends anything, then drains events until EOF.
        let reader_pipe = duplicate(client.raw()).unwrap();
        let (client_read_started_tx, client_read_started_rx) = mpsc::channel::<()>();
        let (hello_tx, hello_rx) = mpsc::channel::<()>();
        let reader = std::thread::spawn(move || {
            let mut reader = MessageReader::new(&reader_pipe);
            client_read_started_tx.send(()).unwrap();
            match reader.next(Some(Duration::from_secs(5))) {
                NextMessage::Message(Ok(Message::Hello)) => {
                    let _ = hello_tx.send(());
                },
                other => panic!("no handshake: {other:?}"),
            }
            let mut events = 0;
            loop {
                match reader.next(Some(Duration::from_secs(10))) {
                    NextMessage::Message(Ok(Message::Event(_))) => events += 1,
                    NextMessage::Message(Ok(Message::Stop)) | NextMessage::Eof => break,
                    other => panic!("unexpected message from the server: {other:?}"),
                }
            }
            events
        });
        client_read_started_rx.recv().unwrap();
        std::thread::sleep(Duration::from_millis(50));
        // Server writes Hello while the client reader is blocked.
        write_message(server.raw(), &Message::Hello).unwrap();
        hello_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        // Server reader thread blocks waiting for Stop while the writer
        // thread sends events through a duplicated server handle.
        let write_handle = duplicate(server.raw()).unwrap();
        let (server_read_started_tx, server_read_started_rx) = mpsc::channel::<()>();
        let (writer_go_tx, writer_go_rx) = mpsc::channel::<()>();
        let (writer_done_tx, writer_done_rx) = mpsc::channel::<()>();
        let writer = std::thread::spawn(move || {
            writer_go_rx.recv().unwrap();
            for _ in 0..10 {
                write_message(write_handle.raw(), &event_start()).unwrap();
            }
            let _ = writer_done_tx.send(());
        });
        let server_reader = std::thread::spawn(move || {
            let mut reader = MessageReader::new(&server);
            server_read_started_tx.send(()).unwrap();
            match reader.next(Some(Duration::from_secs(5))) {
                NextMessage::Message(Ok(Message::Stop)) => {},
                other => panic!("expected Stop, got {other:?}"),
            }
            // Drop the server handle here, closing the pipe for the client
            // reader.
            drop(server);
        });
        server_read_started_rx.recv().unwrap();
        std::thread::sleep(Duration::from_millis(100));
        writer_go_tx.send(()).unwrap();
        writer_done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("writer blocked writing events while the server read was pending");
        writer.join().unwrap();

        // Client main writes Stop while its reader thread is blocked in a read.
        let stop_handle = duplicate(client.raw()).unwrap();
        let (stop_done_tx, stop_done_rx) = mpsc::channel::<Result<()>>();
        let stopper = std::thread::spawn(move || {
            let _ = stop_done_tx.send(write_message(stop_handle.raw(), &Message::Stop));
        });
        stop_done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("Stop write blocked while the client reader was pending")
            .unwrap();
        stopper.join().unwrap();

        server_reader.join().unwrap();
        let events = reader.join().unwrap();
        assert_eq!(events, 10);
    }
}

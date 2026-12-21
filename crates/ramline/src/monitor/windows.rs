//! Windows backend: process-tree discovery via ETW, Win32 sampling and
//! termination.
//!
//! The ETW session on the Microsoft-Windows-Kernel-Process provider is
//! admin-only. When ramline itself is elevated, the session runs
//! in-process ([`etw`]); otherwise ramline keeps running with the user's
//! normal token and delegates the session to the elevated
//! `ramline-etw-helper` binary (launched through one UAC prompt, see
//! [`helper`]), receiving the parsed lifecycle events over a named pipe
//! ([`pipe`]). The monitored command is always spawned by ramline itself.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    ffi::OsString,
    iter::once,
    mem::size_of,
    os::windows::ffi::OsStringExt as _,
    path::PathBuf,
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result, bail};
use crossfire::{MTx, Rx, mpsc::List};
use log::debug;
use windows::{
    Win32::{
        Foundation::{
            CloseHandle, FILETIME, GetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT, HANDLE_FLAGS,
            SetHandleInformation, WAIT_OBJECT_0,
        },
        Storage::FileSystem::{GetLogicalDrives, QueryDosDeviceW},
        System::{
            Console::{
                GetConsoleWindow, GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE,
                STD_OUTPUT_HANDLE,
            },
            ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX},
            Threading::{
                CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
                GetExitCodeProcess, GetProcessTimes, OpenProcess, PROCESS_CREATION_FLAGS,
                PROCESS_INFORMATION, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
                PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, QueryFullProcessImageNameW, ResumeThread,
                STARTF_USESTDHANDLES, STARTUPINFOW, TerminateProcess, WaitForSingleObject,
            },
        },
        UI::Shell::IsUserAnAdmin,
    },
    core::{PCWSTR, PWSTR},
};

use self::{etw::RawEvent, helper::EtwHelper, job::Job};
use super::{EventSource, MemorySample, ProcessEvent, ProcessOps, RootInfo, tree::TreeFilter};

pub(crate) mod etw;
mod helper;
mod job;
pub(crate) mod pipe;

/// Buffer size for `QueryDosDeviceW`; device paths are short.
const DOS_DEVICE_BUF_LEN: u32 = 1024;
/// Maximum Windows path length in UTF-16 code units, including the NUL.
const MAX_IMAGE_PATH_CHARS: usize = 32_768;

/// Windows backend. Process handles are opened lazily and cached per pid.
pub struct WindowsBackend {
    handles: HashMap<u32, HANDLE>,
    /// Pids whose Stop event was accepted; they are never re-opened by pid
    /// afterwards, since the pid may have been recycled.
    exited: HashSet<u32>,
    /// Last observed creation time per pid, kept after stop so a late Start
    /// for the same incarnation is rejected even when the process handle is
    /// already gone.
    creation_times: HashMap<u32, u64>,
    /// Drive-letter to NT device path mapping, built on first Start.
    drives: DriveMap,
    raw_tx: MTx<List<RawEvent>>,
    raw_rx: Rx<List<RawEvent>>,
    /// Filtered events waiting to be returned by `recv_timeout`.
    ready: VecDeque<ProcessEvent>,
    filter: Option<TreeFilter<RawEvent>>,
    /// The in-process ETW session (elevated ramline only).
    trace: Option<etw::EtwTrace>,
    /// The elevated helper connection (unelevated ramline).
    helper: Option<EtwHelper>,
    /// Root pid and its full-access `CreateProcessW` handle (spawn mode).
    /// Kept out of `handles` so the sampler closing a dead entry cannot
    /// invalidate the exit-code read.
    root: Option<(u32, HANDLE)>,
    /// Job object enforcing the OS-level commit limit (spawn mode with
    /// `--max-memory`).
    job: Option<Job>,
}

impl WindowsBackend {
    #[must_use]
    pub fn new() -> Self {
        let (raw_tx, raw_rx) = crossfire::mpsc::unbounded_blocking::<RawEvent>();
        Self {
            handles: HashMap::new(),
            exited: HashSet::new(),
            creation_times: HashMap::new(),
            drives: DriveMap::default(),
            raw_tx,
            raw_rx,
            ready: VecDeque::new(),
            filter: None,
            trace: None,
            helper: None,
            root: None,
            job: None,
        }
    }

    /// Open and cache a handle for `pid`; `None` if the process cannot be opened.
    fn handle(&mut self, pid: u32) -> Option<HANDLE> {
        if let Some(handle) = self.handles.get(&pid) {
            return Some(*handle);
        }
        let access = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE | PROCESS_TERMINATE;
        // Safety: the returned handle is owned by the cache and closed exactly once.
        let handle = unsafe { OpenProcess(access, false, pid) }.ok()?;
        self.handles.insert(pid, handle);
        Some(handle)
    }

    fn close(&mut self, pid: u32) {
        if let Some(handle) = self.handles.remove(&pid) {
            // Safety: the handle was removed from the cache, so it cannot be closed twice.
            let _ = unsafe { CloseHandle(handle) };
        }
    }

    /// Resolve the image path of a process via its handle.
    fn query_image(handle: HANDLE) -> Option<(String, PathBuf)> {
        // Long paths can exceed MAX_PATH; the API limit is 32767 chars plus NUL.
        let mut buf = vec![0u16; MAX_IMAGE_PATH_CHARS];
        let mut len = u32::try_from(MAX_IMAGE_PATH_CHARS).ok()?;
        // Safety: buf is writable for MAX_IMAGE_PATH_CHARS u16s and len is its
        // in/out element count.
        unsafe {
            QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                PWSTR(buf.as_mut_ptr()),
                &raw mut len,
            )
        }
        .ok()?;
        let exe = PathBuf::from(OsString::from_wide(&buf[..len as usize]));
        let name = exe.file_name()?.to_string_lossy().into_owned();
        Some((name, exe))
    }

    /// Raw exit code; `None` while the process is still running.
    fn raw_exit_code(handle: HANDLE) -> Option<u32> {
        // STILL_ACTIVE (259) is also a legal exit code, so liveness comes
        // from the process handle's signaled state, not from the code value.
        // Safety: handle is a live process handle opened with SYNCHRONIZE.
        if unsafe { WaitForSingleObject(handle, 0) } != WAIT_OBJECT_0 {
            return None;
        }
        let mut code = 0u32;
        // Safety: handle is a live process handle; code is a valid out pointer.
        unsafe { GetExitCodeProcess(handle, &raw mut code) }.ok()?;
        Some(code)
    }

    /// Run one raw event through the tree filter and convert the accepted
    /// ones into [`ProcessEvent`]s.
    // pid/ppid are the domain names; similar_names does not apply here
    #[allow(clippy::similar_names)]
    fn on_raw(&mut self, raw: RawEvent) {
        let mut accepted = Vec::new();
        if let Some(filter) = &mut self.filter {
            filter.on_event(raw, &mut accepted);
        }
        for raw in accepted {
            match raw {
                RawEvent::Start {
                    pid,
                    ppid,
                    create_time,
                    image,
                } => {
                    // Cache the handle unconditionally: kill() must never
                    // re-resolve a pid that may have been recycled. The
                    // handle also feeds the PID-reuse guard.
                    let handle = self.handle(pid);
                    let actual = handle.and_then(creation_time);
                    // PID-reuse guard: a Start delivered late can refer to a
                    // pid that already exited and was recycled by an
                    // unrelated process. When the handle is gone, compare
                    // against the last creation time kept for that pid.
                    let stale = create_time.is_some_and(|expected| match actual {
                        Some(actual) => actual != expected,
                        None => self.creation_times.get(&pid) == Some(&expected),
                    });
                    if stale {
                        debug!("ignoring stale Start for pid {pid}: creation time mismatch");
                        self.close(pid);
                        continue;
                    }
                    if let Some(time) = create_time.or(actual) {
                        self.creation_times.insert(pid, time);
                    }
                    // A recycled pid is alive again.
                    self.exited.remove(&pid);
                    let (name, exe) = self.drives.image_name_parts(&image);
                    self.ready.push_back(ProcessEvent::Spawned {
                        pid,
                        ppid,
                        name,
                        exe,
                        create_time,
                    });
                },
                RawEvent::Stop {
                    pid,
                    exit_code,
                    commit_peak_bytes,
                } => {
                    if let Some(actual) = self
                        .handles
                        .get(&pid)
                        .and_then(|handle| creation_time(*handle))
                    {
                        self.creation_times.insert(pid, actual);
                    }
                    self.exited.insert(pid);
                    // The process is gone: release the cached handle instead
                    // of keeping it until backend drop.
                    self.close(pid);
                    self.ready.push_back(ProcessEvent::Exited {
                        pid,
                        exit_code,
                        commit_peak_bytes,
                    });
                },
            }
        }
    }
}

impl Default for WindowsBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for WindowsBackend {
    fn drop(&mut self) {
        if let Some((_, handle)) = self.root.take() {
            // Safety: the spawn handle is owned by this backend and closed once.
            let _ = unsafe { CloseHandle(handle) };
        }
        for (_, handle) in self.handles.drain() {
            // Safety: each cached handle is owned by this backend and drained once.
            let _ = unsafe { CloseHandle(handle) };
        }
    }
}

impl EventSource for WindowsBackend {
    /// Bring the ETW session up before any child is spawned, so a failure
    /// here cannot orphan a running process. Elevated ramline runs the
    /// session in-process; unelevated ramline launches the elevated helper
    /// through one UAC prompt.
    fn preflight(&mut self) -> Result<()> {
        if is_elevated() {
            let session = format!("ramline-{}", std::process::id());
            self.trace = Some(etw::start_session(&session, self.raw_tx.clone())?);
        } else {
            self.helper = Some(helper::launch(&self.raw_tx)?);
        }
        Ok(())
    }

    fn start(&mut self, root: RootInfo) -> Result<()> {
        self.filter = Some(TreeFilter::new(root.pid));

        // Register the root explicitly: its ETW Start (live or rundown) can
        // arrive up to ~1 s late, and the TreeFilter drops that duplicate.
        // Spawn mode already holds the root's process handle.
        let handle = match self.root {
            Some((pid, handle)) if pid == root.pid => handle,
            _ => self
                .handle(root.pid)
                .with_context(|| format!("cannot open root process (pid {})", root.pid))?,
        };
        if let Some(time) = creation_time(handle) {
            self.creation_times.insert(root.pid, time);
        }
        let (name, exe) = Self::query_image(handle)
            .map_or_else(|| (String::from("unknown"), None), |(n, e)| (n, Some(e)));
        self.ready.push_back(ProcessEvent::Spawned {
            pid: root.pid,
            ppid: root.ppid,
            name,
            exe,
            create_time: None,
        });
        Ok(())
    }

    fn recv_timeout(&mut self, timeout: Duration) -> Option<ProcessEvent> {
        if let Some(job) = &self.job {
            job.poll_limit_events();
        }
        let deadline = Instant::now().checked_add(timeout)?;
        loop {
            if let Some(event) = self.ready.pop_front() {
                return Some(event);
            }
            let remaining = deadline.checked_duration_since(Instant::now())?;
            let raw = self.raw_rx.recv_timeout(remaining).ok()?;
            self.on_raw(raw);
        }
    }
}

impl ProcessOps for WindowsBackend {
    fn spawn_root(&mut self, argv: &[String], max_rss: Option<u64>) -> Result<u32> {
        // The job limit is commit-based (JobMemoryLimit), the engine's
        // software limiter is RSS-based; both stay active, the job is the
        // backstop for races and for ramline dying mid-run.
        let job = max_rss.map(Job::new).transpose()?;
        let (pid, handle) = spawn_process(argv, job.as_ref())?;
        self.job = job;
        self.root = Some((pid, handle));
        Ok(pid)
    }

    fn job_peak_memory_bytes(&self) -> Option<u64> {
        self.job.as_ref().and_then(Job::peak_memory_bytes)
    }

    fn os_limit_tripped(&self) -> bool {
        self.job.as_ref().is_some_and(Job::limit_tripped)
    }

    fn sample(&mut self, pid: u32) -> Option<MemorySample> {
        let handle = self.handle(pid)?;
        // GetExitCodeProcess doubles as a liveness probe: a terminated process
        // stays openable while we hold a handle, so query failure alone cannot
        // detect exit.
        if Self::raw_exit_code(handle).is_some() {
            self.close(pid);
            return None;
        }
        let size = u32::try_from(size_of::<PROCESS_MEMORY_COUNTERS_EX>()).unwrap_or(u32::MAX);
        let mut counters = PROCESS_MEMORY_COUNTERS_EX {
            cb: size,
            ..Default::default()
        };
        // Safety: counters is a valid out buffer of the size advertised in cb.
        unsafe { GetProcessMemoryInfo(handle, (&raw mut counters).cast(), size) }.ok()?;
        Some(MemorySample {
            rss_bytes: counters.WorkingSetSize as u64,
            private_bytes: counters.PrivateUsage as u64,
            page_faults: u64::from(counters.PageFaultCount),
        })
    }

    fn kill(&mut self, pid: u32) -> Result<()> {
        let Some(handle) = self.handle(pid) else {
            return Ok(()); // already gone
        };
        // Safety: handle is a live process handle opened with PROCESS_TERMINATE.
        unsafe { TerminateProcess(handle, 1) }
            .with_context(|| format!("TerminateProcess failed for pid {pid}"))?;
        self.close(pid);
        Ok(())
    }

    fn exit_code(&mut self, pid: u32) -> Option<i32> {
        let handle = match self.root {
            // The spawn-mode root handle pins the process object and stays
            // valid after exit.
            Some((root, handle)) if root == pid => handle,
            // A pid whose Stop was accepted may have been recycled; the
            // ETW event's exit code (delivered to the engine) is
            // authoritative for it.
            _ if self.exited.contains(&pid) => return None,
            _ => self.handle(pid)?,
        };
        Self::raw_exit_code(handle).map(|code| i32::from_ne_bytes(code.to_ne_bytes()))
    }
}

/// Extensions CreateProcessW can run: PE images directly, `.bat`/`.cmd`
/// through its implicit cmd.exe wrapping. Other PATHEXT entries (.VBS,
/// .PS1, ...) are skipped during resolution: they would fail to spawn.
const SPAWNABLE_EXTS: [&str; 4] = ["exe", "com", "bat", "cmd"];

/// PATHEXT default when the variable is unset.
const DEFAULT_PATHEXT: &str = ".COM;.EXE;.BAT;.CMD";

/// Resolve a command token to an executable path the way a shell would:
/// the current directory, then every PATH directory, trying the PATHEXT
/// extensions in order. `None` keeps the token as-is, leaving CreateProcessW
/// to produce its own error.
fn resolve_program(token: &str) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        dirs.push(cwd);
    }
    if let Some(path) = std::env::var_os("PATH") {
        dirs.extend(std::env::split_paths(&path));
    }
    // An unset or empty PATHEXT falls back to the system default.
    let raw = std::env::var("PATHEXT").unwrap_or_default();
    let raw = if raw.trim().is_empty() { DEFAULT_PATHEXT.to_owned() } else { raw };
    resolve_in(token, &dirs, &spawnable_pathext(&raw))
}

/// Pure resolution core over given candidate directories and extensions.
/// A token carrying a path separator or drive is resolved against the
/// filesystem only, never against the directories.
fn resolve_in(token: &str, dirs: &[PathBuf], exts: &[String]) -> Option<PathBuf> {
    let carries_path = token.contains(['\\', '/', ':']);
    let bases: Vec<PathBuf> = if carries_path {
        vec![PathBuf::from(token)]
    } else {
        dirs.iter().map(|d| d.join(token)).collect()
    };
    for base in bases {
        let Some(name) = base.file_name().map(|n| n.to_string_lossy().into_owned()) else {
            continue;
        };
        // An explicit extension wins; extensionless names get the PATHEXT
        // candidates only (an extensionless file is not an executable).
        let mut candidates: Vec<PathBuf> = Vec::with_capacity(exts.len() + 1);
        if name.contains('.') {
            candidates.push(base.clone());
        }
        candidates.extend(
            exts.iter()
                .map(|ext| base.with_file_name(format!("{name}{ext}"))),
        );
        if let Some(found) = candidates.into_iter().find(|c| c.is_file()) {
            return Some(found);
        }
    }
    None
}

/// PATHEXT entries CreateProcessW can run, in PATHEXT order.
fn spawnable_pathext(raw: &str) -> Vec<String> {
    raw.split(';')
        .filter_map(|ext| {
            let ext = ext.trim().to_ascii_lowercase();
            let spawnable = ext
                .strip_prefix('.')
                .is_some_and(|suffix| SPAWNABLE_EXTS.contains(&suffix));
            spawnable.then_some(ext)
        })
        .collect()
}

/// Spawn the monitored command via `CreateProcessW`.
///
/// With a `job` the process is created suspended, assigned to the job, then
/// resumed, so it never runs outside the job and its descendants inherit the
/// job. Returns the pid and the process handle (kept for exit-code reads).
fn spawn_process(argv: &[String], job: Option<&Job>) -> Result<(u32, HANDLE)> {
    let program = argv.first().context("empty command")?;
    // Resolve the first token the way a shell would (cwd, PATH, PATHEXT):
    // CreateProcessW with a null application name only appends `.exe` while
    // searching, so shell shims like `gradle` -> `gradle.cmd` are never found.
    // The resolved path is what CreateProcessW runs; for `.bat`/`.cmd` it
    // internally wraps the command line with `%COMSPEC% /c`, so batch
    // scripts run without an explicit cmd.exe wrapper.
    let resolved = resolve_program(program);
    let mut resolved_argv: Vec<String> = Vec::with_capacity(argv.len());
    resolved_argv
        .push(resolved.map_or_else(|| program.clone(), |p| p.to_string_lossy().into_owned()));
    resolved_argv.extend(argv.iter().skip(1).cloned());
    // CreateProcessW may rewrite the command line: it must be a mutable,
    // null-terminated buffer.
    let mut cmdline: Vec<u16> = build_command_line(&resolved_argv)
        .encode_utf16()
        .chain(once(0))
        .collect();
    // Pass the std handles explicitly: without STARTF_USESTDHANDLES a
    // redirected (piped) parent stdout would not propagate to the child.
    let startup = STARTUPINFOW {
        cb: u32::try_from(size_of::<STARTUPINFOW>()).unwrap_or(u32::MAX),
        dwFlags: STARTF_USESTDHANDLES,
        // Safety: GetStdHandle returns a borrowed standard handle; no ownership is taken.
        hStdInput: unsafe { GetStdHandle(STD_INPUT_HANDLE) }.unwrap_or_default(),
        // Safety: GetStdHandle returns a borrowed standard handle; no ownership is taken.
        hStdOutput: unsafe { GetStdHandle(STD_OUTPUT_HANDLE) }.unwrap_or_default(),
        // Safety: GetStdHandle returns a borrowed standard handle; no ownership is taken.
        hStdError: unsafe { GetStdHandle(STD_ERROR_HANDLE) }.unwrap_or_default(),
        ..Default::default()
    };
    // STARTF_USESTDHANDLES only propagates handles marked inheritable.
    let inheritable =
        InheritStdHandles::new(&[startup.hStdInput, startup.hStdOutput, startup.hStdError]);
    let creation_flags = CREATE_UNICODE_ENVIRONMENT
        | job.map_or(PROCESS_CREATION_FLAGS::default(), |_| CREATE_SUSPENDED)
        // A console-less parent (service, daemon, piped test harness) would
        // otherwise give the monitored command its own console window.
        | if unsafe { GetConsoleWindow() }.0.is_null() {
            CREATE_NO_WINDOW
        } else {
            PROCESS_CREATION_FLAGS::default()
        };
    let mut pi = PROCESS_INFORMATION::default();
    // Safety: cmdline is a mutable null-terminated UTF-16 buffer; startup and
    // pi are valid in/out pointers.
    let spawned = unsafe {
        CreateProcessW(
            PWSTR::null(), // application name resolved from the first command-line token
            Some(PWSTR(cmdline.as_mut_ptr())),
            None,
            None,
            true, // inherit the std handles above
            creation_flags,
            None,          // inherit the parent environment
            PWSTR::null(), // inherit the working directory
            &raw const startup,
            &raw mut pi,
        )
    };
    drop(inheritable);
    spawned.with_context(|| format!("failed to spawn `{program}`"))?;

    // On failure after CreateProcessW succeeded, never leave a suspended
    // process behind.
    let setup = (|| -> Result<()> {
        if let Some(job) = job {
            job.assign(pi.hProcess)?;
            // Safety: pi.hThread is a valid thread handle returned by CreateProcessW.
            if unsafe { ResumeThread(pi.hThread) } == u32::MAX {
                bail!("ResumeThread failed for `{program}`");
            }
        }
        Ok(())
    })();
    // Safety: pi.hThread is owned and closed exactly once.
    let _ = unsafe { CloseHandle(pi.hThread) };
    if let Err(e) = setup {
        // Safety: pi.hProcess is a valid owned process handle.
        let _ = unsafe { TerminateProcess(pi.hProcess, 1) };
        // Safety: pi.hProcess is closed exactly once on this error path.
        let _ = unsafe { CloseHandle(pi.hProcess) };
        return Err(e);
    }
    Ok((pi.dwProcessId, pi.hProcess))
}

/// Join argv into a single `CreateProcessW` command line.
fn build_command_line(argv: &[String]) -> String {
    let mut out = String::new();
    for (i, arg) in argv.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        push_quoted_arg(&mut out, arg);
    }
    out
}

/// Append one argument, quoting it with the MSVCRT command-line rules:
/// arguments containing spaces, tabs or quotes (and empty arguments) are
/// wrapped in double quotes, backslashes are doubled before a quote, and a
/// quote itself is backslash-escaped.
fn push_quoted_arg(out: &mut String, arg: &str) {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        out.push_str(arg);
        return;
    }
    out.push('"');
    let mut backslashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.push_str(&"\\".repeat(2 * backslashes + 1));
                out.push('"');
                backslashes = 0;
            },
            _ => {
                out.push_str(&"\\".repeat(backslashes));
                out.push(c);
                backslashes = 0;
            },
        }
    }
    // Trailing backslashes run into the closing quote: double them.
    out.push_str(&"\\".repeat(2 * backslashes));
    out.push('"');
}

/// Whether the current process token is elevated.
fn is_elevated() -> bool {
    // Safety: no preconditions.
    unsafe { IsUserAnAdmin() }.as_bool()
}

/// Process creation time of an opened handle as a raw filetime.
fn creation_time(handle: HANDLE) -> Option<u64> {
    let (mut creation, mut exit, mut kernel, mut user) = (
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
    );
    // Safety: handle is a live process handle; all four out pointers
    // reference valid FILETIMEs.
    unsafe {
        GetProcessTimes(
            handle,
            &raw mut creation,
            &raw mut exit,
            &raw mut kernel,
            &raw mut user,
        )
        .ok()?;
    }
    Some((u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime))
}

/// Marks the three standard handles inheritable for one `CreateProcessW`
/// call and restores their previous flags afterwards.
struct InheritStdHandles {
    handles: Vec<HANDLE>,
}

impl InheritStdHandles {
    fn new(handles: &[HANDLE]) -> Self {
        let mut changed = Vec::new();
        for &handle in handles {
            if handle.is_invalid() {
                continue;
            }
            let mut flags = 0u32;
            // Safety: handle is a borrowed standard handle; flags is a valid
            // out pointer.
            if unsafe { GetHandleInformation(handle, &raw mut flags) }.is_err() {
                continue;
            }
            if flags & HANDLE_FLAG_INHERIT.0 != 0 {
                continue;
            }
            // Safety: handle is a live standard handle; only the inherit flag
            // is changed.
            if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT.0, HANDLE_FLAG_INHERIT) }
                .is_ok()
            {
                changed.push(handle);
            }
        }
        Self { handles: changed }
    }
}

impl Drop for InheritStdHandles {
    fn drop(&mut self) {
        for &handle in &self.handles {
            // Safety: restore the non-inheritable state read in `new`.
            let _ = unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT.0, HANDLE_FLAGS(0)) };
        }
    }
}

/// Drive-letter to NT device path mappings, built once per monitoring run.
#[derive(Default)]
struct DriveMap {
    entries: Option<Vec<(char, String)>>,
}

impl DriveMap {
    fn win32_path(&mut self, image: &str) -> Option<String> {
        let entries = self.entries.get_or_insert_with(query_drive_mappings);
        device_to_win32_path(image, entries)
    }

    /// Split an ETW `ImageName` (NT device path) into a process name and a
    /// Win32 path. Falls back to the device path when no drive letter maps
    /// onto it.
    fn image_name_parts(&mut self, image: &str) -> (String, Option<PathBuf>) {
        if image.is_empty() {
            return (String::from("unknown"), None);
        }
        let path = self.win32_path(image).unwrap_or_else(|| image.to_owned());
        let exe = PathBuf::from(path);
        let name = exe.file_name().map_or_else(
            || String::from("unknown"),
            |n| n.to_string_lossy().into_owned(),
        );
        (name, Some(exe))
    }
}

/// Snapshot the current drive-letter to NT device path mappings.
fn query_drive_mappings() -> Vec<(char, String)> {
    // Safety: no preconditions; returns a drive bitmask.
    let drives = unsafe { GetLogicalDrives() };
    let mut mappings = Vec::new();
    for i in 0..26u8 {
        if drives & (1 << i) == 0 {
            continue;
        }
        let letter = b'A' + i;
        if let Some(device) = query_dos_device(letter) {
            mappings.push((char::from(letter), device));
        }
    }
    mappings
}

/// Convert an NT device path (`\Device\HarddiskVolumeX\...`) to a Win32 path
/// using `mappings`; `None` when no drive matches or the match is only a
/// longer device name sharing the prefix (`HarddiskVolume10` vs
/// `HarddiskVolume1`).
fn device_to_win32_path(image: &str, mappings: &[(char, String)]) -> Option<String> {
    if !image.starts_with(r"\Device\") {
        return None;
    }
    let bytes = image.as_bytes();
    for (letter, device) in mappings {
        let device_bytes = device.as_bytes();
        if device_bytes.is_empty() || bytes.len() < device_bytes.len() {
            continue;
        }
        if !bytes[..device_bytes.len()].eq_ignore_ascii_case(device_bytes) {
            continue;
        }
        // The next character must end the device path or start a component.
        if bytes
            .get(device_bytes.len())
            .is_some_and(|&byte| byte != b'\\')
        {
            continue;
        }
        return Some(format!("{letter}:{}", &image[device_bytes.len()..]));
    }
    None
}

/// Device path (`\Device\HarddiskVolumeX`) backing a drive letter, via
/// `QueryDosDeviceW`.
fn query_dos_device(letter: u8) -> Option<String> {
    let name = [u16::from(letter), u16::from(b':'), 0];
    let mut buf = [0u16; DOS_DEVICE_BUF_LEN as usize];
    // Safety: name is null-terminated; buf is writable for
    // DOS_DEVICE_BUF_LEN u16s.
    let len = unsafe { QueryDosDeviceW(PCWSTR(name.as_ptr()), Some(&mut buf)) } as usize;
    if len == 0 {
        return None;
    }
    let s = String::from_utf16_lossy(&buf[..len.min(DOS_DEVICE_BUF_LEN as usize)]);
    Some(s.trim_end_matches('\0').to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_command_line_args_per_msvcrt_rules() {
        let argv = |args: &[&str]| args.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        // Plain arguments stay bare.
        assert_eq!(
            build_command_line(&argv(&["powershell", "-NoProfile"])),
            "powershell -NoProfile"
        );
        // Spaces and empty arguments are quoted.
        assert_eq!(
            build_command_line(&argv(&["cmd", "a b", ""])),
            r#"cmd "a b" """#
        );
        // Backslashes are doubled only before a quote; embedded quotes are escaped.
        assert_eq!(
            build_command_line(&argv(&[r"C:\a b\", r#"x\"y"#])),
            r#""C:\a b\\" "x\\\"y""#
        );
    }

    #[test]
    fn converts_device_paths_to_win32() {
        // Relies only on the system drive letter mapping existing.
        let sys_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_owned());
        let device = query_dos_device(sys_drive.as_bytes()[0]).unwrap();
        let image = format!(r"{device}\Windows\System32\cmd.exe");
        let mut drives = DriveMap::default();
        let converted = drives.win32_path(&image).unwrap();
        assert_eq!(converted, format!(r"{sys_drive}\Windows\System32\cmd.exe"));
        let (name, exe) = drives.image_name_parts(&image);
        assert_eq!(name, "cmd.exe");
        assert_eq!(exe.unwrap(), PathBuf::from(converted));
    }

    #[test]
    fn device_prefix_requires_a_path_boundary() {
        let mappings = [('C', r"\Device\HarddiskVolume1".to_owned())];
        assert_eq!(
            device_to_win32_path(r"\Device\HarddiskVolume1\Windows\x.exe", &mappings),
            Some(r"C:\Windows\x.exe".to_owned())
        );
        // `HarddiskVolume10` must not match `HarddiskVolume1`.
        assert_eq!(
            device_to_win32_path(r"\Device\HarddiskVolume10\Windows\x.exe", &mappings),
            None
        );
        assert_eq!(
            device_to_win32_path(r"\Device\HarddiskVolume1", &mappings),
            Some("C:".to_owned())
        );
    }

    fn touch(dir: &std::path::Path, name: &str) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, b"").unwrap();
        p
    }

    #[test]
    fn resolves_tokens_in_pathext_order() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        touch(dir, "prog.cmd");
        touch(dir, "prog2.exe");
        touch(dir, "prog2.cmd");
        // An extensionless file is not an executable: the shell shim pattern
        // (`gradle` next to `gradle.cmd`) must resolve to the batch file.
        touch(dir, "prog");
        touch(dir, "prog3.cmd");
        touch(dir, "prog3.cmd.exe");
        let exts = [".cmd".to_owned(), ".exe".to_owned()];

        assert_eq!(
            resolve_in("prog", &[dir.to_owned()], &exts),
            Some(dir.join("prog.cmd"))
        );
        // PATHEXT order decides when several candidates exist.
        assert_eq!(
            resolve_in("prog2", &[dir.to_owned()], &exts),
            Some(dir.join("prog2.cmd"))
        );
        // An explicitly named file wins over appended extensions.
        assert_eq!(
            resolve_in("prog3.cmd", &[dir.to_owned()], &exts),
            Some(dir.join("prog3.cmd"))
        );
        // Directories are searched in order.
        let other = tempfile::tempdir().unwrap();
        touch(other.path(), "prog.exe");
        let dirs = [other.path().to_owned(), dir.to_owned()];
        assert_eq!(
            resolve_in("prog", &dirs, &exts),
            Some(other.path().join("prog.exe"))
        );
        // Tokens with a path separator or drive never search the directories.
        let token = format!(r"{}\prog.cmd", dir.display());
        assert_eq!(resolve_in(&token, &dirs, &exts), Some(dir.join("prog.cmd")));
        assert_eq!(resolve_in(r"Z:\no\such\file.cmd", &dirs, &exts), None);
    }

    #[test]
    fn pathext_filter_keeps_order_and_spawnable_only() {
        assert_eq!(spawnable_pathext(".COM;.EXE;.BAT;.CMD;.VBS;.JS;.PS1"), [
            ".com", ".exe", ".bat", ".cmd"
        ]);
        assert_eq!(spawnable_pathext(".PS1;.VBS"), Vec::<String>::new());
        assert_eq!(spawnable_pathext(".CMD;.EXE"), [".cmd", ".exe"]);
    }

    #[test]
    fn spawns_batch_scripts_with_explicit_paths() {
        // Proves the full spawn path: a `.cmd` script runs through
        // CreateProcessW's implicit cmd.exe wrapping, receives quoted args
        // and propagates its exit code.
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("prog.cmd");
        let out = dir.path().join("out file.txt");
        std::fs::write(&script, "@echo off\r\necho ok> \"%~1\"\r\nexit /b 7\r\n").unwrap();
        let argv = [
            script.to_string_lossy().into_owned(),
            out.to_string_lossy().into_owned(),
        ];
        let (pid, handle) = spawn_process(&argv, None).unwrap();
        assert_ne!(pid, 0);
        // Safety: handle is a live owned process handle.
        unsafe { WaitForSingleObject(handle, 10_000) };
        assert_eq!(WindowsBackend::raw_exit_code(handle), Some(7));
        assert_eq!(std::fs::read_to_string(&out).unwrap().trim(), "ok");
        // Safety: handle is owned and closed exactly once.
        let _ = unsafe { CloseHandle(handle) };
    }
}

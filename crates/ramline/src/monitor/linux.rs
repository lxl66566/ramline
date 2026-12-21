//! Linux backend: eBPF tracepoints (aya) for process-tree discovery, /proc
//! for sampling, pidfd for termination.
//!
//! Discovery attaches to task/task_newtask and sched/sched_process_exit.
//! The new-task tracepoint carries the clone flags, so thread creation
//! (`CLONE_THREAD`) is dropped in the kernel and never reaches userspace;
//! every fork event is a thread-group leader. Unlike the Windows ETW session there is no
//! capture-state rundown equivalent, so attach mode seeds the
//! already-running descendants from a one-shot /proc scan at `start()`.
//! Events flow through a ring buffer to a dedicated thread running a
//! current-thread tokio runtime, then over a crossfire channel.
//!
//! PID reuse: the fork event carries a `CLOCK_BOOTTIME` timestamp from the
//! kernel; userspace compares it against the child's `/proc/<pid>/stat`
//! starttime before registering the process and drops the event when the pid
//! already belongs to a newer process. Registered pids are pinned by a
//! /proc/<pid> directory fd (sampling keeps hitting the same process
//! instance) and a pidfd (kill can never hit a recycled pid).
//!
//! A full ring buffer drops events; the eBPF programs count attempted and
//! dropped events in a per-CPU map and the drop path warns from it both
//! periodically during the run and on shutdown: a lost fork means an
//! untracked child escaping the memory limit.

mod cgroup;

use std::{
    collections::{HashMap, HashSet, VecDeque},
    ffi::{CStr, OsString},
    fs::{self, File},
    io::{self, Read as _},
    os::{
        fd::{AsRawFd as _, FromRawFd as _, OwnedFd},
        unix::{ffi::OsStringExt as _, process::ExitStatusExt as _},
    },
    path::{Path, PathBuf},
    process::Child,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{JoinHandle, sleep},
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result, bail};
use aya::{
    Ebpf,
    maps::{MapData, PerCpuArray, RingBuf},
    programs::TracePoint,
};
use crossfire::{MTx, Rx, mpsc::List};
use log::{debug, error, warn};
use ramline_ebpf_common::{EventKind, ExitEvent, ForkEvent, StatKind};

use super::{EventSource, MemorySample, ProcessEvent, ProcessOps, RootInfo, tree::TreeFilter};

/// eBPF object compiled from the ramline-ebpf crate by build.rs.
const EBPF_OBJECT: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/ramline"));

/// Minimum interval between repeated I/O or drop warnings.
const WARN_INTERVAL: Duration = Duration::from_secs(1);
/// Interval between repeated reports of a stopped event thread.
const EVENT_ERROR_WARN_INTERVAL: Duration = Duration::from_secs(30);

/// A process lifecycle event from the eBPF event thread, before tree
/// filtering.
#[derive(Debug)]
enum RawEvent {
    Fork {
        pid: u32,
        ppid: u32,
        name: String,
        fork_time_ns: u64,
    },
    Exit {
        pid: u32,
    },
}

impl super::tree::Event for RawEvent {
    fn pid(&self) -> u32 {
        match self {
            Self::Fork { pid, .. } | Self::Exit { pid } => *pid,
        }
    }

    fn parent_pid(&self) -> Option<u32> {
        match self {
            Self::Fork { ppid, .. } => Some(*ppid),
            Self::Exit { .. } => None,
        }
    }
}

/// Owns the loaded eBPF object and the event-pumping thread. Dropping it
/// stops the thread and detaches the tracepoints.
struct EbpfSession {
    ebpf: Option<Ebpf>,
    shutdown: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for EbpfSession {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            if let Err(e) = thread.join() {
                error!("eBPF event thread panicked: {e:?}");
            }
        }
        if let Some(ebpf) = &self.ebpf {
            report_dropped_events(ebpf);
        }
        // Detaches the tracepoints by closing the program and link fds.
        drop(self.ebpf.take());
    }
}

/// (attempted, dropped) event counts from the eBPF programs, summed over
/// the per-CPU slots of the EVENT_STATS map.
fn event_stats(ebpf: &Ebpf) -> Option<(u64, u64)> {
    let stats = PerCpuArray::<_, u64>::try_from(ebpf.map("EVENT_STATS")?).ok()?;
    let sum =
        |kind: StatKind| -> Option<u64> { Some(stats.get(&(kind as u32), 0).ok()?.iter().sum()) };
    Some((sum(StatKind::Attempted)?, sum(StatKind::Dropped)?))
}

/// Warn about fork/exit events lost to a full ring buffer.
fn report_dropped_events(ebpf: &Ebpf) {
    let Some((attempted, dropped)) = event_stats(ebpf) else {
        return;
    };
    if dropped > 0 {
        warn!(
            "lost {dropped} of {attempted} fork/exit events (ring buffer full); a lost fork means \
             an untracked child process that escapes the memory limit"
        );
    }
}

/// Per-pid handles pinning the process instance: a /proc/<pid> directory fd
/// for sampling and a pidfd for termination.
struct ProcHandle {
    dir: File,
    pidfd: OwnedFd,
    /// Last successful sample, reused for transient read errors so a process
    /// is not mistaken for exited.
    last_sample: Option<MemorySample>,
}

/// Linux backend.
pub struct LinuxBackend {
    raw_tx: MTx<List<RawEvent>>,
    raw_rx: Rx<List<RawEvent>>,
    /// Filtered events waiting to be returned by `recv_timeout`.
    ready: VecDeque<ProcessEvent>,
    filter: Option<TreeFilter<RawEvent>>,
    session: Option<EbpfSession>,
    procs: HashMap<u32, ProcHandle>,
    /// Spawn-mode root child, kept for `exit_code` and reaped on drop.
    root_child: Option<Child>,
    /// cgroup enforcing the OS-level memory limit (spawn mode with
    /// `--max-memory`); the Linux analog of the Windows job object.
    cgroup: Option<cgroup::Cgroup>,
    /// Error message published by the event thread when it stops early.
    event_error: Arc<Mutex<Option<String>>>,
    event_error_reported_at: Option<Instant>,
    reported_drops: u64,
    last_drop_check: Option<Instant>,
    last_io_warn: Option<Instant>,
    /// Reusable read buffers for the sampling hot path.
    status_buf: String,
    stat_buf: String,
}

impl LinuxBackend {
    #[must_use]
    pub fn new() -> Self {
        let (raw_tx, raw_rx) = crossfire::mpsc::unbounded_blocking::<RawEvent>();
        Self {
            raw_tx,
            raw_rx,
            ready: VecDeque::new(),
            filter: None,
            session: None,
            procs: HashMap::new(),
            root_child: None,
            cgroup: None,
            event_error: Arc::new(Mutex::new(None)),
            event_error_reported_at: None,
            reported_drops: 0,
            last_drop_check: None,
            last_io_warn: None,
            status_buf: String::new(),
            stat_buf: String::new(),
        }
    }

    /// Open and cache the /proc dir fd and pidfd for `pid`, optionally
    /// checking that the process instance matches the expected start time.
    fn register(&mut self, pid: u32, guard: Option<StartGuard>) -> RegisterOutcome {
        let dir = match File::open(format!("/proc/{pid}")) {
            Ok(dir) => dir,
            Err(e) if is_gone(&e) => return RegisterOutcome::Gone,
            Err(e) => return RegisterOutcome::Failed(e),
        };
        let pidfd = match pidfd_open(pid) {
            Ok(fd) => fd,
            Err(e) if is_gone(&e) => return RegisterOutcome::Gone,
            Err(e) => return RegisterOutcome::Failed(e),
        };
        if let Some(guard) = guard {
            self.stat_buf.clear();
            match read_file_at(&dir, c"stat", &mut self.stat_buf) {
                Ok(()) => {},
                Err(e) if is_gone(&e) => return RegisterOutcome::Gone,
                Err(e) => return RegisterOutcome::Failed(e),
            }
            let Some(actual) = parse_stat_starttime(&self.stat_buf) else {
                return RegisterOutcome::Stale;
            };
            if !start_matches(guard, actual) {
                return RegisterOutcome::Stale;
            }
        }
        self.procs.insert(pid, ProcHandle {
            dir,
            pidfd,
            last_sample: None,
        });
        RegisterOutcome::Registered
    }

    /// Run one raw event through the tree filter and convert the accepted
    /// ones into [`ProcessEvent`]s.
    fn on_raw(&mut self, raw: RawEvent) {
        let mut accepted = Vec::new();
        if let Some(filter) = &mut self.filter {
            filter.on_event(raw, &mut accepted);
        }
        let mut rejected = Vec::new();
        for raw in accepted {
            if let Some(pid) = self.on_accepted(raw) {
                rejected.push(pid);
            }
        }
        if let Some(filter) = &mut self.filter {
            for pid in rejected {
                filter.forget(pid);
            }
        }
    }

    /// Handle one accepted raw event. Returns the pid when the event was
    /// rejected after filtering because the pid was already recycled.
    fn on_accepted(&mut self, raw: RawEvent) -> Option<u32> {
        match raw {
            RawEvent::Fork {
                pid,
                ppid,
                name,
                fork_time_ns,
            } => self
                .emit_spawn(pid, ppid, &name, fork_time_ns)
                .then_some(pid),
            RawEvent::Exit { pid } => {
                self.procs.remove(&pid);
                self.ready.push_back(ProcessEvent::Exited {
                    pid,
                    // The exit tracepoint reports no exit code; the root's
                    // code comes from the spawned Child instead.
                    exit_code: None,
                    // No commit-peak equivalent on Linux.
                    commit_peak_bytes: None,
                });
                None
            },
        }
    }

    /// Register and report one accepted fork event, dropping it if the pid
    /// was recycled between the tracepoint and now. Returns true when the
    /// event was rejected as stale.
    #[allow(clippy::similar_names)]
    fn emit_spawn(&mut self, pid: u32, ppid: u32, name: &str, fork_time_ns: u64) -> bool {
        let guard = (fork_time_ns > 0).then(|| {
            StartGuard::NotAfter(boot_ns_to_ticks(fork_time_ns, clock_ticks_per_second()))
        });
        let exe = match self.register(pid, guard) {
            RegisterOutcome::Registered => self.procs.get(&pid).and_then(|h| proc_exe(&h.dir)),
            RegisterOutcome::Gone => None,
            RegisterOutcome::Stale => {
                debug!("ignoring stale fork event for pid {pid}: start time mismatch");
                return true;
            },
            RegisterOutcome::Failed(e) => {
                warn_io_throttled(
                    &mut self.last_io_warn,
                    format_args!("failed to register pid {pid}: {e}"),
                );
                None
            },
        };
        self.ready.push_back(ProcessEvent::Spawned {
            pid,
            ppid,
            name: name.to_owned(),
            exe,
            // The fork timestamp is verified through /proc/<pid>/stat before
            // registration; the engine's Windows create time has no Linux
            // equivalent.
            create_time: None,
        });
        false
    }

    fn check_event_thread_error(&mut self) {
        let now = Instant::now();
        if self
            .event_error_reported_at
            .is_some_and(|last| now.duration_since(last) < EVENT_ERROR_WARN_INTERVAL)
        {
            return;
        }
        let message = self.event_error.lock().ok().and_then(|slot| slot.clone());
        if let Some(message) = message {
            self.event_error_reported_at = Some(now);
            error!(
                "eBPF event thread stopped: {message}; new processes will no longer be discovered \
                 (sampling still runs)"
            );
        }
    }

    /// Poll the eBPF drop counters at most once per second and warn about
    /// newly lost ring-buffer events.
    fn maybe_report_dropped_events(&mut self) {
        let now = Instant::now();
        if self
            .last_drop_check
            .is_some_and(|last| now.duration_since(last) < WARN_INTERVAL)
        {
            return;
        }
        self.last_drop_check = Some(now);
        let stats = self
            .session
            .as_ref()
            .and_then(|s| s.ebpf.as_ref())
            .and_then(event_stats);
        let Some((attempted, dropped)) = stats else {
            return;
        };
        if dropped <= self.reported_drops {
            return;
        }
        let delta = dropped - self.reported_drops;
        self.reported_drops = dropped;
        warn!(
            "lost {delta} fork/exit events in the last second ({dropped} of {attempted} total; \
             ring buffer full); a lost fork means an untracked child process that escapes the \
             memory limit"
        );
    }
}

impl Default for LinuxBackend {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(test, feature = "admin-tests"))]
impl LinuxBackend {
    /// (attempted, dropped) eBPF event counters; `None` before `preflight`.
    pub(crate) fn event_stats(&self) -> Option<(u64, u64)> {
        event_stats(self.session.as_ref()?.ebpf.as_ref()?)
    }
}

impl Drop for LinuxBackend {
    fn drop(&mut self) {
        self.check_event_thread_error();
        // Kill and reap the spawn-mode root before tearing down the cgroup:
        // dropping the Child handle alone leaves a zombie until the process
        // exits, and the cgroup teardown kills other descendants afterwards.
        if let Some(mut child) = self.root_child.take() {
            let _ = child.kill();
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                match child.try_wait() {
                    Ok(Some(_)) | Err(_) => break,
                    Ok(None) if Instant::now() >= deadline => {
                        warn!(
                            "root process {} did not exit within 2 s of SIGKILL",
                            child.id()
                        );
                        break;
                    },
                    Ok(None) => sleep(Duration::from_millis(10)),
                }
            }
        }
        drop(self.cgroup.take());
    }
}

impl EventSource for LinuxBackend {
    /// Load and attach the tracepoint programs before any child is spawned:
    /// a failure here must not leave an orphaned child behind, and attach
    /// mode must not miss forks happening before `start()`.
    fn preflight(&mut self) -> Result<()> {
        ensure_privileges()?;
        // Probe pidfd support on this process: without it `register` would
        // skip every process and the tree would look instantly dead.
        pidfd_open(std::process::id()).context(
            "pidfd_open is unavailable; the Linux backend needs kernel 5.3+ with the pidfd_open \
             syscall permitted",
        )?;
        if !Path::new("/sys/kernel/btf/vmlinux").exists() {
            bail!(
                "kernel BTF not found at /sys/kernel/btf/vmlinux; the eBPF backend needs a kernel \
                 built with CONFIG_DEBUG_INFO_BTF"
            );
        }
        validate_tracepoint_formats()?;
        let mut ebpf = Ebpf::load(EBPF_OBJECT).context("failed to load the eBPF object")?;
        for (program_name, category, event) in [
            ("task_newtask", "task", "task_newtask"),
            ("sched_process_exit", "sched", "sched_process_exit"),
        ] {
            let program: &mut TracePoint = ebpf
                .program_mut(program_name)
                .with_context(|| format!("program `{program_name}` missing from the eBPF object"))?
                .try_into()?;
            program
                .load()
                .with_context(|| format!("failed to load eBPF program `{program_name}`"))?;
            program
                .attach(category, event)
                .with_context(|| format!("failed to attach to {category}/{event}"))?;
        }
        let events = ebpf
            .take_map("EVENTS")
            .context("EVENTS map missing from the eBPF object")?;
        let ring_buf = RingBuf::try_from(events).context("EVENTS is not a ring buffer")?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let event_error = Arc::new(Mutex::new(None));
        let thread = {
            let tx = self.raw_tx.clone();
            let shutdown = Arc::clone(&shutdown);
            let event_error = Arc::clone(&event_error);
            std::thread::spawn(move || {
                if let Err(e) = run_event_loop(ring_buf, tx, shutdown) {
                    if let Ok(mut slot) = event_error.lock() {
                        *slot = Some(format!("{e:#}"));
                    }
                }
            })
        };
        self.event_error = event_error;
        self.event_error_reported_at = None;
        self.session = Some(EbpfSession {
            ebpf: Some(ebpf),
            shutdown,
            thread: Some(thread),
        });
        Ok(())
    }

    fn start(&mut self, root: RootInfo) -> Result<()> {
        if root.pid == 0 {
            bail!(
                "invalid root pid 0: --pid requires an existing process id, or pass a command to \
                 spawn"
            );
        }
        // Attach mode has ppid 0 (unknown); spawn mode passes ramline's pid.
        let attach = root.ppid == 0;
        match self.register(root.pid, None) {
            RegisterOutcome::Gone if attach => {
                bail!("cannot attach to pid {}: process does not exist", root.pid);
            },
            // In spawn mode a root that exits before start() is reported and
            // left for the first sample to mark exited.
            RegisterOutcome::Registered | RegisterOutcome::Stale | RegisterOutcome::Gone => {},
            RegisterOutcome::Failed(e) => {
                return Err(e).with_context(|| format!("failed to register root pid {}", root.pid));
            },
        }
        // Tracepoints have no rundown equivalent, so attach mode takes a
        // one-shot /proc snapshot of the already-running descendants. Forks
        // racing the scan still arrive live and are deduped by the tree
        // filter.
        let existing = if attach { scan_tree(root.pid) } else { Vec::new() };
        let mut filter = TreeFilter::new(root.pid);
        filter.seed(existing.iter().map(|e| e.pid));
        self.filter = Some(filter);

        let (name, exe) = proc_name_exe(root.pid);
        self.ready.push_back(ProcessEvent::Spawned {
            pid: root.pid,
            ppid: root.ppid,
            name,
            exe,
            create_time: None,
        });
        for entry in existing {
            match self.register(entry.pid, Some(StartGuard::Exact(entry.starttime))) {
                RegisterOutcome::Registered => {
                    let exe = self
                        .procs
                        .get(&entry.pid)
                        .and_then(|h| proc_exe(&h.dir))
                        .or(entry.exe);
                    self.ready.push_back(ProcessEvent::Spawned {
                        pid: entry.pid,
                        ppid: entry.ppid,
                        name: entry.name,
                        exe,
                        create_time: None,
                    });
                },
                RegisterOutcome::Gone | RegisterOutcome::Stale => {
                    debug!(
                        "skipping scan entry pid {}: process vanished or start time changed",
                        entry.pid
                    );
                },
                RegisterOutcome::Failed(e) => {
                    warn_io_throttled(
                        &mut self.last_io_warn,
                        format_args!("failed to register scan entry pid {}: {e}", entry.pid),
                    );
                    self.ready.push_back(ProcessEvent::Spawned {
                        pid: entry.pid,
                        ppid: entry.ppid,
                        name: entry.name,
                        exe: entry.exe,
                        create_time: None,
                    });
                },
            }
        }
        Ok(())
    }

    fn recv_timeout(&mut self, timeout: Duration) -> Option<ProcessEvent> {
        self.check_event_thread_error();
        let deadline = Instant::now().checked_add(timeout)?;
        loop {
            if let Some(event) = self.ready.pop_front() {
                return Some(event);
            }
            let remaining = match deadline.checked_duration_since(Instant::now()) {
                Some(remaining) if !remaining.is_zero() => remaining,
                _ => {
                    self.check_event_thread_error();
                    self.maybe_report_dropped_events();
                    return None;
                },
            };
            if let Ok(raw) = self.raw_rx.recv_timeout(remaining) {
                self.maybe_report_dropped_events();
                self.on_raw(raw);
            } else {
                self.check_event_thread_error();
                self.maybe_report_dropped_events();
                return None;
            }
        }
    }
}

impl ProcessOps for LinuxBackend {
    fn spawn_root(&mut self, argv: &[String], max_rss: Option<u64>) -> Result<u32> {
        let (program, rest) = argv.split_first().context("empty command")?;
        let mut command = std::process::Command::new(program);
        command.args(rest);
        // The cgroup limit (memory.max, usage-based) backstops the engine's
        // RSS-based software limiter: it trips between two samples and also
        // protects the tree when ramline dies mid-run. Validation happens
        // before the spawn, so a missing cgroup/memory controller cannot leave
        // an orphaned child.
        let cgroup = match max_rss {
            Some(limit) => {
                let cgroup = cgroup::Cgroup::create(limit)?;
                cgroup.hook_into_spawn(&mut command);
                Some(cgroup)
            },
            None => None,
        };
        let child = command
            .spawn()
            .with_context(|| format!("failed to spawn `{program}`"))?;
        let pid = child.id();
        self.cgroup = cgroup;
        self.root_child = Some(child);
        Ok(pid)
    }

    fn job_peak_memory_bytes(&self) -> Option<u64> {
        self.cgroup
            .as_ref()
            .and_then(cgroup::Cgroup::peak_memory_bytes)
    }

    fn os_limit_tripped(&self) -> bool {
        self.cgroup
            .as_ref()
            .and_then(cgroup::Cgroup::oom_kills)
            .is_some_and(|kills| kills > 0)
    }

    fn sample(&mut self, pid: u32) -> Option<MemorySample> {
        let Self {
            procs,
            status_buf,
            stat_buf,
            last_io_warn,
            ..
        } = self;
        let entry = procs.get_mut(&pid)?;
        if let Err(e) = read_file_at(&entry.dir, c"status", status_buf) {
            if is_gone(&e) {
                return None;
            }
            warn_io_throttled(
                last_io_warn,
                format_args!("failed to read /proc/{pid}/status: {e}"),
            );
            return Some(fallback_sample(entry.last_sample));
        }
        // A zombie reports no VmRSS line; treat it as gone.
        let (rss_kib, anon_kib, swap_kib) = parse_status_memory(status_buf)?;
        if let Err(e) = read_file_at(&entry.dir, c"stat", stat_buf) {
            if is_gone(&e) {
                return None;
            }
            warn_io_throttled(
                last_io_warn,
                format_args!("failed to read /proc/{pid}/stat: {e}"),
            );
            return Some(fallback_sample(entry.last_sample));
        }
        let Some(page_faults) = parse_stat_page_faults(stat_buf) else {
            return Some(fallback_sample(entry.last_sample));
        };
        let sample = MemorySample {
            rss_bytes: rss_kib.saturating_mul(1024),
            private_bytes: anon_kib.saturating_add(swap_kib).saturating_mul(1024),
            page_faults,
        };
        entry.last_sample = Some(sample);
        Some(sample)
    }

    fn kill(&mut self, pid: u32) -> Result<()> {
        let Some(entry) = self.procs.get(&pid) else {
            return Ok(()); // already gone
        };
        // Safety: the pidfd pins the exact process instance opened at Spawned
        // time; pid reuse cannot redirect the signal. libc exposes no
        // pidfd_send_signal wrapper, so the syscall is invoked directly.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                entry.pidfd.as_raw_fd(),
                libc::SIGKILL,
                std::ptr::null_mut::<libc::c_void>(),
                0,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) {
            return Ok(()); // already gone
        }
        Err(err).with_context(|| format!("pidfd_send_signal failed for pid {pid}"))
    }

    fn exit_code(&mut self, pid: u32) -> Option<i32> {
        let child = self.root_child.as_mut()?;
        if child.id() != pid {
            return None; // attach mode or a non-root process
        }
        let status = child.try_wait().ok()??;
        // A process reaped after a signal has no code; report the
        // conventional 128 + signal.
        status.code().or_else(|| status.signal().map(|s| 128 + s))
    }
}

/// Whether a newly opened process instance matches the expected creation
/// time.
#[derive(Clone, Copy)]
enum StartGuard {
    /// Recorded from an earlier `/proc/<pid>/stat` read; must match exactly.
    Exact(u64),
    /// Fork-event timestamp; the child's starttime must be at or before it.
    NotAfter(u64),
}

fn start_matches(guard: StartGuard, actual_start: u64) -> bool {
    match guard {
        StartGuard::Exact(expected) => actual_start == expected,
        StartGuard::NotAfter(limit) => actual_start <= limit,
    }
}

enum RegisterOutcome {
    Registered,
    Gone,
    Stale,
    Failed(io::Error),
}

fn fallback_sample(last: Option<MemorySample>) -> MemorySample {
    last.unwrap_or(MemorySample {
        rss_bytes: 0,
        private_bytes: 0,
        page_faults: 0,
    })
}

fn warn_io_throttled(last: &mut Option<Instant>, message: std::fmt::Arguments<'_>) {
    let now = Instant::now();
    if last.is_some_and(|t| now.duration_since(t) < WARN_INTERVAL) {
        return;
    }
    *last = Some(now);
    warn!("{message}");
}

fn is_gone(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(code) if code == libc::ENOENT || code == libc::ESRCH
    )
}

/// Poll the ring buffer and forward parsed events until shutdown or channel
/// disconnect.
fn run_event_loop(
    mut ring_buf: RingBuf<MapData>,
    tx: MTx<List<RawEvent>>,
    shutdown: Arc<AtomicBool>,
) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("failed to build the tokio runtime")?;
    runtime.block_on(async move {
        // Safety: ring_buf stays owned by this task and outlives the
        // registration, keeping the fd valid.
        let fd = ring_buf.as_raw_fd();
        let async_fd = unsafe { tokio::io::unix::AsyncFd::register(fd) }
            .context("failed to register the ring buffer fd")?;
        while !shutdown.load(Ordering::Relaxed) {
            // The timeout bounds the shutdown latency: a closed ring buffer
            // fd does not reliably wake an epoll waiter.
            let Ok(readiness) =
                tokio::time::timeout(Duration::from_millis(200), async_fd.readable()).await
            else {
                continue;
            };
            let mut guard = readiness.context("ring buffer poll failed")?;
            while let Some(item) = ring_buf.next() {
                if let Some(raw) = parse_record(&item) {
                    if tx.send(raw).is_err() {
                        return Ok(()); // backend dropped
                    }
                }
            }
            guard.clear_ready();
        }
        Ok(())
    })
}

/// Parse one ring buffer record; `None` for malformed records.
// pid/ppid are the domain names; similar_names does not apply here
#[allow(clippy::similar_names)]
fn parse_record(bytes: &[u8]) -> Option<RawEvent> {
    if bytes.len() < size_of::<ExitEvent>() {
        return None;
    }
    let kind = field_u32(bytes, 0)?;
    let pid = field_u32(bytes, 4)?;
    if kind == EventKind::Exit as u32 {
        return Some(RawEvent::Exit { pid });
    }
    if kind != EventKind::Fork as u32 || bytes.len() < size_of::<ForkEvent>() {
        return None;
    }
    let (ppid, fork_time_ns, name) = parse_fork_payload(bytes)?;
    Some(RawEvent::Fork {
        pid,
        ppid,
        name,
        fork_time_ns,
    })
}

/// Fields of a fork record after `kind`/`pid`: parent tgid, kernel fork
/// timestamp and comm.
fn parse_fork_payload(bytes: &[u8]) -> Option<(u32, u64, String)> {
    let fork_time_ns = field_u64(bytes, 8)?;
    let ppid = field_u32(bytes, 16)?;
    let comm = bytes.get(20..36)?;
    let end = comm.iter().position(|&b| b == 0).unwrap_or(comm.len());
    let name = String::from_utf8_lossy(&comm[..end]).into_owned();
    let name = if name.is_empty() { String::from("unknown") } else { name };
    Some((ppid, fork_time_ns, name))
}

/// `bytes[offset..offset + 4]` as a native-endian u32.
fn field_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

/// `bytes[offset..offset + 8]` as a native-endian u64.
fn field_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_ne_bytes(
        bytes.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

/// Name (comm) and exe path of a live process, best effort.
fn proc_name_exe(pid: u32) -> (String, Option<PathBuf>) {
    let exe = fs::read_link(format!("/proc/{pid}/exe")).ok();
    let name = fs::read_to_string(format!("/proc/{pid}/comm"))
        .ok()
        .map(|s| s.trim_end().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| String::from("unknown"));
    (name, exe)
}

/// Executable path read through a pinned `/proc/<pid>` directory fd.
fn proc_exe(dir: &File) -> Option<PathBuf> {
    let mut buf = [0u8; 4096];
    // Safety: dir is a valid directory fd and buf is writable for its full
    // length.
    let n = unsafe {
        libc::readlinkat(
            dir.as_raw_fd(),
            c"exe".as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    let len = usize::try_from(n)
        .ok()
        .filter(|&n| n > 0 && n < buf.len())?;
    Some(PathBuf::from(OsString::from_vec(buf[..len].to_vec())))
}

/// A process found by the attach-mode /proc scan.
struct ScanEntry {
    pid: u32,
    ppid: u32,
    name: String,
    exe: Option<PathBuf>,
    starttime: u64,
}

/// Snapshot of the process subtree rooted at `root`, parents before
/// children. Single pass: a fork during the scan may be missed here, but
/// its live fork event still arrives over the ring buffer.
#[allow(clippy::similar_names)]
fn scan_tree(root: u32) -> Vec<ScanEntry> {
    let Ok(dir) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut children: HashMap<u32, Vec<(u32, u64)>> = HashMap::new();
    for entry in dir {
        let Ok(entry) = entry else { continue };
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        let Some(ppid) = parse_stat_ppid(&stat) else {
            continue;
        };
        let Some(starttime) = parse_stat_starttime(&stat) else {
            continue;
        };
        children.entry(ppid).or_default().push((pid, starttime));
    }
    // Depth-first scan from the root; visited guards against pid-reuse
    // cycles in parent links. Parents precede children in the result.
    let mut tree = Vec::new();
    let mut visited = HashSet::from([root]);
    let mut frontier = vec![root];
    while let Some(parent) = frontier.pop() {
        let Some(kids) = children.get(&parent) else {
            continue;
        };
        for &(pid, starttime) in kids {
            if !visited.insert(pid) {
                continue;
            }
            let (name, exe) = proc_name_exe(pid);
            tree.push(ScanEntry {
                pid,
                ppid: parent,
                name,
                exe,
                starttime,
            });
            frontier.push(pid);
        }
    }
    tree
}

/// Read a file below a /proc/<pid> directory fd into `buf`; the buffer is
/// cleared first and its allocation reused across calls.
fn read_file_at(dir: &File, name: &CStr, buf: &mut String) -> io::Result<()> {
    buf.clear();
    // Safety: dir is a valid directory fd and name is NUL-terminated.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // Safety: fd is freshly returned by openat and owned by the File.
    let mut file = unsafe { File::from_raw_fd(fd) };
    file.read_to_string(buf).map(|_| ())
}

/// Memory fields of `/proc/<pid>/status`, in kibibytes. `None` when VmRSS is
/// absent (zombie or kernel thread).
fn parse_status_memory(status: &str) -> Option<(u64, u64, u64)> {
    let mut rss = None;
    let mut anon = 0;
    let mut swap = 0;
    for line in status.lines() {
        if let Some(value) = status_line_kib(line, "VmRSS:") {
            rss = Some(value);
        } else if let Some(value) = status_line_kib(line, "RssAnon:") {
            anon = value;
        } else if let Some(value) = status_line_kib(line, "VmSwap:") {
            swap = value;
        }
    }
    Some((rss?, anon, swap))
}

/// Value of a `Field: N kB` line, in kibibytes.
fn status_line_kib(line: &str, field: &str) -> Option<u64> {
    let rest = line.strip_prefix(field)?;
    rest.split_whitespace().next()?.parse().ok()
}

/// Field 4 (ppid) of /proc/<pid>/stat.
fn parse_stat_ppid(stat: &str) -> Option<u32> {
    stat_fields(stat)?.nth(1)?.parse().ok()
}

/// Field 22 (starttime, in clock ticks since boot) of /proc/<pid>/stat.
fn parse_stat_starttime(stat: &str) -> Option<u64> {
    stat_fields(stat)?.nth(19)?.parse().ok()
}

/// minflt + majflt (fields 10 and 12) of /proc/<pid>/stat.
fn parse_stat_page_faults(stat: &str) -> Option<u64> {
    let mut fields = stat_fields(stat)?;
    let minflt = fields.nth(7)?.parse::<u64>().ok()?;
    let majflt = fields.nth(1)?.parse::<u64>().ok()?;
    Some(minflt + majflt)
}

/// Fields 3+ of /proc/<pid>/stat; the comm field in parentheses may contain
/// spaces, so fields are split after the last ')'.
fn stat_fields(stat: &str) -> Option<std::str::SplitWhitespace<'_>> {
    Some(stat.rsplit_once(") ")?.1.split_whitespace())
}

/// `CLOCK_BOOTTIME` nanoseconds as clock ticks since boot (`USER_HZ`), the
/// unit of `/proc/<pid>/stat` starttime.
fn boot_ns_to_ticks(boot_ns: u64, hz: u64) -> u64 {
    let hz = hz.max(1);
    u64::try_from(u128::from(boot_ns) * u128::from(hz) / 1_000_000_000).unwrap_or(u64::MAX)
}

fn clock_ticks_per_second() -> u64 {
    // Safety: sysconf has no pointer preconditions.
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    u64::try_from(hz).ok().filter(|&hz| hz > 0).unwrap_or(100)
}

/// Expected tracepoint field layout read from tracefs.
struct ExpectedField {
    name: &'static str,
    offset: usize,
    size: usize,
    data_loc: bool,
}

#[derive(Debug, Clone, Copy)]
struct FieldSpec {
    offset: usize,
    size: usize,
    data_loc: bool,
}

/// Validate that the running kernel's tracepoint formats match the offsets
/// hardcoded in the eBPF programs in `ramline-ebpf`.
fn validate_tracepoint_formats() -> Result<()> {
    const NEWTASK: &[ExpectedField] = &[
        ExpectedField {
            name: "pid",
            offset: 8,
            size: 4,
            data_loc: false,
        },
        ExpectedField {
            name: "comm",
            offset: 12,
            size: 16,
            data_loc: false,
        },
        ExpectedField {
            name: "clone_flags",
            offset: 32,
            size: 8,
            data_loc: false,
        },
    ];
    const EXIT: &[ExpectedField] = &[ExpectedField {
        name: "group_dead",
        offset: 32,
        size: 1,
        data_loc: false,
    }];
    for (category, event, expected) in [
        ("task", "task_newtask", NEWTASK),
        ("sched", "sched_process_exit", EXIT),
    ] {
        let path = tracepoint_format_path(category, event)?;
        let text = fs::read_to_string(&path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        validate_tracepoint_format(category, event, &text, expected)?;
    }
    Ok(())
}

fn tracepoint_format_path(category: &str, event: &str) -> Result<PathBuf> {
    for base in [
        "/sys/kernel/tracing/events",
        "/sys/kernel/debug/tracing/events",
    ] {
        let path = Path::new(base).join(category).join(event).join("format");
        if path.is_file() {
            return Ok(path);
        }
    }
    bail!(
        "tracepoint format for {category}/{event} not found under /sys/kernel/tracing/events or \
         /sys/kernel/debug/tracing/events; mount tracefs (`mount -t tracefs nodev \
         /sys/kernel/tracing`) to run the Linux eBPF backend"
    )
}

fn parse_format_fields(text: &str) -> HashMap<String, FieldSpec> {
    let mut fields = HashMap::new();
    for line in text.lines() {
        let Some(rest) = line.trim().strip_prefix("field:") else {
            continue;
        };
        let mut parts = rest.split(';').map(str::trim);
        let decl = parts.next().unwrap_or_default();
        let name = decl.split_whitespace().last().unwrap_or_default();
        let name = name.split('[').next().unwrap_or(name);
        let data_loc = decl.contains("__data_loc");
        let mut offset = None;
        let mut size = None;
        for attr in parts {
            if let Some(value) = attr.strip_prefix("offset:") {
                offset = value.parse().ok();
            } else if let Some(value) = attr.strip_prefix("size:") {
                size = value.parse().ok();
            }
        }
        if let (Some(offset), Some(size)) = (offset, size) {
            fields.insert(name.to_owned(), FieldSpec {
                offset,
                size,
                data_loc,
            });
        }
    }
    fields
}

fn validate_tracepoint_format(
    category: &str,
    event: &str,
    text: &str,
    expected: &[ExpectedField],
) -> Result<()> {
    let fields = parse_format_fields(text);
    for exp in expected {
        let Some(field) = fields.get(exp.name) else {
            bail!(
                "tracepoint {category}/{event} is missing field `{}`; this kernel's tracepoint \
                 layout is not supported by ramline's eBPF program",
                exp.name
            );
        };
        if field.offset != exp.offset || field.size != exp.size || field.data_loc != exp.data_loc {
            bail!(
                "tracepoint {category}/{event} field `{}` is {}; ramline's eBPF program expects \
                 {}; this kernel's tracepoint layout is not supported",
                exp.name,
                field_desc(field.offset, field.size, field.data_loc),
                field_desc(exp.offset, exp.size, exp.data_loc)
            );
        }
    }
    Ok(())
}

fn field_desc(offset: usize, size: usize, data_loc: bool) -> String {
    if data_loc {
        format!("at offset {offset}, size {size} (__data_loc)")
    } else {
        format!("at offset {offset}, size {size}")
    }
}

/// Open a pidfd for `pid` (kernel 5.3+).
fn pidfd_open(pid: u32) -> io::Result<OwnedFd> {
    // libc exposes no pidfd_open wrapper; call the syscall directly.
    // Safety: no preconditions; returns a new fd or -1.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid_t(pid), 0) };
    let Ok(fd) = i32::try_from(fd) else {
        return Err(io::Error::last_os_error());
    };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        // Safety: fd is freshly returned by pidfd_open and owned.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

fn pid_t(pid: u32) -> libc::pid_t {
    libc::pid_t::try_from(pid).unwrap_or(libc::pid_t::MAX)
}

/// eBPF tracepoint attach needs CAP_BPF + CAP_PERFMON (kernel 5.8+); root
/// short-circuits the capability check.
fn ensure_privileges() -> Result<()> {
    const CAP_BPF: u64 = 1 << 39;
    const CAP_PERFMON: u64 = 1 << 38;
    // Safety: no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        return Ok(());
    }
    let status =
        fs::read_to_string("/proc/self/status").context("failed to read /proc/self/status")?;
    let capeff = status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))
        .and_then(|value| u64::from_str_radix(value.trim(), 16).ok())
        .context("CapEff missing from /proc/self/status")?;
    if capeff & CAP_BPF != 0 && capeff & CAP_PERFMON != 0 {
        Ok(())
    } else {
        bail!(
            "process monitoring on Linux uses eBPF tracepoints, which require CAP_BPF + \
             CAP_PERFMON; run ramline as root"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_status_fields() {
        let status = "Name:\tpython3\nTgid:\t123\nVmRSS:\t   12345 kB\nRssAnon:\t\t100 kB\n";
        assert_eq!(parse_status_memory(status), Some((12345, 100, 0)));
        let status = "Name:\tpython3\nVmRSS:\t   12345 kB\nRssAnon:\t\t100 kB\nVmSwap:\t 7 kB\n";
        assert_eq!(parse_status_memory(status), Some((12345, 100, 7)));
        assert_eq!(parse_status_memory("Name:\tzombie\nState:\tZ\n"), None);
    }

    #[test]
    fn parses_stat_with_spaces_in_comm() {
        // Fields after comm: state ppid pgrp session tty_nr tpgid flags
        // minflt cminflt majflt cmajflt utime stime cutime cstime priority
        // nice num_threads itrealvalue starttime.
        let stat = "1234 (my proc) S 100 200 300 0 0 0 55 66 77 88 0 0 0 0 20 5 3 0 424242";
        assert_eq!(parse_stat_ppid(stat), Some(100));
        assert_eq!(parse_stat_page_faults(stat), Some(55 + 77));
        assert_eq!(parse_stat_starttime(stat), Some(424_242));
    }

    #[test]
    fn parses_fork_and_exit_records() {
        let fork = ForkEvent {
            kind: EventKind::Fork,
            pid: std::process::id(),
            fork_time_ns: 123_456_789,
            ppid: 77,
            comm: *b"python3\0\0\0\0\0\0\0\0\0",
        };
        // Safety: ForkEvent is repr(C) and plain data; reading its bytes
        // checks the shared layout against the userspace parser offsets.
        let bytes = unsafe {
            std::slice::from_raw_parts((&raw const fork).cast::<u8>(), size_of::<ForkEvent>())
        };
        match parse_record(bytes) {
            Some(RawEvent::Fork {
                pid,
                ppid,
                name,
                fork_time_ns,
                ..
            }) => {
                assert_eq!(pid, std::process::id());
                assert_eq!(ppid, 77);
                assert_eq!(name, "python3");
                assert_eq!(fork_time_ns, 123_456_789);
            },
            other => panic!("unexpected parse result: {other:?}"),
        }

        let exit = ExitEvent {
            kind: EventKind::Exit,
            pid: 4321,
        };
        // Safety: same layout check for ExitEvent.
        let bytes = unsafe {
            std::slice::from_raw_parts((&raw const exit).cast::<u8>(), size_of::<ExitEvent>())
        };
        match parse_record(bytes) {
            Some(RawEvent::Exit { pid }) => assert_eq!(pid, 4321),
            other => panic!("unexpected parse result: {other:?}"),
        }
    }

    #[test]
    fn validates_tracepoint_formats() {
        let newtask_format = "name: task_newtask\n\tfield:unsigned short \
                              common_type;\toffset:0;\tsize:2;\tsigned:0;\n\tfield:int \
                              common_pid;\toffset:4;\tsize:4;\tsigned:1;\n\tfield:pid_t \
                              pid;\toffset:8;\tsize:4;\tsigned:1;\n\tfield:char \
                              comm[16];\toffset:12;\tsize:16;\tsigned:0;\n\tfield:u64 \
                              clone_flags;\toffset:32;\tsize:8;\tsigned:0;\n\tfield:short \
                              oom_score_adj;\toffset:40;\tsize:2;\tsigned:1;\n";
        let expected = [
            ExpectedField {
                name: "pid",
                offset: 8,
                size: 4,
                data_loc: false,
            },
            ExpectedField {
                name: "comm",
                offset: 12,
                size: 16,
                data_loc: false,
            },
            ExpectedField {
                name: "clone_flags",
                offset: 32,
                size: 8,
                data_loc: false,
            },
        ];
        validate_tracepoint_format("task", "task_newtask", newtask_format, &expected)
            .expect("current layout should validate");

        let old_layout = newtask_format.replace("clone_flags;", "flags;");
        let err = validate_tracepoint_format("task", "task_newtask", &old_layout, &expected)
            .expect_err("missing field must be rejected");
        assert!(format!("{err:#}").contains("clone_flags"));

        let moved = newtask_format.replace("offset:32;", "offset:24;");
        let err = validate_tracepoint_format("task", "task_newtask", &moved, &expected)
            .expect_err("moved field must be rejected");
        assert!(format!("{err:#}").contains("clone_flags"));
    }

    #[test]
    fn start_guards_compare_start_times() {
        assert!(start_matches(StartGuard::Exact(100), 100));
        assert!(!start_matches(StartGuard::Exact(100), 101));
        assert!(start_matches(StartGuard::NotAfter(100), 90));
        assert!(start_matches(StartGuard::NotAfter(100), 100));
        assert!(!start_matches(StartGuard::NotAfter(100), 101));
    }

    #[test]
    fn converts_boot_ns_to_ticks() {
        assert_eq!(boot_ns_to_ticks(1_000_000_000, 100), 100);
        assert_eq!(boot_ns_to_ticks(9_999_999, 100), 0);
        assert_eq!(boot_ns_to_ticks(10_000_000, 100), 1);
    }

    #[test]
    fn rejects_pid_zero_and_nonexistent_roots() {
        let mut backend = LinuxBackend::new();
        let err = backend
            .start(RootInfo { pid: 0, ppid: 0 })
            .expect_err("pid 0 must be rejected");
        assert!(format!("{err:#}").contains("pid 0"));

        let missing = i32::MAX as u32;
        let err = backend
            .start(RootInfo {
                pid: missing,
                ppid: 0,
            })
            .expect_err("nonexistent attach pid must fail");
        assert!(format!("{err:#}").contains("does not exist"));
    }
}

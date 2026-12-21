//! Live eBPF integration tests. Loading tracepoint programs requires root
//! (or CAP_BPF + CAP_PERFMON): build with `cargo test --features admin-tests
//! --no-run` and run the produced test binary as root.

use std::{
    ffi::CString,
    fs,
    os::unix::ffi::OsStrExt as _,
    path::{Path, PathBuf},
    process::Command,
    thread::sleep,
    time::{Duration, Instant},
};

use crate::{
    engine::{EXIT_CODE_KILLED, Engine, Target},
    model::{Outcome, Report},
    monitor::{EventSource as _, ProcessEvent, ProcessOps as _, RootInfo, linux::LinuxBackend},
};

const MB: u64 = 1 << 20;

/// Monitor `argv` with the engine and return its report and exit code.
fn run_engine(argv: &[&str], max_memory: Option<u64>) -> (Report, u8) {
    let mut backend = LinuxBackend::new();
    let argv: Vec<String> = argv.iter().map(|s| (*s).to_owned()).collect();
    Engine::new(
        &mut backend,
        Target::Spawn(argv),
        Duration::from_millis(50),
        max_memory,
    )
    .run()
    .expect("engine run failed")
}

/// Python one-liner allocating `mb` MiB and sleeping `secs` seconds.
fn alloc_snippet(mb: u64, secs: u32) -> String {
    format!("import time; x=bytearray({mb}*1024*1024); time.sleep({secs})")
}

/// Non-root processes that delivered at least one memory sample.
fn sampled_children(report: &Report) -> Vec<&crate::model::ProcessSeries> {
    report
        .processes
        .iter()
        .filter(|p| p.pid != report.root_pid && !p.samples.is_empty())
        .collect()
}

/// Dead or a zombie (the spawn-mode root is reaped only at backend drop).
fn pid_is_dead(pid: u32) -> bool {
    match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Err(_) => true,
        Ok(stat) => stat
            .rsplit_once(") ")
            .is_none_or(|(_, rest)| rest.starts_with('Z')),
    }
}

fn assert_eventually_dead(pid: u32) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if pid_is_dead(pid) {
            return;
        }
        sleep(Duration::from_millis(100));
    }
    panic!("pid {pid} is still alive 5 s after the tree was killed");
}

#[test]
fn enforces_limit_and_kills_tree() {
    // Two children at ~22 MB each: below the limit alone, above it
    // together, so the kill proves tree discovery. The kernel usually
    // trips memory.max before the sampler crosses the limit, so both kill
    // reasons are accepted.
    let child = alloc_snippet(10, 10);
    let script = format!("python3 -c '{child}' & python3 -c '{child}' & wait");
    let (report, exit_code) = run_engine(&["bash", "-c", &script], Some(35 * MB));

    assert!(
        matches!(report.outcome, Outcome::Killed { .. }),
        "unexpected outcome: {:?}",
        report.outcome
    );
    assert_eq!(exit_code, EXIT_CODE_KILLED);
    assert!(
        report.processes.len() >= 3,
        "children were not discovered before the kill: {report:#?}"
    );
    for p in &report.processes {
        assert_eventually_dead(p.pid);
    }
}

#[test]
fn cgroup_enforces_limit() {
    // One child allocates far beyond memory.max: the kernel OOM-kills it
    // between two samples; memory.peak then approximately equals the limit.
    let child = alloc_snippet(500, 30);
    // Two commands: a single-command `bash -c` would exec the child
    // directly, forking nothing.
    let script = format!("python3 -c '{child}'; true");
    let (report, exit_code) = run_engine(&["bash", "-c", &script], Some(50 * MB));

    assert!(
        matches!(report.outcome, Outcome::Killed { .. }),
        "unexpected outcome: {:?}",
        report.outcome
    );
    assert_eq!(exit_code, EXIT_CODE_KILLED);
    let peak = report
        .summary
        .job_peak_memory_bytes
        .expect("cgroup memory.peak missing from summary");
    // The sampler may kill the tree just before the cgroup reaches the exact
    // limit, so accept a small margin below it.
    assert!(
        peak >= 45 * MB,
        "cgroup peak {peak} bytes, expected near the 50 MB limit"
    );
    for p in &report.processes {
        assert_eventually_dead(p.pid);
    }
}

#[test]
fn discovers_spawned_children() {
    let child = alloc_snippet(100, 3);
    let script = format!("python3 -c '{child}' & python3 -c '{child}' & wait");
    let (report, exit_code) = run_engine(&["bash", "-c", &script], None);

    let children = sampled_children(&report);
    assert!(
        children.len() >= 2,
        "expected both children in the report, got {}: {report:#?}",
        children.len()
    );
    assert!(
        report.summary.peak_total_rss_bytes > 150 * MB,
        "peak total RSS {} bytes, expected > 150 MB",
        report.summary.peak_total_rss_bytes
    );
    assert_eq!(report.outcome, Outcome::Exited { code: Some(0) });
    assert_eq!(exit_code, 0);
}

#[test]
fn threads_are_filtered_in_the_kernel() {
    // Sequential thread create/join: the new-task program drops each
    // CLONE_THREAD task before the ring, so neither the report nor the
    // kernel event counters see the burst. Without the filter every thread
    // would be emitted and tracked as a process.
    let script = "import threading\nfor _ in range(1000):\n    t = \
                  threading.Thread(target=lambda: None)\n    t.start()\n    t.join()";
    let mut backend = LinuxBackend::new();
    let argv = vec!["python3".to_owned(), "-c".to_owned(), script.to_owned()];
    let (report, exit_code) = Engine::new(
        &mut backend,
        Target::Spawn(argv),
        Duration::from_millis(50),
        None,
    )
    .run()
    .expect("engine run failed");
    assert_eq!(exit_code, 0);
    assert_eq!(
        report.processes.len(),
        1,
        "threads leaked into the report: {:#?}",
        report.processes
    );
    let (attempted, dropped) = backend.event_stats().expect("EVENT_STATS map unreadable");
    assert_eq!(dropped, 0, "events were dropped in the ring buffer");
    // The burst alone contributes 1000 fork events without the kernel
    // filter; leave headroom for unrelated system-wide forks and exits.
    assert!(
        attempted < 400,
        "thread creations reached the kernel event counters: {attempted} attempted"
    );
}

#[test]
fn event_stats_counter_is_readable() {
    // The kernel-side attempted/dropped counters must be readable; forcing
    // an actual ring overflow is not attempted here.
    let mut backend = LinuxBackend::new();
    let argv = vec!["true".to_owned()];
    Engine::new(
        &mut backend,
        Target::Spawn(argv),
        Duration::from_millis(50),
        None,
    )
    .run()
    .expect("engine run failed");
    let (attempted, dropped) = backend.event_stats().expect("EVENT_STATS map unreadable");
    assert!(attempted > 0, "no fork/exit events were counted");
    assert!(dropped <= attempted);
}

/// Target directory for the page-cache test: prefer the workspace target
/// directory, then the system temp directory, requiring a non-tmpfs
/// filesystem because tmpfs pages are unreclaimable and could trip a real
/// OOM kill.
fn page_cache_test_dir() -> PathBuf {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir.ancestors().nth(2).unwrap_or(manifest_dir);
    let target = match std::env::var_os("CARGO_TARGET_DIR") {
        Some(dir) => {
            let dir = PathBuf::from(dir);
            if dir.is_absolute() { dir } else { workspace_root.join(dir) }
        },
        None => workspace_root.join("target"),
    };
    let _ = fs::create_dir_all(&target);
    if !is_tmpfs(&target) {
        return target;
    }
    let fallback = std::env::temp_dir();
    if !is_tmpfs(&fallback) {
        return fallback;
    }
    panic!(
        "page cache test needs a non-tmpfs directory (tried {} and {})",
        target.display(),
        fallback.display()
    );
}

fn is_tmpfs(path: &Path) -> bool {
    const TMPFS_MAGIC: i64 = 0x0102_1994;
    let Ok(path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    // Safety: path is NUL-terminated and stat is a valid out pointer.
    if unsafe { libc::statfs(path.as_ptr(), &raw mut stat) } != 0 {
        return false;
    }
    stat.f_type == TMPFS_MAGIC
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

#[test]
fn exit_event_reports_process_tgid_when_last_thread_is_not_leader() {
    // The process leader exits first via pthread_exit while a worker thread
    // lives on; the exit tracepoint fires on the worker and must report the
    // process tgid rather than the worker tid.
    let script = "import ctypes, threading, time\nlibc = ctypes.CDLL(None)\nt = \
                  threading.Thread(target=lambda: \
                  time.sleep(0.3))\nt.start()\nlibc.pthread_exit(None)";
    let mut backend = LinuxBackend::new();
    backend.preflight().expect("eBPF preflight failed");
    let root = backend
        .spawn_root(
            &["python3".to_owned(), "-c".to_owned(), script.to_owned()],
            None,
        )
        .expect("failed to spawn parser process");
    backend
        .start(RootInfo {
            pid: root,
            ppid: std::process::id(),
        })
        .expect("failed to start backend");
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut saw_exit = false;
    while Instant::now() < deadline {
        let Some(event) = backend.recv_timeout(Duration::from_millis(100)) else {
            continue;
        };
        if let ProcessEvent::Exited { pid, .. } = event {
            if pid == root {
                saw_exit = true;
                break;
            }
        }
    }
    assert!(
        saw_exit,
        "exit event for process tgid {root} was not delivered"
    );
}

#[test]
fn page_cache_at_limit_is_not_os_limit_trip() {
    // Writing a file larger than memory.max charges page cache to the
    // cgroup, pushing usage (and memory.peak) to the limit; the kernel
    // reclaims the cache, so no OOM kill happens and the clean exit must
    // classify as exited. memory.peak stays informational.
    let limit = 64 * MB;
    let dir = page_cache_test_dir();
    let file = tempfile::Builder::new()
        .prefix("ramline-cache-test-")
        .suffix(".bin")
        .tempfile_in(&dir)
        .expect("failed to create page cache test file");
    let path = file.path().to_str().expect("test path is not UTF-8");
    let path = shell_quote(path);
    // 300 MB on a real filesystem; the dd failure must fail the test rather
    // than being swallowed.
    let script = format!("dd if=/dev/zero of={path} bs=1M count=300 status=none && rm -f {path}");
    let (report, exit_code) = run_engine(&["bash", "-c", &script], Some(limit));
    assert_eq!(
        report.outcome,
        Outcome::Exited { code: Some(0) },
        "page cache setup command failed: {report:#?}"
    );
    assert_eq!(exit_code, 0);
    let peak = report
        .summary
        .job_peak_memory_bytes
        .expect("cgroup memory.peak missing from summary");
    assert!(
        peak >= limit - limit / 50,
        "peak {peak} bytes should reach the {limit} limit without an OOM kill"
    );
}

#[test]
fn attach_mode_discovers_existing_children() {
    // Start the tree first, then attach: child 1 must come from the /proc
    // seed, child 2 (forked after the attach) from a live fork event.
    let child2 = alloc_snippet(30, 5);
    let script = format!("sleep 8 & sleep 2; python3 -c '{child2}' & wait");
    let mut root = Command::new("bash")
        .args(["-c", &script])
        .spawn()
        .expect("failed to spawn tree");
    sleep(Duration::from_millis(1500));

    let mut backend = LinuxBackend::new();
    let (report, _) = Engine::new(
        &mut backend,
        Target::Attach(root.id()),
        Duration::from_millis(50),
        None,
    )
    .run()
    .expect("engine run failed");
    let _ = root.kill();
    let _ = root.wait();

    let children: Vec<_> = report
        .processes
        .iter()
        .filter(|p| p.pid != report.root_pid)
        .collect();
    assert!(
        children.len() >= 2,
        "attach mode discovered {} children (seed + live fork), expected >= 2: {report:#?}",
        children.len()
    );
}

#[test]
fn shortlived_child_appears_in_report() {
    // The child allocates ~30 MB and exits immediately; zero samples are
    // acceptable (no commit-peak equivalent on Linux), presence and the exit
    // timestamp are what matters.
    let child = alloc_snippet(30, 0);
    // Two commands: a single-command `bash -c` would exec the child
    // directly, forking nothing.
    let script = format!("python3 -c '{child}'; true");
    let (report, exit_code) = run_engine(&["bash", "-c", &script], None);

    let child = report
        .processes
        .iter()
        .find(|p| p.pid != report.root_pid)
        .expect("short-lived child missing from the report");
    assert!(
        child.exit_ms.is_some(),
        "short-lived child has no exit_ms: {child:#?}"
    );
    assert_eq!(report.outcome, Outcome::Exited { code: Some(0) });
    assert_eq!(exit_code, 0);
}

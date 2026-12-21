# ramline

Memory monitor for a command and every process it spawns. Process discovery is event-driven, RSS sampling is timer-driven, and `--max-memory` kills the whole tree once it exceeds a limit. Reports go out as JSON and SVG.

## Requirements

Windows: the ETW trace session used for discovery needs administrator rights. Elevated ramline runs the session in-process and the monitored command runs elevated too. Unelevated ramline launches `ramline-etw-helper.exe`, which sits next to the ramline executable, through one UAC prompt: the helper owns the ETW session and streams process events over a named pipe, while ramline keeps spawning, sampling and killing with your normal token and environment.

Linux: root or CAP_BPF + CAP_PERFMON, kernel 5.8+, pidfd, BTF at `/sys/kernel/btf/vmlinux` and a mounted tracefs. Preflight reads the tracefs `format` files and rejects kernels whose `task_newtask` or `sched_process_exit` layout differs from the expected `pid`, `char comm[16]`, `clone_flags` and `group_dead` fields. `--max-memory` additionally needs cgroup v2 with the memory controller and kernel 5.19+.

## Usage

```sh
# Spawn and monitor a command
ramline --json report.json --chart chart.svg -- my-command --its-args

# Kill the whole process tree when total RSS exceeds a limit
ramline --max-memory 2G -- my-command

# Attach to an existing process tree
ramline --pid 1234 --json report.json
```

Options:

- `--interval/-i <ms>`: RSS sampling interval, default 100
- `--max-memory/-m <SIZE>`: hard limit for the tree, e.g. `512M`, `2G`, `1048576`
- `--json <PATH>`: JSON report with per-process series, totals timeline, outcome and summary
- `--chart <PATH>`: SVG line chart with total RSS, top processes and the limit line
- `--pid <PID>`: attach to a running tree instead of spawning
- `--verbose/-v`: debug logging

Exit codes:

- the monitored command's exit code; a signalled process maps to 1
- `3` when ramline killed the tree, with `outcome.reason` set to `memory_limit_exceeded` or `os_job_limit`
- `2` on setup and usage errors

## Design

- Process discovery emits `Spawned` and `Exited` events through a crossfire channel; sampling ticks at `--interval`. Backends implement `EventSource` and `ProcessOps` in `src/monitor/mod.rs`.
- Event sources pre-filter to the monitored tree, so the engine trusts every event it receives. A failed sample doubles as a liveness probe, so an `Exited` event is never strictly required.
- Windows: a `UserTrace` session named `ramline-<pid>` on provider Microsoft-Windows-Kernel-Process with keyword `WINEVENT_KEYWORD_PROCESS`. A rundown request at session start picks up running descendants for `--pid` and children that started before the session was up. Events are filtered to the tree, PID reuse is rejected by comparing the event create time, and `ImageName` device paths become Win32 paths. Sampling and kill use `GetProcessMemoryInfo` and `TerminateProcess`. ETW delivers events when a buffer fills or the 1 s flush timer fires, so ramline waits a post-exit grace window; a process too short-lived to sample still gets `final_commit_peak_bytes` from its Stop event. The first command token resolves against the current directory, PATH and PATHEXT so `.cmd` shims such as `gradle.cmd` work.
- Linux: eBPF programs on `task_newtask` and `sched_process_exit` push fork and exit records through a 1 MiB ring buffer polled by a dedicated thread. `CLONE_THREAD` is dropped in the kernel, so every event that reaches userspace is a thread-group leader. Dropped events are warned periodically and on shutdown, since a lost fork escapes the memory limit. Attach mode seeds running descendants with a one-shot `/proc` scan. Fork timestamps are checked against `/proc/<pid>/stat` to reject recycled pids. Sampling reads `/proc/<pid>/status` and `/proc/<pid>/stat` through a pinned directory fd, and kill goes through a pidfd. Linux has no commit peak, so a child that exits before its first sample appears without `final_commit_peak_bytes`.

## Memory limit

`--max-memory` has two layers in spawn mode.

The software limiter compares sampled total RSS against the limit every tick and kills the tree, which yields the `killed` outcome with reason `memory_limit_exceeded` and a full report.

The OS backstop also trips between samples and when ramline itself dies:

- Windows: the root process starts suspended, joins a job object with `JOB_OBJECT_LIMIT_JOB_MEMORY` and `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, then resumes; descendants inherit the job. The commit limit rejects allocations past the limit, and the job completion port reports `JOB_OBJECT_MSG_JOB_MEMORY_LIMIT`.
- Linux: the root process joins a fresh cgroup v2 directory `/sys/fs/cgroup/ramline-<ramline pid>-<nanos>` with `memory.max` set through a `pre_exec` hook, so descendants inherit the limit without a race. Once cgroup usage passes the limit the kernel OOM-kills the offender. The directory is removed on exit after SIGKILLing leftovers.

The two layers measure different things: Windows job commit and Linux cgroup usage include page cache and exited processes, while the software limiter reads sampled RSS. When the OS backstop trips first, the engine only sees an all-dead tree or an OOM-killed offender. The outcome is `killed` with reason `os_job_limit` when the backstop confirms the trip through `JOB_OBJECT_MSG_JOB_MEMORY_LIMIT` on Windows or a nonzero `oom_kill` count in the cgroup's `memory.events` on Linux. `job_peak_memory_bytes` in the summary reports the OS peak, which can exceed the sampled RSS peak.

Attach mode skips the OS backstop, because a running foreign tree cannot be reliably reassigned. On Linux the exit tracepoint carries no exit code and a pidfd cannot reap a non-child, so an attached tree that finished without a kill reports `outcome.code = null` and ramline exits 0.

## Build

```sh
cargo build --release
```

Linux builds also need a nightly toolchain with `rust-src` and `bpf-linker`; `build.rs` compiles the `ramline-ebpf` crate through aya-build and embeds the object into the binary. Install a reproducible bpf-linker:

```sh
cargo install bpf-linker --locked --version 0.13.0 --no-default-features --features llvm-23
```

bpf-linker links against LLVM. The LLVM major version must be at least as new as the LLVM rustc uses for bitcode, and the development package (`llvm-23-dev` on Debian/Ubuntu) must be installed. bpf-linker's build script locates LLVM through `llvm-config` on PATH or `LLVM_PREFIX`, while llvm-sys uses `LLVM_SYS_231_PREFIX`; on NixOS point `LLVM_PREFIX` at the lib output and set `LLVM_SYS_231_PREFIX` and `LLVM_SYS_231_LIBDIR` accordingly.

`ramline-etw-helper` is gated behind the `etw-helper` feature, which only the Windows release archives enable. `cargo build --features etw-helper` builds it locally; on other targets it exits with an error.

## Test

```sh
cargo nextest run
```

Live ETW tests run under the `admin-tests` feature and require elevation. Build unelevated, then run the produced test binary as administrator:

```sh
cargo test --features admin-tests --no-run
sudo <target>/debug/deps/ramline-<hash>.exe etw_tests --test-threads=1
```

The Linux equivalents, `ebpf_tests`, require root:

```sh
cargo test --features admin-tests --no-run
sudo <test-binary> ebpf_tests --test-threads=1
```

`cargo test --no-run` prints the exact test binary path. Recent cargo places it under `target/debug/build/ramline/<hash>/out/`, older cargo under `target/debug/deps/`.

# ramline

Cross-platform memory monitor for a command and all its spawned descendant processes.

On Windows, process discovery uses an ETW trace session, which is admin-only. ramline handles this by privilege separation, Wireshark-style:

- Elevated ramline (`sudo ramline -- ...`): the ETW session runs in-process. Everything works, but the monitored command then also runs elevated.
- Unelevated ramline: ramline launches the small `ramline-etw-helper.exe` (which ships next to the ramline executable) through one UAC prompt. The helper only owns the ETW session and streams process lifecycle events back over an overlapped named pipe with bounded shutdown; ramline itself stays unelevated and spawns, samples and kills the monitored tree with your normal token and environment.

On Linux, ramline requires **root** (or CAP_BPF + CAP_PERFMON), a kernel with BTF (`/sys/kernel/btf/vmlinux`, `CONFIG_DEBUG_INFO_BTF`), pidfd support and `bpf_ktime_get_boot_ns` (kernel 5.8+), and a mounted tracefs (`/sys/kernel/tracing` or `/sys/kernel/debug/tracing`). The eBPF programs read fixed field offsets from the `task_newtask` and `sched_process_exit` tracepoints; the required layout is `pid`, plain `char comm[16]` and `clone_flags` in `task_newtask`, and `group_dead` in `sched_process_exit` (current mainline kernels). Preflight verifies the tracefs `format` files and rejects kernels with an incompatible layout instead of silently missing processes. `--max-memory` enforcement additionally requires cgroup v2 (`/sys/fs/cgroup`) with the memory controller enabled and kernel 5.19+ (`memory.peak`, `cgroup.kill`); the prerequisites are checked before the command is spawned.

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

- `--interval/-i <ms>`: RSS sampling interval (default 100)
- `--max-memory/-m <SIZE>`: hard limit (e.g. `512M`, `2G`, `1048576`); exceeding it kills the whole tree, ramline exits with code 3
- `--json <PATH>`: JSON report (per-process series, totals timeline, outcome, summary)
- `--chart <PATH>`: SVG line chart (total RSS, top processes, limit line)
- `--verbose/-v`: debug logging

Otherwise ramline exits with the monitored command's exit code.

## Design

- Process discovery is event-driven: the platform backend emits `Spawned`/`Exited` events through a crossfire channel; RSS sampling is timer-driven at `--interval`.
- The event source contract pre-filters events to the monitored tree; the engine trusts every event it receives.
- Backends implement `EventSource` + `ProcessOps` (see `src/monitor/mod.rs`). Sampling failure doubles as a liveness probe, so an `Exited` event is never strictly required.
- Windows: discovery uses ETW (ferrisetw2): a `UserTrace` session (`ramline-<pid>`) on the manifest provider Microsoft-Windows-Kernel-Process, keyword `WINEVENT_KEYWORD_PROCESS` (Start/Stop/Rundown events). A capture-state rundown (event 15) is requested at session start: attach mode (`--pid`) discovers already-running descendants through it, and spawn mode picks up children that started before the session was up. The backend filters events down to the monitored tree (parking events whose parent has not arrived yet), guards against PID reuse via the event's create time, and converts `ImageName` device paths to Win32 paths. Sampling/kill are plain Win32 (`GetProcessMemoryInfo`, `TerminateProcess`). The ETW session runs in-process when ramline is elevated, otherwise in the elevated `ramline-etw-helper.exe` binary which streams the parsed events over a named pipe (`src/monitor/windows/pipe.rs`); both pipe ends use overlapped I/O with timeouts and a bounded shutdown, so concurrent reads and writes cannot serialize on one file object; the backend consumes both shapes identically. The monitored command's first token is resolved against the current directory, PATH and PATHEXT (CreateProcessW alone only searches for `.exe`), so shell shims such as `gradle.cmd`/`npm.cmd` work; `.bat`/`.cmd` files run through CreateProcessW's implicit cmd.exe wrapping, which re-parses the command line (arguments come from ramline's own invocation, so this matches typing the command in cmd).
  - Event latency: ETW delivers events when a buffer fills or the 1 s flush timer fires, so Start/Stop notifications arrive up to ~1 s late. ramline absorbs this with a post-exit grace window and the sampler-based liveness probe. A process too short-lived to be sampled still gets its peak commit at exit recorded as `final_commit_peak_bytes` in the JSON report.
- Linux: discovery uses eBPF tracepoints (aya): programs on task/task_newtask and sched/sched_process_exit push (child pid, parent tgid, comm, fork timestamp) / (tgid) records through a 1 MiB ring buffer, which a dedicated thread polls on a current-thread tokio runtime. `task_newtask` carries the clone flags, so `CLONE_THREAD` thread creation is dropped in the kernel and never reaches userspace; every fork event is a thread-group leader and needs no /proc lookup for classification. The exit path uses the record's `group_dead` field and reports the thread-group id. The kernel counts attempted and dropped events in a per-CPU map; a lost fork means an untracked child escaping the memory limit, so drops are warned periodically during the run and on shutdown. The platform-pure tree filter (`src/monitor/tree.rs`) drops events outside the monitored tree. Attach mode has no tracepoint rundown equivalent: already-running descendants are seeded from a one-shot /proc scan at start, and forks racing the scan still arrive live. The fork timestamp is compared with the child's /proc/<pid>/stat starttime before registration, so a pid recycled between the tracepoint and userspace is dropped. Sampling reads /proc/<pid>/status (VmRSS; RssAnon + VmSwap as private bytes) and /proc/<pid>/stat (page faults) through a pinned directory fd, and kill goes through a pidfd, so a recycled pid is never sampled or signaled by mistake. A process too short-lived to be sampled still appears in the report with its exit time, but without a commit peak (Linux has no equivalent).

## Memory-limit enforcement

`--max-memory` is enforced on two layers (spawn mode):

- Software limiter: the engine compares total sampled RSS against the limit every `--interval` tick and kills the tree, producing the `killed` outcome with reason `memory_limit_exceeded` and a full report.
- OS backstop, tripping between two samples and also when ramline dies mid-run:
  - Windows: the root process is created suspended, assigned to a job object with `JOB_OBJECT_LIMIT_JOB_MEMORY` (a job-wide commit limit), then resumed; descendants inherit the job. The commit limit rejects allocations past the limit rather than terminating the process; the job's completion port reports `JOB_OBJECT_MSG_JOB_MEMORY_LIMIT`, which records that the limit actually tripped (a peak commit close to the limit is not proof). The job also has `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`: if ramline dies or crashes mid-run, the OS closes the job handle and terminates the tree.
  - Linux: the root process joins a fresh cgroup v2 directory `/sys/fs/cgroup/ramline-<ramline pid>-<nanos>` (a unique suffix avoids colliding with a directory left by a crashed run) with `memory.max` set to the limit, via an async-signal-safe `pre_exec` hook before its first instruction, so descendants inherit the limit race-free. When cgroup usage exceeds the limit the kernel OOM-kills the offender. The directory is removed on exit (remaining members are SIGKILLed first; failures are logged).

The two limits measure differently (Windows commit vs RSS; cgroup usage vs RSS), so when the OS backstop trips first the engine only observes an all-dead tree or an OOM-killed offender; the outcome is then reported as `killed` with reason `os_job_limit` when the OS backstop confirms the trip: on Windows when the job's completion port received `JOB_OBJECT_MSG_JOB_MEMORY_LIMIT`, on Linux when the cgroup's `memory.events` `oom_kill` count is nonzero. (cgroup usage includes reclaimable page cache, so a `memory.peak` at the limit alone does not imply an OOM kill.) The JSON summary carries `job_peak_memory_bytes`; OS accounting includes exited processes, so it can exceed the sampled RSS peak. Attach mode (`--pid`) skips the OS backstop: a running foreign tree cannot be reliably reassigned.

Exit-code parity gap in attach mode: on Windows the ETW Stop event carries the root's exit code; on Linux the exit tracepoint carries no code and a pidfd cannot reap a non-child, so the report's outcome code is `null` and ramline exits 0 when the attached tree finished without a kill.

## Build

```sh
cargo build --release
```

Building for Linux additionally requires a nightly toolchain with `rust-src` (`rustup component add rust-src`) and `bpf-linker`; `build.rs` compiles the `ramline-ebpf` crate via aya-build and embeds the object into the binary. Non-Linux builds skip the eBPF build and its workspace metadata lookup. The `ramline-etw-helper` binary is gated behind the `etw-helper` feature, which only the Windows release archives enable (`cargo build --features etw-helper` builds it locally); when enabled on other targets it exits with an error. Reproducible bpf-linker install:

```sh
cargo install bpf-linker --locked --version 0.13.0 --no-default-features --features llvm-23
```

bpf-linker links against LLVM via llvm-config; the LLVM major (23 for the `llvm-23` feature) must be at least as new as the LLVM rustc uses to emit bitcode, and llvm-config must be discoverable (on PATH or via `LLVM_SYS_231_PREFIX`). NixOS: use `llvmPackages_23`, put the dev output's llvm-config on PATH (or set `LLVM_SYS_231_PREFIX`) and set `LLVM_SYS_231_LIBDIR` to the lib output so the installed binary finds libLLVM.

## Test

```sh
cargo nextest run
```

Live ETW integration tests are gated behind the `admin-tests` feature and require elevation. Build unelevated, then run the produced test binary as administrator:

```sh
cargo test --features admin-tests --no-run
sudo <target>/debug/deps/ramline-<hash>.exe etw_tests --test-threads=1
```

The Linux equivalents (`ebpf_tests`) require root:

```sh
cargo test --features admin-tests --no-run
sudo <test-binary> ebpf_tests --test-threads=1
```

The test-binary path depends on the cargo version: recent cargo (new build-dir layout, e.g. nightly 1.102) places it at `target/debug/build/ramline/<hash>/out/ramline-<hash>`, older cargo at `target/debug/deps/ramline-<hash>`. `cargo test --no-run` prints the exact path.

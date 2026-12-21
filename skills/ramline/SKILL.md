---
name: ramline
description: Usage guide for ramline, the memory monitor for a command and its spawned process tree. Read when measuring, limiting or reporting the memory of a process tree on Windows or Linux.
---

# ramline

Event-driven memory monitor for one command and every process it spawns. It reports per-process RSS/private/page-fault series, a total timeline, and optionally kills the whole tree past a memory limit.

## Quick start

```sh
# Monitor a command, write a JSON report and an SVG chart
ramline --json report.json --chart chart.svg -- my-command --its-args

# Kill the whole tree once total RSS exceeds 2 GiB
ramline --max-memory 2G -- my-command

# Attach to an already running tree
ramline --pid 1234 --json report.json

# Faster sampling (default is 100 ms), debug logs
ramline -i 20 -v -- my-command
```

The command must come after `--` (it is a trailing var-arg). When attaching, do not pass a command.

## Options

| Flag | Meaning |
| --- | --- |
| `-i`, `--interval <ms>` | RSS sampling interval, default 100, range 1..=86400000 |
| `-m`, `--max-memory <SIZE>` | Hard limit for the whole tree; `512M`, `2G`, `1048576`, suffixes are powers of 1024 |
| `--json <PATH>` | JSON report (stable schema, see below) |
| `--chart <PATH>` | SVG chart of total RSS, top processes and the limit line |
| `--pid <PID>` | Attach to an existing process tree instead of spawning |
| `-v`, `--verbose` | Debug logging |

Sizes are byte counts in output; `parse_size` accepts `K/M/G/T` with optional `B`/`iB`.

## Exit codes

- `0..=255` of the monitored command (its own code when it exits; a missing code maps to 1).
- `3` when ramline killed the tree (`--max-memory` exceeded). Check `outcome.reason`: `memory_limit_exceeded` (sampler tripped first) or `os_job_limit` (OS backstop tripped first).
- `2` on setup/usage errors (bad flags, missing privileges, unsupported kernel layout, spawn failure).

Attach mode on Linux has no exit code to read: `outcome.kind = "exited"`, `outcome.code = null`, and ramline exits 0 unless it killed the tree.

## Requirements

- Windows: ETW discovery is admin-only. Run elevated (`sudo ramline -- ...`) for in-process ETW, or run unelevated: ramline then launches the elevated `ramline-etw-helper.exe` (must sit next to `ramline.exe`) through one UAC prompt and keeps spawning/sampling/killing with the normal token. For local builds use `cargo build --bins --features etw-helper`, otherwise only `ramline.exe` is produced. `--max-memory` uses a job object.
- Linux: root, or `CAP_BPF` + `CAP_PERFMON`. Needs kernel 5.8+ (`bpf_ktime_get_boot_ns`), pidfd, `CONFIG_DEBUG_INFO_BTF` (`/sys/kernel/btf/vmlinux`) and mounted tracefs. Preflight validates the `task_newtask` and `sched_process_exit` tracepoint layouts and fails on incompatible kernels. `--max-memory` additionally needs cgroup v2 with the memory controller and kernel 5.19+ (`memory.peak`, `cgroup.kill`).

## JSON report

Top-level fields: `command`, `root_pid`, `processes`, `totals`, `outcome`, `summary`.

- `processes[]`: `pid`, `ppid` (0 in attach mode), `name`, `exe`, `spawn_ms`, `exit_ms`, `final_commit_peak_bytes`, `samples[]`.
- `samples[]`: `t_ms`, `rss_bytes`, `private_bytes`, `page_faults`.
- `totals[]`: `t_ms`, `rss_bytes`, `private_bytes`, `alive_processes`.
- `outcome`: `{ "kind": "exited", "code": <int|null> }` or `{ "kind": "killed", "reason": ..., "t_ms": ..., "total_rss_at_kill": ... }`.
- `summary`: `peak_total_rss_bytes`, `peak_total_private_bytes`, `duration_ms`, optional `job_peak_memory_bytes` (OS backstop peak, includes exited processes).

## Key behaviors and gotchas

- The tree is discovered from events (ETW on Windows, eBPF tracepoints on Linux), so children that fork/exit between samples are still listed. Sampling failure doubles as liveness detection.
- Windows ETW notifications can arrive up to ~1 s late; ramline waits a post-exit grace window and records `final_commit_peak_bytes` from the Stop event for processes too short-lived to sample.
- Linux has no commit-peak equivalent, so short-lived children appear with `exit_ms` but no `final_commit_peak_bytes`. Its page-fault counter sums `minflt + majflt` from `/proc/<pid>/stat`.
- The two limit layers measure differently: Windows job commit and Linux cgroup usage (includes reclaimable page cache) versus sampled RSS. `memory.peak` near the limit does not prove an OS kill; `job_peak_memory_bytes` can exceed `peak_total_rss_bytes`.
- Attach mode skips the OS backstop, and on Linux seeds existing descendants with a one-shot `/proc` scan, so forks racing the scan rely on live tracepoint events.
- The first command token is resolved against cwd, `PATH` and `PATHEXT` on Windows, so shell shims (`gradle.cmd`, `npm.cmd`) work; `.bat`/`.cmd` run through CreateProcessW's implicit `cmd.exe` wrapping.
- Process starts inside the tree use a suspended job assignment on Windows; if ramline dies mid-run, `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` kills the tree. On Linux the cgroup directory is removed on exit after SIGKILLing leftovers.

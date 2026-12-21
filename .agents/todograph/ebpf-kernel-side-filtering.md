---
id: ebpf-kernel-side-filtering
description: Move fork/tree filtering closer to the kernel to avoid userspace /proc work for unrelated system-wide forks.
status: done
priority: 3
type: task
tags: [linux, performance]
created_at: 2026-12-21T15:42:36.645585844Z
updated_at: 2026-12-21T16:36:09.9449798Z
done_at: 2026-12-21T16:36:09.9449798Z
---
Current state: done. Fork discovery uses `task/task_newtask` and drops `CLONE_THREAD` tasks in the eBPF program, so thread creation never reaches the ring buffer and userspace no longer reads `/proc/<pid>/status` per fork; the pending-spawn machinery it needed is gone. `sched_process_exit` still reports the thread-group id from `group_dead`. Preflight validates the `task_newtask` (`pid`, `comm`, `clone_flags`) and `sched_process_exit` (`group_dead`) layouts.

Evaluation: a raw-tracepoint/BTF child-tgid read was unnecessary because `task_newtask` already carries `clone_flags`. A kernel-side `TRACKED` pid map for unrelated process forks was rejected for now: in attach mode the tree is only known after a /proc scan, and any fork by a not-yet-inserted member during that window would be dropped, which can lose a child of the monitored tree; cgroup scoping only covers spawn mode with `--max-memory`.

Benchmark (Linux 7.2, 32 cores): 125k sequential thread creations system-wide over 6 s while monitoring `sleep 4` at 100 ms intervals; ramline release CPU 0.17 s user + 1.08 s sys before, 0.001 s user + 0.006 s sys after. `ebpf_tests` includes a regression test that 1000 thread creations produce no extra report entries and stay below 400 kernel-attempted events.
Landed in kernel thread filtering; follow-up tracked in ebpf-kernel-process-filter.
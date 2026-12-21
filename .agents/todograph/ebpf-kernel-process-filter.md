---
id: ebpf-kernel-process-filter
description: Drop unrelated system-wide process forks before the ring buffer without missing forks of the monitored tree.
status: open
priority: 3
type: task
tags: [linux, performance]
created_at: 2026-12-21T16:36:09.836464Z
updated_at: 2026-12-21T16:36:09.836464Z
---
Current state: threads are filtered in the kernel via `task_newtask` `clone_flags`; unrelated system-wide process forks still travel through the ring buffer and userspace `TreeFilter` (no /proc work).

Next slice: drop non-tree forks before the ring buffer with a kernel `TRACKED` pid map, designed so no tree member's fork can be missed. In spawn mode the ramline pid can be inserted before spawning the root; attach mode needs a race-free seeding design for the window between tracepoint attach and the /proc scan (or a cgroup/session-scoped filter). Keep tracepoint ABI preflight validation aligned.

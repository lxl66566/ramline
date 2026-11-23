---
id: ebpf-kernel-side-filtering
description: Move fork/tree filtering closer to the kernel to avoid userspace /proc work for unrelated system-wide forks.
status: open
priority: 3
type: task
tags: [linux, performance]
created_at: 2026-12-21T15:42:36.645585844Z
updated_at: 2026-12-21T15:42:36.645585844Z
---
Current state: exe resolution moved after tree filtering and thread classification uses a stack buffer, but the fork tracepoint still carries no child tgid and every system-wide fork is processed in userspace before filtering.

Next slice: evaluate carrying child tgid (raw tracepoint/BTF) or a kernel-side tree map so unrelated forks are dropped before the ring buffer; keep tracepoint ABI preflight validation aligned and benchmark the event thread hot path.

---
id: windows-runtime-validation
description: Run Windows runtime/admin tests for the overlapped ETW helper pipe, bounded shutdown, and job completion-port tripping.
status: open
priority: 1
type: task
tags: [windows, testing]
created_at: 2026-12-21T15:42:36.642959882Z
updated_at: 2026-12-21T15:42:36.642959882Z
---
Current state: all Windows review fixes are merged and pass `cargo check`/clippy for `x86_64-pc-windows-msvc`, including the deterministic pipe unit tests, but none of them could be executed on the Linux workstation.

Next slice: on an elevated Windows machine run `cargo nextest run -p ramline --features admin-tests` plus the Windows pipe/helper tests; verify unelevated helper runs no longer hang, failure paths terminate the helper, and `JOB_OBJECT_MSG_JOB_MEMORY_LIMIT` classifies trips correctly. Fix any runtime issues found.

---
id: windows-runtime-validation
description: Run Windows runtime/admin tests for the overlapped ETW helper pipe, bounded shutdown, and job completion-port tripping.
status: done
priority: 1
type: task
tags: [windows, testing]
created_at: 2026-12-21T15:42:36.642959882Z
updated_at: 2026-12-21T16:42:26.2208466Z
done_at: 2026-12-21T16:42:26.2208466Z
---
Current state: done on Windows 11 x64. Unelevated: all 45 non-admin tests pass, including the overlapped pipe unit tests and `job_memory_limit_message_marks_tripped`; helper failure paths terminate promptly (missing args exit 2, parent death during accept exit 1 within ~100 ms, ETW start failure after connect sends `Fatal` and exits 2 in ~5 ms). Elevated (`sudo`, `--features admin-tests`): all 6 `etw_tests` pass (spawned children, chain discovery, limit enforcement, job backstop, short-lived commit peak, attach mode, no leaked `ramline-` ETW session). Live unelevated run with the elevated helper: `ramline --interval 100 -- powershell ... Start-Sleep 3` launched the helper, the session went live in ~100 ms, stop was sent at exit, the helper exited cleanly and ramline returned 0 in 4.6 s with no hang.

Console windows: a parent without a console (piped harness, service) gave every spawned console child its own visible window. `spawn_root` now passes `CREATE_NO_WINDOW` when the parent has no console, and `etw_tests` spawns its helper processes hidden.

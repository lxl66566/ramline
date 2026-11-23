---
id: helper-binary-platform-gating
description: Stop building/shipping the non-functional ramline-etw-helper binary on non-Windows targets.
status: done
priority: 3
type: task
tags: [windows, build]
created_at: 2026-12-21T15:42:36.648278414Z
updated_at: 2026-12-21T16:30:50.7509026Z
done_at: 2026-12-21T16:30:50.7509026Z
---
Current state: done. `ramline-etw-helper` is declared as a `[[bin]]` with `required-features = ["etw-helper"]` in `crates/ramline/Cargo.toml`, so default builds produce only `ramline`; the release workflow enables the feature only for Windows targets and packs only `ramline` on Unix targets. Enabling the feature on non-Windows still yields the error-exit stub.

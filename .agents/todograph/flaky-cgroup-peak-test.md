---
id: flaky-cgroup-peak-test
description: cgroup_enforces_limit intermittently fails when memory.peak lands below the 45 MiB margin
status: open
priority: 2
type: task
tags: [testing]
created_at: 2026-12-21T17:00:19.024198392Z
updated_at: 2026-12-21T17:00:19.024198392Z
---
Current state: seen once in five full Linux test runs: peak 45420544 bytes, below the 45 MiB (47185920) assertion threshold, while the test passes in isolation. Under parallel load the sampler can kill the tree before the cgroup approaches memory.max.

Next slice: make the lower bound robust (e.g. assert peak is close to the observed RSS or relax the margin) without losing the kernel-OOM coverage.
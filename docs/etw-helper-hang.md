# ETW helper hang investigation (Windows, 2026-11-23)

Status: **resolved**. The unelevated path (`ramline` + elevated `ramline-etw-helper`) hung deterministically on the machine under investigation; the root cause was synchronous named-pipe I/O serialization on a shared file object, fixed by moving both pipe ends to overlapped I/O with bounded, cancellable operations.

## Symptom (deterministic reproduction)

`ramline --json report.json -- cmd /d /s /c "exit 0"` launched unelevated:

1. Helper starts, UAC approved, handshake `Hello` arrives, ETW session starts, ramline spawns the monitored command. All good so far.
2. The helper's writer thread forwards exactly **1 ETW event** (`Start { pid: 0, image: "Idle" }` — the first rundown event) and then never another. Live `Microsoft-Windows-Kernel-Process` events (the root's `Stop`, its descendants) never arrive on the pipe.
3. ramline's engine ends its run ~1.4 s later (sampler-based liveness probe), writes the JSON report — with **only the root process** in it, no children discovered.
4. ramline's main thread blocks forever in `EtwHelper::drop` → `WriteFile` of the `Stop` message (the "stop message sent" log line is never reached). ramline never exits.
5. The helper never exits; both processes wait symmetrically. Killing them by pid leaves the ETW session running (see Session leak below).

## Root cause

Both pipe ends were created as **synchronous** handles: `CreateNamedPipeW` used `PIPE_ACCESS_DUPLEX` without `FILE_FLAG_OVERLAPPED`, and `CreateFileW` passed zero flags. `DuplicateHandle` shares the same `FILE_OBJECT`, and Windows serializes I/O requests on a synchronous file object. Once one thread has a blocking `ReadFile` pending, a `WriteFile` from another thread on a duplicated handle of the same pipe waits behind it:

- Helper side: the main thread blocks in `ReadFile` waiting for `Stop`. The writer thread then calls `WriteFile` on its duplicated server handle for every ETW event and blocks behind that pending read. The first event was written before the main thread entered `ReadFile`; every later event is stuck in the writer while the kernel session keeps producing buffers. This reproduces the observed "one event, then silence with growing `Buffers Written`" symptom exactly.
- Ramline side: a reader thread blocks in `ReadFile` on the client handle. `EtwHelper::drop` calls `WriteFile` for the 7-byte `Stop` message on the same file object and blocks behind that pending read, even though the message is far smaller than the 64 KiB pipe buffer.
- The old unit test `client_stop_reaches_the_server_read_loop` passed because the server called `next_message()` only after the client had already written `Stop`; it never had a pending read and a concurrent write on the same pipe.

The previously ranked hypotheses (Process Lasso scheduling starvation, GUI-subsystem interaction, spdlog file sink) are not supported: the ETW plumbing and logger were healthy, and only the overlap of a pending read with a write from the same synchronous file object explains every observation, including the exact single-event cutoff.

## Fix

- Both pipe ends are opened with `FILE_FLAG_OVERLAPPED`. `ConnectNamedPipe`, `ReadFile`, and `WriteFile` use explicit `OVERLAPPED` structures with a per-operation event and timeout; a timed-out operation is canceled with `CancelIoEx` and reaped before the stack `OVERLAPPED` and buffer leave scope. `accept` handles both `ERROR_IO_PENDING` and `ERROR_PIPE_CONNECTED` and is bounded by `CONNECT_TIMEOUT`.
- `MessageReader` supports timed reads (`next(Option<Duration>)`) so the reader thread and handshake can poll for cancellation; the backlog uses a consumption cursor and bulk compaction instead of draining a byte from the front per message.
- `write_message` has a bounded `WRITE_TIMEOUT`, so a peer that stops draining the pipe cannot block a writer or shutdown forever.
- `EtwHelper::drop` bounds every step: bounded `Stop` write, cancellation flag plus a joined reader thread with short poll timeouts, closing the client pipe ends so a still-running helper observes EOF, then a bounded wait for the helper process and a best-effort `TerminateProcess` fallback. Launch failures (`connect` failure, handshake error or timeout) run the same cleanup instead of leaking the helper process, ETW session, or reader thread.
- The helper's `watch_parent` owns its `OpenProcess` handle and closes it when the thread exits; the helper's `accept` is bounded, so a helper whose parent never connects exits on its own.
- Deterministic pipe tests cover the concurrent pending read/write shape: the client reader is blocked while the server writes `Hello`, the server read loop is blocked while the writer thread emits events through a duplicated handle, and the client main thread writes `Stop` while its reader thread is blocked. Separate tests cover read timeout keeping the handle usable and an oversized write timing out.

## Evidence kept from the original investigation

The following observations remain useful for diagnosing related failures:

- `logman query ramline-<pid> -ets` during the hang showed `Buffers Written` growing while `Buffers Lost: 0`: the kernel session was producing events; the helper's consumer path was stuck on the synchronous pipe.
- The elevated in-process path (`sudo ramline.exe`, same `etw::start_session` and channel/thread layout) was healthy, and bypassing the UAC launch chain (`sudo` directly spawning the helper, medium-integrity client) reproduced the same hang — ruling out UAC and elevation plumbing.
- A unit test of the protocol shape inside one process passed because it never forced a pending read before a concurrent write; the new tests reproduce that ordering explicitly.
- Killing a wedged helper leaves its ETW session running (sessions are kernel objects and do not die with the process); clean leaked sessions with `sudo logman stop "ramline-<pid>" -ets`. Normal shutdown now stops the session through the bounded `Stop`/EOF path.
- The helper still logs to `%TEMP%/ramline-etw-helper-<ramline pid>.log` (info-level flush per record), removed on clean exit.

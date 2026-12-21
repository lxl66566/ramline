//! RAII wrapper over a Windows job object with a job-wide commit limit.

use std::{
    mem::size_of,
    ptr,
    sync::atomic::{AtomicBool, Ordering},
};

use anyhow::{Context as _, Result};
use windows::{
    Win32::{
        Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE},
        System::{
            IO::{CreateIoCompletionPort, GetQueuedCompletionStatus, OVERLAPPED},
            JobObjects::{
                AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_JOB_MEMORY,
                JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_ASSOCIATE_COMPLETION_PORT,
                JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectAssociateCompletionPortInformation,
                JobObjectExtendedLimitInformation, QueryInformationJobObject,
                SetInformationJobObject,
            },
            SystemServices::JOB_OBJECT_MSG_JOB_MEMORY_LIMIT,
        },
    },
    core::PWSTR,
};

/// A job object enforcing a total commit limit on every assigned process.
/// Created with `KILL_ON_JOB_CLOSE`: when the last handle to the job is
/// closed (including ramline exiting or crashing), Windows terminates every
/// process still in the job.
///
/// The commit limit rejects allocations past the limit; it does not kill the
/// process. A completion port associated with the job receives
/// `JOB_OBJECT_MSG_JOB_MEMORY_LIMIT` when that happens, which is recorded as
/// the authoritative trip evidence (a peak close to the limit is not proof).
pub struct Job {
    handle: HANDLE,
    completion_port: HANDLE,
    tripped: AtomicBool,
}

impl Job {
    /// Create a job whose total commit charge is limited to `limit_bytes`.
    ///
    /// # Errors
    /// Returns an error if the job cannot be created or configured.
    pub fn new(limit_bytes: u64) -> Result<Self> {
        // Safety: the returned handle is owned by Job and closed on drop.
        let handle =
            unsafe { CreateJobObjectW(None, PWSTR::null()) }.context("CreateJobObjectW failed")?;
        match configure(handle, limit_bytes) {
            Ok(completion_port) => Ok(Self {
                handle,
                completion_port,
                tripped: AtomicBool::new(false),
            }),
            Err(e) => {
                // Safety: the job handle was created above and is closed once
                // because the Job guard is not constructed.
                let _ = unsafe { CloseHandle(handle) };
                Err(e)
            },
        }
    }

    /// Add a process to the job; its future descendants inherit the job.
    ///
    /// # Errors
    /// Returns an error if the assignment fails.
    pub fn assign(&self, process: HANDLE) -> Result<()> {
        // Safety: both handles are valid and only borrowed by the call.
        unsafe { AssignProcessToJobObject(self.handle, process) }
            .context("AssignProcessToJobObject failed")
    }

    /// Drain the job completion port and record any memory-limit message.
    /// Non-blocking; callers poll it during sampling and before classifying.
    pub fn poll_limit_events(&self) {
        loop {
            let mut transferred = 0u32;
            let mut key = 0usize;
            let mut overlapped: *mut OVERLAPPED = ptr::null_mut();
            // Safety: completion_port is a live port owned by this job; all
            // out pointers are valid; timeout 0 only drains queued packets.
            let result = unsafe {
                GetQueuedCompletionStatus(
                    self.completion_port,
                    &raw mut transferred,
                    &raw mut key,
                    &raw mut overlapped,
                    0,
                )
            };
            if result.is_err() {
                break; // WAIT_TIMEOUT: queue drained.
            }
            if transferred == JOB_OBJECT_MSG_JOB_MEMORY_LIMIT {
                self.tripped.store(true, Ordering::Release);
            }
        }
    }

    /// Whether the job's commit limit was actually reached: a process in the
    /// job was denied a commit allocation past the limit.
    pub fn limit_tripped(&self) -> bool {
        self.poll_limit_events();
        self.tripped.load(Ordering::Acquire)
    }

    /// Peak total commit charge of all processes ever assigned to the job,
    /// including exited ones.
    pub fn peak_memory_bytes(&self) -> Option<u64> {
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        let size =
            u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()).unwrap_or(u32::MAX);
        // Safety: info is a valid out buffer of the advertised size.
        unsafe {
            QueryInformationJobObject(
                Some(self.handle),
                JobObjectExtendedLimitInformation,
                (&raw mut info).cast(),
                size,
                None,
            )
        }
        .ok()?;
        u64::try_from(info.PeakJobMemoryUsed).ok()
    }
}

/// Set the commit limit and associate a completion port for limit messages.
fn configure(handle: HANDLE, limit_bytes: u64) -> Result<HANDLE> {
    let info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
        BasicLimitInformation:
            windows::Win32::System::JobObjects::JOBOBJECT_BASIC_LIMIT_INFORMATION {
                LimitFlags: JOB_OBJECT_LIMIT_JOB_MEMORY | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
                ..Default::default()
            },
        JobMemoryLimit: usize::try_from(limit_bytes).unwrap_or(usize::MAX),
        ..Default::default()
    };
    let size = u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()).unwrap_or(u32::MAX);
    // Safety: info points to a JOBOBJECT_EXTENDED_LIMIT_INFORMATION of the
    // advertised size.
    unsafe {
        SetInformationJobObject(
            handle,
            JobObjectExtendedLimitInformation,
            (&raw const info).cast(),
            size,
        )
    }
    .context("SetInformationJobObject failed")?;

    // Safety: INVALID_HANDLE_VALUE with no existing port creates a new
    // completion port not associated with any file handle.
    let port = unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, None, 0, 0) }
        .context("CreateIoCompletionPort failed")?;
    let assoc = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
        CompletionKey: ptr::null_mut(),
        CompletionPort: port,
    };
    let assoc_size =
        u32::try_from(size_of::<JOBOBJECT_ASSOCIATE_COMPLETION_PORT>()).unwrap_or(u32::MAX);
    let assigned = unsafe {
        SetInformationJobObject(
            handle,
            JobObjectAssociateCompletionPortInformation,
            (&raw const assoc).cast(),
            assoc_size,
        )
    };
    if let Err(e) = assigned {
        // Safety: the port handle was created above and is closed once here
        // because it is not yet owned by a Job.
        let _ = unsafe { CloseHandle(port) };
        return Err(e).context("failed to associate the job completion port");
    }
    Ok(port)
}

impl Drop for Job {
    fn drop(&mut self) {
        // Close the job before its completion port so the kill-on-close
        // association is released before the port goes away.
        // Safety: both handles are owned and closed exactly once.
        let _ = unsafe { CloseHandle(self.handle) };
        let _ = unsafe { CloseHandle(self.completion_port) };
    }
}

#[cfg(test)]
mod tests {
    use windows::Win32::System::{
        IO::PostQueuedCompletionStatus, SystemServices::JOB_OBJECT_MSG_NEW_PROCESS,
    };

    use super::*;

    #[test]
    fn job_memory_limit_message_marks_tripped() {
        let job = Job::new(1 << 30).unwrap();
        assert!(!job.limit_tripped());
        // Other job notifications are drained without tripping.
        // Safety: job.completion_port is a live completion port handle.
        unsafe {
            PostQueuedCompletionStatus(job.completion_port, JOB_OBJECT_MSG_NEW_PROCESS, 0, None)
        }
        .unwrap();
        assert!(!job.limit_tripped());
        // The memory-limit notification is the authoritative trip signal.
        // Safety: job.completion_port is a live completion port handle.
        unsafe {
            PostQueuedCompletionStatus(
                job.completion_port,
                JOB_OBJECT_MSG_JOB_MEMORY_LIMIT,
                0,
                None,
            )
        }
        .unwrap();
        assert!(job.limit_tripped());
        assert!(job.limit_tripped()); // sticky across calls
    }
}

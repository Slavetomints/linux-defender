//! One way to run background work from the TUI.
//!
//! Every tab that starts a long operation (scan, hardening, monitor, backup,
//! restore, router, nftbuild, downloads, finding actions) uses a [`JobSlot`].
//! The slot owns the "is it running" state and the channels, so each tab gets
//! the same guarantees without re-implementing them:
//!
//! - **Always finishes.** The worker runs inside `catch_unwind`; a panic, or a
//!   thread that never started, still ends the job with an error.
//! - **Explicit result.** Completion is a `Result`, never inferred from an
//!   empty or magic progress line, so output can contain any text.
//! - **One at a time.** [`JobSlot::start`] refuses while a job is running.
//! - **Clean text.** Output lines are passed through [`sanitize`] once here.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};

use crate::core::Finding;
use crate::tui::text::sanitize;

/// What a worker is given to report with.
pub(crate) struct JobIo {
    /// Output lines; hand this to `DefenderContext::with_progress`.
    pub lines: Sender<String>,
    /// Findings; hand this to `DefenderContext::finding_tx`.
    pub findings: Sender<Finding>,
}

impl JobIo {
    /// Send one output line. A closed UI is not the worker's problem.
    pub fn line(&self, s: impl Into<String>) {
        let _ = self.lines.send(s.into());
    }
}

/// Something that happened in a job, in the order it should be applied.
pub(crate) enum JobEvent<T> {
    /// One output line, already sanitized.
    Line(String),
    /// A finding the worker emitted (sanitized later by `merge_finding`).
    Finding(Finding),
    /// The worker returned or crashed. Always the last event of a run.
    Done(Result<T, String>),
}

/// A tab's single background job: idle, or running one worker.
pub(crate) struct JobSlot<T> {
    /// Output lines of the current or last run. Kept after `Done` so lines a
    /// worker's helper threads send late still arrive.
    lines: Option<Receiver<String>>,
    /// Findings of the current or last run, kept for the same reason.
    findings: Option<Receiver<Finding>>,
    /// The result of the running job; `None` when idle.
    done: Option<Receiver<Result<T, String>>>,
}

impl<T: Send + 'static> Default for JobSlot<T> {
    fn default() -> Self {
        Self {
            lines: None,
            findings: None,
            done: None,
        }
    }
}

impl<T: Send + 'static> JobSlot<T> {
    /// True while a worker is running.
    pub fn is_running(&self) -> bool {
        self.done.is_some()
    }

    /// Run `work` on a new thread named `name`. Returns false, and runs
    /// nothing, if a job is already running in this slot.
    pub fn start<F>(&mut self, name: &str, work: F) -> bool
    where
        F: FnOnce(&JobIo) -> Result<T, String> + Send + 'static,
    {
        if self.is_running() {
            return false;
        }
        let (lines_tx, lines_rx) = mpsc::channel();
        let (findings_tx, findings_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        self.lines = Some(lines_rx);
        self.findings = Some(findings_rx);
        self.done = Some(done_rx);

        let io = JobIo {
            lines: lines_tx,
            findings: findings_tx,
        };
        // If the spawn itself fails, `done_tx` is dropped with the closure and
        // `poll` reports the job as ended without a result.
        let _ = std::thread::Builder::new()
            .name(format!("job:{name}"))
            .spawn(move || {
                let result = catch_unwind(AssertUnwindSafe(|| work(&io)))
                    .unwrap_or_else(|payload| Err(format!("crashed: {}", panic_message(&payload))));
                let _ = done_tx.send(result);
            });
        true
    }

    /// Take everything that happened since the last poll. `Done`, if
    /// present, is last, after every line and finding sent before it.
    pub fn poll(&mut self) -> Vec<JobEvent<T>> {
        // Look for the result first: everything the worker sent before it
        // is then already queued and gets drained below, ahead of `Done`.
        let done = match self.done.as_ref().map(Receiver::try_recv) {
            Some(Ok(result)) => Some(result),
            Some(Err(TryRecvError::Disconnected)) => {
                Some(Err("ended without reporting a result".to_string()))
            }
            Some(Err(TryRecvError::Empty)) | None => None,
        };

        let mut events = Vec::new();
        if let Some(rx) = &self.lines {
            events.extend(rx.try_iter().map(|l| JobEvent::Line(sanitize(&l))));
        }
        if let Some(rx) = &self.findings {
            events.extend(rx.try_iter().map(JobEvent::Finding));
        }
        if let Some(result) = done {
            self.done = None;
            events.push(JobEvent::Done(result));
        }
        events
    }
}

/// The message of a panic payload, as `panic!` formats it.
fn panic_message(payload: &Box<dyn std::any::Any + Send>) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "panic".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// Poll until the job finishes; return every event in order.
    fn run_to_end<T: Send + 'static>(slot: &mut JobSlot<T>) -> Vec<JobEvent<T>> {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut all = Vec::new();
        while Instant::now() < deadline {
            let events = slot.poll();
            let finished = events.iter().any(|e| matches!(e, JobEvent::Done(_)));
            all.extend(events);
            if finished {
                return all;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("job never finished");
    }

    #[test]
    fn a_panicking_worker_still_finishes_with_an_error() {
        let mut slot = JobSlot::<()>::default();
        assert!(slot.start("t", |_| panic!("boom")));
        let events = run_to_end(&mut slot);
        assert!(matches!(events.last(), Some(JobEvent::Done(Err(e))) if e.contains("boom")));
        assert!(!slot.is_running());
    }

    #[test]
    fn blank_lines_are_output_not_completion() {
        let mut slot = JobSlot::<()>::default();
        slot.start("t", |io| {
            io.line("");
            io.line("\x1b[0;36m[INFO]\x1b[0m after blank");
            Ok(())
        });
        let events = run_to_end(&mut slot);
        let lines: Vec<&str> = events
            .iter()
            .filter_map(|e| match e {
                JobEvent::Line(l) => Some(l.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(lines, ["", "[INFO] after blank"]);
        assert!(matches!(events.last(), Some(JobEvent::Done(Ok(())))));
    }

    #[test]
    fn a_second_start_is_refused_while_running() {
        let mut slot = JobSlot::<()>::default();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        assert!(slot.start("t", move |_| {
            let _ = release_rx.recv();
            Ok(())
        }));
        assert!(!slot.start("t", |_| Ok(())));
        release_tx.send(()).unwrap();
        run_to_end(&mut slot);
        assert!(slot.start("t", |_| Ok(())));
    }

    #[test]
    fn every_line_sent_before_done_is_delivered_before_it() {
        let mut slot = JobSlot::<u32>::default();
        slot.start("t", |io| {
            for i in 0..500 {
                io.line(i.to_string());
            }
            Ok(7)
        });
        let events = run_to_end(&mut slot);
        let count = events
            .iter()
            .filter(|e| matches!(e, JobEvent::Line(_)))
            .count();
        assert_eq!(count, 500);
        assert!(matches!(events.last(), Some(JobEvent::Done(Ok(7)))));
    }
}

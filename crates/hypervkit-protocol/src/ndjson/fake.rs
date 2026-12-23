//! A worker with an in-memory virtual machine: the real protocol state machine, no partition.
//!
//! The fake machine starts at once unless [`Fake::start_error`] is set, obeys a force stop at once, and obeys a
//! shutdown request only when [`Fake::guest_obeys_shutdown`] is set. Time is what the test says it is.

use crate::ndjson::json::{Value, parse};
use crate::ndjson::worker::{Action, Config, Ending, Output, Worker};

/// The fake worker.
#[derive(Debug)]
pub struct Fake {
    /// The protocol state machine.
    pub worker: Worker,
    /// The time given to the next call, in milliseconds.
    pub now_ms: u64,
    /// Whether the guest powers off when asked.
    pub guest_obeys_shutdown: bool,
    /// Makes the next start fail with this reason.
    pub start_error: Option<String>,
    /// Every action the machine was given.
    pub actions: Vec<Action>,
    /// The worker asked for the channel to be closed.
    pub closed: bool,
}

impl Fake {
    /// A fake worker whose guest obeys shutdown requests.
    #[must_use]
    pub fn new(config: Config) -> Self {
        Self {
            worker: Worker::new(config),
            now_ms: 0,
            guest_obeys_shutdown: true,
            start_error: None,
            actions: Vec::new(),
            closed: false,
        }
    }

    /// Give the worker bytes, cut anywhere, and return the lines it wrote.
    pub fn send(&mut self, mut bytes: &[u8]) -> Vec<String> {
        let mut lines = Vec::new();
        while !bytes.is_empty() {
            let out = self.worker.input(&mut bytes, self.now_ms);
            self.carry_out(out, &mut lines);
        }
        lines
    }

    /// Send one line and parse what comes back.
    pub fn call(&mut self, line: &str) -> Vec<Value> {
        let mut bytes = line.as_bytes().to_vec();
        bytes.push(b'\n');
        values(&self.send(&bytes))
    }

    /// Let time pass.
    pub fn advance(&mut self, ms: u64) -> Vec<String> {
        self.now_ms = self.now_ms.saturating_add(ms);
        let out = self.worker.tick(self.now_ms);
        let mut lines = Vec::new();
        self.carry_out(out, &mut lines);
        lines
    }

    /// The supervisor goes away.
    pub fn hang_up(&mut self) {
        let out = self.worker.input_closed(self.now_ms);
        self.carry_out(out, &mut Vec::new());
    }

    /// The guest writes to its console.
    pub fn guest_writes(&mut self, bytes: &[u8]) -> Vec<String> {
        let out = self.worker.console_output(bytes, self.now_ms);
        let mut lines = Vec::new();
        self.carry_out(out, &mut lines);
        lines
    }

    fn carry_out(&mut self, out: Output, lines: &mut Vec<String>) {
        lines.extend(out.lines);
        self.closed |= out.close;
        for action in out.actions {
            self.actions.push(action.clone());
            let next = match action {
                Action::Start(_) => {
                    let error = self.start_error.take();
                    let result = error.as_deref().map_or(Ok(()), Err);
                    self.worker.started(result, self.now_ms)
                }
                Action::RequestShutdown if self.guest_obeys_shutdown => {
                    self.worker
                        .ended(Ending::GuestPoweredOff, Some(0), self.now_ms)
                }
                Action::RequestShutdown => Output::default(),
                Action::ForceStop => self.worker.ended(Ending::Forced, None, self.now_ms),
            };
            self.carry_out(next, lines);
        }
    }
}

/// Parse lines a worker wrote.
///
/// # Panics
/// When a line is not JSON this crate reads, which would be a fault in the worker.
#[must_use]
pub fn values(lines: &[String]) -> Vec<Value> {
    lines
        .iter()
        .map(|l| parse(l.as_bytes()).expect("the worker writes JSON"))
        .collect()
}

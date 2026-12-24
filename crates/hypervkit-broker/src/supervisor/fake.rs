//! A fake worker host, process table and token source. Clones share state, so a test keeps one handle and gives
//! the supervisor another.

use std::cell::RefCell;
use std::rc::Rc;

use hypervkit_protocol::message::Message;

use crate::supervisor::host::{HostError, Pid, ProcEntry, ProcessTable, TokenSource, WorkerHost};

#[derive(Debug, Default)]
struct HostState {
    next_pid: u32,
    alive: Vec<Pid>,
    instances: Vec<(Pid, String)>,
    sent: Vec<(Pid, Message)>,
    terminated: Vec<Pid>,
    fail_spawn: bool,
    fail_send: bool,
    terminate: TerminateMode,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum TerminateMode {
    #[default]
    Works,
    Fails,
    FindsNoProcess,
}

/// A host that records what it is told. No process exists.
#[derive(Clone, Debug, Default)]
pub struct FakeHost(Rc<RefCell<HostState>>);

impl FakeHost {
    /// A new host; its first pid is 1000.
    #[must_use]
    pub fn new() -> Self {
        let host = Self::default();
        host.0.borrow_mut().next_pid = 1000;
        host
    }
    /// Make `spawn` fail (or stop failing).
    pub fn set_fail_spawn(&self, on: bool) {
        self.0.borrow_mut().fail_spawn = on;
    }
    /// Make `send` fail (or stop failing).
    pub fn set_fail_send(&self, on: bool) {
        self.0.borrow_mut().fail_send = on;
    }
    /// Make `terminate` fail (or stop failing).
    pub fn set_fail_terminate(&self, on: bool) {
        self.0.borrow_mut().terminate = if on {
            TerminateMode::Fails
        } else {
            TerminateMode::Works
        };
    }
    /// Make `terminate` answer that the process does not exist (it is removed, as if it had already gone).
    pub fn set_terminate_finds_no_process(&self, on: bool) {
        self.0.borrow_mut().terminate = if on {
            TerminateMode::FindsNoProcess
        } else {
            TerminateMode::Works
        };
    }
    /// Pids alive now.
    #[must_use]
    pub fn alive(&self) -> Vec<Pid> {
        self.0.borrow().alive.clone()
    }
    /// Pids that were terminated, in order.
    #[must_use]
    pub fn terminated(&self) -> Vec<Pid> {
        self.0.borrow().terminated.clone()
    }
    /// What was sent to one pid, in order.
    #[must_use]
    pub fn sent_to(&self, pid: Pid) -> Vec<Message> {
        self.0
            .borrow()
            .sent
            .iter()
            .filter(|(p, _)| *p == pid)
            .map(|(_, m)| m.clone())
            .collect()
    }
    /// The instance id a pid was spawned for.
    #[must_use]
    pub fn instance_of(&self, pid: Pid) -> Option<String> {
        self.0
            .borrow()
            .instances
            .iter()
            .find(|(p, _)| *p == pid)
            .map(|(_, i)| i.clone())
    }
    /// The process dies on its own (a crash): it is no longer alive.
    pub fn crash(&self, pid: Pid) {
        self.0.borrow_mut().alive.retain(|p| *p != pid);
    }
}

impl WorkerHost for FakeHost {
    fn spawn(&mut self, instance: &str) -> Result<Pid, HostError> {
        let mut s = self.0.borrow_mut();
        if s.fail_spawn {
            return Err(HostError::Failed);
        }
        let pid = Pid(s.next_pid);
        s.next_pid += 1;
        s.alive.push(pid);
        s.instances.push((pid, instance.to_owned()));
        Ok(pid)
    }
    fn send(&mut self, pid: Pid, message: &Message) -> Result<(), HostError> {
        let mut s = self.0.borrow_mut();
        if s.fail_send || !s.alive.contains(&pid) {
            return Err(HostError::Failed);
        }
        s.sent.push((pid, message.clone()));
        Ok(())
    }
    fn terminate(&mut self, pid: Pid) -> Result<(), HostError> {
        let mut s = self.0.borrow_mut();
        match s.terminate {
            TerminateMode::FindsNoProcess => {
                s.alive.retain(|p| *p != pid);
                return Err(HostError::NoSuchProcess);
            }
            TerminateMode::Fails => return Err(HostError::Failed),
            TerminateMode::Works => {}
        }
        s.alive.retain(|p| *p != pid);
        s.terminated.push(pid);
        Ok(())
    }
}

/// A fake process list: the test fills `entries`.
#[derive(Debug, Default)]
pub struct FakeProcessTable {
    /// What `list` returns.
    pub entries: Vec<ProcEntry>,
    /// Pids whose `terminate` fails.
    pub kill_fails: Vec<Pid>,
    /// Pids that are gone by the time `terminate` is called (it reports [`HostError::NoSuchProcess`]).
    pub kill_gone: Vec<Pid>,
    /// Pids terminated, in order.
    pub killed: Vec<Pid>,
}

impl ProcessTable for FakeProcessTable {
    fn list(&mut self) -> Vec<ProcEntry> {
        self.entries.clone()
    }
    fn terminate(&mut self, pid: Pid) -> Result<(), HostError> {
        if self.kill_fails.contains(&pid) {
            return Err(HostError::Failed);
        }
        if self.kill_gone.contains(&pid) {
            self.entries.retain(|e| e.pid != pid);
            return Err(HostError::NoSuchProcess);
        }
        self.entries.retain(|e| e.pid != pid);
        self.killed.push(pid);
        Ok(())
    }
}

/// Tokens `tok-0000000000000001`, `tok-0000000000000002`, ... (19 bytes: a valid token).
#[derive(Debug, Default)]
pub struct SequenceTokens(u64);

impl TokenSource for SequenceTokens {
    fn next_token(&mut self) -> String {
        self.0 += 1;
        format!("tok-{:016}", self.0)
    }
}

/// A source that makes text no token may have (too short), for the refusal test.
#[derive(Debug, Default)]
pub struct BadTokens;

impl TokenSource for BadTokens {
    fn next_token(&mut self) -> String {
        "x".to_owned()
    }
}

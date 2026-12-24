//! The seams to the operating system. The real implementations arrive at H5 (`hypervkit-whv`); here they are traits.

use hypervkit_protocol::message::Message;

/// A process id. Opaque to the supervisor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Pid(pub u32);

/// An operating-system failure, without detail (the detail would be host text).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostError {
    /// The call failed.
    Failed,
    /// `terminate` found no such process: it is already gone, which is what was wanted.
    NoSuchProcess,
}

/// Starts, feeds and ends worker processes.
pub trait WorkerHost {
    /// Start a worker for an instance id. The definition and token are sent as frames, never on the command line.
    ///
    /// # Errors
    /// [`HostError`] when no process could be made.
    fn spawn(&mut self, instance: &str) -> Result<Pid, HostError>;
    /// Send one message on the control channel.
    ///
    /// # Errors
    /// [`HostError`] when the pipe is broken.
    fn send(&mut self, pid: Pid, message: &Message) -> Result<(), HostError>;
    /// End the process and everything in its job.
    ///
    /// # Errors
    /// [`HostError`] when it could not be ended.
    fn terminate(&mut self, pid: Pid) -> Result<(), HostError>;
}

/// One process seen by an orphan scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcEntry {
    /// Its id.
    pub pid: Pid,
    /// Whether its image is the worker binary.
    pub is_worker: bool,
}

/// The host's process list.
pub trait ProcessTable {
    /// Every process now alive that the scan may see.
    fn list(&mut self) -> Vec<ProcEntry>;
    /// End one.
    ///
    /// # Errors
    /// [`HostError`] when it could not be ended.
    fn terminate(&mut self, pid: Pid) -> Result<(), HostError>;
}

/// Makes per-instance tokens. The real source is the operating system's CSPRNG (H5, **unconfirmed** which call);
/// the supervisor only requires that [`hypervkit_protocol::message::Token::new`] accepts the text.
pub trait TokenSource {
    /// A fresh token text.
    fn next_token(&mut self) -> String;
}

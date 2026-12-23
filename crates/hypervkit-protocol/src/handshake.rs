//! The P2 negotiation (`hypervkit-design.md` section 5.2): the worker speaks first with a `hello` event, the
//! supervisor answers with a `hello` request naming the chosen version and the per-instance token, and the worker
//! replies. A mismatch, a bad token or a first message of any other kind closes the pipe; capabilities, not version
//! numbers, say what a build supports.
//!
//! Both halves are pure: they take decoded messages and return what to send, and after any error they stay failed.

use crate::error::ProtoError;
use crate::frame::Channel;
use crate::message::{Capability, Event, Message, P2_VERSIONS, Reply, ReplyBody, Request, Token};

/// The worker's opening event.
#[must_use]
pub fn hello_event(build: &str, caps: &[Capability], channels: &[Channel]) -> Message {
    Message::Event(Event::Hello {
        proto: P2_VERSIONS.to_vec(),
        worker: "hypervkit-worker".to_owned(),
        build: build.to_owned(),
        caps: caps.to_vec(),
        channels: channels.to_vec(),
    })
}

/// The supervisor's side: pick the version from the worker's opening event.
///
/// # Errors
/// [`ProtoError::OutOfOrder`] when the message is not a worker `hello` event; [`ProtoError::WrongVersion`] when the
/// worker and this build share no version (the value is the highest the worker offered, or 0).
pub fn choose_version(opening: &Message, supported: &[u64]) -> Result<u64, ProtoError> {
    let Message::Event(Event::Hello { proto, .. }) = opening else {
        return Err(ProtoError::OutOfOrder);
    };
    proto
        .iter()
        .copied()
        .filter(|p| supported.contains(p))
        .max()
        .ok_or_else(|| ProtoError::WrongVersion(proto.iter().copied().max().unwrap_or(0)))
}

/// The worker's side of the negotiation.
#[derive(Debug)]
pub struct WorkerHandshake {
    token: Token,
    supported: &'static [u64],
    caps: Vec<Capability>,
    progress: Progress,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Progress {
    Waiting,
    Done(u64),
    Failed,
}

impl WorkerHandshake {
    /// A handshake that expects `token` and speaks `supported` versions (normally [`P2_VERSIONS`]).
    #[must_use]
    pub fn new(token: Token, supported: &'static [u64], caps: Vec<Capability>) -> Self {
        Self {
            token,
            supported,
            caps,
            progress: Progress::Waiting,
        }
    }

    /// The version in force once the handshake succeeded.
    #[must_use]
    pub fn version(&self) -> Option<u64> {
        match self.progress {
            Progress::Done(v) => Some(v),
            _ => None,
        }
    }

    /// Whether the handshake failed; the pipe is to be closed.
    #[must_use]
    pub fn failed(&self) -> bool {
        self.progress == Progress::Failed
    }

    /// Take the first message from the supervisor and return the reply to send.
    ///
    /// The token is checked before the version, so a caller without the token learns nothing about the versions.
    ///
    /// # Errors
    /// [`ProtoError::OutOfOrder`] when the message is not a `hello` request, or a second one arrives;
    /// [`ProtoError::BadToken`]; [`ProtoError::WrongVersion`]. After any error the handshake is failed for good.
    pub fn accept(&mut self, message: &Message) -> Result<Message, ProtoError> {
        let result = self.check(message);
        self.progress = match &result {
            Ok((_, version)) => Progress::Done(*version),
            Err(_) => Progress::Failed,
        };
        let (id, version) = result?;
        Ok(Message::Reply(Reply::ok(
            Some(id),
            ReplyBody::Hello {
                proto: version,
                caps: self.caps.clone(),
            },
        )))
    }

    fn check(&self, message: &Message) -> Result<(u64, u64), ProtoError> {
        if self.progress != Progress::Waiting {
            return Err(ProtoError::OutOfOrder);
        }
        let Message::Request {
            id,
            request: Request::Hello { proto, token },
        } = message
        else {
            return Err(ProtoError::OutOfOrder);
        };
        if !self.token.matches(token) {
            return Err(ProtoError::BadToken);
        }
        if !self.supported.contains(proto) {
            return Err(ProtoError::WrongVersion(*proto));
        }
        Ok((*id, *proto))
    }
}

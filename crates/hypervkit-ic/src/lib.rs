//! The host side of the Hyper-V integration components: the message formats ([`proto`]), the periodic engine
//! ([`engine`]), the key-value store, the host clock and the channel host that runs them over VMBus rings. No partition
//! and no `unsafe`; the caller opens the channel and raises the guest's event flag.

// The docs cite spec names and literals in running prose.
#![allow(clippy::doc_markdown)]
#![cfg_attr(test, allow(clippy::assert_is_empty))]

pub mod channel;
mod clock;
pub mod engine;
pub mod proto;
mod report;
mod store;

pub use channel::*;
pub use clock::SystemClock;
pub use report::{EngineReport, HarvestedPool, MAX_ENGINE_HARVESTS, MAX_ENGINE_LOG_LINES};
pub use store::{KvpStore, MAX_ITEMS_PER_POOL};

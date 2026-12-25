//! Time and relay turns a test controls: a clock that moves only when told to, and a link that counts the turns of
//! the Hyper-V socket relay's connection threads.

#![allow(dead_code)]

use std::io;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use hypervkit_guestlink::{ChannelState, Clock, GuestChannel, GuestLink};

#[derive(Clone)]
pub struct ManualClock {
    base: Instant,
    nanos: Arc<AtomicU64>,
}

impl ManualClock {
    pub fn new() -> Self {
        Self {
            base: Instant::now(),
            nanos: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn advance(&self, by: Duration) {
        let n = u64::try_from(by.as_nanos()).unwrap();
        self.nanos.fetch_add(n, Ordering::SeqCst);
    }

    /// Time moved by [`ManualClock::advance`] so far.
    pub fn elapsed(&self) -> Duration {
        Duration::from_nanos(self.nanos.load(Ordering::SeqCst))
    }

    pub fn clock(&self) -> Clock {
        let me = self.clone();
        Arc::new(move || me.base + me.elapsed())
    }
}

/// A [`GuestLink`] that passes everything on and counts, for each channel in the order opened, the calls of
/// `state`: the relay makes one per turn of its loop, just before it reads the clock.
pub struct CountingLink<L> {
    inner: L,
    turns: Turns,
}

#[derive(Clone, Default)]
pub struct Turns(Arc<Mutex<Vec<Arc<AtomicUsize>>>>);

impl Turns {
    pub fn count(&self, channel: usize) -> usize {
        self.0.lock().unwrap()[channel].load(Ordering::SeqCst)
    }

    /// Wait until `channel`'s thread has made `n` more turns: whatever was due by the clock as it now reads has
    /// then been acted on. The deadline only bounds a failure.
    pub fn wait(&self, channel: usize, n: usize) {
        let want = self.count(channel) + n;
        let end = Instant::now() + Duration::from_secs(30);
        while self.count(channel) < want {
            assert!(Instant::now() < end, "the connection stopped turning");
            thread::sleep(Duration::from_millis(1));
        }
    }
}

impl<L: GuestLink> CountingLink<L> {
    pub fn new(inner: L) -> (Self, Turns) {
        let turns = Turns::default();
        (
            Self {
                inner,
                turns: turns.clone(),
            },
            turns,
        )
    }
}

struct CountingChannel {
    inner: Box<dyn GuestChannel>,
    turns: Arc<AtomicUsize>,
}

impl<L: GuestLink> GuestLink for CountingLink<L> {
    fn open(&self, port: u32) -> io::Result<Box<dyn GuestChannel>> {
        let inner = self.inner.open(port)?;
        let turns = Arc::new(AtomicUsize::new(0));
        self.turns.0.lock().unwrap().push(turns.clone());
        Ok(Box::new(CountingChannel { inner, turns }))
    }

    fn bytes_per_connection(&self) -> Option<usize> {
        self.inner.bytes_per_connection()
    }
}

impl GuestChannel for CountingChannel {
    fn read(&mut self, max: usize) -> io::Result<Option<Vec<u8>>> {
        self.inner.read(max)
    }
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.inner.write(data)
    }
    fn shutdown(&mut self) -> io::Result<()> {
        self.inner.shutdown()
    }
    fn state(&self) -> ChannelState {
        self.turns.fetch_add(1, Ordering::SeqCst);
        self.inner.state()
    }
}

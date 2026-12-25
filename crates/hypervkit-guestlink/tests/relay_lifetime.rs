//! F13 of `docs/security-review-2-2026-12-20.md`: the relay's idle clock is renewed by any byte, so a drip holds a
//! slot; `HvSockRelayConfig::max_lifetime` bounds it. Public API only, no partition.
#![allow(clippy::missing_panics_doc, clippy::many_single_char_names)]

#[path = "common/manual.rs"]
mod manual;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use hypervkit_guestlink::hvsock::{HvConfig, ServiceId};
use hypervkit_guestlink::{HvSockLink, HvSockPeer, HvSockRelay, HvSockRelayConfig, PeerEvent};
use manual::{CountingLink, ManualClock, Turns};

const PORT: u32 = 0x4858;
const LIMIT: Duration = Duration::from_secs(15);

fn link(max: usize) -> HvSockLink {
    let l = HvSockLink::new(HvConfig::new(4096, 4096, 1024).unwrap(), max);
    l.allow(
        PORT,
        ServiceId::parse("91546693-5ed0-457d-a6fb-eb9646751e08").unwrap(),
    );
    l
}

fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let end = Instant::now() + LIMIT;
    while !cond() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(5));
    }
}

struct AcceptingPeer {
    /// Bytes the guest has received, on all connections.
    received: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl AcceptingPeer {
    fn spawn(peer: HvSockPeer) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let s = stop.clone();
        let received = Arc::new(AtomicUsize::new(0));
        let count = received.clone();
        let thread = thread::spawn(move || {
            let mut ids = Vec::new();
            while !s.load(Ordering::Acquire) {
                for id in &ids {
                    if let Ok(v) = peer.recv(*id, usize::MAX) {
                        count.fetch_add(v.len(), Ordering::AcqRel);
                    }
                }
                match peer.next_event() {
                    Some(PeerEvent::ConnectRequest { id, .. }) => {
                        let _ = peer.accept(id);
                        ids.push(id);
                    }
                    Some(PeerEvent::Closed { .. }) => {}
                    None => thread::sleep(Duration::from_millis(2)),
                }
            }
        });
        Self {
            received,
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for AcceptingPeer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn config(max_lifetime: Option<Duration>) -> HvSockRelayConfig {
    HvSockRelayConfig {
        max_connections: 1,
        connect_timeout: Duration::from_millis(200),
        idle_timeout: Some(Duration::from_millis(400)),
        max_lifetime,
        ..HvSockRelayConfig::default()
    }
}

const DRIP: Duration = Duration::from_millis(250);

/// A relay on a clock only the test moves, one client, and the guest end that accepts it.
struct Rig {
    agent: AcceptingPeer,
    relay: HvSockRelay,
    link: HvSockLink,
    clock: ManualClock,
    turns: Turns,
    client: TcpStream,
}

fn rig(max_lifetime: Option<Duration>) -> Rig {
    let l = link(4);
    let agent = AcceptingPeer::spawn(l.peer());
    let clock = ManualClock::new();
    let (counting, turns) = CountingLink::new(l.clone());
    let relay = HvSockRelay::serve_with_clock(
        Arc::new(counting),
        0,
        PORT,
        config(max_lifetime),
        clock.clock(),
    )
    .unwrap();
    let client = TcpStream::connect(relay.local_addr()).unwrap();
    wait_for("the connection", || relay.stats().accepted == 1);
    Rig {
        agent,
        relay,
        link: l,
        clock,
        turns,
        client,
    }
}

impl Rig {
    /// Send one byte and wait until the guest has it.
    fn send(&mut self) {
        let want = self.agent.received.load(Ordering::Acquire) + 1;
        self.client.write_all(b"x").unwrap();
        wait_for("the guest to get the byte", || {
            self.agent.received.load(Ordering::Acquire) == want
        });
    }

    /// `times` over: send one byte, then let 250 ms pass (well inside the 400 ms idle timeout). No gap between two
    /// bytes is longer than that by the relay's clock, however the threads run.
    fn drip(&mut self, times: usize) {
        for _ in 0..times {
            self.send();
            self.clock.advance(DRIP);
        }
    }

    /// Nothing has been cut, after turns that saw the clock as it now reads.
    fn assert_held(&self) {
        self.turns.wait(0, 3);
        let s = self.relay.stats();
        assert_eq!((s.idle_timed_out, s.lifetime_timed_out), (0, 0), "{s:?}");
        assert_eq!(self.relay.live_connections(), 1);
    }
}

#[test]
fn the_default_is_no_lifetime_and_a_drip_still_holds_the_slot() {
    assert_eq!(HvSockRelayConfig::default().max_lifetime, None);
    let mut t = rig(None);
    t.drip(8); // 2 s, five idle timeouts
    t.assert_held();
}

#[test]
fn a_drip_inside_the_idle_timeout_is_cut_at_the_maximum_lifetime_and_counted() {
    let mut t = rig(Some(Duration::from_millis(1000)));
    t.client.set_read_timeout(Some(LIMIT)).unwrap();
    t.drip(3);
    t.send(); // at 750 ms, so that only the lifetime can be due at 1000 ms
    t.clock.advance(Duration::from_millis(249));
    t.turns.wait(0, 3);
    assert_eq!(t.relay.stats().lifetime_timed_out, 0, "cut at 999 ms");
    t.clock.advance(Duration::from_millis(1));
    wait_for("the lifetime cut", || {
        t.relay.stats().lifetime_timed_out == 1
    });
    let s = t.relay.stats();
    assert_eq!((s.idle_timed_out, s.aborted), (0, 0));
    wait_for("the slot", || t.relay.live_connections() == 0);
    assert_eq!(t.link.live_connections(), 0);
    // The cap was 1: the freed slot serves the next client.
    let _next = TcpStream::connect(t.relay.local_addr()).unwrap();
    wait_for("the next client", || t.relay.stats().accepted == 2);
    // And the cut client was closed.
    let mut b = [0u8; 8];
    loop {
        match t.client.read(&mut b) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
}

#[test]
fn a_lifetime_longer_than_the_session_cuts_nothing() {
    let mut t = rig(Some(Duration::from_secs(60)));
    t.drip(4);
    t.assert_held();
}

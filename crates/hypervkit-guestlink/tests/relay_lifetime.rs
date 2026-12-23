//! F13 of `docs/security-review-2-2026-12-20.md`: the relay's idle clock is renewed by any byte, so a drip holds a
//! slot; `HvSockRelayConfig::max_lifetime` bounds it. Public API only, no partition.
#![allow(clippy::missing_panics_doc, clippy::many_single_char_names)]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use hypervkit_guestlink::hvsock::{HvConfig, ServiceId};
use hypervkit_guestlink::{HvSockLink, HvSockPeer, HvSockRelay, HvSockRelayConfig, PeerEvent};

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
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl AcceptingPeer {
    fn spawn(peer: HvSockPeer) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let s = stop.clone();
        let thread = thread::spawn(move || {
            while !s.load(Ordering::Acquire) {
                match peer.next_event() {
                    Some(PeerEvent::ConnectRequest { id, .. }) => {
                        let _ = peer.accept(id);
                    }
                    Some(PeerEvent::Closed { .. }) => {}
                    None => thread::sleep(Duration::from_millis(2)),
                }
            }
        });
        Self {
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

/// Send one byte every 250 ms (well inside the 400 ms idle timeout) for `span`; true while the writes succeed.
fn drip(c: &mut TcpStream, span: Duration) -> bool {
    let end = Instant::now() + span;
    while Instant::now() < end {
        if c.write_all(b"x").is_err() {
            return false;
        }
        thread::sleep(Duration::from_millis(250));
    }
    true
}

#[test]
fn the_default_is_no_lifetime_and_a_drip_still_holds_the_slot() {
    assert_eq!(HvSockRelayConfig::default().max_lifetime, None);
    let l = link(4);
    let _agent = AcceptingPeer::spawn(l.peer());
    let r = HvSockRelay::serve(Arc::new(l), 0, PORT, config(None)).unwrap();
    let mut c = TcpStream::connect(r.local_addr()).unwrap();
    wait_for("the connection", || r.stats().accepted == 1);
    assert!(drip(&mut c, Duration::from_millis(2000)));
    let s = r.stats();
    assert_eq!((s.idle_timed_out, s.lifetime_timed_out), (0, 0));
    assert_eq!(r.live_connections(), 1);
}

#[test]
fn a_drip_inside_the_idle_timeout_is_cut_at_the_maximum_lifetime_and_counted() {
    let l = link(4);
    let _agent = AcceptingPeer::spawn(l.peer());
    let r = HvSockRelay::serve(
        Arc::new(l.clone()),
        0,
        PORT,
        config(Some(Duration::from_millis(1000))),
    )
    .unwrap();
    let mut c = TcpStream::connect(r.local_addr()).unwrap();
    c.set_read_timeout(Some(LIMIT)).unwrap();
    wait_for("the connection", || r.stats().accepted == 1);
    let started = Instant::now();
    let _ = drip(&mut c, Duration::from_millis(2000));
    wait_for("the lifetime cut", || r.stats().lifetime_timed_out == 1);
    assert!(started.elapsed() >= Duration::from_millis(900));
    let s = r.stats();
    assert_eq!((s.idle_timed_out, s.aborted), (0, 0));
    wait_for("the slot", || r.live_connections() == 0);
    assert_eq!(l.live_connections(), 0);
    // The cap was 1: the freed slot serves the next client.
    let _next = TcpStream::connect(r.local_addr()).unwrap();
    wait_for("the next client", || r.stats().accepted == 2);
    // And the cut client was closed.
    let mut b = [0u8; 8];
    loop {
        match c.read(&mut b) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
}

#[test]
fn a_lifetime_longer_than_the_session_cuts_nothing() {
    let l = link(4);
    let _agent = AcceptingPeer::spawn(l.peer());
    let r =
        HvSockRelay::serve(Arc::new(l), 0, PORT, config(Some(Duration::from_secs(60)))).unwrap();
    let mut c = TcpStream::connect(r.local_addr()).unwrap();
    wait_for("the connection", || r.stats().accepted == 1);
    assert!(drip(&mut c, Duration::from_millis(1000)));
    assert_eq!(r.stats().lifetime_timed_out, 0);
    assert_eq!(r.live_connections(), 1);
}

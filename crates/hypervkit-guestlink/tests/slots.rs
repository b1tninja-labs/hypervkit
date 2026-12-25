//! Connection slots are always given back: a guest that never answers, never ends its side, or stops receiving
//! cannot pin a slot, and a dropped relay leaves no listener behind.

mod common;
#[path = "common/manual.rs"]
mod manual;

use std::io::Read;
use std::net::TcpStream;
use std::time::Duration;

use common::{GUEST_BUF, Guest, Rd, Rig, client, nb_read, nb_write, pattern};
use hypervkit_guestlink::{
    ChannelState, CloseCause, GuestLink, MAX_CONNECT_TIMEOUT, MIN_CONNECT_TIMEOUT, RelayConfig,
};
use hypervkit_virtio::vsock::CloseReason;
use manual::ManualClock;

const PORT: u32 = 5000;
const SHORT: Duration = Duration::from_millis(150);
const LIMIT: Duration = Duration::from_secs(10);

fn cfg() -> RelayConfig {
    RelayConfig {
        shutdown_timeout: SHORT,
        connect_timeout: SHORT,
        ..RelayConfig::default()
    }
}

/// A rig whose connect and shutdown timeouts pass only when the test says so.
fn timed(guest: Guest) -> (Rig, ManualClock) {
    let clock = ManualClock::new();
    (Rig::with_clock(cfg(), guest, clock.clock()), clock)
}

/// Tick, letting one timeout pass each time, until `f` is true. Whichever tick starts a timeout, a later one is
/// past it.
fn expires(r: &mut Rig, clock: &ManualClock, mut f: impl FnMut(&mut Rig) -> bool) -> bool {
    r.until_for(LIMIT, |r| {
        let done = f(r);
        clock.advance(SHORT);
        done
    })
}

/// A guest that accepts and then never ends its side.
fn silent_guest() -> Guest {
    let mut g = Guest::listening(PORT);
    g.close_after_host_fin = false;
    g
}

fn live_zero(r: &mut Rig) -> bool {
    r.link.live_connections() == 0 && r.relay.stats().connections == 0
}

#[test]
fn a_guest_that_never_answers_the_request_times_out() {
    let mut g = silent_guest();
    g.no_response = true;
    let (mut r, clock) = timed(g);
    let ch = r.link.open(PORT).unwrap();
    r.until("the request reaches the guest", |r| {
        r.guest.requests_seen == 1
    });
    clock.advance(Duration::from_millis(149));
    r.settle(5);
    assert_eq!(ch.state(), ChannelState::Connecting);
    clock.advance(Duration::from_millis(1));
    assert!(r.until_for(LIMIT, |_| matches!(ch.state(), ChannelState::Closed(_))));
    assert_eq!(ch.state(), ChannelState::Closed(CloseCause::Timeout));
    assert!(r.until_for(LIMIT, live_zero));
    assert_eq!(r.guest.requests_seen, 1);
}

#[test]
fn shutdown_then_drop_against_a_silent_guest_gives_the_slot_back() {
    let (mut r, clock) = timed(silent_guest());
    // Fill the whole cap with half-closed, dropped channels whose guest never ends its side.
    let cap = r.relay.config().max_connections;
    for _ in 0..cap {
        let mut ch = r.link.open(PORT).unwrap();
        r.until("established", |_| ch.state() == ChannelState::Established);
        ch.shutdown().unwrap();
    }
    assert_eq!(r.link.live_connections(), cap);
    assert_eq!(
        r.link.open(PORT).err().unwrap().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert!(expires(&mut r, &clock, live_zero), "slots leaked");
    r.link.open(PORT).unwrap();
}

#[test]
fn a_tcp_client_that_sent_fin_against_a_silent_guest_is_cut_off() {
    let (mut r, clock) = timed(silent_guest());
    let addr = r.link.serve_loopback(0, PORT).unwrap();
    let mut c = client(addr);
    let (mut off, mut got) = (0, Vec::new());
    r.until("request drained", |r| {
        nb_write(&mut c, b"req", &mut off);
        r.guest.total_received() == 3
    });
    c.shutdown(std::net::Shutdown::Write).unwrap();
    let mut end = Rd::Open;
    assert!(expires(&mut r, &clock, |_| {
        end = nb_read(&mut c, &mut got, usize::MAX);
        end != Rd::Open
    }));
    assert!(expires(&mut r, &clock, live_zero), "slot leaked");
}

#[test]
fn a_guest_that_stops_receiving_ends_the_connection_after_the_timeout() {
    let mut g = silent_guest();
    g.shutdown_receive_on_open = true;
    let (mut r, clock) = timed(g);
    let ch = r.link.open(PORT).unwrap();
    r.until("established", |_| ch.state() == ChannelState::Established);
    assert!(expires(&mut r, &clock, |_| matches!(
        ch.state(),
        ChannelState::Closed(_)
    )));
    assert_eq!(ch.state(), ChannelState::Closed(CloseCause::Timeout));
    assert!(r.until_for(LIMIT, live_zero));
}

#[test]
fn a_live_client_with_an_open_guest_side_is_never_timed() {
    let mut g = silent_guest();
    g.echo = true;
    let (mut r, clock) = timed(g);
    let addr = r.link.serve_loopback(0, PORT).unwrap();
    let mut c = client(addr);
    let (mut off, mut got) = (0, Vec::new());
    r.until("established", |_| {
        nb_write(&mut c, b"a", &mut off);
        nb_read(&mut c, &mut got, usize::MAX);
        got.len() == 1
    });
    // Idle for many timeouts: no FIN, no close, so the slot stays.
    for _ in 0..6 {
        clock.advance(SHORT);
        r.settle(3);
    }
    assert_eq!(r.link.live_connections(), 1);
    let mut again = 0;
    r.until("still serves", |_| {
        nb_write(&mut c, b"b", &mut again);
        nb_read(&mut c, &mut got, usize::MAX);
        got.len() == 2
    });
    let ch = r.link.open(PORT).unwrap();
    let mut ch = ch;
    r.until("channel up", |_| ch.state() == ChannelState::Established);
    for _ in 0..4 {
        clock.advance(SHORT);
        r.settle(3);
    }
    assert_eq!(ch.state(), ChannelState::Established);
    assert_eq!(ch.write(b"x").unwrap(), 1);
}

#[test]
fn the_shutdown_clock_starts_after_the_outbox_has_drained() {
    // The guest ends its side at once but frees its receive buffer slowly: 1 MiB takes far longer than the
    // timeout, yet every window that drains proves the guest alive.
    let mut g = Guest::listening(PORT);
    g.hold_credit = true;
    g.greeting = Vec::new();
    g.half_close_after_greeting = true;
    let (mut r, clock) = timed(g);
    let mut ch = r.link.open(PORT).unwrap();
    r.until("established", |_| ch.state() == ChannelState::Established);
    let data = pattern(1 << 20, 4);
    let mut off = 0;
    let mut shut = false;
    let done = r.until_for(Duration::from_secs(30), |r| {
        if off < data.len() {
            off += ch.write(&data[off..]).unwrap();
        } else if !shut {
            ch.shutdown().unwrap();
            shut = true;
        }
        // Half a timeout passes before the guest frees each full window (or what is left of the data).
        let held: u32 = r.guest.conns.values().map(|c| c.held).sum();
        if held == GUEST_BUF || (held > 0 && r.guest.total_received() == data.len()) {
            clock.advance(SHORT / 2);
            r.guest.release(GUEST_BUF);
        }
        matches!(ch.state(), ChannelState::Closed(_))
    });
    assert!(done);
    assert!(
        clock.elapsed() > SHORT * 3,
        "the drain was meant to outlast the timeout"
    );
    assert_eq!(
        ch.state(),
        ChannelState::Closed(CloseCause::Guest(CloseReason::Shutdown))
    );
    assert_eq!(r.guest.total_received(), data.len());
}

#[test]
fn dropping_the_relay_releases_the_loopback_port_and_refuses_opens() {
    let r = Rig::new(cfg(), silent_guest());
    let addr = r.link.serve_loopback(0, PORT).unwrap();
    let link = r.link.clone();
    drop(r);
    // `link` is still alive: the listener must not be.
    match TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
        Err(_) => {}
        Ok(mut s) => {
            s.set_read_timeout(Some(LIMIT)).unwrap();
            let mut b = [0u8; 1];
            assert!(
                !matches!(s.read(&mut b), Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut),
                "client parked on a dead relay"
            );
        }
    }
    assert_eq!(
        link.open(PORT).err().unwrap().kind(),
        std::io::ErrorKind::BrokenPipe
    );
    assert_eq!(link.live_connections(), 0);
    assert_eq!(
        link.serve_loopback(0, PORT).err().unwrap().kind(),
        std::io::ErrorKind::BrokenPipe
    );
}

#[test]
fn shutdown_then_open_or_serve_leaves_no_slot_and_no_listener() {
    // The racing interleavings need a scheduler; the re-checks under the `opens` and `listener` locks are
    // argued in the code. This pins the sequential contract they protect.
    let r = Rig::new(cfg(), silent_guest());
    r.link.shutdown();
    assert_eq!(
        r.link.open(PORT).err().unwrap().kind(),
        std::io::ErrorKind::BrokenPipe
    );
    assert_eq!(r.link.live_connections(), 0);
    assert!(r.link.serve_loopback(0, PORT).is_err());
}

#[test]
fn connect_timeout_is_clamped() {
    for (given, want) in [
        (Duration::ZERO, MIN_CONNECT_TIMEOUT),
        (Duration::from_secs(86_400), MAX_CONNECT_TIMEOUT),
    ] {
        let (r, _h) = hypervkit_guestlink::Relay::new(
            RelayConfig {
                connect_timeout: given,
                ..RelayConfig::default()
            },
            std::sync::Arc::new(hypervkit_guestlink::NoopWaker),
        );
        assert_eq!(r.config().connect_timeout, want);
    }
}

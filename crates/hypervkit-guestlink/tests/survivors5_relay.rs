//! Round 5 survivors of `relay.rs` (docs/mutation-audit-round5-2026-12-20.md, rows 13 to 17; lines of `0ce67e9`). Public
//! API only: the scripted guest of `tests/common` drives a real `Relay` over a real `VsockBackend`.
#![allow(clippy::missing_panics_doc)]

mod common;

use std::thread::sleep;
use std::time::Duration;

use common::{Guest, Rig, pattern, small_cfg};
use hypervkit_guestlink::{
    ChannelState, CloseCause, GuestChannel, GuestLink, PumpReport, RelayConfig,
};
use hypervkit_virtio::vsock::{CloseReason, ConnId};

const PORT: u32 = 5000;

/// A guest that listens and never closes by itself.
fn quiet_guest() -> Guest {
    let mut g = Guest::listening(PORT);
    g.close_after_host_fin = false;
    g
}

fn established(r: &mut Rig, ch: &dyn GuestChannel) {
    r.until("established", |_| ch.state() == ChannelState::Established);
}

// relay.rs:237 (`rep.backend_changed = true` after a connect), :264 (`rep.connections`), :372 (`rep.from_guest`) and
// :373 (`backend_changed |= pulled > 0`): one report per event.
#[test]
fn pump_reports_the_connect_the_bytes_pulled_and_the_connections() {
    let mut g = quiet_guest();
    g.greeting = pattern(1000, 1);
    let mut r = Rig::new(small_cfg(), g);
    // Nothing to do: an idle pump reports nothing at all.
    assert_eq!(r.pump(), PumpReport::default());
    let _ch = r.link.open(PORT).unwrap();
    assert_eq!(
        r.pump(),
        PumpReport {
            to_guest: 0,
            from_guest: 0,
            backend_changed: true,
            stalled: 0,
            connections: 1,
        },
        "the connect"
    );
    assert!(
        r.guest.step(&mut r.be),
        "the guest answers and sends its greeting"
    );
    assert_eq!(
        r.pump(),
        PumpReport {
            to_guest: 0,
            from_guest: 1000,
            backend_changed: true,
            stalled: 0,
            connections: 1,
        },
        "the pull alone tells the monitor to pump the transport"
    );
    assert_eq!(
        r.pump(),
        PumpReport {
            connections: 1,
            ..PumpReport::default()
        },
        "and the next pass has nothing to report"
    );
}

// relay.rs:390 (`backend_changed` after the send-only SHUTDOWN), :397 (after the full SHUTDOWN) and :408 (after the
// shutdown-timeout close): each is the only thing that happened in its pass.
#[test]
fn the_half_close_the_full_shutdown_and_the_timeout_each_report_a_backend_change() {
    let cfg = RelayConfig {
        shutdown_timeout: Duration::from_millis(250),
        ..small_cfg()
    };
    let mut r = Rig::new(cfg, quiet_guest());
    let mut ch = r.link.open(PORT).unwrap();
    established(&mut r, &*ch);
    assert_eq!(
        r.pump(),
        PumpReport {
            connections: 1,
            ..PumpReport::default()
        }
    );

    // The local side finishes: the send-only SHUTDOWN goes out.
    ch.shutdown().unwrap();
    assert_eq!(
        r.pump(),
        PumpReport {
            backend_changed: true,
            connections: 1,
            ..PumpReport::default()
        },
        "half close"
    );
    // The guest ends its own sending side: the relay completes the clean disconnect.
    r.guest
        .conns
        .values_mut()
        .next()
        .unwrap()
        .half_close_when_drained = true;
    assert!(r.guest.step(&mut r.be));
    assert_eq!(
        r.pump(),
        PumpReport {
            backend_changed: true,
            connections: 1,
            ..PumpReport::default()
        },
        "full shutdown"
    );
    // The guest never answers with RST (nobody steps it): the clock ends the connection.
    sleep(Duration::from_millis(400));
    assert_eq!(
        r.pump(),
        PumpReport {
            backend_changed: true,
            connections: 0,
            ..PumpReport::default()
        },
        "timeout"
    );
    assert_eq!(ch.state(), ChannelState::Closed(CloseCause::Timeout));
}

// relay.rs:337 (`pipe.finish(.., TransportReset)` when the backend no longer knows the connection).
#[test]
fn a_connection_the_backend_forgot_ends_with_a_transport_reset() {
    let mut r = Rig::new(small_cfg(), quiet_guest());
    let mut ch = r.link.open(PORT).unwrap();
    established(&mut r, &*ch);
    assert_eq!(r.link.live_connections(), 1);
    let id = (0..64)
        .map(ConnId)
        .find(|id| r.be.info(*id).is_some())
        .expect("the relay's connection");
    r.be.close(id).unwrap();
    let rep = r.pump();
    assert_eq!(rep.connections, 0);
    assert_eq!(
        ch.state(),
        ChannelState::Closed(CloseCause::Guest(CloseReason::TransportReset))
    );
    assert_eq!(
        ch.read(10).unwrap_err().kind(),
        std::io::ErrorKind::ConnectionReset
    );
    assert_eq!(r.relay.stats().connections, 0);
    assert_eq!(r.link.live_connections(), 0, "the slot is given back");
}

// relay.rs:206 (`buffered_to_guest +=`) and :208 (the live `peak_per_direction` max) in `stats()`.
#[test]
fn stats_report_both_buffers_and_the_peak_of_a_live_connection() {
    let cfg = small_cfg();
    let mut g = quiet_guest();
    g.hold_rx = true;
    g.greeting = pattern(100_000, 2);
    let mut r = Rig::new(cfg, g);
    let mut ch = r.link.open(PORT).unwrap();
    // Nobody reads the guest's greeting; the guest never frees its receive buffer, so the writes fill up.
    let data = pattern(8 << 20, 6);
    let (mut taken, mut quiet) = (0usize, 0);
    r.until("both buffers are full", |_| {
        let n = ch.write(&data[taken.min(data.len() - 1)..]).unwrap();
        taken += n;
        quiet = if n == 0 { quiet + 1 } else { 0 };
        quiet > 50
    });
    let s = r.relay.stats();
    assert_eq!(s.connections, 1);
    assert_eq!(s.buffered_to_guest, cfg.conn_buffer, "{s:?}");
    assert_eq!(s.buffered_from_guest, cfg.conn_buffer, "{s:?}");
    assert_eq!(s.peak_per_direction, cfg.conn_buffer, "{s:?}");
}

// relay.rs:257 (`if done`), :259 (the peak of a finished binding) and :263 (`self.peak = peak`): the largest occupancy
// survives the connection even when it was reached after the last pass in which the binding was live.
#[test]
fn the_peak_of_a_connection_that_ends_in_the_next_pass_is_kept() {
    let mut r = Rig::new(small_cfg(), quiet_guest());
    let mut ch = r.link.open(PORT).unwrap();
    established(&mut r, &*ch);
    assert_eq!(r.relay.stats().peak_per_direction, 0);
    // The bytes are queued and the channel dropped with no pump in between: the pass that sees the 20 000 bytes is the
    // one that ends the connection.
    assert_eq!(ch.write(&pattern(20_000, 4)).unwrap(), 20_000);
    drop(ch);
    r.pump();
    let s = r.relay.stats();
    assert_eq!(s.connections, 0);
    assert_eq!(s.buffered_to_guest, 0);
    assert_eq!(s.peak_per_direction, 20_000, "{s:?}");
}

// relay.rs:402 (`|| rep.to_guest > moved_before` to `&&` in the idle clock's `active`): a local side that has finished
// is not cut off while its last bytes are still reaching the guest, and is once they stop.
#[test]
fn bytes_moving_to_the_guest_keep_the_shutdown_clock_from_expiring() {
    let shutdown = Duration::from_millis(300);
    let cfg = RelayConfig {
        conn_buffer: 128 * 1024,
        shutdown_timeout: shutdown,
        ..RelayConfig::default()
    };
    let mut g = quiet_guest();
    // The guest frees its receive buffer only when told to, so the backend's outbox fills and then drains slowly.
    g.hold_credit = true;
    let mut r = Rig::new(cfg, g);
    let mut ch = r.link.open(PORT).unwrap();
    established(&mut r, &*ch);
    let data = pattern(4 << 20, 3);
    let (mut taken, mut quiet) = (0usize, 0);
    r.until("the outbox and the relay buffer are full", |_| {
        let n = ch.write(&data[taken..]).unwrap();
        taken += n;
        quiet = if n == 0 { quiet + 1 } else { 0 };
        quiet > 50
    });
    assert!(r.relay.stats().buffered_to_guest > 100 * 1024);
    // The local side is finished with 128 KiB still to send.
    ch.shutdown().unwrap();
    // For twice the timeout the guest takes 4 KiB every 20 ms: the connection is never idle.
    for step in 0..30 {
        r.guest.release(4096);
        r.tick();
        assert_eq!(
            ch.state(),
            ChannelState::Established,
            "step {step}: cut off while bytes were still moving: {:?}",
            r.relay.stats()
        );
        sleep(Duration::from_millis(20));
    }
    // Once nothing moves for the timeout, it ends.
    let ended = r.until_for(Duration::from_secs(10), |_| {
        matches!(ch.state(), ChannelState::Closed(_))
    });
    assert!(ended, "the idle clock never expired");
    assert_eq!(ch.state(), ChannelState::Closed(CloseCause::Timeout));
}

// relay.rs:608 (`self.pipe.reader_gone()` when a shut channel is dropped): the guest's remaining bytes are discarded,
// and the binding ends at the shutdown timeout instead of holding its slot for a reader that is gone.
#[test]
fn dropping_a_shut_channel_discards_the_guests_remaining_bytes() {
    let cfg = RelayConfig {
        shutdown_timeout: Duration::from_millis(300),
        ..small_cfg()
    };
    let mut r = Rig::new(cfg, quiet_guest());
    let mut ch = r.link.open(PORT).unwrap();
    established(&mut r, &*ch);
    ch.shutdown().unwrap();
    drop(ch);
    r.tick();
    r.guest.produce_all(&pattern(1024, 1));
    for _ in 0..20 {
        r.tick();
        sleep(Duration::from_millis(2));
    }
    let s = r.relay.stats();
    assert_eq!(s.buffered_from_guest, 0, "{s:?}");
    assert!(
        r.guest.conns.values().all(|c| c.out.is_empty()),
        "the guest's bytes were taken by the relay and thrown away"
    );
    assert!(
        r.until_for(Duration::from_secs(10), |r| r.relay.stats().connections
            == 0),
        "the binding must end at the shutdown timeout"
    );
    assert_eq!(r.link.live_connections(), 0);
}

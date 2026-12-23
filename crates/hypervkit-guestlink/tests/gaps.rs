//! Test-gap pass over `hypervkit-guestlink`: exact configuration clamps, the bounded channel write at its edges
//! (zero bytes, exactly the buffer, one more), error kinds for every way a channel can end, read edge cases, and a
//! fixed-seed property test: random reads, writes and write-side shutdowns on several channels against an echo guest
//! lose, duplicate and reorder no byte and never hold more than the configured buffer.
#![allow(clippy::cast_possible_truncation, clippy::missing_panics_doc)]
// The constants subtracted from are far above the 1 ns taken off.
#![allow(clippy::unchecked_time_subtraction)]

mod common;

use std::io::ErrorKind;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use common::{Guest, Rig, pattern};
use hypervkit_guestlink::{
    ChannelState, CloseCause, GuestChannel, GuestLink, MAX_CONN_BUFFER, MAX_CONNECT_TIMEOUT,
    MAX_RELAY_CONNECTIONS, MIN_CONN_BUFFER, MIN_CONNECT_TIMEOUT, NoopWaker, Relay, RelayConfig,
};
use hypervkit_virtio::vsock::CloseReason;

const PORT: u32 = 5000;
const N: usize = 4;
const LIMIT: Duration = Duration::from_secs(10);

fn echo_guest() -> Guest {
    let mut g = Guest::listening(PORT);
    g.echo = true;
    g
}

fn clamped(cfg: RelayConfig) -> RelayConfig {
    Relay::new(cfg, Arc::new(NoopWaker)).0.config()
}

#[test]
fn every_limit_is_clamped_at_its_exact_edges_and_the_shutdown_timeout_is_not() {
    let base = RelayConfig::default();
    let conns = |n: usize| {
        clamped(RelayConfig {
            max_connections: n,
            ..base
        })
        .max_connections
    };
    for (given, want) in [
        (0, 1),
        (1, 1),
        (2, 2),
        (MAX_RELAY_CONNECTIONS - 1, MAX_RELAY_CONNECTIONS - 1),
        (MAX_RELAY_CONNECTIONS, MAX_RELAY_CONNECTIONS),
        (MAX_RELAY_CONNECTIONS + 1, MAX_RELAY_CONNECTIONS),
        (usize::MAX, MAX_RELAY_CONNECTIONS),
    ] {
        assert_eq!(conns(given), want, "max_connections {given}");
    }
    let buf = |n: usize| {
        clamped(RelayConfig {
            conn_buffer: n,
            ..base
        })
        .conn_buffer
    };
    for (given, want) in [
        (0, MIN_CONN_BUFFER),
        (MIN_CONN_BUFFER - 1, MIN_CONN_BUFFER),
        (MIN_CONN_BUFFER, MIN_CONN_BUFFER),
        (MIN_CONN_BUFFER + 1, MIN_CONN_BUFFER + 1),
        (MAX_CONN_BUFFER - 1, MAX_CONN_BUFFER - 1),
        (MAX_CONN_BUFFER, MAX_CONN_BUFFER),
        (MAX_CONN_BUFFER + 1, MAX_CONN_BUFFER),
        (usize::MAX, MAX_CONN_BUFFER),
    ] {
        assert_eq!(buf(given), want, "conn_buffer {given}");
    }
    let ns = Duration::from_nanos(1);
    let conn_t = |d: Duration| {
        clamped(RelayConfig {
            connect_timeout: d,
            ..base
        })
        .connect_timeout
    };
    for (given, want) in [
        (Duration::ZERO, MIN_CONNECT_TIMEOUT),
        (MIN_CONNECT_TIMEOUT - ns, MIN_CONNECT_TIMEOUT),
        (MIN_CONNECT_TIMEOUT, MIN_CONNECT_TIMEOUT),
        (MIN_CONNECT_TIMEOUT + ns, MIN_CONNECT_TIMEOUT + ns),
        (MAX_CONNECT_TIMEOUT - ns, MAX_CONNECT_TIMEOUT - ns),
        (MAX_CONNECT_TIMEOUT, MAX_CONNECT_TIMEOUT),
        (MAX_CONNECT_TIMEOUT + ns, MAX_CONNECT_TIMEOUT),
        (Duration::MAX, MAX_CONNECT_TIMEOUT),
    ] {
        assert_eq!(conn_t(given), want, "connect_timeout {given:?}");
    }
    // The shutdown timeout is the caller's own and passes through, whatever it is.
    for d in [Duration::ZERO, ns, Duration::from_secs(3), Duration::MAX] {
        let c = clamped(RelayConfig {
            shutdown_timeout: d,
            ..base
        });
        assert_eq!(c.shutdown_timeout, d);
    }
}

#[test]
fn a_channel_write_takes_exactly_the_buffer_and_a_refused_or_empty_write_wakes_nobody() {
    let mut r = Rig::new(
        RelayConfig {
            conn_buffer: MIN_CONN_BUFFER,
            ..RelayConfig::default()
        },
        echo_guest(),
    );
    assert_eq!(r.relay.config().conn_buffer, MIN_CONN_BUFFER);
    let mut ch = r.link.open(PORT).unwrap();
    // Before the guest has answered: writes are buffered, up to the cap and no further.
    assert_eq!(ch.write(&[]).unwrap(), 0);
    let big = pattern(MIN_CONN_BUFFER + 100, 1);
    assert_eq!(ch.write(&big).unwrap(), MIN_CONN_BUFFER);
    assert_eq!(ch.write(&[7]).unwrap(), 0, "full for now, not an error");
    assert_eq!(ch.write(&[]).unwrap(), 0);
    assert_eq!(ch.state(), ChannelState::Connecting);
    // A pump clears the pending wake. A write that took nothing leaves nothing for the monitor and must not wake it.
    r.pump();
    let wakes = r.wakes.load(Ordering::SeqCst);
    assert_eq!(ch.write(&[7]).unwrap(), 0);
    assert_eq!(ch.write(&[]).unwrap(), 0);
    assert_eq!(r.wakes.load(Ordering::SeqCst), wakes, "no spurious wake");
    // Once the guest has taken some, room opens exactly as far as was taken, and the order is preserved.
    let mut echoed = Vec::new();
    r.until("echo of the first buffer", |_| {
        while let Some(v) = ch.read(usize::MAX).unwrap() {
            if v.is_empty() {
                break;
            }
            echoed.extend(v);
        }
        echoed.len() == MIN_CONN_BUFFER
    });
    assert_eq!(echoed, big[..MIN_CONN_BUFFER]);
    let mut taken = 0;
    r.until("room again", |_| {
        taken = ch.write(&big[MIN_CONN_BUFFER..]).unwrap();
        taken > 0
    });
    assert!(taken <= 100);
}

#[test]
fn reads_return_at_most_max_in_order_keep_the_rest_and_say_empty_not_eof_while_open() {
    let mut r = Rig::new(RelayConfig::default(), echo_guest());
    let mut ch = r.link.open(PORT).unwrap();
    assert_eq!(ch.read(10).unwrap(), Some(Vec::new()), "open and empty");
    let msg = pattern(1000, 3);
    let mut off = 0;
    r.until("all echoed into the buffer", |r| {
        off += ch.write(&msg[off..]).unwrap();
        off == msg.len() && r.relay.stats().buffered_from_guest == msg.len()
    });
    // max of zero takes nothing and loses nothing.
    assert_eq!(ch.read(0).unwrap(), Some(Vec::new()));
    assert_eq!(r.relay.stats().buffered_from_guest, 1000);
    assert_eq!(ch.read(1).unwrap().unwrap(), msg[..1]);
    assert_eq!(ch.read(499).unwrap().unwrap(), msg[1..500]);
    assert_eq!(ch.read(501).unwrap().unwrap(), msg[500..]);
    assert_eq!(r.relay.stats().buffered_from_guest, 0);
    assert_eq!(ch.read(usize::MAX).unwrap(), Some(Vec::new()));
}

#[test]
fn every_way_a_channel_can_end_has_its_own_error_kind_on_read_and_write() {
    let kinds = |ch: &mut Box<dyn GuestChannel>| {
        (
            ch.read(8).map_err(|e| e.kind()),
            ch.write(b"x").map_err(|e| e.kind()),
        )
    };
    // The guest never answers: the connect timeout.
    let mut g = echo_guest();
    g.no_response = true;
    let mut r = Rig::new(
        RelayConfig {
            connect_timeout: Duration::from_millis(50),
            ..RelayConfig::default()
        },
        g,
    );
    let mut ch = r.link.open(PORT).unwrap();
    assert!(r.until_for(LIMIT, |_| matches!(ch.state(), ChannelState::Closed(_))));
    assert_eq!(ch.state(), ChannelState::Closed(CloseCause::Timeout));
    assert_eq!(
        kinds(&mut ch),
        (Err(ErrorKind::TimedOut), Err(ErrorKind::TimedOut))
    );
    // A guest reset after the connection was up.
    let mut r = Rig::new(RelayConfig::default(), echo_guest());
    let mut ch = r.link.open(PORT).unwrap();
    r.until("up", |_| ch.state() == ChannelState::Established);
    r.guest.reset_all();
    assert!(r.until_for(LIMIT, |_| matches!(ch.state(), ChannelState::Closed(_))));
    assert_eq!(
        ch.state(),
        ChannelState::Closed(CloseCause::Guest(CloseReason::Reset))
    );
    assert_eq!(
        kinds(&mut ch),
        (
            Err(ErrorKind::ConnectionReset),
            Err(ErrorKind::ConnectionReset)
        )
    );
    // The relay shut down while the connection was up.
    let mut r = Rig::new(RelayConfig::default(), echo_guest());
    let mut ch = r.link.open(PORT).unwrap();
    r.until("up", |_| ch.state() == ChannelState::Established);
    r.link.shutdown();
    assert!(r.until_for(LIMIT, |_| matches!(ch.state(), ChannelState::Closed(_))));
    assert_eq!(ch.state(), ChannelState::Closed(CloseCause::Shutdown));
    assert_eq!(
        kinds(&mut ch),
        (Err(ErrorKind::BrokenPipe), Err(ErrorKind::BrokenPipe))
    );
    assert_eq!(r.link.live_connections(), 0);
    // A clean end: the data is still read, then end of stream; writing is a broken pipe.
    let mut g = echo_guest();
    g.close_after_host_fin = true;
    let mut r = Rig::new(RelayConfig::default(), g);
    let mut ch = r.link.open(PORT).unwrap();
    r.until("up", |_| ch.state() == ChannelState::Established);
    let mut sent = 0;
    r.until("sent", |_| {
        sent += ch.write(&b"bye"[sent..]).unwrap();
        sent == 3
    });
    ch.shutdown().unwrap();
    let mut got = Vec::new();
    let mut eof = false;
    r.until("clean end", |_| {
        match ch.read(64).unwrap() {
            Some(v) => got.extend(v),
            None => eof = true,
        }
        eof
    });
    assert_eq!(got, b"bye");
    assert_eq!(ch.read(64).unwrap(), None, "end of stream is stable");
    assert_eq!(ch.write(b"x").unwrap_err().kind(), ErrorKind::BrokenPipe);
    assert_ne!(ch.state(), ChannelState::Established);
    // The over-capacity open.
    let r = Rig::new(
        RelayConfig {
            max_connections: 1,
            ..RelayConfig::default()
        },
        echo_guest(),
    );
    let _held = r.link.open(PORT).unwrap();
    assert_eq!(
        r.link.open(PORT).err().unwrap().kind(),
        ErrorKind::WouldBlock
    );
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[test]
fn random_channel_traffic_against_an_echo_guest_keeps_every_byte_in_order_inside_the_buffer() {
    for seed in [1u64, 0xDEAD_BEEF, 0x1234_5678_9ABC] {
        let cfg = RelayConfig {
            conn_buffer: MIN_CONN_BUFFER * 2,
            ..RelayConfig::default()
        };
        let mut r = Rig::new(cfg, echo_guest());
        let mut rng = Rng(seed | 1);
        let total = 60_000usize;
        let data: Vec<Vec<u8>> = (0..N).map(|i| pattern(total, i as u8 * 17 + 1)).collect();
        let mut chans: Vec<Box<dyn GuestChannel>> =
            (0..N).map(|_| r.link.open(PORT).unwrap()).collect();
        let mut sent = vec![0usize; N];
        let mut got: Vec<Vec<u8>> = vec![Vec::new(); N];
        let mut half_closed = [false; N];
        let mut ops = 0u64;
        r.until("every byte echoed", |r| {
            ops += 1;
            let i = rng.below(N as u64) as usize;
            match rng.below(5) {
                0..=1 if sent[i] < total => {
                    let want = (rng.below(6000) as usize).min(total - sent[i]);
                    let n = chans[i].write(&data[i][sent[i]..sent[i] + want]).unwrap();
                    assert!(n <= want);
                    sent[i] += n;
                    if sent[i] == total && !half_closed[i] && rng.below(2) == 0 {
                        chans[i].shutdown().unwrap();
                        half_closed[i] = true;
                        assert!(chans[i].write(b"x").is_err(), "write after shutdown");
                    }
                }
                _ => {
                    let max = [0usize, 1, 7, 100, 5000, usize::MAX][rng.below(6) as usize];
                    if let Some(v) = chans[i].read(max).unwrap() {
                        if max != usize::MAX {
                            assert!(v.len() <= max);
                        }
                        got[i].extend(v);
                    }
                }
            }
            // Nothing is ever held beyond the configured buffer, and what was read is a prefix of what was sent.
            let st = r.relay.stats();
            assert!(st.peak_per_direction <= cfg.conn_buffer, "{st:?}");
            for k in 0..N {
                assert!(got[k].len() <= sent[k]);
                assert_eq!(
                    got[k][..],
                    data[k][..got[k].len()],
                    "channel {k} seed {seed}"
                );
            }
            // Drain every channel on a schedule so a quiet random walk still finishes.
            if ops % 7 == 0 {
                for k in 0..N {
                    if let Some(v) = chans[k].read(usize::MAX).unwrap() {
                        got[k].extend(v);
                    }
                }
            }
            got.iter().all(|g| g.len() == total)
        });
        assert!(sent.iter().all(|&s| s == total), "{sent:?}");
        for (k, ch) in chans.iter_mut().enumerate() {
            if !half_closed[k] {
                ch.shutdown().unwrap();
            }
        }
        drop(chans);
        assert!(
            r.until_for(Duration::from_secs(20), |r| r.link.live_connections() == 0
                && r.relay.stats().connections == 0),
            "slots leaked, seed {seed}"
        );
    }
}

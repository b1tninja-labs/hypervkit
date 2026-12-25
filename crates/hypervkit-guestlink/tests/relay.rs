//! Relay tests with no VM: a scripted guest answers on the far side of `VsockBackend`, real loopback TCP
//! clients connect to the relay's listener (port 0, read back).

mod common;

use std::io::ErrorKind;
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpStream};
use std::sync::atomic::Ordering;
use std::time::Duration;

use common::{GUEST_BUF, Guest, Rd, Rig, client, nb_read, nb_write, pattern, small_cfg};
use hypervkit_guestlink::{
    ChannelState, CloseCause, GuestLink, MAX_CONN_BUFFER, MAX_RELAY_CONNECTIONS, MIN_CONN_BUFFER,
    RelayConfig,
};
use hypervkit_virtio::vsock::CloseReason;

const PORT: u32 = 5000;

fn echo_guest() -> Guest {
    let mut g = Guest::listening(PORT);
    g.echo = true;
    g
}

fn rig(cfg: RelayConfig, guest: Guest) -> (Rig, std::net::SocketAddr) {
    let r = Rig::new(cfg, guest);
    let addr = r.link.serve_loopback(0, PORT).unwrap();
    (r, addr)
}

fn drained(r: &mut Rig) -> bool {
    r.link.live_connections() == 0 && r.relay.stats().connections == 0
}

#[test]
fn listener_is_loopback_only_and_connect_echoes() {
    let (mut r, addr) = rig(RelayConfig::default(), echo_guest());
    assert_eq!(addr.ip(), Ipv4Addr::LOCALHOST);
    assert_ne!(addr.port(), 0);
    let mut c = client(addr);
    let msg = b"hello guest";
    let (mut off, mut got) = (0, Vec::new());
    r.until("echo", |_| {
        nb_write(&mut c, msg, &mut off);
        nb_read(&mut c, &mut got, usize::MAX);
        got.len() == msg.len()
    });
    assert_eq!(got, msg);
    assert_eq!(r.link.live_connections(), 1);
    assert_eq!(r.guest.total_received(), msg.len());
    drop(c);
    r.until("connection released", drained);
}

#[test]
fn data_flows_both_ways_independently() {
    let mut g = Guest::listening(PORT);
    g.greeting = pattern(100_000, 9);
    let (mut r, addr) = rig(RelayConfig::default(), g);
    let mut c = client(addr);
    let up = pattern(150_000, 1);
    let (mut off, mut got) = (0, Vec::new());
    r.until("both directions", |r| {
        nb_write(&mut c, &up, &mut off);
        nb_read(&mut c, &mut got, usize::MAX);
        got.len() == 100_000 && r.guest.total_received() == up.len()
    });
    assert_eq!(got, pattern(100_000, 9));
    assert_eq!(r.guest.conns.values().next().unwrap().received, up);
}

#[test]
fn large_echo_beyond_the_credit_window() {
    let (mut r, addr) = rig(RelayConfig::default(), echo_guest());
    let total = 4 * 1024 * 1024;
    assert!(total > GUEST_BUF as usize * 32);
    let up = pattern(total, 3);
    let mut c = client(addr);
    let (mut off, mut got) = (0, Vec::new());
    r.until("4 MiB echo", |r| {
        nb_write(&mut c, &up, &mut off);
        nb_read(&mut c, &mut got, usize::MAX);
        let s = r.relay.stats();
        assert!(s.peak_per_direction <= r.relay.config().conn_buffer);
        got.len() == total
    });
    assert!(got == up, "echoed bytes differ");
}

#[test]
fn slow_local_reader_stops_the_guest_and_buffers_stay_bounded() {
    let cfg = small_cfg();
    let mut g = Guest::listening(PORT);
    let total = 24 * 1024 * 1024;
    g.greeting = pattern(total, 5);
    let (mut r, addr) = rig(cfg, g);
    let mut c = client(addr); // never read until told
    let mut quiet = 0;
    let mut last = 0;
    r.until("guest stalled by backpressure", |r| {
        let sent = r.guest.total_sent();
        quiet = if sent == last && sent > 0 {
            quiet + 1
        } else {
            0
        };
        last = sent;
        std::thread::sleep(Duration::from_millis(1));
        quiet > 300
    });
    let s = r.relay.stats();
    assert!(
        r.guest.total_sent() < total as u64,
        "guest was never held back"
    );
    assert!(s.buffered_from_guest <= cfg.conn_buffer);
    assert!(s.peak_per_direction <= cfg.conn_buffer);
    assert!(
        r.max_pump < Duration::from_millis(250),
        "pump took {:?} with a stalled client",
        r.max_pump
    );
    // Now read everything: nothing was lost or reordered.
    let mut got = Vec::new();
    r.until("slow reader catches up", |r| {
        nb_read(&mut c, &mut got, usize::MAX);
        assert!(r.relay.stats().peak_per_direction <= cfg.conn_buffer);
        got.len() == total
    });
    assert!(got == pattern(total, 5), "bytes differ");
}

#[test]
fn guest_that_stops_receiving_stops_the_client_and_the_buffer_stays_bounded() {
    let cfg = small_cfg();
    let mut g = Guest::listening(PORT);
    g.hold_rx = true;
    let (mut r, addr) = rig(cfg, g);
    let mut c = client(addr);
    let total = 24 * 1024 * 1024;
    let up = pattern(total, 7);
    let mut off = 0;
    let mut quiet = 0;
    let mut last = 0;
    r.until("client held back", |r| {
        nb_write(&mut c, &up, &mut off);
        quiet = if off == last { quiet + 1 } else { 0 };
        last = off;
        std::thread::sleep(Duration::from_millis(1));
        let s = r.relay.stats();
        assert!(s.buffered_to_guest <= cfg.conn_buffer);
        quiet > 300
    });
    assert!(off < total, "the client was never held back: {off}");
    assert!(r.relay.stats().peak_per_direction <= cfg.conn_buffer);
    // The guest frees its buffer: everything arrives, in order.
    r.guest.hold_rx = false;
    for c in r.guest.conns.values_mut() {
        c.force_update = true;
    }
    r.until("delivery after release", |r| {
        nb_write(&mut c, &up, &mut off);
        off == total && r.guest.total_received() == total
    });
    assert!(r.guest.conns.values().next().unwrap().received == up);
    assert!(r.relay.stats().peak_per_direction <= cfg.conn_buffer);
}

#[test]
fn guest_half_close_delivers_data_then_eof_and_the_other_direction_stays_open() {
    let mut g = Guest::listening(PORT);
    g.greeting = b"bye".to_vec();
    g.half_close_after_greeting = true;
    let (mut r, addr) = rig(RelayConfig::default(), g);
    let mut c = client(addr);
    let (mut got, mut state) = (Vec::new(), Rd::Open);
    r.until("data then end of stream", |_| {
        state = nb_read(&mut c, &mut got, usize::MAX);
        state == Rd::Eof
    });
    assert_eq!(got, b"bye");
    // The client can still write; the guest still receives.
    let (mut off, msg) = (0, b"still here".as_slice());
    r.until("write after the guest's half-close", |r| {
        nb_write(&mut c, msg, &mut off);
        r.guest.total_received() == msg.len()
    });
    assert_eq!(r.link.live_connections(), 1);
    drop(c);
    r.until("released", drained);
}

#[test]
fn local_half_close_flushes_then_sends_shutdown() {
    let (mut r, addr) = rig(RelayConfig::default(), Guest::listening(PORT));
    let mut c = client(addr);
    let up = pattern(200_000, 2);
    let mut off = 0;
    r.until("all written", |_| {
        nb_write(&mut c, &up, &mut off);
        off == up.len()
    });
    c.shutdown(Shutdown::Write).unwrap();
    let mut got = Vec::new();
    r.until("guest saw shutdown, client sees end", |r| {
        let rd = nb_read(&mut c, &mut got, usize::MAX);
        r.guest.conns.values().any(|g| g.shutdown_flags.is_some()) && rd == Rd::Eof
    });
    let g = r.guest.conns.values().next().unwrap();
    assert!(g.received == up, "bytes before the shutdown were lost");
    let _ = g;
    r.until("clean disconnect completed", |r| {
        r.guest.conns.values().next().is_some_and(|g| g.closed)
    });
    r.until("released", drained);
}

#[test]
fn local_half_close_still_reads_the_whole_reply() {
    // A guest that replies only after it sees the host's send-only SHUTDOWN, then closes: a full clean
    // disconnect at the FIN would have discarded the reply.
    let mut g = Guest::listening(PORT);
    g.echo_on_fin = true;
    let (mut r, addr) = rig(RelayConfig::default(), g);
    let mut c = client(addr);
    let request = pattern(150_000, 5);
    let mut off = 0;
    r.until("request written", |_| {
        nb_write(&mut c, &request, &mut off);
        off == request.len()
    });
    c.shutdown(Shutdown::Write).unwrap();
    let (mut got, mut state) = (Vec::new(), Rd::Open);
    r.until("whole reply then end of stream", |_| {
        state = nb_read(&mut c, &mut got, usize::MAX);
        state == Rd::Eof
    });
    assert_eq!(got.len(), request.len());
    assert!(got == request, "reply corrupted or truncated");
    let g = r.guest.conns.values().next().unwrap();
    assert!(g.received == request);
    // The first SHUTDOWN the guest saw carried only the send flag; the relay then finished with both.
    assert!(g.host_fin);
    let _ = g;
    r.until("clean disconnect completed", |r| {
        r.guest.conns.values().next().is_some_and(|g| g.closed)
    });
    r.until("released", drained);
}

#[test]
fn guest_reset_ends_the_client_and_frees_the_slot() {
    let (mut r, addr) = rig(RelayConfig::default(), echo_guest());
    let mut c = client(addr);
    let (mut off, mut got) = (0, Vec::new());
    r.until("established", |_| {
        nb_write(&mut c, b"x", &mut off);
        nb_read(&mut c, &mut got, usize::MAX);
        got.len() == 1
    });
    r.guest.reset_all();
    let mut state = Rd::Open;
    r.until("client sees the end", |_| {
        state = nb_read(&mut c, &mut got, usize::MAX);
        state != Rd::Open
    });
    r.until("released", drained);
}

#[test]
fn local_close_while_the_guest_sends_resets_the_guest_connection() {
    let mut g = Guest::listening(PORT);
    g.greeting = pattern(8 * 1024 * 1024, 4);
    let (mut r, addr) = rig(small_cfg(), g);
    let c = client(addr);
    r.settle(50);
    drop(c);
    r.until("guest connection closed", |r| {
        r.guest.conns.values().all(|c| c.closed)
    });
    r.until("released", drained);
}

#[test]
fn refused_connection_closes_the_client_and_channel() {
    // The guest listens on another port.
    let (mut r, addr) = rig(RelayConfig::default(), Guest::listening(PORT + 1));
    let mut c = client(addr);
    let mut got = Vec::new();
    let mut state = Rd::Open;
    r.until("client closed", |_| {
        state = nb_read(&mut c, &mut got, usize::MAX);
        state != Rd::Open
    });
    assert_eq!(got.len(), 0);
    r.until("released", drained);

    let mut ch = r.link.open(PORT).unwrap();
    assert_eq!(ch.state(), ChannelState::Connecting);
    r.until("refusal", |_| matches!(ch.state(), ChannelState::Closed(_)));
    assert_eq!(
        ch.state(),
        ChannelState::Closed(CloseCause::Guest(CloseReason::Refused))
    );
    assert_eq!(
        ch.read(10).unwrap_err().kind(),
        ErrorKind::ConnectionRefused
    );
    assert_eq!(
        ch.write(b"x").unwrap_err().kind(),
        ErrorKind::ConnectionRefused
    );
}

#[test]
fn many_connections_each_get_their_own_bytes() {
    let n = 40;
    let (mut r, addr) = rig(RelayConfig::default(), echo_guest());
    let mut cs: Vec<_> = (0..n).map(|_| client(addr)).collect();
    let ups: Vec<_> = (0..n)
        .map(|i| pattern(70_000 + i * 13, u8::try_from(i).unwrap()))
        .collect();
    let mut offs = vec![0; n];
    let mut gots = vec![Vec::new(); n];
    r.until("all echoed", |r| {
        for i in 0..n {
            nb_write(&mut cs[i], &ups[i], &mut offs[i]);
            nb_read(&mut cs[i], &mut gots[i], usize::MAX);
        }
        assert!(r.link.live_connections() <= n);
        (0..n).all(|i| gots[i].len() == ups[i].len())
    });
    for i in 0..n {
        assert!(gots[i] == ups[i], "connection {i} got foreign bytes");
    }
    assert_eq!(r.relay.stats().connections, n);
    drop(cs);
    r.until("all released", drained);
}

#[test]
fn connection_cap_closes_the_extra_clients_and_refuses_extra_channels() {
    let cfg = RelayConfig {
        max_connections: 3,
        ..RelayConfig::default()
    };
    let (mut r, addr) = rig(cfg, echo_guest());
    let mut cs: Vec<_> = (0..3).map(|_| client(addr)).collect();
    let mut tmp = Vec::new();
    r.until("three admitted", |r| {
        for c in &mut cs {
            nb_write(c, b"a", &mut 0);
        }
        r.relay.stats().connections == 3
    });
    let mut extra = client(addr);
    let mut state = Rd::Open;
    r.until("the fourth is closed", |_| {
        state = nb_read(&mut extra, &mut tmp, usize::MAX);
        state != Rd::Open
    });
    assert_eq!(r.link.live_connections(), 3);
    assert_eq!(
        r.link.open(PORT).err().unwrap().kind(),
        ErrorKind::WouldBlock
    );
    // A slot frees when one client leaves.
    drop(cs.pop());
    r.until("slot freed", |r| r.link.live_connections() == 2);
    assert!(r.link.open(PORT).is_ok());
}

#[test]
fn stop_listener_keeps_connections_and_closes_the_port() {
    let (mut r, addr) = rig(RelayConfig::default(), echo_guest());
    let mut c = client(addr);
    let (mut off, mut got) = (0, Vec::new());
    r.until("first echo", |_| {
        nb_write(&mut c, b"1", &mut off);
        nb_read(&mut c, &mut got, usize::MAX);
        got.len() == 1
    });
    r.link.stop_listener();
    assert!(TcpStream::connect_timeout(&addr, Duration::from_secs(2)).is_err());
    off = 0;
    r.until("echo after stop", |_| {
        nb_write(&mut c, b"2", &mut off);
        nb_read(&mut c, &mut got, usize::MAX);
        got.len() == 2
    });
    assert_eq!(got, b"12");
    // A listener can be started again, on a fresh port.
    let again = r.link.serve_loopback(0, PORT).unwrap();
    assert!(r.link.serve_loopback(0, PORT).is_err());
    drop(client(again));
}

#[test]
fn shutdown_resets_everything_and_refuses_new_work() {
    let (mut r, addr) = rig(RelayConfig::default(), echo_guest());
    let mut c = client(addr);
    let (mut off, mut got) = (0, Vec::new());
    r.until("established", |_| {
        nb_write(&mut c, b"1", &mut off);
        nb_read(&mut c, &mut got, usize::MAX);
        got.len() == 1
    });
    let mut ch = r.link.open(PORT).unwrap();
    r.link.shutdown();
    let mut state = Rd::Open;
    r.until("client closed and guest reset", |r| {
        state = nb_read(&mut c, &mut got, usize::MAX);
        state != Rd::Open && r.guest.conns.values().all(|g| g.closed)
    });
    r.until("released", drained);
    assert_eq!(ch.state(), ChannelState::Closed(CloseCause::Shutdown));
    assert!(ch.write(b"x").is_err());
    assert_eq!(
        r.link.open(PORT).err().unwrap().kind(),
        ErrorKind::BrokenPipe
    );
    assert!(r.link.serve_loopback(0, PORT).is_err());
    assert!(TcpStream::connect_timeout(&addr, Duration::from_secs(2)).is_err());
}

#[test]
fn pump_returns_at_once_with_nothing_to_do_and_with_a_stalled_client() {
    let (mut r, addr) = rig(small_cfg(), Guest::listening(PORT));
    for _ in 0..100 {
        r.pump();
    }
    let mut cs: Vec<_> = (0..8).map(|_| client(addr)).collect();
    // Clients that write a lot and read nothing: their socket writers block in the kernel.
    let up = pattern(1 << 20, 1);
    let mut offs = vec![0; cs.len()];
    r.guest.greeting = pattern(4 << 20, 2);
    r.settle(20);
    for _ in 0..300 {
        for (c, o) in cs.iter_mut().zip(&mut offs) {
            nb_write(c, &up, o);
        }
        r.tick();
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(
        r.max_pump < Duration::from_millis(250),
        "slowest pump: {:?}",
        r.max_pump
    );
}

#[test]
fn guest_channel_round_trip_and_clean_shutdown() {
    let mut r = Rig::new(RelayConfig::default(), echo_guest());
    let mut ch = r.link.open(PORT).unwrap();
    assert_eq!(ch.read(10).unwrap(), Some(Vec::new()));
    assert_eq!(ch.write(b"ping").unwrap(), 4);
    let mut got = Vec::new();
    r.until("echo", |_| {
        got.extend(ch.read(100).unwrap().unwrap());
        got.len() == 4
    });
    assert_eq!(got, b"ping");
    assert_eq!(ch.state(), ChannelState::Established);
    ch.shutdown().unwrap();
    assert!(ch.write(b"late").is_err());
    r.until("closed", |_| matches!(ch.state(), ChannelState::Closed(_)));
    assert_eq!(
        ch.state(),
        ChannelState::Closed(CloseCause::Guest(CloseReason::Shutdown))
    );
    assert_eq!(ch.read(10).unwrap(), None);
    r.until("guest saw the final RST", |r| {
        r.guest.conns.values().next().unwrap().closed
    });
    r.until("released", drained);
}

#[test]
fn guest_channel_write_is_bounded_and_dropping_it_resets() {
    let cfg = small_cfg();
    let mut g = Guest::listening(PORT);
    g.hold_rx = true;
    let mut r = Rig::new(cfg, g);
    let mut ch = r.link.open(PORT).unwrap();
    let data = pattern(8 << 20, 6);
    let (mut taken, mut quiet) = (0usize, 0);
    r.until("writes refused once the buffers are full", |_| {
        let n = if taken < data.len() {
            ch.write(&data[taken..]).unwrap()
        } else {
            0
        };
        taken += n;
        quiet = if n == 0 { quiet + 1 } else { 0 };
        quiet > 50
    });
    // relay buffer + the backend's outbox (MAX_OUTBOX, 1 MiB) + what the guest's credit window took
    assert!(taken < data.len(), "unbounded: {taken}");
    assert!(
        taken <= cfg.conn_buffer + (1 << 20) + GUEST_BUF as usize,
        "taken {taken}"
    );
    assert!(r.relay.stats().peak_per_direction <= cfg.conn_buffer);
    drop(ch);
    r.until("RST reached the guest", |r| {
        r.guest.conns.values().all(|c| c.closed)
    });
    r.until("released", drained);
}

#[test]
fn waker_is_coalesced_between_pumps() {
    let mut r = Rig::new(RelayConfig::default(), echo_guest());
    let mut ch = r.link.open(PORT).unwrap();
    assert_eq!(r.wakes.load(Ordering::SeqCst), 1);
    for _ in 0..50 {
        ch.write(b"x").unwrap();
    }
    assert_eq!(r.wakes.load(Ordering::SeqCst), 1);
    r.pump();
    ch.write(b"y").unwrap();
    assert_eq!(r.wakes.load(Ordering::SeqCst), 2);
}

#[test]
fn config_is_clamped() {
    let (r, _h) = hypervkit_guestlink::Relay::new(
        RelayConfig {
            max_connections: 100_000,
            conn_buffer: 1,
            ..RelayConfig::default()
        },
        std::sync::Arc::new(hypervkit_guestlink::NoopWaker),
    );
    assert_eq!(r.config().max_connections, MAX_RELAY_CONNECTIONS);
    assert_eq!(r.config().conn_buffer, MIN_CONN_BUFFER);
    let (r, _h) = hypervkit_guestlink::Relay::new(
        RelayConfig {
            max_connections: 0,
            conn_buffer: usize::MAX,
            ..RelayConfig::default()
        },
        std::sync::Arc::new(hypervkit_guestlink::NoopWaker),
    );
    assert_eq!(r.config().max_connections, 1);
    assert_eq!(r.config().conn_buffer, MAX_CONN_BUFFER);
}

/// One client at a time, so that whatever the first one still holds shows in what happens to the next.
fn one_client(guest: Guest) -> (Rig, TcpStream, SocketAddr) {
    let cfg = RelayConfig {
        max_connections: 1,
        conn_buffer: 4 * 1024 * 1024,
        ..RelayConfig::default()
    };
    let (mut r, addr) = rig(cfg, guest);
    let c = client(addr);
    r.until("connected", |r| r.relay.stats().connections == 1);
    (r, c, addr)
}

fn assert_refused_until_closed(r: &mut Rig, first: TcpStream, addr: SocketAddr) {
    r.until("the connection has ended", drained);
    r.settle(100);
    let mut next = client(addr);
    let mut got = Vec::new();
    r.until("the next client is turned away", |_| {
        nb_read(&mut next, &mut got, usize::MAX) != Rd::Open
    });
    assert_eq!(r.relay.stats().connections, 0);
    drop(first);
    r.settle(200);
    let _again = client(addr);
    r.until("a client is served once the first has closed", |r| {
        r.relay.stats().connections == 1
    });
}

/// A client that sends FIN and never reads, against a guest that answers with more than the kernel will buffer:
/// its writer thread blocks in `send`, which on Windows no `shutdown` of the socket ends.
#[cfg(windows)]
#[test]
fn a_client_that_never_reads_still_counts_after_its_connection_ends() {
    let mut guest = Guest::listening(PORT);
    guest.greeting = pattern(3 * 1024 * 1024, 5);
    guest.close_after_host_fin = true;
    let (mut r, c, addr) = one_client(guest);
    c.shutdown(Shutdown::Write).unwrap();
    assert_refused_until_closed(&mut r, c, addr);
}

/// The other thread: no `shutdown` ends a blocked `recv` on Windows either.
#[cfg(windows)]
#[test]
fn a_silent_client_still_counts_after_its_connection_ends() {
    let (mut r, mut c, addr) = one_client(echo_guest());
    let (mut off, mut got) = (0, Vec::new());
    r.until("the reader has read once", |_| {
        nb_write(&mut c, b"x", &mut off);
        nb_read(&mut c, &mut got, usize::MAX);
        got.len() == 1
    });
    // A `shutdown` that comes before the `recv` does end it: give the reader time to be back in one.
    std::thread::sleep(Duration::from_millis(500));
    r.guest.reset_all();
    assert_refused_until_closed(&mut r, c, addr);
}

//! The loopback relay over an `HvSockLink`, in process: local TCP clients on one side, a scripted agent on the
//! other that talks to the link only through `HvSockWire` (real type-21 and type-23 messages) and the link's peer
//! end. No partition, no `VMBus` channel and no process is started.

#![allow(clippy::cast_possible_truncation)]

use std::collections::{BTreeMap, VecDeque};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc;
use std::sync::{Arc, MutexGuard, PoisonError};

use super::*;
use crate::hvsock::{Half, HvConfig, ServiceId, State};
use crate::hvsock_link::{ConnId, HvSockLink, HvSockPeer};
use crate::hvsock_wire::{HvSockWire, Outbound, STATUS_REFUSED, decode_connect_request};
use crate::relay::{ACCEPT_SERIAL, accept_threads};
use hypervkit_agent_protocol::{self as frame, FrameReader, TYPE_HELLO};

const PORT: u32 = 0x4857;
const V52: u32 = 5 << 16 | 2;
const HELLO: &[u8] = br#"{"agent":"scripted-agent","version":2,"os":"scripted-os"}"#;

fn serial() -> MutexGuard<'static, ()> {
    ACCEPT_SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
}

fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(20);
    while !cond() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(2));
    }
}

/// Run `f` on a helper thread and fail, instead of hanging, if it takes longer than `limit`.
fn bounded<T: Send + 'static>(limit: Duration, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(limit)
        .expect("the call did not return within its bound (it is blocked)")
}

fn service() -> ServiceId {
    ServiceId::parse("91546693-5ed0-457d-a6fb-eb9646751e08").unwrap()
}

fn endpoint() -> ServiceId {
    ServiceId::parse("11111111-2222-3333-4444-555555555555").unwrap()
}

fn cfg() -> HvConfig {
    HvConfig::new(64 * 1024, 64 * 1024, 16 * 1024).unwrap()
}

fn pattern(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| ((i % 256) as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

/// What the scripted agent does.
#[derive(Clone, Default)]
struct Script {
    refuse: bool,
    echo: bool,
    /// Sent to the host right after the accept.
    greeting: Vec<u8>,
}

#[derive(Default)]
struct Seen {
    connects: AtomicUsize,
    closed: AtomicUsize,
    sent: AtomicUsize,
    received: Mutex<BTreeMap<ConnId, Vec<u8>>>,
}

impl Seen {
    fn received_total(&self) -> usize {
        lock_map(&self.received).values().map(Vec::len).sum()
    }
}

fn lock_map<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

struct AgentConn {
    out: VecDeque<u8>,
    closed: bool,
}

/// The agent thread. It reads nothing from the link except through the wire adapter and the peer end.
struct Agent {
    stop: Arc<AtomicBool>,
    /// While false the agent does not drain what the host wrote (a guest that has stopped reading).
    drain: Arc<AtomicBool>,
    seen: Arc<Seen>,
    thread: Option<JoinHandle<()>>,
}

impl Agent {
    fn spawn(link: &HvSockLink, script: Script) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let drain = Arc::new(AtomicBool::new(true));
        let seen = Arc::new(Seen::default());
        let (s, d, n) = (stop.clone(), drain.clone(), seen.clone());
        let mut wire = HvSockWire::new(link.peer(), V52, endpoint());
        let peer = link.peer();
        let thread = thread::spawn(move || run_agent(&s, &d, &n, &mut wire, &peer, &script));
        Self {
            stop,
            drain,
            seen,
            thread: Some(thread),
        }
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn run_agent(
    stop: &AtomicBool,
    drain: &AtomicBool,
    seen: &Seen,
    wire: &mut HvSockWire,
    peer: &HvSockPeer,
    script: &Script,
) {
    let mut conns: BTreeMap<ConnId, AgentConn> = BTreeMap::new();
    while !stop.load(Ordering::Acquire) {
        while let Some(o) = wire.next_outbound() {
            match o {
                Outbound::Request { id, message } => {
                    seen.connects.fetch_add(1, Ordering::AcqRel);
                    let (ids, _) = decode_connect_request(&message, V52).unwrap();
                    let status = if script.refuse { STATUS_REFUSED } else { 0 };
                    let result = crate::hvsock_wire::encode_connect_result(&ids, status);
                    if wire.on_message(&result).is_ok() && !script.refuse {
                        conns.insert(
                            id,
                            AgentConn {
                                out: script.greeting.iter().copied().collect(),
                                closed: false,
                            },
                        );
                    }
                }
                Outbound::Closed { id, .. } => {
                    seen.closed.fetch_add(1, Ordering::AcqRel);
                    conns.remove(&id);
                }
            }
        }
        let mut gone = Vec::new();
        for (id, c) in &mut conns {
            let mut drained = false;
            if drain.load(Ordering::Acquire) {
                match peer.recv(*id, 16 * 1024) {
                    Ok(d) if !d.is_empty() => {
                        lock_map(&seen.received)
                            .entry(*id)
                            .or_default()
                            .extend_from_slice(&d);
                        if script.echo {
                            c.out.extend(d);
                        }
                    }
                    Ok(_) => drained = true,
                    Err(_) => gone.push(*id),
                }
            }
            if !c.out.is_empty() {
                let chunk: Vec<u8> = c.out.iter().take(16 * 1024).copied().collect();
                match peer.send_some(*id, &chunk) {
                    Ok(n) => {
                        c.out.drain(..n);
                        seen.sent.fetch_add(n, Ordering::AcqRel);
                    }
                    Err(_) => gone.push(*id),
                }
            }
            // The host half closed and everything is echoed back: finish, as an agent that saw end of stream.
            if script.echo
                && !c.closed
                && c.out.is_empty()
                && peer.state(*id) == Ok(State::HalfClosed(Half::LocalDone))
                && drained
            {
                let _ = peer.close(*id, true);
                c.closed = true;
            }
        }
        for id in gone {
            conns.remove(&id);
        }
        thread::sleep(Duration::from_millis(1));
    }
}

/// Fields drop in order: the relay first, then the agent, then the link.
struct Rig {
    relay: HvSockRelay,
    agent: Agent,
    link: HvSockLink,
}

fn rig(script: Script, allow: bool, relay_cfg: HvSockRelayConfig) -> Rig {
    rig_with(script, allow, relay_cfg, 16)
}

fn rig_with(script: Script, allow: bool, relay_cfg: HvSockRelayConfig, link_max: usize) -> Rig {
    let link = HvSockLink::new(cfg(), link_max);
    if allow {
        link.allow(PORT, service());
    }
    let agent = Agent::spawn(&link, script);
    let relay = HvSockRelay::serve(Arc::new(link.clone()), 0, PORT, relay_cfg).unwrap();
    Rig { relay, agent, link }
}

fn echo() -> Script {
    Script {
        echo: true,
        ..Script::default()
    }
}

fn client(r: &Rig) -> TcpStream {
    let c = TcpStream::connect(r.relay.local_addr()).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    c.set_write_timeout(Some(Duration::from_secs(15))).unwrap();
    c
}

/// Read until end of stream or error; `true` for a normal end, `false` for a reset.
fn drain_to_end(c: &mut TcpStream) -> (Vec<u8>, bool) {
    let mut got = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match c.read(&mut buf) {
            Ok(0) => return (got, true),
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(e) => {
                assert!(
                    e.kind() != ErrorKind::WouldBlock && e.kind() != ErrorKind::TimedOut,
                    "the local socket was never closed: {e}"
                );
                return (got, false);
            }
        }
    }
}

fn read_exact_n(c: &mut TcpStream, n: usize) -> Vec<u8> {
    let mut got = vec![0u8; n];
    c.read_exact(&mut got).unwrap();
    got
}

#[test]
fn a_local_client_reaches_the_agent_and_reads_its_hello() {
    let _s = serial();
    let r = rig(
        Script {
            greeting: frame::encode(TYPE_HELLO, 0, HELLO).unwrap(),
            ..Script::default()
        },
        true,
        HvSockRelayConfig::default(),
    );
    let mut c = client(&r);
    let mut reader = FrameReader::new();
    let hello = loop {
        let mut b = [0u8; 256];
        let n = c.read(&mut b).unwrap();
        assert!(n > 0, "closed before the Hello");
        reader.push(&b[..n]).unwrap();
        if let Some(f) = reader.next_frame().unwrap() {
            break f;
        }
    };
    assert_eq!(hello.kind, TYPE_HELLO);
    assert_eq!(hello.payload, HELLO);
    assert_eq!(r.agent.seen.connects.load(Ordering::Acquire), 1);
    assert_eq!(r.relay.stats().accepted, 1);
    assert_eq!(r.link.stats().opened, 1);
}

#[test]
fn one_mebibyte_echoes_back_intact_and_a_half_close_ends_both_ways() {
    let _s = serial();
    let r = rig(echo(), true, HvSockRelayConfig::default());
    let mut c = client(&r);
    let up = pattern(1 << 20, 7);
    let mut w = c.try_clone().unwrap();
    let up2 = up.clone();
    let writer = thread::spawn(move || {
        w.write_all(&up2).unwrap();
        // The client's FIN: a half close of the channel, the echo keeps coming.
        w.shutdown(Shutdown::Write).unwrap();
    });
    let (got, clean) = drain_to_end(&mut c);
    writer.join().unwrap();
    assert!(clean, "the stream must end with a FIN, not a reset");
    assert_eq!(got.len(), up.len());
    assert!(got == up, "echoed bytes differ");
    wait_for("the connection to finish", || {
        r.relay.stats().completed == 1 && r.relay.live_connections() == 0
    });
    assert_eq!(r.relay.stats().aborted, 0);
    wait_for("the link to release it", || r.link.live_connections() == 0);
}

#[test]
fn a_half_close_reaches_the_agent_while_its_reply_still_flows() {
    let _s = serial();
    let r = rig(
        Script {
            greeting: b"late reply".to_vec(),
            ..Script::default()
        },
        true,
        HvSockRelayConfig::default(),
    );
    let mut c = client(&r);
    c.write_all(b"request").unwrap();
    c.shutdown(Shutdown::Write).unwrap();
    wait_for("the agent to see the half close", || {
        let seen = lock_map(&r.agent.seen.received);
        seen.values().any(|v| v == b"request")
            && r.link
                .peer()
                .state(1)
                .is_ok_and(|s| s == State::HalfClosed(Half::LocalDone))
    });
    // The reply written after the host's FIN still arrives.
    assert_eq!(read_exact_n(&mut c, 10), b"late reply");
    // The agent ends its side: the client sees the FIN.
    r.link.peer().close(1, true).unwrap();
    let (rest, clean) = drain_to_end(&mut c);
    assert_eq!(rest.len(), 0);
    assert!(clean);
}

#[test]
fn a_refusal_by_the_guest_closes_the_local_socket() {
    let _s = serial();
    let r = rig(
        Script {
            refuse: true,
            ..Script::default()
        },
        true,
        HvSockRelayConfig::default(),
    );
    let mut c = client(&r);
    let _ = c.write_all(b"hello?");
    let (got, _) = drain_to_end(&mut c);
    assert_eq!(got.len(), 0);
    wait_for("the connection to be counted aborted", || {
        r.relay.stats().aborted == 1
    });
    assert_eq!(r.relay.live_connections(), 0);
}

#[test]
fn an_empty_allow_list_reaches_nothing() {
    let _s = serial();
    let r = rig(echo(), false, HvSockRelayConfig::default());
    let mut c = client(&r);
    let _ = c.write_all(b"let me in");
    let (got, _) = drain_to_end(&mut c);
    assert_eq!(got.len(), 0);
    wait_for("the refusal to be counted", || {
        r.relay.stats().refused_by_link == 1
    });
    assert_eq!(r.link.stats().refused_not_allowed, 1);
    assert_eq!(r.link.stats().opened, 0);
    assert_eq!(r.agent.seen.connects.load(Ordering::Acquire), 0);
    assert_eq!(r.relay.stats().accepted, 0);
    assert_eq!(r.relay.live_connections(), 0);
}

#[test]
fn a_port_the_link_does_not_allow_is_refused_even_when_another_is() {
    let _s = serial();
    let link = HvSockLink::new(cfg(), 4);
    link.allow(PORT + 1, service());
    let _agent = Agent::spawn(&link, echo());
    let relay = HvSockRelay::serve(
        Arc::new(link.clone()),
        0,
        PORT,
        HvSockRelayConfig::default(),
    )
    .unwrap();
    let mut c = TcpStream::connect(relay.local_addr()).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    let (got, _) = drain_to_end(&mut c);
    assert_eq!(got.len(), 0);
    wait_for("the refusal", || relay.stats().refused_by_link == 1);
}

#[test]
fn only_loopback_addresses_can_be_bound() {
    let _s = serial();
    let link = HvSockLink::new(cfg(), 4);
    for text in ["0.0.0.0:0", "[::]:0", "192.0.2.1:0", "10.1.2.3:0"] {
        let addr: SocketAddr = text.parse().unwrap();
        let e = HvSockRelay::serve_on(
            Arc::new(link.clone()),
            addr,
            PORT,
            HvSockRelayConfig::default(),
        )
        .err()
        .unwrap_or_else(|| panic!("{text} was bound"));
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{text}");
    }
    let r = HvSockRelay::serve(Arc::new(link), 0, PORT, HvSockRelayConfig::default()).unwrap();
    assert!(r.local_addr().ip().is_loopback());
    assert!(!r.local_addr().ip().is_unspecified());
}

#[test]
fn the_connection_cap_closes_the_surplus_client_and_keeps_the_others() {
    let _s = serial();
    let r = rig(
        echo(),
        true,
        HvSockRelayConfig {
            max_connections: 2,
            ..HvSockRelayConfig::default()
        },
    );
    let mut a = client(&r);
    let mut b = client(&r);
    a.write_all(b"a").unwrap();
    b.write_all(b"b").unwrap();
    assert_eq!(read_exact_n(&mut a, 1), b"a");
    assert_eq!(read_exact_n(&mut b, 1), b"b");
    let mut over = client(&r);
    let (got, _) = drain_to_end(&mut over);
    assert_eq!(got.len(), 0);
    assert_eq!(r.relay.stats().refused_at_cap, 1);
    assert_eq!(r.relay.live_connections(), 2);
    // The two admitted clients are unaffected, and a freed slot is reusable.
    a.write_all(b"again").unwrap();
    assert_eq!(read_exact_n(&mut a, 5), b"again");
    drop(a);
    wait_for("the slot to be released", || {
        r.relay.live_connections() == 1
    });
    let mut d = client(&r);
    d.write_all(b"d").unwrap();
    assert_eq!(read_exact_n(&mut d, 1), b"d");
}

#[test]
fn the_links_own_cap_closes_the_client_and_is_counted() {
    let _s = serial();
    let r = rig_with(echo(), true, HvSockRelayConfig::default(), 1);
    let mut a = client(&r);
    a.write_all(b"x").unwrap();
    assert_eq!(read_exact_n(&mut a, 1), b"x");
    let mut b = client(&r);
    let (got, _) = drain_to_end(&mut b);
    assert_eq!(got.len(), 0);
    assert_eq!(r.relay.stats().refused_by_link, 1);
    assert_eq!(r.link.stats().refused_at_cap, 1);
}

#[test]
fn stop_with_connections_open_returns_and_closes_every_socket() {
    let _s = serial();
    let base = accept_threads();
    let mut r = rig(
        Script {
            greeting: pattern(1 << 20, 1),
            ..Script::default()
        },
        true,
        HvSockRelayConfig::default(),
    );
    r.agent.drain.store(false, Ordering::Release);
    assert_eq!(accept_threads(), base + 1);
    let mut clients: Vec<TcpStream> = (0..4).map(|_| client(&r)).collect();
    // Two are flooding a guest that does not read, the others are not reading the guest's stream.
    for c in clients.iter_mut().take(2) {
        c.set_write_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let junk = pattern(64 * 1024, 3);
        for _ in 0..64 {
            if c.write_all(&junk).is_err() {
                break;
            }
        }
    }
    wait_for("four live connections", || r.relay.live_connections() == 4);
    let (r, took) = bounded(Duration::from_secs(10), move || {
        let t = Instant::now();
        r.relay.stop();
        (r, t.elapsed())
    });
    assert!(took < Duration::from_secs(5), "stop took {took:?}");
    assert_eq!(r.relay.live_connections(), 0);
    assert_eq!(accept_threads(), base, "stop must join the accept thread");
    for c in &mut clients {
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let _ = drain_to_end(c);
    }
    wait_for("the link to release every channel", || {
        r.link.live_connections() == 0
    });
    // A second stop and the drop are no-ops.
    drop(r);
    assert_eq!(accept_threads(), base);
}

#[test]
fn many_connect_and_drop_cycles_leave_no_thread_or_slot() {
    let _s = serial();
    let base = accept_threads();
    {
        let mut r = rig(echo(), true, HvSockRelayConfig::default());
        for i in 0..150 {
            let mut c = TcpStream::connect(r.relay.local_addr()).unwrap();
            if i % 3 == 0 {
                let _ = c.write_all(b"x");
            }
            drop(c);
            if i % 10 == 0 {
                wait_for("slots to free", || r.relay.live_connections() < 8);
            }
        }
        wait_for("every connection to end", || {
            r.relay.live_connections() == 0
        });
        wait_for("the link to release every channel", || {
            r.link.live_connections() == 0
        });
        let s = r.relay.stats();
        assert_eq!(
            s.accepted + s.refused_at_cap + s.refused_by_link + s.setup_failed,
            150,
            "every client is accounted for: {s:?}"
        );
        assert_eq!(s.completed + s.aborted, s.accepted, "{s:?}");
        let r2 = bounded(Duration::from_secs(10), move || {
            r.relay.stop();
            r
        });
        assert_eq!(accept_threads(), base);
        assert_eq!(
            lock_map(&r2.relay.inner.conns).len(),
            0,
            "joined threads are not kept"
        );
    }
    assert_eq!(accept_threads(), base);
}

#[test]
fn a_client_that_never_reads_holds_the_guest_back_and_loses_nothing() {
    let _s = serial();
    let total = 6 << 20;
    let greeting = pattern(total, 5);
    let r = rig(
        Script {
            greeting: greeting.clone(),
            ..Script::default()
        },
        true,
        HvSockRelayConfig::default(),
    );
    let mut c = client(&r); // reads nothing until told
    let mut last = 0;
    let mut quiet = 0;
    wait_for("the guest to be stalled by back-pressure", || {
        let sent = r.agent.seen.sent.load(Ordering::Acquire);
        quiet = if sent == last && sent > 0 {
            quiet + 1
        } else {
            0
        };
        last = sent;
        quiet > 150
    });
    assert!(last < total, "the guest was never held back ({last} sent)");
    assert_eq!(
        r.relay.live_connections(),
        1,
        "a slow reader keeps its slot"
    );
    let mut got = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    while got.len() < total {
        let n = c.read(&mut buf).unwrap();
        assert!(n > 0, "ended early at {}", got.len());
        got.extend_from_slice(&buf[..n]);
    }
    assert!(got == greeting, "bytes differ or were reordered");
}

#[test]
fn a_flooding_client_is_held_by_the_budget_and_every_byte_arrives_later() {
    let _s = serial();
    let r = rig(Script::default(), true, HvSockRelayConfig::default());
    r.agent.drain.store(false, Ordering::Release);
    let mut c = client(&r);
    c.set_write_timeout(Some(Duration::from_millis(400)))
        .unwrap();
    let junk = pattern(64 * 1024, 9);
    let mut sent = 0usize;
    let mut blocked = false;
    while sent < 256 << 20 {
        match c.write(&junk) {
            Ok(n) => sent += n,
            Err(e) => {
                assert!(matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut
                ));
                blocked = true;
                break;
            }
        }
    }
    assert!(blocked, "the client was never held back ({sent} bytes)");
    // The guest was not reading, so nothing but the link's budget is in flight.
    assert_eq!(r.agent.seen.received_total(), 0);
    r.agent.drain.store(true, Ordering::Release);
    // A write that timed out may have been taken in part (the kernel decides), so the count is a bound: at
    // least what the client saw succeed, at most one more write. Then the stream must end and stay put.
    c.shutdown(Shutdown::Write).unwrap();
    wait_for("the agent to receive what the client sent", || {
        r.agent.seen.received_total() >= sent
    });
    thread::sleep(Duration::from_millis(300));
    let total = r.agent.seen.received_total();
    assert!(
        total >= sent && total <= sent + junk.len(),
        "{total} vs {sent}"
    );
    let got = lock_map(&r.agent.seen.received)
        .values()
        .next()
        .cloned()
        .unwrap();
    assert!(
        got.chunks(junk.len())
            .zip(std::iter::repeat(&junk))
            .all(|(g, j)| g == &j[..g.len()]),
        "bytes differ or were reordered"
    );
}

#[test]
fn a_client_that_closes_at_once_frees_its_channel_and_the_agent_hears_of_it() {
    let _s = serial();
    let r = rig(echo(), true, HvSockRelayConfig::default());
    for _ in 0..5 {
        drop(TcpStream::connect(r.relay.local_addr()).unwrap());
    }
    wait_for("every channel to be released", || {
        r.link.live_connections() == 0 && r.relay.live_connections() == 0
    });
    wait_for("the agent to hear of every release", || {
        r.agent.seen.closed.load(Ordering::Acquire) == 5
    });
    assert_eq!(r.relay.stats().accepted, 5);
}

#[test]
fn a_hostile_client_does_not_starve_a_polite_one() {
    let _s = serial();
    let r = rig(echo(), true, HvSockRelayConfig::default());
    // A client that floods and never reads.
    let mut hostile = client(&r);
    hostile
        .set_write_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let junk = pattern(64 * 1024, 2);
    for _ in 0..200 {
        if hostile.write_all(&junk).is_err() {
            break;
        }
    }
    let mut polite = client(&r);
    let msg = pattern(100_000, 4);
    let mut w = polite.try_clone().unwrap();
    let m2 = msg.clone();
    let t = thread::spawn(move || w.write_all(&m2).unwrap());
    assert!(read_exact_n(&mut polite, msg.len()) == msg);
    t.join().unwrap();
    assert!(r.relay.live_connections() >= 1);
}

// --- relay hardening (F7): the idle back-off ---
#[test]
fn an_idle_pause_doubles_to_its_cap_and_a_progress_turn_resets_it() {
    let mut nap = IDLE;
    let mut seen = Vec::new();
    for _ in 0..6 {
        nap = next_nap(nap, false);
        seen.push(nap);
    }
    assert_eq!(seen[0], Duration::from_millis(2));
    assert_eq!(seen[1], Duration::from_millis(4));
    assert_eq!(seen[2], Duration::from_millis(8));
    assert_eq!(seen[3], IDLE_MAX);
    assert_eq!(seen[5], IDLE_MAX);
    assert_eq!(next_nap(IDLE_MAX, true), IDLE);
}
// --- end relay hardening ---

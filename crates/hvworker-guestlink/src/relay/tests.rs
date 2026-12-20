//! `Listener::stop` and the accept thread's life: a stuck accept thread must not hang `stop`, `stop_listener`
//! or `Drop`, and a listener that is created and dropped must not leave a thread behind.

use std::sync::mpsc;
use std::sync::{MutexGuard, PoisonError};

use super::*;
use crate::waker::NoopWaker;

/// The accept-thread counter is global, so the tests that read it run one at a time (the Hyper-V socket relay's
/// tests share this lock).
fn serial() -> MutexGuard<'static, ()> {
    ACCEPT_SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
}

fn threads() -> usize {
    ACCEPT_THREADS.load(Ordering::Acquire)
}

fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(10);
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

fn relay() -> (Relay, LinkHandle) {
    Relay::new(RelayConfig::default(), Arc::new(NoopWaker))
}

/// An address nothing listens on: connecting to it fails at once, so the wake-up never reaches the thread.
fn dead_addr() -> SocketAddr {
    let l = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
    l.local_addr().unwrap()
}

/// A listener whose accept thread is parked on a channel and ignores the stop flag until `release` is
/// sent: the state a lost wake-up leaves behind. Counted like a real accept thread.
fn stuck_listener() -> (Listener, mpsc::Sender<()>) {
    let (release, parked) = mpsc::channel::<()>();
    let guard = AcceptGuard::new();
    let thread = thread::spawn(move || {
        let _guard = guard;
        let _ = parked.recv();
    });
    let l = Listener {
        addr: dead_addr(),
        stop: Arc::new(AtomicBool::new(false)),
        thread: Some(thread),
    };
    (l, release)
}

fn rebindable(addr: SocketAddr) -> bool {
    TcpListener::bind(addr).is_ok()
}

#[test]
fn stop_detaches_a_stuck_accept_thread_instead_of_joining_it() {
    let _s = serial();
    let base = threads();
    let (mut l, release) = stuck_listener();
    assert_eq!(threads(), base + 1);
    let started = Instant::now();
    let (mut l, joined) = bounded(Duration::from_secs(8), move || {
        let joined = l.stop();
        (l, joined)
    });
    assert!(!joined, "a parked thread cannot have been joined");
    assert!(
        started.elapsed() >= Duration::from_secs(1),
        "gave up before retrying for the deadline"
    );
    assert!(l.stop.load(Ordering::Acquire), "the flag must be raised");
    // Idempotent: the handle is gone, so a second stop has nothing to wait for.
    let again = Instant::now();
    assert!(l.stop());
    assert!(again.elapsed() < Duration::from_millis(500));
    // The detached thread is still counted until it really exits, then not.
    assert_eq!(threads(), base + 1);
    release.send(()).unwrap();
    wait_for("the detached thread to exit", || threads() == base);
}

#[test]
fn stop_retries_the_wake_up_until_one_lands() {
    let _s = serial();
    let (release, parked) = mpsc::channel::<()>();
    let thread = thread::spawn(move || {
        let _ = parked.recv();
    });
    let mut l = Listener {
        addr: dead_addr(),
        stop: Arc::new(AtomicBool::new(false)),
        thread: Some(thread),
    };
    let mut calls = 0;
    // The first two wake-ups are lost; the third gets through.
    let joined = l.stop_within(Duration::from_secs(5), &mut || {
        calls += 1;
        if calls == 3 {
            release.send(()).unwrap();
        }
    });
    assert!(joined);
    assert!(calls >= 3, "gave up after {calls} wake-ups");
}

#[test]
fn stop_after_the_thread_already_ended_joins_at_once() {
    let _s = serial();
    let thread = thread::spawn(|| {});
    wait_for("the thread to end", || thread.is_finished());
    let mut l = Listener {
        addr: dead_addr(),
        stop: Arc::new(AtomicBool::new(false)),
        thread: Some(thread),
    };
    let started = Instant::now();
    let mut wakes = 0;
    assert!(l.stop_within(Duration::from_secs(5), &mut || wakes += 1));
    assert_eq!(wakes, 0, "no wake-up is needed for a finished thread");
    assert!(started.elapsed() < Duration::from_millis(500));
    assert!(l.stop());
}

#[test]
fn relay_drop_does_not_hang_on_a_stuck_accept_thread() {
    let _s = serial();
    let base = threads();
    let (rel, _link) = relay();
    let (l, release) = stuck_listener();
    *lock(&rel.shared.listener) = Some(l);
    bounded(Duration::from_secs(8), move || drop(rel));
    assert_eq!(
        threads(),
        base + 1,
        "the stuck thread is detached, not lost"
    );
    release.send(()).unwrap();
    wait_for("the detached thread to exit", || threads() == base);
}

#[test]
fn stop_listener_twice_and_after_shutdown_is_harmless() {
    let _s = serial();
    let base = threads();
    let (rel, link) = relay();
    let addr = link.serve_loopback(0, 5000).unwrap();
    assert_eq!(threads(), base + 1);
    bounded(Duration::from_secs(8), {
        let link = link.clone();
        move || {
            link.stop_listener();
            link.stop_listener();
            link.shutdown();
            link.shutdown();
        }
    });
    assert_eq!(threads(), base, "stop joins the accept thread");
    assert!(rebindable(addr), "the listening socket is closed");
    drop(rel);
    assert_eq!(threads(), base);
}

#[test]
fn many_listeners_created_and_dropped_leave_no_thread_behind() {
    let _s = serial();
    let base = threads();
    for i in 0..150 {
        let (rel, link) = relay();
        let addr = link.serve_loopback(0, 5000).unwrap();
        if i % 3 == 0 {
            link.stop_listener();
        }
        if i % 5 == 0 {
            let _ = TcpStream::connect(addr);
        }
        bounded(Duration::from_secs(8), move || drop(rel));
        assert_eq!(threads(), base, "iteration {i} left an accept thread");
        assert!(rebindable(addr), "iteration {i} left the port bound");
    }
}

#[test]
fn stop_under_a_connection_flood_is_bounded() {
    let _s = serial();
    let base = threads();
    let (rel, link) = relay();
    let addr = link.serve_loopback(0, 5000).unwrap();
    let flooding = Arc::new(AtomicBool::new(true));
    let flooders: Vec<_> = (0..4)
        .map(|_| {
            let flooding = flooding.clone();
            thread::spawn(move || {
                let mut held = Vec::new();
                while flooding.load(Ordering::Acquire) {
                    if let Ok(s) = TcpStream::connect_timeout(&addr, Duration::from_millis(100)) {
                        held.push(s);
                    }
                    if held.len() > 64 {
                        held.remove(0);
                    }
                }
            })
        })
        .collect();
    thread::sleep(Duration::from_millis(100));
    let started = Instant::now();
    bounded(Duration::from_secs(8), {
        let link = link.clone();
        move || {
            link.stop_listener();
            link.stop_listener();
        }
    });
    assert!(started.elapsed() < Duration::from_secs(5));
    flooding.store(false, Ordering::Release);
    for f in flooders {
        f.join().unwrap();
    }
    assert_eq!(threads(), base);
    drop(rel);
}

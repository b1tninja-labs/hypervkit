//! The bounded buffers shared between the monitor (through [`crate::Relay::pump`]) and the threads that serve a
//! local client. Locks are held for a few instructions and never across I/O.

use std::collections::VecDeque;
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use crate::channel::CloseCause;
use crate::relay::Listener;
use crate::waker::Waker;

/// Largest piece a socket thread reads or writes at once.
pub(crate) const CHUNK: usize = 16 * 1024;

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// State common to a relay, its handles and its threads.
pub(crate) struct Shared {
    waker: Arc<dyn Waker>,
    wake_pending: AtomicBool,
    live: AtomicUsize,
    /// Local clients with a socket thread that has not returned. It can outlive the connection: see [`SocketSlot`].
    socket_clients: AtomicUsize,
    pub(crate) max_connections: usize,
    pub(crate) conn_buffer: usize,
    pub(crate) shutdown: AtomicBool,
    pub(crate) opens: Mutex<VecDeque<Arc<Pipe>>>,
    pub(crate) listener: Mutex<Option<Listener>>,
}

impl Shared {
    pub(crate) fn new(waker: Arc<dyn Waker>, max_connections: usize, conn_buffer: usize) -> Self {
        Self {
            waker,
            wake_pending: AtomicBool::new(false),
            live: AtomicUsize::new(0),
            socket_clients: AtomicUsize::new(0),
            max_connections,
            conn_buffer,
            shutdown: AtomicBool::new(false),
            opens: Mutex::new(VecDeque::new()),
            listener: Mutex::new(None),
        }
    }

    /// Wake the monitor unless a wake is already pending since the last pump.
    pub(crate) fn wake(&self) {
        if !self.wake_pending.swap(true, Ordering::AcqRel) {
            self.waker.wake();
        }
    }

    pub(crate) fn clear_wake(&self) {
        self.wake_pending.store(false, Ordering::Release);
    }

    pub(crate) fn live(&self) -> usize {
        self.live.load(Ordering::Acquire)
    }

    pub(crate) fn release(&self) {
        self.live.fetch_sub(1, Ordering::AcqRel);
    }

    /// Reserve a connection slot and queue a new pipe for the monitor.
    pub(crate) fn open_pipe(self: &Arc<Self>, guest_port: u32) -> std::io::Result<Arc<Pipe>> {
        use std::io::{Error, ErrorKind};
        if self.shutdown.load(Ordering::Acquire) {
            return Err(Error::new(ErrorKind::BrokenPipe, "relay shut down"));
        }
        let mut n = self.live.load(Ordering::Acquire);
        loop {
            if n >= self.max_connections {
                return Err(Error::new(
                    ErrorKind::WouldBlock,
                    "relay connection cap reached",
                ));
            }
            match self
                .live
                .compare_exchange(n, n + 1, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => break,
                Err(now) => n = now,
            }
        }
        let pipe = Arc::new(Pipe::new(self.clone(), guest_port));
        {
            let mut opens = lock(&self.opens);
            // Checked again under the lock: the shutdown flag is set before the final drain of this queue, so
            // a pipe pushed after that drain would never be finished and its slot never released.
            if self.shutdown.load(Ordering::Acquire) {
                drop(opens);
                let mut st = pipe.lock();
                pipe.finish(&mut st, CloseCause::Shutdown);
                return Err(Error::new(ErrorKind::BrokenPipe, "relay shut down"));
            }
            opens.push_back(pipe.clone());
        }
        self.wake();
        Ok(pipe)
    }
}

/// A local client's claim on the thread cap, held by both of its socket threads until each returns.
///
/// Apart from the connection slot, which the monitor frees when the connection ends: on Windows no `shutdown` ends a
/// blocked `recv` or `send`, so a client that neither reads nor closes keeps its threads and buffers after that.
pub(crate) struct SocketSlot(Arc<Shared>);

impl SocketSlot {
    /// `None` when [`Shared::max_connections`] clients still have threads.
    pub(crate) fn reserve(shared: &Arc<Shared>) -> Option<Self> {
        let mut n = shared.socket_clients.load(Ordering::Acquire);
        loop {
            if n >= shared.max_connections {
                return None;
            }
            match shared.socket_clients.compare_exchange(
                n,
                n + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(now) => n = now,
            }
        }
        Some(Self(shared.clone()))
    }
}

impl Drop for SocketSlot {
    fn drop(&mut self) {
        self.0.socket_clients.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Whether the guest has answered the connection request.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Phase {
    Connecting,
    Established,
}

#[allow(clippy::struct_excessive_bools)] // independent flags set by different threads, each on its own
pub(crate) struct St {
    /// Local to guest, waiting for `VsockBackend::send`.
    pub(crate) to_guest: VecDeque<u8>,
    /// Guest to local, waiting for the socket writer or `GuestChannel::read`.
    pub(crate) from_guest: VecDeque<u8>,
    /// The local side will write no more (FIN or `shutdown`).
    pub(crate) local_eof: bool,
    /// The local side reset or failed, or the channel was dropped without `shutdown`.
    pub(crate) local_gone: bool,
    /// The relay was shut down.
    pub(crate) abort: bool,
    pub(crate) phase: Phase,
    /// The guest will send no more; `from_guest` holds the rest.
    pub(crate) guest_eof: bool,
    /// The guest receives no more; `to_guest` is discarded.
    pub(crate) no_more_to_guest: bool,
    /// The channel was dropped after `shutdown`: guest bytes are discarded, not buffered.
    pub(crate) reader_gone: bool,
    pub(crate) end: Option<CloseCause>,
    pub(crate) peak_to: usize,
    pub(crate) peak_from: usize,
}

impl St {
    /// The relay must reset the vsock connection.
    pub(crate) fn must_abort(&self) -> bool {
        self.abort || self.local_gone
    }

    /// Nothing more will ever be read from the local side.
    fn reader_done(&self) -> bool {
        self.must_abort() || self.end.is_some() || self.local_eof || self.no_more_to_guest
    }

    pub(crate) fn note_peaks(&mut self) {
        self.peak_to = self.peak_to.max(self.to_guest.len());
        self.peak_from = self.peak_from.max(self.from_guest.len());
    }
}

/// What the socket writer should do next.
pub(crate) enum Job {
    Data(Vec<u8>),
    Fin,
    Stop,
}

pub(crate) struct Pipe {
    pub(crate) shared: Arc<Shared>,
    pub(crate) guest_port: u32,
    pub(crate) cap: usize,
    st: Mutex<St>,
    reader_cv: Condvar,
    writer_cv: Condvar,
    sockets: Mutex<Vec<TcpStream>>,
}

impl Pipe {
    fn new(shared: Arc<Shared>, guest_port: u32) -> Self {
        let cap = shared.conn_buffer;
        Self {
            shared,
            guest_port,
            cap,
            st: Mutex::new(St {
                to_guest: VecDeque::new(),
                from_guest: VecDeque::new(),
                local_eof: false,
                local_gone: false,
                abort: false,
                phase: Phase::Connecting,
                guest_eof: false,
                no_more_to_guest: false,
                reader_gone: false,
                end: None,
                peak_to: 0,
                peak_from: 0,
            }),
            reader_cv: Condvar::new(),
            writer_cv: Condvar::new(),
            sockets: Mutex::new(Vec::new()),
        }
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, St> {
        lock(&self.st)
    }

    pub(crate) fn add_socket(&self, s: TcpStream) {
        lock(&self.sockets).push(s);
    }

    pub(crate) fn kill_sockets(&self, how: Shutdown) {
        for s in lock(&self.sockets).iter() {
            let _ = s.shutdown(how);
        }
    }

    pub(crate) fn notify_all(&self) {
        self.reader_cv.notify_all();
        self.writer_cv.notify_all();
    }

    /// Monitor side: end the pipe. Idempotent. A clean end keeps `from_guest` for delivery; anything else drops
    /// both buffers and closes the sockets.
    pub(crate) fn finish(&self, st: &mut St, cause: CloseCause) {
        if st.end.is_some() {
            return;
        }
        st.end = Some(cause);
        st.guest_eof = true;
        st.note_peaks();
        st.to_guest.clear();
        if cause.is_clean() {
            self.kill_sockets(Shutdown::Read);
        } else {
            st.from_guest.clear();
            self.kill_sockets(Shutdown::Both);
        }
        self.notify_all();
        self.shared.release();
    }

    /// A socket thread or channel: the local side is gone. Wakes the monitor so it sends RST.
    pub(crate) fn local_gone(&self) {
        {
            let mut st = self.lock();
            if st.end.is_some() {
                return;
            }
            st.local_gone = true;
        }
        self.notify_all();
        self.shared.wake();
    }

    /// The channel was dropped after a shutdown. Wakes the monitor so it starts the idle clock.
    pub(crate) fn reader_gone(&self) {
        {
            let mut st = self.lock();
            st.reader_gone = true;
            st.from_guest.clear();
        }
        self.notify_all();
        self.shared.wake();
    }

    pub(crate) fn local_eof(&self) {
        self.lock().local_eof = true;
        self.notify_all();
        self.shared.wake();
    }

    /// Append local bytes (at most the room left) and wake the monitor. Returns how many were taken.
    pub(crate) fn push_to_guest(&self, data: &[u8]) -> usize {
        let n = {
            let mut st = self.lock();
            let room = self.cap.saturating_sub(st.to_guest.len());
            let n = room.min(data.len());
            st.to_guest.extend(&data[..n]);
            st.note_peaks();
            n
        };
        if n > 0 {
            self.shared.wake();
        }
        n
    }

    /// Reader thread: block until there is room to read into. `None` when no more local bytes can be used.
    pub(crate) fn wait_room(&self) -> Option<usize> {
        let st = self
            .reader_cv
            .wait_while(self.lock(), |st| {
                !st.reader_done() && st.to_guest.len() >= self.cap
            })
            .unwrap_or_else(PoisonError::into_inner);
        if st.reader_done() {
            None
        } else {
            Some(self.cap - st.to_guest.len())
        }
    }

    /// Writer thread: block until there is something to do.
    pub(crate) fn next_job(&self) -> Job {
        let st = self
            .writer_cv
            .wait_while(self.lock(), |st| {
                !st.must_abort() && st.from_guest.is_empty() && !st.guest_eof && st.end.is_none()
            })
            .unwrap_or_else(PoisonError::into_inner);
        if st.must_abort() || st.end.is_some_and(|c| !c.is_clean()) {
            return Job::Stop;
        }
        if st.from_guest.is_empty() {
            return Job::Fin;
        }
        let n = st.from_guest.len().min(CHUNK);
        Job::Data(st.from_guest.iter().take(n).copied().collect())
    }

    /// Writer thread: `n` bytes of the last [`Job::Data`] reached the socket.
    pub(crate) fn wrote(&self, n: usize) {
        {
            let mut st = self.lock();
            let n = n.min(st.from_guest.len());
            st.from_guest.drain(..n);
        }
        self.shared.wake();
    }
}

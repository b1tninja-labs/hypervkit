//! A test-only "driver" that finds a virtio-pci device the way Linux does and brings it up
//! (`virtio:virtio-1.4§3.1.1`, `virtio:virtio-1.4§4.1`), against a `PciBus` reached through configuration
//! mechanism #1 (ports 0xCF8/0xCFC) and a `VecMemory` guest. The PCI-level steps (BAR sizing, capability walk,
//! MSI-X programming) follow what the Linux PCI core and `virtio_pci_modern` do, from the author's knowledge of
//! the kernel: that part is unconfirmed, the kernel source is not in the catalogue.
#![allow(clippy::cast_possible_truncation, clippy::missing_panics_doc)]
#![allow(clippy::assert_is_empty, clippy::doc_markdown, clippy::unused_self)]

use hvworker_virtio::GuestMemory;
use hvworker_virtio::mmio::{F_EVENT_IDX, F_INDIRECT_DESC, F_VERSION_1, status};
use hvworker_virtio::pci::common;
use hvworker_virtio::queue::DESC_F_WRITE;
use hvworker_virtio::vsock::{self, CloseReason, ConnId, ConnState, VsockDevice, VsockHdr};

// The shared driver. `#[path]` because a module named `common` would collide with `hvworker_virtio::pci::common`.
#[path = "common/mod.rs"]
mod virtio_driver;
use virtio_driver::World;

// This device's queues have 16 entries and its guest is 0x40000 bytes: the driver's defaults are 8 and 0x20000.
const QSIZE: u16 = 16;
const MEM_LEN: usize = 0x40000;
const RX: usize = vsock::RXQ as usize;
const TX: usize = vsock::TXQ as usize;
const EV: usize = vsock::EVENTQ as usize;
const GCID: u64 = 3;
const GBUF: u32 = 4096;
const WANT: u64 = F_VERSION_1 | vsock::F_STREAM | vsock::F_NO_IMPLIED_STREAM;
const RXBUF: u32 = 4096;
const TX_AT: u64 = 0x20000;

type Pkt = (VsockHdr, Vec<u8>);

/// A guest header towards the host (`src_cid` the guest, `dst_cid` the host, stream type, 4096-byte buffer).
fn ghdr(op: u16, sp: u32, dp: u32) -> VsockHdr {
    VsockHdr {
        src_cid: GCID,
        dst_cid: vsock::HOST_CID,
        src_port: sp,
        dst_port: dp,
        ty: vsock::TYPE_STREAM,
        op,
        buf_alloc: GBUF,
        ..VsockHdr::default()
    }
}

/// The test "guest": a vsock driver over a [`World`].
struct G {
    w: World<VsockDevice>,
    tx_n: usize,
    rx_n: usize,
    ev_n: usize,
}

impl G {
    /// Enumerate, bring up with MSI-X (vector 0 config, 1 rx, 2 tx, 3 event) and give the device `rx` receive
    /// buffers of 4096 bytes.
    fn new(rx: usize) -> Self {
        let mut w = World::with_geometry(VsockDevice::new(QSIZE, GCID).unwrap(), QSIZE, MEM_LEN);
        w.enumerate(0x1040 + vsock::DEVICE_ID as u16);
        w.enable_msix();
        w.bring_up(WANT, 3);
        let mut g = Self {
            w,
            tx_n: 0,
            rx_n: 0,
            ev_n: 0,
        };
        g.post_rx(rx);
        g
    }

    fn host(&mut self) -> &mut vsock::VsockBackend {
        self.w.dev.device_mut().backend_mut()
    }

    fn post_rx(&mut self, n: usize) {
        for _ in 0..n {
            let i = (self.rx_n % usize::from(QSIZE)) as u16;
            self.w.put_desc(
                RX,
                u64::from(i),
                0x10000 + u64::from(i) * 0x1000,
                RXBUF,
                DESC_F_WRITE,
                0,
            );
            self.w.publish(RX, i);
            self.rx_n += 1;
        }
    }

    /// Pump the device and take every packet it delivered, reposting each buffer afterwards.
    fn collect(&mut self) -> Vec<Pkt> {
        self.w.pump();
        let mut out = Vec::new();
        while let Some((id, len)) = self.w.take_used(RX) {
            let at = 0x10000 + u64::from(id) * 0x1000;
            let hdr = VsockHdr::parse(&self.w.mem_bytes(at, vsock::HDR_LEN).try_into().unwrap());
            assert_eq!(len as usize, vsock::HDR_LEN + hdr.len as usize);
            let data = self
                .w
                .mem_bytes(at + vsock::HDR_LEN as u64, hdr.len as usize);
            out.push((hdr, data));
            self.w
                .put_desc(RX, u64::from(id), at, RXBUF, DESC_F_WRITE, 0);
            self.w.publish(RX, id as u16);
        }
        out
    }

    /// Transmit one packet: header in one descriptor, payload in a second.
    fn tx(&mut self, mut hdr: VsockHdr, payload: &[u8]) {
        hdr.len = payload.len() as u32;
        let slot = (self.tx_n % 8) as u64;
        let at = TX_AT + slot * 0x1000;
        assert!(self.w.mem.write(at, &hdr.to_bytes()));
        let head = (slot * 2) as u16;
        if payload.is_empty() {
            self.w.put_desc(TX, u64::from(head), at, 44, 0, 0);
        } else {
            assert!(self.w.mem.write(at + 0x100, payload));
            self.w.put_desc(TX, u64::from(head), at, 44, 1, head + 1);
            self.w.put_desc(
                TX,
                u64::from(head) + 1,
                at + 0x100,
                payload.len() as u32,
                0,
                0,
            );
        }
        self.w.publish(TX, head);
        self.w.kick(TX);
        assert_eq!(self.w.take_used(TX), Some((u32::from(head), 0)));
        self.tx_n += 1;
    }

    /// Transmit and return what the device sent back as a consequence.
    fn tx_collect(&mut self, hdr: VsockHdr, payload: &[u8]) -> Vec<Pkt> {
        self.tx(hdr, payload);
        self.collect()
    }

    /// One raw single-descriptor transmit, for malformed packets.
    fn raw_tx(&mut self, bytes: &[u8], len: u32, write: bool) {
        assert!(self.w.mem.write(TX_AT, bytes));
        let flags = if write { DESC_F_WRITE } else { 0 };
        self.w.put_desc(TX, 0, TX_AT, len, flags, 0);
        self.w.publish(TX, 0);
        self.w.kick(TX);
    }

    fn needs_reset(&mut self) -> bool {
        self.w.get_status() & status::DEVICE_NEEDS_RESET != 0
    }

    /// Open a connection from guest port `gp` to host port `hp` (a listener must exist) and accept it.
    fn connect(&mut self, gp: u32, hp: u32) -> ConnId {
        let r = self.tx_collect(ghdr(vsock::OP_REQUEST, gp, hp), &[]);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].0.op, vsock::OP_RESPONSE);
        self.host().accept(hp).unwrap()
    }

    /// A connection whose RESPONSE went out in a header-sized buffer (descriptor 0).
    fn connect_with_small_rx(&mut self) -> ConnId {
        self.tx(ghdr(vsock::OP_REQUEST, GUEST_PORT, HOST_PORT), &[]);
        self.w.put_desc(RX, 0, 0x10000, 44, DESC_F_WRITE, 0);
        self.w.publish(RX, 0);
        self.w.pump();
        assert!(!self.needs_reset(), "44 bytes carry a control packet");
        assert_eq!(self.w.take_used(RX), Some((0, 44)));
        self.host().accept(HOST_PORT).unwrap()
    }

    fn post_event(&mut self, len: u32) {
        let i = (self.ev_n % usize::from(QSIZE)) as u16;
        self.w.put_desc(
            EV,
            u64::from(i),
            0x30000 + u64::from(i) * 16,
            len,
            DESC_F_WRITE,
            0,
        );
        self.w.publish(EV, i);
        self.ev_n += 1;
        self.w.kick(EV);
    }

    fn take_event(&mut self) -> Option<u32> {
        let (id, len) = self.w.take_used(EV)?;
        assert_eq!(len, 4);
        let b = self.w.mem_bytes(0x30000 + u64::from(id) * 16, 4);
        Some(u32::from_le_bytes(b.try_into().unwrap()))
    }
}

fn ops(p: &[Pkt]) -> Vec<u16> {
    p.iter().map(|(h, _)| h.op).collect()
}

const HOST_PORT: u32 = 1234;
const GUEST_PORT: u32 = 5000;

#[test]
fn the_driver_finds_the_socket_device_and_reads_the_guest_cid() {
    let mut w = World::with_geometry(VsockDevice::new(QSIZE, GCID).unwrap(), QSIZE, MEM_LEN);
    w.enumerate(0x1053);
    assert_eq!(w.caps.msix_size, 4, "config + rx, tx, event");
    assert_eq!(w.cfg_read(0x08, 4) >> 8, 0x07_80_00);
    w.set_status(0);
    w.set_status(status::ACKNOWLEDGE | status::DRIVER);
    assert_eq!(
        w.offered(),
        F_VERSION_1 | vsock::F_STREAM | vsock::F_NO_IMPLIED_STREAM | F_INDIRECT_DESC | F_EVENT_IDX,
        "SEQPACKET is not offered"
    );
    assert_eq!(w.c_read(common::NUM_QUEUES, 2), 3);
    w.bring_up(WANT, 3);
    let d = w.caps.device;
    let cid = w.bar_read(d, 4) | w.bar_read(d + 4, 4) << 32;
    assert_eq!(cid, GCID);
}

#[test]
fn a_guest_connects_to_a_host_listener_sends_data_both_ways_and_disconnects_cleanly() {
    let mut g = G::new(8);
    g.host().listen(HOST_PORT).unwrap();
    assert_eq!(
        g.host().listen(HOST_PORT).unwrap_err(),
        vsock::VsockError::PortInUse
    );

    // REQUEST, RESPONSE.
    let r = g.tx_collect(ghdr(vsock::OP_REQUEST, GUEST_PORT, HOST_PORT), &[]);
    assert_eq!(r.len(), 1);
    let h = r[0].0;
    assert_eq!(
        (h.op, h.ty, h.src_cid, h.dst_cid, h.src_port, h.dst_port),
        (
            vsock::OP_RESPONSE,
            vsock::TYPE_STREAM,
            2,
            GCID,
            HOST_PORT,
            GUEST_PORT
        )
    );
    assert_eq!((h.len, h.flags), (0, 0));
    assert_eq!((h.buf_alloc, h.fwd_cnt), (vsock::DEFAULT_BUF_ALLOC, 0));
    assert_eq!(
        g.w.irqs,
        [g.w.msg(2), g.w.msg(1)],
        "the tx buffer returns on vector 2, the RESPONSE arrives on rx vector 1"
    );
    let id = g.host().accept(HOST_PORT).expect("accept queue");
    assert_eq!(g.host().accept(HOST_PORT), None);
    assert_eq!(g.host().state(id), Some(ConnState::Established));
    let info = g.host().info(id).unwrap();
    assert_eq!((info.guest_port, info.host_port), (GUEST_PORT, HOST_PORT));
    assert_eq!(
        info.peer_free, GBUF,
        "the guest's REQUEST carried its credit"
    );

    // Guest to host.
    let r = g.tx_collect(ghdr(vsock::OP_RW, GUEST_PORT, HOST_PORT), b"hello");
    assert!(
        r.is_empty(),
        "no reply to data, no credit update for 5 bytes"
    );
    assert_eq!(g.host().recv(id).unwrap(), b"hello");
    assert_eq!(g.host().recv(id).unwrap(), b"");

    // Host to guest; the header carries the host's fwd_cnt (5 consumed).
    assert_eq!(g.host().send(id, b"world!").unwrap(), 6);
    let r = g.collect();
    assert_eq!(r.len(), 1);
    assert_eq!((r[0].0.op, r[0].0.len), (vsock::OP_RW, 6));
    assert_eq!(r[0].1, b"world!");
    assert_eq!(
        (r[0].0.buf_alloc, r[0].0.fwd_cnt),
        (vsock::DEFAULT_BUF_ALLOC, 5)
    );
    assert_eq!(g.host().info(id).unwrap().tx_cnt, 6);

    // Guest closes: SHUTDOWN(both), the host answers RST.
    let mut sh = ghdr(vsock::OP_SHUTDOWN, GUEST_PORT, HOST_PORT);
    sh.flags = vsock::SHUTDOWN_RECEIVE | vsock::SHUTDOWN_SEND;
    sh.fwd_cnt = 6;
    let r = g.tx_collect(sh, &[]);
    assert_eq!(ops(&r), [vsock::OP_RST]);
    assert_eq!((r[0].0.src_port, r[0].0.dst_port), (HOST_PORT, GUEST_PORT));
    let info = g.host().info(id).unwrap();
    assert_eq!(info.state, ConnState::Closed);
    assert_eq!(info.reason, Some(CloseReason::Shutdown));
    assert!(g.host().eof(id));
    assert_eq!(
        g.host().send(id, b"x").unwrap_err(),
        vsock::VsockError::Shutdown
    );
    g.host().close(id).unwrap();
    assert_eq!(g.host().state(id), None);
    assert!(
        g.collect().is_empty(),
        "closing a closed connection sends nothing"
    );

    // The tuple can be used again.
    let id2 = g.connect(GUEST_PORT, HOST_PORT);
    assert_ne!(id, id2);
}

#[test]
fn data_received_before_the_shutdown_is_still_readable() {
    let mut g = G::new(4);
    g.host().listen(HOST_PORT).unwrap();
    let id = g.connect(GUEST_PORT, HOST_PORT);
    g.tx(ghdr(vsock::OP_RW, GUEST_PORT, HOST_PORT), b"last words");
    // Half close first: the guest will send no more, but still receives.
    let mut sh = ghdr(vsock::OP_SHUTDOWN, GUEST_PORT, HOST_PORT);
    sh.flags = vsock::SHUTDOWN_SEND;
    assert!(g.tx_collect(sh, &[]).is_empty());
    let info = g.host().info(id).unwrap();
    assert!(info.peer_send_shutdown && !info.peer_receive_shutdown);
    assert_eq!(info.state, ConnState::Established);
    assert!(!g.host().eof(id), "data is still unread");
    assert_eq!(g.host().recv(id).unwrap(), b"last words");
    assert!(g.host().eof(id));
    assert_eq!(
        g.host().send(id, b"reply").unwrap(),
        5,
        "the other direction is open"
    );
    assert_eq!(ops(&g.collect()), [vsock::OP_RW]);
    // More data after the guest said it would send none is a protocol error.
    let r = g.tx_collect(ghdr(vsock::OP_RW, GUEST_PORT, HOST_PORT), b"x");
    assert_eq!(ops(&r), [vsock::OP_RST]);
    assert_eq!(
        g.host().info(id).unwrap().reason,
        Some(CloseReason::Protocol)
    );
}

#[test]
fn a_host_initiated_clean_disconnect_drains_then_shuts_down_and_ends_on_rst() {
    let mut g = G::new(8);
    g.host().listen(HOST_PORT).unwrap();
    let id = g.connect(GUEST_PORT, HOST_PORT);
    g.host().send(id, b"tail").unwrap();
    g.host().shutdown(id).unwrap();
    assert_eq!(g.host().state(id), Some(ConnState::Closing));
    assert_eq!(
        g.host().send(id, b"more").unwrap_err(),
        vsock::VsockError::Shutdown
    );
    let r = g.collect();
    assert_eq!(ops(&r), [vsock::OP_RW, vsock::OP_SHUTDOWN], "data first");
    assert_eq!(r[1].0.flags, vsock::SHUTDOWN_RECEIVE | vsock::SHUTDOWN_SEND);
    assert_eq!(
        g.host().state(id),
        Some(ConnState::Closing),
        "waits for the RST"
    );
    // The guest's reply.
    let r = g.tx_collect(ghdr(vsock::OP_RST, GUEST_PORT, HOST_PORT), &[]);
    assert!(r.is_empty(), "no RST in answer to an RST");
    let info = g.host().info(id).unwrap();
    assert_eq!(info.state, ConnState::Closed);
    assert_eq!(info.reason, Some(CloseReason::Shutdown));
}

#[test]
fn a_host_initiated_connect_reaches_a_guest_listener() {
    let mut g = G::new(8);
    assert_eq!(
        g.host().connect(GCID + 1, 7000).unwrap_err(),
        vsock::VsockError::NoRoute
    );
    let id = g.host().connect(GCID, 7000).unwrap();
    assert_eq!(g.host().state(id), Some(ConnState::Connecting));
    assert_eq!(
        g.host().send(id, b"early").unwrap_err(),
        vsock::VsockError::NotConnected
    );
    let r = g.collect();
    assert_eq!(r.len(), 1);
    let h = r[0].0;
    assert_eq!(
        (
            h.op,
            h.src_cid,
            h.dst_cid,
            h.dst_port,
            h.buf_alloc,
            h.fwd_cnt
        ),
        (
            vsock::OP_REQUEST,
            2,
            GCID,
            7000,
            vsock::DEFAULT_BUF_ALLOC,
            0
        )
    );
    let local = h.src_port;
    assert!(local >= vsock::EPHEMERAL_BASE);

    // The guest accepts.
    let r = g.tx_collect(ghdr(vsock::OP_RESPONSE, 7000, local), &[]);
    assert!(r.is_empty());
    assert_eq!(g.host().state(id), Some(ConnState::Established));
    g.host().send(id, b"ping").unwrap();
    let r = g.collect();
    assert_eq!(ops(&r), [vsock::OP_RW]);
    assert_eq!(r[0].1, b"ping");
    assert_eq!((r[0].0.src_port, r[0].0.dst_port), (local, 7000));
    g.tx(ghdr(vsock::OP_RW, 7000, local), b"pong");
    assert_eq!(g.host().recv(id).unwrap(), b"pong");

    // A second connect draws another local port.
    let id2 = g.host().connect(GCID, 7000).unwrap();
    let r = g.collect();
    assert_ne!(r[0].0.src_port, local);
    // The guest refuses the second one.
    let local2 = r[0].0.src_port;
    assert!(
        g.tx_collect(ghdr(vsock::OP_RST, 7000, local2), &[])
            .is_empty()
    );
    assert_eq!(
        g.host().info(id2).unwrap().reason,
        Some(CloseReason::Refused)
    );
    assert_eq!(g.host().state(id), Some(ConnState::Established));
}

#[test]
fn a_response_nobody_asked_for_is_answered_with_rst() {
    let mut g = G::new(4);
    let r = g.tx_collect(ghdr(vsock::OP_RESPONSE, 7000, 99), &[]);
    assert_eq!(ops(&r), [vsock::OP_RST]);
}

#[test]
fn the_host_stops_at_the_guests_credit_asks_once_and_resumes_on_credit_update() {
    let mut g = G::new(8);
    g.host().listen(HOST_PORT).unwrap();
    // The guest grants only 100 bytes.
    let mut req = ghdr(vsock::OP_REQUEST, GUEST_PORT, HOST_PORT);
    req.buf_alloc = 100;
    let r = g.tx_collect(req, &[]);
    assert_eq!(ops(&r), [vsock::OP_RESPONSE]);
    let id = g.host().accept(HOST_PORT).unwrap();

    let data: Vec<u8> = (0..250u32).map(|i| i as u8).collect();
    assert_eq!(g.host().send(id, &data).unwrap(), 250);
    let r = g.collect();
    assert_eq!(ops(&r), [vsock::OP_RW, vsock::OP_CREDIT_REQUEST]);
    assert_eq!(r[0].1, data[..100]);
    assert_eq!(g.host().info(id).unwrap().peer_free, 0);
    assert_eq!(g.host().info(id).unwrap().unsent, 150);
    assert!(g.collect().is_empty(), "the request is not repeated");
    assert!(g.collect().is_empty());

    // The guest consumed everything and says so: peer_free = 100 - (100 - 100).
    let mut up = ghdr(vsock::OP_CREDIT_UPDATE, GUEST_PORT, HOST_PORT);
    up.buf_alloc = 100;
    up.fwd_cnt = 100;
    let r = g.tx_collect(up, &[]);
    assert_eq!(ops(&r), [vsock::OP_RW, vsock::OP_CREDIT_REQUEST]);
    assert_eq!(r[0].1, data[100..200]);

    // It consumed 100 more: the last 50 bytes go out.
    up.fwd_cnt = 200;
    let r = g.tx_collect(up, &[]);
    assert_eq!(ops(&r), [vsock::OP_RW]);
    assert_eq!(r[0].1, data[200..]);
    let info = g.host().info(id).unwrap();
    assert_eq!((info.tx_cnt, info.unsent, info.peer_free), (250, 0, 50));
}

#[test]
fn the_host_never_sends_more_than_the_free_space_even_when_the_guest_shrinks_its_buffer() {
    let mut g = G::new(8);
    g.host().listen(HOST_PORT).unwrap();
    let id = g.connect(GUEST_PORT, HOST_PORT);
    g.host().send(id, &[1u8; 3000]).unwrap();
    assert_eq!(g.collect().len(), 1);
    let mut up = ghdr(vsock::OP_CREDIT_UPDATE, GUEST_PORT, HOST_PORT);
    up.buf_alloc = 1000; // less than what is in flight
    up.fwd_cnt = 0;
    g.tx(up, &[]);
    assert_eq!(g.host().info(id).unwrap().peer_free, 0);
    g.host().send(id, &[2u8; 10]).unwrap();
    assert_eq!(ops(&g.collect()), [vsock::OP_CREDIT_REQUEST]);
}

#[test]
fn the_host_refuses_to_be_overrun_and_advertises_freed_space() {
    let mut g = G::new(8);
    g.host().set_buf_alloc(100);
    g.host().listen(HOST_PORT).unwrap();
    let id = g.connect(GUEST_PORT, HOST_PORT);

    // Fill the buffer: the guest's view of the free space is now 0.
    assert!(
        g.tx_collect(ghdr(vsock::OP_RW, GUEST_PORT, HOST_PORT), &[7u8; 100])
            .is_empty()
    );
    assert_eq!(g.host().info(id).unwrap().readable, 100);

    // Consuming a little frees space the guest does not know of; it was stalled, so tell it at once.
    assert_eq!(g.host().recv_up_to(id, 10).unwrap().len(), 10);
    let r = g.collect();
    assert_eq!(ops(&r), [vsock::OP_CREDIT_UPDATE]);
    assert_eq!((r[0].0.buf_alloc, r[0].0.fwd_cnt), (100, 10));
    // Not a second time for the same bytes.
    assert!(g.collect().is_empty());

    // The guest refills to 100 in the host's buffer (90 held + 10 sent).
    g.tx(ghdr(vsock::OP_RW, GUEST_PORT, HOST_PORT), &[8u8; 10]);
    assert_eq!(g.host().info(id).unwrap().readable, 100);
    assert_eq!(g.host().recv_up_to(id, 20).unwrap().len(), 20);
    assert_eq!(
        ops(&g.collect()),
        [vsock::OP_CREDIT_UPDATE],
        "20 unannounced of 100 but the guest's view was full"
    );
    // 10 more consumed: the guest knows of 30, has room, and 10 of 100 is under the threshold.
    assert_eq!(g.host().recv_up_to(id, 10).unwrap().len(), 10);
    assert!(
        g.collect().is_empty(),
        "10 of 100 unannounced and the guest has room"
    );
    // CREDIT_REQUEST is always answered.
    let r = g.tx_collect(ghdr(vsock::OP_CREDIT_REQUEST, GUEST_PORT, HOST_PORT), &[]);
    assert_eq!(ops(&r), [vsock::OP_CREDIT_UPDATE]);
    assert_eq!(r[0].0.fwd_cnt, 40);

    // Overrun: 70 bytes are in the buffer (100 - 30 consumed), another 31 do not fit.
    assert_eq!(g.host().info(id).unwrap().readable, 70);
    assert!(
        g.tx_collect(ghdr(vsock::OP_RW, GUEST_PORT, HOST_PORT), &[1u8; 30])
            .is_empty()
    );
    let r = g.tx_collect(ghdr(vsock::OP_RW, GUEST_PORT, HOST_PORT), &[1u8; 1]);
    assert_eq!(ops(&r), [vsock::OP_RST]);
    let info = g.host().info(id).unwrap();
    assert_eq!(info.state, ConnState::Closed);
    assert_eq!(info.reason, Some(CloseReason::CreditViolation));
    assert_eq!(info.readable, 100, "what fitted before is kept");
}

#[test]
fn a_request_for_a_port_nobody_listens_on_gets_rst_and_so_does_other_unknown_traffic() {
    let mut g = G::new(8);
    g.host().listen(HOST_PORT).unwrap();
    let r = g.tx_collect(ghdr(vsock::OP_REQUEST, GUEST_PORT, 9), &[]);
    assert_eq!(r.len(), 1);
    let h = r[0].0;
    assert_eq!(
        (h.op, h.src_cid, h.dst_cid, h.src_port, h.dst_port, h.ty),
        (vsock::OP_RST, 2, GCID, 9, GUEST_PORT, vsock::TYPE_STREAM)
    );

    // Data, credit traffic and shutdown on a tuple that does not exist.
    for op in [
        vsock::OP_RW,
        vsock::OP_SHUTDOWN,
        vsock::OP_CREDIT_UPDATE,
        vsock::OP_CREDIT_REQUEST,
    ] {
        let r = g.tx_collect(ghdr(op, GUEST_PORT, HOST_PORT), &[]);
        assert_eq!(ops(&r), [vsock::OP_RST], "op {op}");
    }
    // An RST on an unknown tuple is never answered.
    assert!(
        g.tx_collect(ghdr(vsock::OP_RST, GUEST_PORT, HOST_PORT), &[])
            .is_empty()
    );

    // Unknown type values are answered with RST (`virtio:virtio-1.4§5.10.6.4.2`), seqpacket included.
    for ty in [0u16, 3, 0xffff, vsock::TYPE_SEQPACKET] {
        let mut h = ghdr(vsock::OP_REQUEST, GUEST_PORT, HOST_PORT);
        h.ty = ty;
        let r = g.tx_collect(h, &[]);
        assert_eq!(ops(&r), [vsock::OP_RST], "type {ty}");
        assert_eq!(r[0].0.ty, ty);
    }
    assert_eq!(g.host().accept(HOST_PORT), None);
    assert!(!g.needs_reset());
}

#[test]
fn a_duplicate_request_is_refused_without_disturbing_the_connection() {
    let mut g = G::new(8);
    g.host().listen(HOST_PORT).unwrap();
    let id = g.connect(GUEST_PORT, HOST_PORT);
    let r = g.tx_collect(ghdr(vsock::OP_REQUEST, GUEST_PORT, HOST_PORT), &[]);
    assert_eq!(ops(&r), [vsock::OP_RST]);
    assert_eq!(g.host().state(id), Some(ConnState::Established));
}

#[test]
fn an_unknown_operation_resets_the_connection() {
    for op in [vsock::OP_INVALID, 99] {
        let mut g = G::new(8);
        g.host().listen(HOST_PORT).unwrap();
        let id = g.connect(GUEST_PORT, HOST_PORT);
        let r = g.tx_collect(ghdr(op, GUEST_PORT, HOST_PORT), &[]);
        assert_eq!(ops(&r), [vsock::OP_RST]);
        assert_eq!(
            g.host().info(id).unwrap().reason,
            Some(CloseReason::Protocol)
        );
    }
}

#[test]
fn packets_for_another_cid_or_from_a_forged_source_are_dropped_and_counted() {
    let mut g = G::new(8);
    g.host().listen(HOST_PORT).unwrap();
    let mut h = ghdr(vsock::OP_REQUEST, GUEST_PORT, HOST_PORT);
    h.dst_cid = 5;
    assert!(g.tx_collect(h, &[]).is_empty());
    let mut h = ghdr(vsock::OP_REQUEST, GUEST_PORT, HOST_PORT);
    h.src_cid = 7;
    assert!(g.tx_collect(h, &[]).is_empty());
    assert_eq!(g.host().misaddressed(), 2);
    assert_eq!(g.host().accept(HOST_PORT), None);
    assert!(!g.needs_reset());
}

#[test]
fn the_accept_queue_is_bounded() {
    let mut g = G::new(16);
    g.host().listen(HOST_PORT).unwrap();
    for i in 0..vsock::MAX_BACKLOG as u32 {
        g.tx(ghdr(vsock::OP_REQUEST, 6000 + i, HOST_PORT), &[]);
        if i % 8 == 7 {
            assert_eq!(g.collect().len(), 8);
        }
    }
    let r = g.tx_collect(ghdr(vsock::OP_REQUEST, 9999, HOST_PORT), &[]);
    assert_eq!(ops(&r), [vsock::OP_RST], "insufficient resources");
    // Taking one makes room.
    assert!(g.host().accept(HOST_PORT).is_some());
    assert_eq!(
        ops(&g.tx_collect(ghdr(vsock::OP_REQUEST, 9999, HOST_PORT), &[])),
        [vsock::OP_RESPONSE]
    );
}

#[test]
fn large_host_data_is_split_to_fit_the_receive_buffers_and_waits_for_buffers() {
    let mut g = G::new(0);
    g.host().listen(HOST_PORT).unwrap();
    // No rx buffer yet: the RESPONSE is held.
    g.tx(ghdr(vsock::OP_REQUEST, GUEST_PORT, HOST_PORT), &[]);
    assert!(g.collect().is_empty());
    assert!(g.host().has_packet());
    g.post_rx(1);
    assert_eq!(ops(&g.collect()), [vsock::OP_RESPONSE]);
    let id = g.host().accept(HOST_PORT).unwrap();
    // The guest has room for everything.
    let mut up = ghdr(vsock::OP_CREDIT_UPDATE, GUEST_PORT, HOST_PORT);
    up.buf_alloc = 100_000;
    g.tx(up, &[]);
    let data: Vec<u8> = (0..9000u32).map(|i| (i % 251) as u8).collect();
    g.host().send(id, &data).unwrap();
    g.post_rx(2);
    let mut got = Vec::new();
    let r = g.collect();
    assert_eq!(r.len(), 3, "the recycled buffer and two new ones");
    for (h, d) in &r {
        assert_eq!(h.op, vsock::OP_RW);
        assert!(d.len() <= 4096 - vsock::HDR_LEN);
        got.extend_from_slice(d);
    }
    assert_eq!(r[0].1.len(), 4096 - vsock::HDR_LEN, "filled to the buffer");
    while got.len() < data.len() {
        let r = g.collect();
        assert!(!r.is_empty(), "the device keeps going on recycled buffers");
        for (_, d) in r {
            got.extend_from_slice(&d);
        }
    }
    assert_eq!(got, data);
}

#[test]
fn a_header_split_over_descriptors_and_trailing_slack_in_the_buffer_are_accepted() {
    let mut g = G::new(4);
    g.host().listen(HOST_PORT).unwrap();
    let id = g.connect(GUEST_PORT, HOST_PORT);
    let mut h = ghdr(vsock::OP_RW, GUEST_PORT, HOST_PORT);
    h.len = 3;
    let b = h.to_bytes();
    assert!(g.w.mem.write(TX_AT, &b[..20]));
    assert!(g.w.mem.write(TX_AT + 0x100, &b[20..]));
    assert!(g.w.mem.write(TX_AT + 0x200, b"abcXXXXXXXX")); // 11 bytes behind a len of 3
    g.w.put_desc(TX, 0, TX_AT, 20, 1, 1);
    g.w.put_desc(TX, 1, TX_AT + 0x100, 24, 1, 2);
    g.w.put_desc(TX, 2, TX_AT + 0x200, 11, 0, 0);
    g.w.publish(TX, 0);
    g.w.kick(TX);
    assert!(!g.needs_reset());
    assert_eq!(g.host().recv(id).unwrap(), b"abc");
}

#[test]
fn malformed_transmit_chains_set_needs_reset_and_are_not_processed() {
    let h = ghdr(vsock::OP_REQUEST, GUEST_PORT, HOST_PORT).to_bytes();

    // Shorter than the header.
    let mut g = G::new(4);
    g.host().listen(HOST_PORT).unwrap();
    g.raw_tx(&h[..43], 43, false);
    assert!(g.needs_reset());
    assert_eq!(g.host().accept(HOST_PORT), None);
    assert!(!g.host().has_packet());

    // A device-writable buffer in the tx queue.
    let mut g = G::new(4);
    g.host().listen(HOST_PORT).unwrap();
    g.raw_tx(&h, 44, true);
    assert!(g.needs_reset());
    assert_eq!(g.host().accept(HOST_PORT), None);

    // `len` claims more than the chain holds.
    let mut g = G::new(4);
    g.host().listen(HOST_PORT).unwrap();
    let mut bad = ghdr(vsock::OP_REQUEST, GUEST_PORT, HOST_PORT);
    bad.len = 1;
    g.raw_tx(&bad.to_bytes(), 44, false);
    assert!(g.needs_reset());
    assert_eq!(g.host().accept(HOST_PORT), None);

    // A chain longer than header plus the maximum payload.
    let mut g = G::new(4);
    let mut bad = ghdr(vsock::OP_RW, GUEST_PORT, HOST_PORT);
    bad.len = vsock::MAX_PAYLOAD as u32 + 1;
    let mut bytes = bad.to_bytes().to_vec();
    bytes.resize(vsock::HDR_LEN + vsock::MAX_PAYLOAD + 1, 0);
    g.raw_tx(&bytes, bytes.len() as u32, false);
    assert!(g.needs_reset());

    // A reserved upper CID bit.
    let mut g = G::new(4);
    let mut bad = ghdr(vsock::OP_REQUEST, GUEST_PORT, HOST_PORT);
    bad.src_cid = GCID | 1 << 40;
    g.raw_tx(&bad.to_bytes(), 44, false);
    assert!(g.needs_reset());

    // A good packet is not mistaken for any of these.
    let mut g = G::new(4);
    g.host().listen(HOST_PORT).unwrap();
    g.tx(ghdr(vsock::OP_REQUEST, GUEST_PORT, HOST_PORT), &[]);
    assert!(g.host().accept(HOST_PORT).is_some());
    assert!(!g.needs_reset());
}

#[test]
fn a_bad_receive_buffer_needs_a_reset() {
    // Readable buffer in the rx queue.
    let mut g = G::new(0);
    g.host().listen(HOST_PORT).unwrap();
    g.tx(ghdr(vsock::OP_REQUEST, GUEST_PORT, HOST_PORT), &[]);
    g.w.put_desc(RX, 0, 0x10000, 4096, 0, 0);
    g.w.publish(RX, 0);
    g.w.pump();
    assert!(g.needs_reset());

    // Shorter than the header.
    let mut g = G::new(0);
    g.host().listen(HOST_PORT).unwrap();
    g.tx(ghdr(vsock::OP_REQUEST, GUEST_PORT, HOST_PORT), &[]);
    g.w.put_desc(RX, 0, 0x10000, 43, DESC_F_WRITE, 0);
    g.w.publish(RX, 0);
    g.w.pump();
    assert!(g.needs_reset());

    // Exactly the header is fine for a control packet but leaves no room for payload.
    let mut g = G::new(0);
    g.host().listen(HOST_PORT).unwrap();
    let id = g.connect_with_small_rx();
    g.host().send(id, b"data").unwrap();
    g.w.put_desc(RX, 1, 0x11000, 44, DESC_F_WRITE, 0);
    g.w.publish(RX, 1);
    g.w.pump();
    assert!(g.needs_reset());
}

#[test]
fn a_transport_reset_event_resets_connections_but_keeps_listeners() {
    let mut g = G::new(8);
    g.host().listen(HOST_PORT).unwrap();
    let id = g.connect(GUEST_PORT, HOST_PORT);
    g.host().send(id, b"queued").unwrap();

    // The event waits for a buffer.
    g.w.dev.device_mut().transport_reset();
    assert_eq!(g.w.dev.device().pending_events(), 1);
    assert!(
        g.collect().is_empty(),
        "queued data and control packets are dropped"
    );
    assert_eq!(g.take_event(), None);
    g.w.irqs.clear();
    g.post_event(4);
    g.w.pump();
    g.w.collect();
    assert_eq!(g.take_event(), Some(vsock::EVENT_TRANSPORT_RESET));
    assert_eq!(g.w.dev.device().pending_events(), 0);
    assert_eq!(g.w.irqs, [g.w.msg(3)], "the event queue is on vector 3");

    let info = g.host().info(id).unwrap();
    assert_eq!(info.state, ConnState::Closed);
    assert_eq!(info.reason, Some(CloseReason::TransportReset));
    assert_eq!(
        g.host().send(id, b"x").unwrap_err(),
        vsock::VsockError::Shutdown
    );
    // A packet of the old connection is now unknown.
    assert_eq!(
        ops(&g.tx_collect(ghdr(vsock::OP_RW, GUEST_PORT, HOST_PORT), b"x")),
        [vsock::OP_RST]
    );
    // The listener survived.
    let id2 = g.connect(GUEST_PORT, HOST_PORT);
    assert_eq!(g.host().state(id2), Some(ConnState::Established));
}

#[test]
fn a_new_guest_cid_is_a_transport_reset_and_changes_the_configuration() {
    let mut g = G::new(8);
    g.host().listen(HOST_PORT).unwrap();
    let id = g.connect(GUEST_PORT, HOST_PORT);
    g.post_event(4);
    assert_eq!(
        g.w.dev.device_mut().set_guest_cid(2).unwrap_err(),
        vsock::VsockError::ReservedCid
    );
    g.w.dev.device_mut().set_guest_cid(9).unwrap();
    g.w.dev.config_changed();
    g.w.collect();
    g.w.pump();
    g.w.collect();
    assert_eq!(g.take_event(), Some(vsock::EVENT_TRANSPORT_RESET));
    let d = g.w.caps.device;
    assert_eq!(g.w.bar_read(d, 4), 9);
    assert_eq!(
        g.host().info(id).unwrap().reason,
        Some(CloseReason::TransportReset)
    );
    // The old CID is now somebody else's.
    g.tx(ghdr(vsock::OP_REQUEST, GUEST_PORT, HOST_PORT), &[]);
    assert_eq!(g.host().misaddressed(), 1);
    let mut h = ghdr(vsock::OP_REQUEST, GUEST_PORT, HOST_PORT);
    h.src_cid = 9;
    assert_eq!(ops(&g.tx_collect(h, &[])), [vsock::OP_RESPONSE]);
    assert_eq!(
        g.host().connect(3, 1).unwrap_err(),
        vsock::VsockError::NoRoute
    );
    assert!(g.host().connect(9, 1).is_ok());
}

#[test]
fn a_bad_event_buffer_needs_a_reset() {
    let mut g = G::new(2);
    g.w.dev.device_mut().transport_reset();
    g.post_event(2); // too small for le32 id
    assert!(g.needs_reset());
}

#[test]
fn a_driver_reset_drops_connections_and_events_but_not_listeners() {
    let mut g = G::new(8);
    g.host().listen(HOST_PORT).unwrap();
    let id = g.connect(GUEST_PORT, HOST_PORT);
    g.w.dev.device_mut().transport_reset();
    g.w.set_status(0);
    assert_eq!(g.w.dev.device().pending_events(), 0);
    assert_eq!(
        g.host().info(id).unwrap().reason,
        Some(CloseReason::TransportReset)
    );
    assert!(g.host().accept(HOST_PORT).is_none());
    assert_eq!(
        g.host().listen(HOST_PORT).unwrap_err(),
        vsock::VsockError::PortInUse
    );
}

#[test]
fn unlisten_makes_the_port_refuse_again() {
    let mut g = G::new(8);
    g.host().listen(HOST_PORT).unwrap();
    g.host().unlisten(HOST_PORT);
    assert_eq!(
        ops(&g.tx_collect(ghdr(vsock::OP_REQUEST, GUEST_PORT, HOST_PORT), &[])),
        [vsock::OP_RST]
    );
    g.host().listen(HOST_PORT).unwrap();
    assert_eq!(
        ops(&g.tx_collect(ghdr(vsock::OP_REQUEST, GUEST_PORT, HOST_PORT), &[])),
        [vsock::OP_RESPONSE]
    );
}

#[test]
fn closing_a_live_connection_sends_rst_and_forgets_it() {
    let mut g = G::new(8);
    g.host().listen(HOST_PORT).unwrap();
    let id = g.connect(GUEST_PORT, HOST_PORT);
    g.host().close(id).unwrap();
    let r = g.collect();
    assert_eq!(ops(&r), [vsock::OP_RST]);
    assert_eq!((r[0].0.src_port, r[0].0.dst_port), (HOST_PORT, GUEST_PORT));
    assert_eq!(
        g.host().close(id).unwrap_err(),
        vsock::VsockError::UnknownConn
    );
    assert_eq!(
        g.host().send(id, b"x").unwrap_err(),
        vsock::VsockError::UnknownConn
    );
    assert_eq!(
        g.host().recv(id).unwrap_err(),
        vsock::VsockError::UnknownConn
    );
}

#[test]
fn many_connections_share_the_receive_queue_fairly() {
    let mut g = G::new(16);
    g.host().listen(HOST_PORT).unwrap();
    let ids: Vec<ConnId> = (0..3)
        .map(|i| g.connect(GUEST_PORT + i, HOST_PORT))
        .collect();
    for (i, id) in ids.iter().enumerate() {
        let mut up = ghdr(vsock::OP_CREDIT_UPDATE, GUEST_PORT + i as u32, HOST_PORT);
        up.buf_alloc = 100_000;
        g.tx(up, &[]);
        g.host().send(*id, &[i as u8; 9000]).unwrap();
    }
    let mut per = [0usize; 3];
    let mut order = Vec::new();
    for _ in 0..8 {
        for (h, d) in g.collect() {
            if h.op == vsock::OP_RW {
                per[(h.dst_port - GUEST_PORT) as usize] += d.len();
                order.push(h.dst_port - GUEST_PORT);
            }
        }
    }
    assert_eq!(per, [9000; 3]);
    assert_eq!(
        &order[..6],
        [0, 1, 2, 0, 1, 2],
        "round robin, not one connection at a time"
    );
}

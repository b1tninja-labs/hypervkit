//! The guest driver (`hypervkit-netvsc` over `hypervkit-vmbus-guest`) against this responder: open, handshake and a
//! frame each way. It shows the two ends agree, not that either matches a real Windows or Linux guest or host.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use hypervkit_netvsc::{Buffers, Event, NetVsc, Outgoing, RECEIVE_BUFFER_PAGES, SEND_BUFFER_PAGES};
use hypervkit_netvsc_protocol::NETWORK_CLASS;
use hypervkit_netvsp::{FrameSink, NetVspLink, NetVspResponder, NetVspStats};
use hypervkit_vmbus::Host;
use hypervkit_vmbus_guest::{ChannelRings, Connection, PageAllocator};
use hypervkit_vmbus_protocol::message::InitiateContact;
use hypervkit_vmbus_protocol::{SparseMemory, WriteOutcome};

const FIRST_PAGE: u64 = 0x1_0000;
const PAGES: usize = RECEIVE_BUFFER_PAGES + SEND_BUFFER_PAGES + 64;

/// The frames the guest sent.
#[derive(Clone, Debug, Default)]
struct Sent(Arc<Mutex<Vec<Vec<u8>>>>);

impl FrameSink for Sent {
    fn on_frame(&mut self, frame: &[u8]) {
        self.0.lock().unwrap().push(frame.to_vec());
    }
}

struct Machine {
    host: Host,
    memory: SparseMemory,
    connection: Connection,
    rings: ChannelRings,
    nic: NetVsc,
    events: Vec<Event>,
}

impl Machine {
    /// Posts channel messages until both ends are quiet.
    fn message(&mut self, first: Vec<Vec<u8>>) {
        let mut queue: VecDeque<Vec<u8>> = first.into();
        while let Some(message) = queue.pop_front() {
            for reply in self.host.handle(&message) {
                queue.extend(self.connection.handle(&reply.payload).send);
            }
        }
    }

    /// Writes packets to the send ring and lets both ends work until neither says more.
    fn packets(&mut self, first: Vec<Outgoing>) {
        let mut queue: VecDeque<Outgoing> = first.into();
        for _ in 0..1000 {
            while let Some(packet) = queue.pop_front() {
                let written = self.rings.post(&mut self.memory, &packet);
                assert_eq!(written, WriteOutcome::Written, "{packet:?}");
            }
            self.host.poll_probes(&mut self.memory);
            let received = self.rings.receive(&mut self.memory, 64).packets;
            if received.is_empty() {
                return;
            }
            for packet in received {
                let step = self.nic.handle(&packet, &mut self.memory);
                queue.extend(step.send);
                self.events.extend(step.events);
            }
        }
        panic!("the two ends never went quiet");
    }
}

fn machine(link: &NetVspLink, sent: &Sent, stats: &Arc<Mutex<NetVspStats>>) -> Machine {
    let mut host = Host::new(Vec::new());
    let id = host.offer_probe(NETWORK_CLASS, [3; 16], "network");
    let responder = NetVspResponder::with_link_and_stats(link.clone(), Arc::clone(stats))
        .with_sink(Box::new(sent.clone()));
    assert!(host.set_probe_responder(id, Box::new(responder)));

    let mut memory = SparseMemory::new();
    for pfn in (FIRST_PAGE..).take(PAGES) {
        memory.map_page(pfn);
    }
    let mut pages = PageAllocator::new(FIRST_PAGE, PAGES).unwrap();
    let rings = ChannelRings::allocate(&mut pages, &mut memory, 8, 8).unwrap();
    let receive = pages.alloc(RECEIVE_BUFFER_PAGES).unwrap();
    let transmit = pages.alloc(SEND_BUFFER_PAGES).unwrap();
    let request_page = pages.alloc(1).unwrap()[0];

    let mut connection = Connection::new(InitiateContact::default());
    let contact = connection.connect().unwrap();
    let nic = NetVsc::new(Buffers {
        receive: (0, Vec::new()),
        send: (0, Vec::new()),
        request_page,
    });
    let mut m = Machine {
        host,
        memory,
        connection,
        rings,
        nic,
        events: Vec::new(),
    };
    m.message(vec![contact]);
    let relid = id.0;
    assert_eq!(m.connection.offer(relid).unwrap().class, NETWORK_CLASS);

    let ring_pages = m.rings.pages().to_vec();
    let mut handles = Vec::new();
    for buffer in [&ring_pages, &receive, &transmit] {
        let (handle, messages) = m.connection.create_gpadl(relid, buffer).unwrap();
        m.message(messages);
        handles.push(handle);
    }
    let offset = m.rings.downstream_offset();
    let open = m.connection.open(relid, handles[0], offset, &[]).unwrap();
    m.message(vec![open]);
    assert!(m.connection.is_open(relid));
    m.nic = NetVsc::new(Buffers {
        receive: (handles[1], receive),
        send: (handles[2], transmit),
        request_page,
    });
    m
}

#[test]
fn the_guest_comes_up_and_a_frame_goes_each_way() {
    let link = NetVspLink::new();
    let sent = Sent::default();
    let stats = Arc::default();
    let mut m = machine(&link, &sent, &stats);
    let start = m.nic.start().unwrap();
    m.packets(vec![start]);
    let [Event::Ready { mac, mtu, link_up }] = m.events[..] else {
        panic!("{:?}; {:?}", m.events, stats.lock().unwrap())
    };
    assert_eq!(
        (mac, mtu, link_up),
        ([0x02, 0x48, 0x57, 0, 0, 1], 1500, true)
    );
    m.events.clear();

    let mut frame = vec![0xab; 90];
    frame[12..14].copy_from_slice(&[0x08, 0x00]);
    // More than the host's sections and the guest's: both are given back.
    for round in 0..200u8 {
        frame[20] = round;
        let out = m.nic.send(&frame, &mut m.memory).unwrap();
        m.packets(vec![out]);
        assert_eq!(m.events, [Event::Sent], "round {round}");
        assert_eq!(sent.0.lock().unwrap().pop().as_deref(), Some(&frame[..]));
        m.events.clear();

        link.inject_frame(&frame).unwrap();
        m.packets(Vec::new());
        assert_eq!(m.events, [Event::Frame(frame.clone())], "round {round}");
        m.events.clear();
    }
}

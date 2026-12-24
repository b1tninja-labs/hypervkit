//! The guest driver (`hypervkit-storvsc` over `hypervkit-vmbus-guest`) against this responder with its read-only disk:
//! open, initialisation, INQUIRY, capacity and reads, and a write that is refused. The disk is served to the
//! Windows-shaped profile only. It shows the two ends agree, not that either matches a real Windows or Linux guest or
//! host.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use hypervkit_blk::ReadOnlyMemBackend;
use hypervkit_mem::GuestMemory;
use hypervkit_storvsc::{
    Capacity, Command, Direction, Event, Inquiry, Outgoing, Sense, Status, StorVsc,
};
use hypervkit_storvsc_protocol::SCSI_CLASS;
use hypervkit_storvsp::disk::{DiskStats, PRODUCT, ReadOnlyDisk, VENDOR};
use hypervkit_storvsp::{DiskReporting, StorProfile, StorVsp};
use hypervkit_vmbus::Host;
use hypervkit_vmbus_guest::{ChannelRings, Connection, PageAllocator};
use hypervkit_vmbus_protocol::message::InitiateContact;
use hypervkit_vmbus_protocol::{SparseMemory, WriteOutcome};

const FIRST_PAGE: u64 = 0x1_0000;
const PAGES: usize = 64;
const SECTORS: usize = 2048;

/// The byte at `at` of the disk.
fn pattern(at: usize) -> u8 {
    u8::try_from((at / 512 + at) % 251).unwrap()
}

struct Machine {
    host: Host,
    memory: SparseMemory,
    connection: Connection,
    rings: ChannelRings,
    pages: PageAllocator,
    driver: StorVsc,
    stats: Arc<Mutex<DiskStats>>,
}

impl Machine {
    fn new() -> Self {
        let data = (0..SECTORS * 512).map(pattern).collect();
        let disk = ReadOnlyDisk::new(Box::new(ReadOnlyMemBackend::from_bytes(data)), [7; 16]);
        let stats = Arc::default();
        let responder = StorVsp::new()
            .with_profile(StorProfile::WindowsShaped)
            .with_read_only_disk(disk.unwrap());
        let mut host = Host::new(Vec::new());
        let id = host.offer_probe(SCSI_CLASS, [3; 16], "disk");
        let responder = DiskReporting::new(responder, Arc::clone(&stats));
        assert!(host.set_probe_responder(id, Box::new(responder)));

        let mut memory = SparseMemory::new();
        for pfn in (FIRST_PAGE..).take(PAGES) {
            memory.map_page(pfn);
        }
        let mut pages = PageAllocator::new(FIRST_PAGE, PAGES).unwrap();
        let rings = ChannelRings::allocate(&mut pages, &mut memory, 8, 8).unwrap();
        let mut connection = Connection::new(InitiateContact::default());
        let contact = connection.connect().unwrap();
        let mut m = Self {
            host,
            memory,
            connection,
            rings,
            pages,
            driver: StorVsc::new(),
            stats,
        };
        m.message(vec![contact]);
        assert_eq!(m.connection.offer(id.0).unwrap().class, SCSI_CLASS);
        let ring_pages = m.rings.pages().to_vec();
        let (gpadl, messages) = m.connection.create_gpadl(id.0, &ring_pages).unwrap();
        m.message(messages);
        let offset = m.rings.downstream_offset();
        let open = m.connection.open(id.0, gpadl, offset, &[]).unwrap();
        m.message(vec![open]);
        assert!(m.connection.is_open(id.0));
        m
    }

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
    fn packets(&mut self, first: Outgoing) -> Vec<Event> {
        let mut queue = VecDeque::from([first]);
        let mut events = Vec::new();
        for _ in 0..100 {
            while let Some(packet) = queue.pop_front() {
                let written = self.rings.post(&mut self.memory, &packet);
                assert_eq!(written, WriteOutcome::Written, "{packet:?}");
            }
            self.host.poll_probes(&mut self.memory);
            let received = self.rings.receive(&mut self.memory, 64).packets;
            if received.is_empty() {
                return events;
            }
            for packet in received {
                let step = self.driver.handle(&packet);
                queue.extend(step.send);
                events.extend(step.events);
            }
        }
        panic!("the two ends never went quiet");
    }

    fn run(&mut self, command: Option<(u64, Outgoing)>) -> Status {
        let (sent, packet) = command.expect("the driver sends it");
        match self.packets(packet)[..] {
            [Event::Completed { id, status }] if id == sent => status,
            ref other => panic!("{other:?}"),
        }
    }

    fn page(&self, page: u64, len: usize) -> Vec<u8> {
        self.memory.read(page * 4096, len).unwrap()
    }
}

#[test]
fn the_guest_comes_up_reads_the_disk_and_is_refused_a_write() {
    let mut m = Machine::new();
    let start = m.driver.start().unwrap();
    assert_eq!(
        m.packets(start),
        [Event::Ready {
            max_transfer: 0x1_0000
        }]
    );
    assert_eq!(m.driver.version(), 0x0602);
    let buffer = m.pages.alloc(16).unwrap();

    let command = m.driver.inquiry(buffer[0]);
    assert!(m.run(command).is_success());
    let inquiry = Inquiry::parse(&m.page(buffer[0], 36)).unwrap();
    assert_eq!(
        (inquiry.device_type, inquiry.vendor, inquiry.product),
        (0, VENDOR, PRODUCT)
    );

    let capacity = Capacity {
        last_lba: SECTORS as u64 - 1,
        block_len: 512,
    };
    let command = m.driver.read_capacity_10(buffer[0]);
    assert!(m.run(command).is_success());
    assert_eq!(Capacity::parse_10(&m.page(buffer[0], 8)), Some(capacity));
    let command = m.driver.read_capacity_16(buffer[0]);
    assert!(m.run(command).is_success());
    assert_eq!(Capacity::parse_16(&m.page(buffer[0], 32)), Some(capacity));

    // One sector, and the largest transfer: 16 pages, checked page by page.
    let command = m.driver.read(5, 1, 512, &buffer[..1]);
    assert_eq!(m.run(command).transferred, 512);
    let want: Vec<u8> = (5 * 512..6 * 512).map(pattern).collect();
    assert_eq!(m.page(buffer[0], 512), want);
    let command = m.driver.read(100, 128, 512, &buffer);
    assert_eq!(m.run(command).transferred, 0x1_0000);
    for (i, &page) in buffer.iter().enumerate() {
        let from = 100 * 512 + i * 4096;
        let want: Vec<u8> = (from..from + 4096).map(pattern).collect();
        assert_eq!(m.page(page, 4096), want, "page {i}");
    }
    // Enough commands to go round both rings.
    for lba in 0..300 {
        let command = m.driver.read(lba, 8, 512, &buffer[..1]);
        assert!(m.run(command).is_success(), "lba {lba}");
    }

    let command = m.driver.read(SECTORS as u64, 1, 512, &buffer[..1]);
    let status = m.run(command);
    assert_eq!(status.sense.map(|s| (s.key, s.asc)), Some((5, 0x21)));

    assert!(GuestMemory::write(
        &mut m.memory,
        buffer[0] * 4096,
        &[0xee; 512]
    ));
    let command = m.driver.execute(&Command {
        cdb: &[0x2a, 0, 0, 0, 0, 5, 0, 0, 1, 0],
        direction: Direction::Out,
        pages: &buffer[..1],
        length: 512,
    });
    let status = m.run(command);
    assert!(!status.is_success());
    let protected = Sense {
        key: 7,
        asc: 0x27,
        ascq: 0,
    };
    assert_eq!((status.sense, status.transferred), (Some(protected), 0));
    assert_eq!(m.stats.lock().unwrap().writes_refused, 1);
    let command = m.driver.read(5, 1, 512, &buffer[..1]);
    assert!(m.run(command).is_success());
    let want: Vec<u8> = (5 * 512..6 * 512).map(pattern).collect();
    assert_eq!(m.page(buffer[0], 512), want);
}

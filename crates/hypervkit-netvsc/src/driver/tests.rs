//! The driver against host answers written from `docs/netvsc-from-kernel-image.md` sections 4 to 6, byte offsets and
//! all, not from our host's code.

use super::*;
use hypervkit_vmbus_protocol::SparseMemory;

const RECEIVE_PAGE: u64 = 0x1000;
const SEND_PAGE: u64 = 0x2000;
const REQUEST_PAGE: u64 = 0x3000;
const SECTION: u32 = 1728;
const MAC: [u8; 6] = [2, 0, 0, 0, 0, 9];

struct Fake {
    nic: NetVsc,
    memory: SparseMemory,
}

fn fake(receive_pages: u64) -> Fake {
    let mut memory = SparseMemory::new();
    let receive: Vec<u64> = (RECEIVE_PAGE..RECEIVE_PAGE + receive_pages).collect();
    let send: Vec<u64> = (SEND_PAGE..SEND_PAGE + 4).collect();
    for pfn in receive.iter().chain(&send).chain([&REQUEST_PAGE]) {
        memory.map_page(*pfn);
    }
    let nic = NetVsc::new(Buffers {
        receive: (7, receive),
        send: (8, send),
        request_page: REQUEST_PAGE,
    });
    Fake { nic, memory }
}

fn packet(packet_type: u16, flags: u16, transaction_id: u64, payload: &[u8]) -> Packet {
    let mut bytes = vec![0; 16];
    bytes.extend_from_slice(payload);
    Packet {
        ring_offset: 0,
        packet_type,
        data_offset: 2,
        length: u16::try_from(bytes.len() / 8).unwrap(),
        flags,
        transaction_id,
        bytes,
    }
}

fn words(len: usize, at: &[(usize, u32)]) -> Vec<u8> {
    let mut m = vec![0; len];
    for &(at, v) in at {
        m[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
    m
}

fn u32_at(m: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(m[at..at + 4].try_into().unwrap())
}

impl Fake {
    fn completion(&mut self, to: &Outgoing, at: &[(usize, u32)]) -> Step {
        let p = packet(0xb, 0, to.transaction_id, &words(40, at));
        self.nic.handle(&p, &mut self.memory)
    }

    /// Puts an RNDIS message in a receive section and announces it with a type-7 packet.
    fn indicate(&mut self, section: u32, channel_type: u32, message: &[u8]) -> Step {
        let offset = section * SECTION;
        let gpa = RECEIVE_PAGE * 4096 + u64::from(offset);
        assert!(GuestMemory::write(&mut self.memory, gpa, message));
        let body = transfer_page::encode(
            0xcafe,
            true,
            &[transfer_page::Range {
                byte_count: u32::try_from(message.len()).unwrap(),
                byte_offset: offset,
            }],
            &words(40, &[(0, 0x6b), (4, channel_type), (8, u32::MAX)]),
        );
        let p = packet(7, 1, 0x1000 + u64::from(section), &body);
        self.nic.handle(&p, &mut self.memory)
    }

    /// The RNDIS request a GPA-direct packet names, read back from the request page.
    fn request(&self, out: &Outgoing) -> Vec<u8> {
        assert_eq!((out.packet_type, out.flags), (9, 1));
        let nvsp = &out.payload[usize::from(out.data_offset) * 8 - 16..];
        assert_eq!(
            (u32_at(nvsp, 0), u32_at(nvsp, 4), u32_at(nvsp, 8)),
            (0x6b, 1, u32::MAX)
        );
        // One range: its length, offset 0 and the page.
        assert_eq!(u32_at(&out.payload, 4), 1);
        let len = usize::try_from(u32_at(&out.payload, 8)).unwrap();
        assert_eq!(u32_at(&out.payload, 12), 0);
        assert_eq!(out.payload[16..24], REQUEST_PAGE.to_le_bytes());
        self.memory.read(REQUEST_PAGE * 4096, len).unwrap()
    }

    /// Answers the request in `step` and returns the next step.
    fn answer(&mut self, step: &Step, kind: u32, status: u32, info: &[u8]) -> Step {
        let request = self.request(step.send.last().unwrap());
        let mut reply = words(
            0x18,
            &[
                (0, kind),
                (8, u32_at(&request, 8)),
                (0xc, status),
                (0x10, u32::try_from(info.len()).unwrap()),
                (0x14, 0x10),
            ],
        );
        reply.extend_from_slice(info);
        let len = u32::try_from(reply.len()).unwrap();
        reply[4..8].copy_from_slice(&len.to_le_bytes());
        self.indicate(0, 1, &reply)
    }

    /// Runs the whole bring-up and returns the last step.
    fn up(&mut self) -> Step {
        let init = self.nic.start().unwrap();
        let step = self.completion(&init, &[(0, 2), (4, 0x0006_0001), (0xc, 1)]);
        let buffer = step.send.last().unwrap().clone();
        let step = self.completion(
            &buffer,
            &[(0, 0x66), (4, 1), (8, 1), (0x10, SECTION), (0x14, 16)],
        );
        let step = self.completion(&step.send[0], &[(0, 0x69), (4, 1), (8, 6144)]);
        let step = self.answer(&step, 0x8000_0002, 0, &[]);
        let step = self.answer(&step, 0x8000_0004, 0, &1500u32.to_le_bytes());
        let step = self.answer(&step, 0x8000_0004, 0, &MAC);
        let step = self.answer(&step, 0x8000_0004, 0, &0u32.to_le_bytes());
        self.answer(&step, 0x8000_0005, 0, &[])
    }
}

#[test]
fn the_packets_of_the_bring_up_are_the_notes() {
    let mut f = fake(8);
    let init = f.nic.start().unwrap();
    assert_eq!((init.packet_type, init.flags), (6, 1));
    assert_eq!(
        init.payload,
        words(40, &[(0, 1), (4, 0x0006_0001), (8, 0x0006_0001)])
    );
    assert!(f.nic.start().is_none());

    let step = f.completion(&init, &[(0, 2), (4, 0x0006_0001), (0xc, 1)]);
    let [config, version, buffer] = &step.send[..] else {
        panic!("{step:?}")
    };
    assert_eq!(
        config.payload,
        words(40, &[(0, 0x7d), (4, 1514), (0xc, 0xac)])
    );
    assert_eq!(version.payload, words(40, &[(0, 0x64), (4, 6), (8, 30)]));
    assert_eq!((config.flags, version.flags, buffer.flags), (0, 0, 1));
    assert_eq!(buffer.payload, words(40, &[(0, 0x65), (4, 7), (8, 0xcafe)]));

    let step = f.completion(
        buffer,
        &[(0, 0x66), (4, 1), (8, 1), (0x10, SECTION), (0x14, 16)],
    );
    assert_eq!(step.send[0].payload, words(40, &[(0, 0x68), (4, 8)]));
    let step = f.completion(&step.send[0], &[(0, 0x69), (4, 1), (8, 6144)]);
    let request = f.request(&step.send[0]);
    assert_eq!(
        request,
        words(0x18, &[(0, 2), (4, 0x18), (8, 1), (0xc, 1), (0x14, 0x4000)])
    );
}

#[test]
fn it_comes_up_and_reports_the_address() {
    let mut f = fake(8);
    let step = f.up();
    assert_eq!(
        step.events,
        [Event::Ready {
            mac: MAC,
            mtu: 1500,
            link_up: true
        }]
    );
    // Only the completion of the host's packet: nothing more is asked.
    assert_eq!(step.send.len(), 1);
    assert_eq!(step.send[0].packet_type, 0xb);
    assert!(f.nic.ready());
}

#[test]
fn versions_are_tried_in_order_until_none_is_left() {
    let mut f = fake(8);
    let mut out = f.nic.start().unwrap();
    for v in &NVSP_VERSIONS[1..] {
        let step = f.completion(&out, &[(0, 2)]);
        out = step.send[0].clone();
        assert_eq!(u32_at(&out.payload, 4), *v);
    }
    let step = f.completion(&out, &[(0, 2)]);
    assert_eq!(step.events, [Event::Failed(Failure::Version)]);
}

#[test]
fn a_section_layout_that_does_not_fit_the_buffer_fails() {
    for bad in [
        [(8, 1), (0x10, SECTION), (0x14, 9709)],
        [(8, 2), (0x10, SECTION), (0x14, 16)],
        [(8, 1), (0x10, 0x43), (0x14, 16)],
    ] {
        let mut f = fake(8);
        let init = f.nic.start().unwrap();
        let step = f.completion(&init, &[(0, 2), (0xc, 1)]);
        let mut at = vec![(0, 0x66), (4, 1)];
        at.extend(bad);
        let step = f.completion(step.send.last().unwrap(), &at);
        assert_eq!(step.events, [Event::Failed(Failure::Buffer)], "{bad:?}");
    }
}

#[test]
fn a_frame_is_received_and_its_section_given_back() {
    let mut f = fake(8);
    f.up();
    let frame: Vec<u8> = (0..60).collect();
    let step = f.indicate(3, 0, &rndis_packet_msg(&frame, 0));
    assert_eq!(step.events, [Event::Frame(frame)]);
    let done = &step.send[0];
    assert_eq!((done.packet_type, done.transaction_id), (0xb, 0x1003));
    assert_eq!(done.payload, words(40, &[(0, 0x6c), (4, 1)]));
    // A range outside the buffer is still completed, and gives nothing.
    let body = transfer_page::encode(
        0xcafe,
        true,
        &[transfer_page::Range {
            byte_count: 64,
            byte_offset: 8 * 4096 - 8,
        }],
        &words(40, &[(0, 0x6b)]),
    );
    let step = f.nic.handle(&packet(7, 1, 5, &body), &mut f.memory);
    assert_eq!((step.events.len(), step.send.len()), (0, 1));
}

#[test]
fn a_sent_frame_holds_a_section_until_it_is_completed() {
    let mut f = fake(8);
    assert!(f.nic.send(&[0; 60], &mut f.memory).is_none(), "not up yet");
    f.up();
    let frame = [0x5a; 60];
    // Four pages of 6144-byte sections: two.
    let first = f.nic.send(&frame, &mut f.memory).unwrap();
    let second = f.nic.send(&frame, &mut f.memory).unwrap();
    assert!(f.nic.send(&frame, &mut f.memory).is_none(), "both busy");
    assert_eq!(first.payload, words(40, &[(0, 0x6b), (0xc, 0x2c + 60)]));
    assert_eq!(u32_at(&second.payload, 8), 1);
    let at = SEND_PAGE * 4096 + 6144;
    let sent = f.memory.read(at, 0x2c + 60).unwrap();
    assert_eq!(parse_rndis_data(&sent), Ok(&frame[..]));

    let step = f.completion(&first, &[(0, 0x6c), (4, 1)]);
    assert_eq!(step.events, [Event::Sent]);
    assert!(f.nic.send(&frame, &mut f.memory).is_some());
    for bad in [&[0u8; 13][..], &[0; 1515]] {
        assert!(f.nic.send(bad, &mut f.memory).is_none());
    }
}

#[test]
fn a_media_change_is_reported() {
    let mut f = fake(8);
    f.up();
    let message = words(0x14, &[(0, 7), (4, 0x14), (8, 0x4001_000c)]);
    assert_eq!(f.indicate(1, 1, &message).events, [Event::Link(false)]);
}

#[test]
fn a_rescind_ends_the_device_once() {
    let mut f = fake(8);
    f.up();
    let sent = f.nic.send(&[0x5a; 60], &mut f.memory).unwrap();
    let step = f.nic.rescind();
    assert_eq!(step.events, [Event::Failed(Failure::Rescinded)]);
    assert_eq!(step.send, []);
    assert!(!f.nic.ready());
    assert!(f.nic.send(&[0x5a; 60], &mut f.memory).is_none());
    assert!(f.nic.start().is_none());
    // Neither a late completion nor a late frame does anything.
    assert_eq!(f.completion(&sent, &[(0, 0x6c), (4, 1)]), Step::default());
    let late = f.indicate(1, 0, &rndis_packet_msg(&[1; 60], 0));
    assert_eq!(late, Step::default());
    assert_eq!(f.nic.rescind(), Step::default());
}

#[test]
fn a_frame_the_host_fails_is_not_reported_sent_and_gives_its_section_back() {
    let mut f = fake(8);
    f.up();
    let first = f.nic.send(&[0x5a; 60], &mut f.memory).unwrap();
    let second = f.nic.send(&[0x5a; 60], &mut f.memory).unwrap();
    let step = f.completion(&first, &[(0, 0x6c), (4, 2)]);
    assert_eq!(step.events, [Event::SendFailed]);
    // Only 2 is a failure.
    let step = f.completion(&second, &[(0, 0x6c), (4, 3)]);
    assert_eq!(step.events, [Event::Sent]);
    assert!(f.nic.send(&[0x5a; 60], &mut f.memory).is_some());
    assert!(f.nic.send(&[0x5a; 60], &mut f.memory).is_some());
}

#[test]
fn a_failed_control_packet_ends_the_bring_up() {
    let mut f = fake(8);
    let init = f.nic.start().unwrap();
    let step = f.completion(&init, &[(0, 2), (4, 0x0006_0001), (0xc, 1)]);
    let buffer = step.send.last().unwrap().clone();
    let step = f.completion(
        &buffer,
        &[(0, 0x66), (4, 1), (8, 1), (0x10, SECTION), (0x14, 16)],
    );
    let step = f.completion(&step.send[0], &[(0, 0x69), (4, 1), (8, 6144)]);
    let request = step.send[0].clone();
    // A good completion changes nothing: the answer is still to come.
    assert_eq!(
        f.completion(&request, &[(0, 0x6c), (4, 1)]),
        Step::default()
    );
    let step = f.completion(&request, &[(0, 0x6c), (4, 2)]);
    assert_eq!(step.events, [Event::Failed(Failure::Rndis)]);
}

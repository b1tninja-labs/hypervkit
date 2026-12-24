//! The state machine.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use hypervkit_mem::GuestMemory;
use hypervkit_netvsc_protocol::{
    MAX_FRAME, MIN_FRAME, RNDIS_PACKET_HEADER, nvsp, parse_rndis_data, rndis, rndis_packet_msg,
};
use hypervkit_vmbus_guest::Outgoing;
use hypervkit_vmbus_protocol::{Packet, PacketKind, gpa_direct, transfer_page};

use crate::NVSP_VERSIONS;
use crate::messages::{
    ndis_config, ndis_version, nvsp_message, rndis_init, rndis_query, rndis_set, word,
};

/// The ids of the buffers, echoed in the transfer pages the host sends.
const RECEIVE_ID: u32 = 0xcafe;
/// The packet filter a guest sets at interface up (directed, multicast, broadcast).
const FILTER: u32 = 0x0d;
const PAGE: usize = 4096;
/// The one status of a `SEND_RNDIS_PKT_COMPLETE` that the Windows guest takes as a failure; it takes any other, and a
/// completion too short to hold one, as success (`docs/ghidra-netvsc-datapath-findings.md`, S5).
const SEND_FAILED: u32 = 2;

/// The memory the driver works in. The two buffers are GPADLs the caller has made on the channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Buffers {
    /// The receive buffer's GPADL handle and pages ([`crate::RECEIVE_BUFFER_PAGES`] for the observed hosts).
    pub receive: (u32, Vec<u64>),
    /// The send buffer's GPADL handle and pages.
    pub send: (u32, Vec<u64>),
    /// One page for RNDIS control requests.
    pub request_page: u64,
}

/// What a packet meant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// The device answers: its address, MTU and link.
    Ready {
        /// The permanent MAC address.
        mac: [u8; 6],
        /// The MTU the host allows, at most 1500 here.
        mtu: u32,
        /// Whether the media is connected.
        link_up: bool,
    },
    /// A received Ethernet frame.
    Frame(Vec<u8>),
    /// The host is done with a frame given to [`NetVsc::send`].
    Sent,
    /// The host completed a frame given to [`NetVsc::send`] as failed.
    SendFailed,
    /// The media state changed.
    Link(bool),
    /// The device cannot be brought up.
    Failed(Failure),
}

/// Why the device cannot be brought up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The host refused every NVSP version.
    Version,
    /// The host refused a buffer, or its section layout does not fit the buffer.
    Buffer,
    /// The host answered an RNDIS request with a failure or with too little.
    Rndis,
    /// The host rescinded the channel ([`NetVsc::rescind`]).
    Rescinded,
}

/// The result of one packet: what to post, in order, and what happened.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Step {
    /// Packets to write to the send ring.
    pub send: Vec<Outgoing>,
    /// What happened.
    pub events: Vec<Event>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Idle,
    /// An INIT for this entry of [`NVSP_VERSIONS`] is unanswered.
    Init(usize),
    ReceiveBuffer,
    SendBuffer,
    /// An RNDIS request is unanswered.
    Rndis(Ask),
    Ready,
    Failed,
    /// The channel is gone; no packet means anything.
    Rescinded,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ask {
    Init,
    FrameSize,
    Mac,
    Media,
    Filter,
}

/// The guest's end of one network channel.
#[derive(Clone, Debug)]
pub struct NetVsc {
    buffers: Buffers,
    state: State,
    version: u32,
    last_transaction: u64,
    /// The transaction of the unanswered NVSP request.
    awaited: u64,
    /// The transaction of the last packet that carried an RNDIS request.
    control: u64,
    request_id: u32,
    section_size: usize,
    sections: usize,
    /// Send sections the host still reads, by transaction.
    busy: BTreeMap<u64, usize>,
    used: BTreeSet<usize>,
    mac: [u8; 6],
    mtu: u32,
    link_up: bool,
}

impl NetVsc {
    /// A driver over `buffers`, not yet started.
    #[must_use]
    pub fn new(buffers: Buffers) -> Self {
        Self {
            buffers,
            state: State::Idle,
            version: 0,
            last_transaction: 0,
            awaited: 0,
            control: 0,
            request_id: 0,
            section_size: 0,
            sections: 0,
            busy: BTreeMap::new(),
            used: BTreeSet::new(),
            mac: [0; 6],
            mtu: 1500,
            link_up: false,
        }
    }

    /// The NVSP version in use, once the host has taken one.
    #[must_use]
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Whether frames can be sent.
    #[must_use]
    pub fn ready(&self) -> bool {
        self.state == State::Ready
    }

    /// The first packet, after the channel is open. `None` if already started.
    pub fn start(&mut self) -> Option<Outgoing> {
        (self.state == State::Idle).then(|| self.init(0))
    }

    fn transaction(&mut self) -> u64 {
        self.last_transaction += 1;
        self.last_transaction
    }

    fn inband(&mut self, payload: Vec<u8>, wants_completion: bool) -> Outgoing {
        Outgoing {
            packet_type: PacketKind::Inband.raw(),
            flags: u16::from(wants_completion),
            transaction_id: self.transaction(),
            data_offset: 2,
            payload,
        }
    }

    /// An NVSP request whose completion the driver waits for.
    fn ask_nvsp(&mut self, payload: Vec<u8>) -> Outgoing {
        let out = self.inband(payload, true);
        self.awaited = out.transaction_id;
        out
    }

    fn init(&mut self, index: usize) -> Outgoing {
        self.state = State::Init(index);
        let v = NVSP_VERSIONS[index];
        self.ask_nvsp(nvsp_message(nvsp::INIT, &[(4, v), (8, v)]))
    }

    fn fail(&mut self, why: Failure) -> Step {
        self.state = State::Failed;
        Step {
            send: Vec::new(),
            events: vec![Event::Failed(why)],
        }
    }

    /// The host rescinded the channel (`hypervkit_vmbus_guest::Event::Rescinded`): nothing more is sent or taken,
    /// frames in flight get no further event, and `Failed(Rescinded)` is reported once. The caller then closes the
    /// channel, tears the GPADLs down and releases the relid; a new channel needs a new driver.
    pub fn rescind(&mut self) -> Step {
        if self.state == State::Rescinded {
            return Step::default();
        }
        self.state = State::Rescinded;
        self.busy.clear();
        self.used.clear();
        Step {
            send: Vec::new(),
            events: vec![Event::Failed(Failure::Rescinded)],
        }
    }

    /// Takes one packet from the receive ring. A packet that does not fit the state changes nothing.
    pub fn handle(&mut self, packet: &Packet, memory: &mut impl GuestMemory) -> Step {
        if self.state == State::Rescinded {
            return Step::default();
        }
        match packet.kind() {
            PacketKind::Completion => self.completion(packet, memory),
            PacketKind::TransferPages => self.transfer(packet, memory),
            _ => Step::default(),
        }
    }

    fn completion(&mut self, packet: &Packet, memory: &mut impl GuestMemory) -> Step {
        if let Some(section) = self.busy.remove(&packet.transaction_id) {
            self.used.remove(&section);
            let done = if send_failed(packet.payload()) {
                Event::SendFailed
            } else {
                Event::Sent
            };
            return Step {
                send: Vec::new(),
                events: vec![done],
            };
        }
        // The host failed the packet of the RNDIS request still unanswered: no answer will come.
        if packet.transaction_id == self.control
            && matches!(self.state, State::Rndis(_))
            && send_failed(packet.payload())
        {
            return self.fail(Failure::Rndis);
        }
        if packet.transaction_id != self.awaited {
            return Step::default();
        }
        let p = packet.payload();
        match self.state {
            State::Init(index) if word(p, 0) == Some(nvsp::INIT_COMPLETE) => {
                if word(p, 0xc) != Some(1) {
                    if index + 1 == NVSP_VERSIONS.len() {
                        return self.fail(Failure::Version);
                    }
                    let next = self.init(index + 1);
                    return Step {
                        send: vec![next],
                        events: Vec::new(),
                    };
                }
                self.version = NVSP_VERSIONS[index];
                let mut send = Vec::new();
                if self.version != 0x0000_0002 {
                    let config = ndis_config(self.version, self.mtu);
                    send.push(self.inband(config, false));
                }
                let version = ndis_version(self.version);
                send.push(self.inband(version, false));
                self.state = State::ReceiveBuffer;
                let buffer = nvsp_message(
                    nvsp::SEND_RECV_BUF,
                    &[(4, self.buffers.receive.0), (8, RECEIVE_ID)],
                );
                send.push(self.ask_nvsp(buffer));
                Step {
                    send,
                    events: Vec::new(),
                }
            }
            State::ReceiveBuffer if word(p, 0) == Some(nvsp::SEND_RECV_BUF_COMPLETE) => {
                // Status 1, one section at offset 0 whose sections are larger than 67 bytes and fit the buffer.
                let size = word(p, 0x10).map_or(0, u64::from);
                let count = word(p, 0x14).map_or(0, u64::from);
                let room = (self.buffers.receive.1.len() * PAGE) as u64;
                let fits = word(p, 4) == Some(1)
                    && word(p, 8) == Some(1)
                    && word(p, 0xc) == Some(0)
                    && size > 0x43
                    && size.checked_mul(count).is_some_and(|all| all <= room);
                if !fits {
                    return self.fail(Failure::Buffer);
                }
                self.state = State::SendBuffer;
                let buffer = nvsp_message(nvsp::SEND_SEND_BUF, &[(4, self.buffers.send.0)]);
                Step {
                    send: vec![self.ask_nvsp(buffer)],
                    events: Vec::new(),
                }
            }
            State::SendBuffer if word(p, 0) == Some(nvsp::SEND_SEND_BUF_COMPLETE) => {
                let size = word(p, 8)
                    .and_then(|s| usize::try_from(s).ok())
                    .unwrap_or(0);
                if word(p, 4) != Some(1) || size <= 0x43 {
                    return self.fail(Failure::Buffer);
                }
                self.section_size = size;
                self.sections = self.buffers.send.1.len() * PAGE / size;
                if self.sections == 0 {
                    return self.fail(Failure::Buffer);
                }
                self.ask_rndis(Ask::Init, memory)
            }
            _ => Step::default(),
        }
    }

    /// Writes the request to the request page and names it in a GPA-direct packet.
    fn ask_rndis(&mut self, ask: Ask, memory: &mut impl GuestMemory) -> Step {
        self.request_id += 1;
        let id = self.request_id;
        let message = match ask {
            Ask::Init => rndis_init(id),
            Ask::FrameSize => rndis_query(id, rndis::OID_FRAME_SIZE, 4),
            Ask::Mac => rndis_query(id, rndis::OID_PERMANENT_MAC, 6),
            Ask::Media => rndis_query(id, rndis::OID_MEDIA_CONNECT, 4),
            Ask::Filter => rndis_set(id, rndis::OID_PACKET_FILTER, FILTER),
        };
        let page = self.buffers.request_page;
        if !page
            .checked_mul(PAGE as u64)
            .is_some_and(|gpa| memory.write(gpa, &message))
        {
            return self.fail(Failure::Buffer);
        }
        self.state = State::Rndis(ask);
        let length = u32::try_from(message.len()).unwrap_or(0);
        let mut payload = gpa_direct::encode(&[(0, length, &[page])]);
        // The descriptor is 16 bytes; the NVSP message follows the ranges.
        let data_offset = u16::try_from((16 + payload.len()) / 8).unwrap_or(0);
        payload.extend(nvsp_message(nvsp::SEND_RNDIS_PKT, &[(4, 1), (8, u32::MAX)]));
        let out = Outgoing {
            packet_type: PacketKind::GpaDirect.raw(),
            flags: 1,
            transaction_id: self.transaction(),
            data_offset,
            payload,
        };
        self.control = out.transaction_id;
        Step {
            send: vec![out],
            events: Vec::new(),
        }
    }

    /// `len` bytes of the receive buffer from `at`, if all of it is inside.
    fn read_receive(&self, memory: &impl GuestMemory, at: usize, len: usize) -> Option<Vec<u8>> {
        let pages = &self.buffers.receive.1;
        if at.checked_add(len)? > pages.len() * PAGE {
            return None;
        }
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let pos = at + out.len();
            let n = (PAGE - pos % PAGE).min(len - out.len());
            let gpa = pages[pos / PAGE].checked_mul(PAGE as u64)? + (pos % PAGE) as u64;
            out.extend(memory.read_vec(gpa, n)?);
        }
        Some(out)
    }

    /// A type-7 packet: the messages are in the receive buffer. It is completed whatever they hold, or the host's
    /// sections run out.
    fn transfer(&mut self, packet: &Packet, memory: &mut impl GuestMemory) -> Step {
        let mut step = Step::default();
        let body = packet.bytes.get(16..).unwrap_or(&[]);
        if let Some(body) = transfer_page::parse(body) {
            if u32::from(body.set_id) == RECEIVE_ID {
                for range in &body.ranges {
                    let (Ok(at), Ok(len)) = (
                        usize::try_from(range.byte_offset),
                        usize::try_from(range.byte_count),
                    ) else {
                        continue;
                    };
                    if len > MAX_FRAME + RNDIS_PACKET_HEADER + 0x1000 {
                        continue;
                    }
                    if let Some(message) = self.read_receive(memory, at, len) {
                        self.message(&message, memory, &mut step);
                    }
                }
            }
        }
        if packet.completion_requested() {
            step.send.insert(
                0,
                Outgoing {
                    packet_type: PacketKind::Completion.raw(),
                    flags: 0,
                    transaction_id: packet.transaction_id,
                    data_offset: 2,
                    payload: nvsp_message(nvsp::SEND_RNDIS_PKT_COMPLETE, &[(4, 1)]),
                },
            );
        }
        step
    }

    /// One RNDIS message from the host.
    fn message(&mut self, m: &[u8], memory: &mut impl GuestMemory, step: &mut Step) {
        match word(m, 0) {
            Some(hypervkit_netvsc_protocol::RNDIS_PACKET_MSG) => {
                if self.state == State::Ready {
                    if let Ok(frame) = parse_rndis_data(m) {
                        step.events.push(Event::Frame(frame.to_vec()));
                    }
                }
            }
            Some(rndis::INDICATE) => {
                let up = match word(m, 8) {
                    Some(rndis::STATUS_MEDIA_CONNECT) => true,
                    Some(rndis::STATUS_MEDIA_DISCONNECT) => false,
                    _ => return,
                };
                self.link_up = up;
                if self.state == State::Ready {
                    step.events.push(Event::Link(up));
                }
            }
            Some(kind) => {
                let State::Rndis(ask) = self.state else {
                    return;
                };
                let expected = match ask {
                    Ask::Init => rndis::INIT_C,
                    Ask::FrameSize | Ask::Mac | Ask::Media => rndis::QUERY_C,
                    Ask::Filter => rndis::SET_C,
                };
                if kind != expected || word(m, 8) != Some(self.request_id) {
                    return;
                }
                let next = self.answer(ask, m, memory);
                step.send.extend(next.send);
                step.events.extend(next.events);
            }
            None => {}
        }
    }

    /// The information of a `QUERY_C`: `info_buflen @0x10` bytes at `info_buf_offset @0x14` plus 8.
    fn information(m: &[u8]) -> Option<&[u8]> {
        let len = usize::try_from(word(m, 0x10)?).ok()?;
        let at = usize::try_from(word(m, 0x14)?).ok()?.checked_add(8)?;
        m.get(at..at.checked_add(len)?)
    }

    fn answer(&mut self, ask: Ask, m: &[u8], memory: &mut impl GuestMemory) -> Step {
        let ok = word(m, 0xc) == Some(0);
        match ask {
            Ask::Init if ok => self.ask_rndis(Ask::FrameSize, memory),
            Ask::FrameSize => {
                // Optional: a smaller answer lowers the MTU.
                if let Some(mtu) = Self::information(m).and_then(|i| word(i, 0)) {
                    self.mtu = self.mtu.min(mtu);
                }
                self.ask_rndis(Ask::Mac, memory)
            }
            Ask::Mac => match Self::information(m).and_then(|i| i.try_into().ok()) {
                Some(mac) if ok => {
                    self.mac = mac;
                    self.ask_rndis(Ask::Media, memory)
                }
                _ => self.fail(Failure::Rndis),
            },
            Ask::Media => {
                // 0 is connected.
                self.link_up = ok && Self::information(m).and_then(|i| word(i, 0)) == Some(0);
                self.ask_rndis(Ask::Filter, memory)
            }
            Ask::Filter if ok => {
                self.state = State::Ready;
                Step {
                    send: Vec::new(),
                    events: vec![Event::Ready {
                        mac: self.mac,
                        mtu: self.mtu,
                        link_up: self.link_up,
                    }],
                }
            }
            _ => self.fail(Failure::Rndis),
        }
    }

    /// A packet that sends `frame` through a free section of the send buffer. `None` before [`Event::Ready`], for a
    /// frame under 14 bytes, over the MTU and the Ethernet header or over a section, or with every section busy.
    pub fn send(&mut self, frame: &[u8], memory: &mut impl GuestMemory) -> Option<Outgoing> {
        let largest = usize::try_from(self.mtu).ok()?.checked_add(MIN_FRAME)?;
        if self.state != State::Ready || !(MIN_FRAME..=largest).contains(&frame.len()) {
            return None;
        }
        let message = rndis_packet_msg(frame, 0);
        if message.len() > self.section_size {
            return None;
        }
        let section = (0..self.sections).find(|s| !self.used.contains(s))?;
        let mut done = 0;
        while done < message.len() {
            let at = section * self.section_size + done;
            let n = (PAGE - at % PAGE).min(message.len() - done);
            let gpa = self.buffers.send.1[at / PAGE].checked_mul(PAGE as u64)? + (at % PAGE) as u64;
            memory.write(gpa, &message[done..done + n]).then_some(())?;
            done += n;
        }
        let out = self.inband(
            nvsp_message(
                nvsp::SEND_RNDIS_PKT,
                &[
                    (8, u32::try_from(section).ok()?),
                    (0xc, u32::try_from(message.len()).ok()?),
                ],
            ),
            true,
        );
        self.used.insert(section);
        self.busy.insert(out.transaction_id, section);
        Some(out)
    }
}

fn send_failed(completion: &[u8]) -> bool {
    word(completion, 0) == Some(nvsp::SEND_RNDIS_PKT_COMPLETE)
        && word(completion, 4) == Some(SEND_FAILED)
}

#[cfg(test)]
mod tests;

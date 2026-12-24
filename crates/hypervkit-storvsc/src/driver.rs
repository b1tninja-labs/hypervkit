//! The state machine.

use alloc::vec::Vec;

use hypervkit_storvsc_protocol::{INITIAL_PACKET_LEN, SRB_SUCCESS, VSTOR_PACKET_LEN, op};
use hypervkit_vmbus_guest::Outgoing;
use hypervkit_vmbus_protocol::gpa_direct;
use hypervkit_vmbus_protocol::packet::{Packet, PacketKind};

use super::{BLOCK_LEN, MAX_OUTSTANDING, MAX_PAGES, Sense, VERSIONS};

const PAGE: usize = 4096;
/// The descriptor flag that asks the host for a completion.
const COMPLETION_REQUESTED: u16 = 1;
/// `vm_srb.length`.
const SRB_LENGTH: u16 = 0x34;
const SENSE_BUFFER: u8 = 0x14;
const TIMEOUT_SECONDS: u32 = 60;
const SRB_FLAG_DATA_IN: u32 = 0x40;
const SRB_FLAG_DATA_OUT: u32 = 0x80;
/// The `srb_status` bit that says sense data is valid.
const SRB_AUTOSENSE: u8 = 0x80;
const SCSI_CHECK_CONDITION: u8 = 2;
/// `srb_status` data overrun, which a host also gives a reply shorter than was asked for.
const SRB_DATA_OVERRUN: u8 = 0x12;

/// Which way a command's data goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// Device to guest.
    In,
    /// Guest to device.
    Out,
}

/// One SCSI command to target 0, LUN 0.
#[derive(Clone, Copy, Debug)]
pub struct Command<'a> {
    /// The command descriptor block, 1 to 16 bytes.
    pub cdb: &'a [u8],
    /// Ignored when `length` is 0.
    pub direction: Direction,
    /// The page numbers of the data buffer, from its start.
    pub pages: &'a [u64],
    /// The bytes of data; 0 for a command that moves none.
    pub length: u32,
}

/// How a command ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    /// `srb_status`; 1 is success. A short INQUIRY or MODE SENSE(6) answered with data overrun (`0x12`) reads as
    /// success, as both observed guests take it (`docs/ghidra-scsi-boot-findings.md` section 3.3,
    /// `docs/storvsc-from-kernel-image.md` section 10.3); `transferred` says how many bytes are good.
    pub srb: u8,
    /// `scsi_status`; 0 is GOOD, 2 is CHECK CONDITION.
    pub scsi: u8,
    /// The bytes moved.
    pub transferred: u32,
    /// Sense data, on a CHECK CONDITION that carried it.
    pub sense: Option<Sense>,
}

impl Status {
    /// The command did what it asked.
    #[must_use]
    pub fn is_success(&self) -> bool {
        self.srb & !SRB_AUTOSENSE == SRB_SUCCESS && self.scsi == 0
    }
}

/// Why the driver gave up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The host accepted none of [`VERSIONS`].
    Version,
    /// A step of the initialisation was not answered with success.
    Init,
    /// The host's largest transfer is under one sector.
    TransferSize,
    /// The host rescinded the channel ([`StorVsc::rescind`]).
    Rescinded,
}

/// What a received packet meant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// Commands may be sent; `max_transfer` is the most bytes one may move.
    Ready {
        /// The most bytes of one command.
        max_transfer: u32,
    },
    /// The command with this id ended.
    Completed {
        /// What [`StorVsc::execute`] gave.
        id: u64,
        /// How it ended.
        status: Status,
    },
    /// The command with this id will not complete: the channel is gone.
    Aborted {
        /// What [`StorVsc::execute`] gave.
        id: u64,
    },
    /// The host asks for a rescan of the bus.
    Rescan,
    /// The initialisation failed or the channel is gone; nothing more will be sent.
    Failed(Failure),
}

/// What [`StorVsc::handle`] gives back: packets to post, in order, and events.
#[derive(Debug, Default)]
pub struct Step {
    /// Packets for the send ring.
    pub send: Vec<Outgoing>,
    /// What happened.
    pub events: Vec<Event>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    New,
    Begin,
    Version(usize),
    Properties,
    End,
    Ready,
    Failed,
    /// The channel is gone; no packet means anything.
    Rescinded,
}

/// The guest end of one storage channel.
#[derive(Debug)]
pub struct StorVsc {
    state: State,
    next_id: u64,
    /// The id of the initialisation packet outstanding.
    init_id: u64,
    packet_len: usize,
    version: u16,
    max_transfer: u32,
    /// Each outstanding command's id, the bytes it may move and its opcode.
    outstanding: Vec<(u64, u32, u8)>,
}

impl Default for StorVsc {
    fn default() -> Self {
        Self::new()
    }
}

impl StorVsc {
    /// A driver that has sent nothing.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: State::New,
            next_id: 1,
            init_id: 0,
            packet_len: INITIAL_PACKET_LEN,
            version: 0,
            max_transfer: 0,
            outstanding: Vec::new(),
        }
    }

    /// The initialisation is done.
    #[must_use]
    pub fn ready(&self) -> bool {
        self.state == State::Ready
    }

    /// The accepted version, or 0.
    #[must_use]
    pub fn version(&self) -> u16 {
        self.version
    }

    /// The first packet; `None` after the first call.
    pub fn start(&mut self) -> Option<Outgoing> {
        (self.state == State::New).then(|| {
            self.state = State::Begin;
            self.init_packet(op::BEGIN_INITIALIZATION, None)
        })
    }

    /// The host rescinded the channel (`hypervkit_vmbus_guest::Event::Rescinded`): every outstanding command is
    /// reported `Aborted`, then `Failed(Rescinded)`, once. The caller closes the channel before it reuses a data page
    /// of an aborted command, then releases the relid; a new channel needs a new driver.
    pub fn rescind(&mut self) -> Step {
        let mut step = Step::default();
        if self.state == State::Rescinded {
            return step;
        }
        self.init_id = 0;
        for (id, ..) in self.outstanding.drain(..) {
            step.events.push(Event::Aborted { id });
        }
        self.state = State::Rescinded;
        step.events.push(Event::Failed(Failure::Rescinded));
        step
    }

    /// Takes one received packet.
    pub fn handle(&mut self, packet: &Packet) -> Step {
        let mut step = Step::default();
        if self.state == State::Rescinded {
            return step;
        }
        let payload = packet.payload();
        let Some(operation) = word(payload, 0) else {
            return step;
        };
        if packet.transaction_id == 0 {
            if packet.kind() == PacketKind::Inband && operation == op::ENUMERATE_BUS {
                step.events.push(Event::Rescan);
            }
            return step;
        }
        if !matches!(packet.kind(), PacketKind::Inband | PacketKind::Completion) {
            return step;
        }
        if packet.transaction_id == self.init_id {
            self.init_id = 0;
            self.initialise(payload, operation, &mut step);
        } else if let Some(at) = self
            .outstanding
            .iter()
            .position(|&(id, ..)| id == packet.transaction_id)
        {
            // Only a completion of the command ends it.
            if operation == op::COMPLETE_IO && payload.len() >= INITIAL_PACKET_LEN {
                let (id, asked, opcode) = self.outstanding.swap_remove(at);
                step.events.push(Event::Completed {
                    id,
                    status: status(payload, asked, opcode),
                });
            }
        }
        step
    }

    fn initialise(&mut self, payload: &[u8], operation: u32, step: &mut Step) {
        let status = word(payload, 8);
        let ok = operation == op::COMPLETE_IO && status == Some(0);
        match self.state {
            State::Begin if ok => {
                self.state = State::Version(0);
                step.send.push(self.version_packet(0));
            }
            State::Version(i) if ok => {
                self.version = VERSIONS[i];
                self.packet_len = VSTOR_PACKET_LEN;
                self.state = State::Properties;
                step.send.push(self.init_packet(op::QUERY_PROPERTIES, None));
            }
            State::Version(i) if operation == op::COMPLETE_IO && status.is_some() => {
                if i + 1 < VERSIONS.len() {
                    self.state = State::Version(i + 1);
                    step.send.push(self.version_packet(i + 1));
                } else {
                    self.fail(Failure::Version, step);
                }
            }
            State::Properties if ok => match word(payload, 24) {
                Some(max) if max >= BLOCK_LEN => {
                    let cap = u32::try_from(MAX_PAGES * PAGE).unwrap_or(u32::MAX);
                    self.max_transfer = max.min(cap);
                    self.state = State::End;
                    step.send
                        .push(self.init_packet(op::END_INITIALIZATION, None));
                }
                _ => self.fail(Failure::TransferSize, step),
            },
            State::End if ok => {
                self.state = State::Ready;
                step.events.push(Event::Ready {
                    max_transfer: self.max_transfer,
                });
            }
            _ => self.fail(Failure::Init, step),
        }
    }

    fn fail(&mut self, why: Failure, step: &mut Step) {
        self.state = State::Failed;
        step.events.push(Event::Failed(why));
    }

    /// Sends one command. `None` if the driver is not ready, too many are outstanding, the CDB is empty or longer than
    /// 16 bytes, the length is over the host's maximum, or the pages do not cover it exactly.
    pub fn execute(&mut self, command: &Command<'_>) -> Option<(u64, Outgoing)> {
        let cdb = command.cdb;
        let length = usize::try_from(command.length).ok()?;
        if !self.ready()
            || self.outstanding.len() >= MAX_OUTSTANDING
            || cdb.is_empty()
            || cdb.len() > 16
            || command.length > self.max_transfer
            || command.pages.len() != length.div_ceil(PAGE)
        {
            return None;
        }
        let mut p = vec![0u8; VSTOR_PACKET_LEN];
        put(&mut p, 0, &op::EXECUTE_SRB.to_le_bytes());
        put(&mut p, 4, &1u32.to_le_bytes());
        put(&mut p, 12, &SRB_LENGTH.to_le_bytes());
        p[20] = u8::try_from(cdb.len()).ok()?;
        p[21] = SENSE_BUFFER;
        // 1 data in, 0 data out, 2 none.
        let (data_in, flags) = match (length, command.direction) {
            (0, _) => (2, 0),
            (_, Direction::In) => (1, SRB_FLAG_DATA_IN),
            (_, Direction::Out) => (0, SRB_FLAG_DATA_OUT),
        };
        p[22] = data_in;
        put(&mut p, 24, &command.length.to_le_bytes());
        put(&mut p, 28, cdb);
        put(&mut p, 52, &flags.to_le_bytes());
        put(&mut p, 56, &TIMEOUT_SECONDS.to_le_bytes());
        let id = self.take_id();
        self.outstanding.push((id, command.length, cdb[0]));
        let outgoing = if length == 0 {
            inband(id, p)
        } else {
            let mut payload = gpa_direct::encode(&[(0, command.length, command.pages)]);
            let data_offset = u16::try_from((16 + payload.len()) / 8).ok()?;
            payload.extend_from_slice(&p);
            Outgoing {
                packet_type: PacketKind::GpaDirect.raw(),
                flags: COMPLETION_REQUESTED,
                transaction_id: id,
                data_offset,
                payload,
            }
        };
        Some((id, outgoing))
    }

    /// Standard INQUIRY into `page`; [`crate::Inquiry::parse`] reads the answer.
    pub fn inquiry(&mut self, page: u64) -> Option<(u64, Outgoing)> {
        self.data_in(&[0x12, 0, 0, 0, 36, 0], &[page], 36)
    }

    /// READ CAPACITY(10) into `page`; [`crate::Capacity::parse_10`] reads the answer.
    pub fn read_capacity_10(&mut self, page: u64) -> Option<(u64, Outgoing)> {
        self.data_in(&[0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0], &[page], 8)
    }

    /// READ CAPACITY(16) into `page`; [`crate::Capacity::parse_16`] reads the answer.
    pub fn read_capacity_16(&mut self, page: u64) -> Option<(u64, Outgoing)> {
        let mut cdb = [0u8; 16];
        cdb[0] = 0x9e;
        cdb[1] = 0x10;
        cdb[13] = 32;
        self.data_in(&cdb, &[page], 32)
    }

    /// Reads `blocks` blocks of `block_len` bytes (what [`crate::Capacity::block_len`] says) from `lba` into `pages`,
    /// with READ(10) where it fits and READ(16) where not. `None` also for a `block_len` of 0.
    pub fn read(
        &mut self,
        lba: u64,
        blocks: u32,
        block_len: u32,
        pages: &[u64],
    ) -> Option<(u64, Outgoing)> {
        let length = blocks.checked_mul(block_len)?;
        if length == 0 {
            return None;
        }
        if let (Ok(lba), Ok(blocks)) = (u32::try_from(lba), u16::try_from(blocks)) {
            let mut cdb = [0u8; 10];
            cdb[0] = 0x28;
            put(&mut cdb, 2, &lba.to_be_bytes());
            put(&mut cdb, 7, &blocks.to_be_bytes());
            self.data_in(&cdb, pages, length)
        } else {
            let mut cdb = [0u8; 16];
            cdb[0] = 0x88;
            put(&mut cdb, 2, &lba.to_be_bytes());
            put(&mut cdb, 10, &blocks.to_be_bytes());
            self.data_in(&cdb, pages, length)
        }
    }

    fn data_in(&mut self, cdb: &[u8], pages: &[u64], length: u32) -> Option<(u64, Outgoing)> {
        self.execute(&Command {
            cdb,
            direction: Direction::In,
            pages,
            length,
        })
    }

    fn take_id(&mut self) -> u64 {
        let id = self.next_id;
        // 0 marks an unsolicited packet.
        self.next_id = self.next_id.checked_add(1).unwrap_or(1);
        id
    }

    fn version_packet(&mut self, i: usize) -> Outgoing {
        self.init_packet(op::QUERY_PROTOCOL_VERSION, Some(VERSIONS[i]))
    }

    fn init_packet(&mut self, operation: u32, version: Option<u16>) -> Outgoing {
        let mut p = vec![0u8; self.packet_len];
        put(&mut p, 0, &operation.to_le_bytes());
        put(&mut p, 4, &1u32.to_le_bytes());
        if let Some(v) = version {
            put(&mut p, 12, &v.to_le_bytes());
        }
        self.init_id = self.take_id();
        inband(self.init_id, p)
    }
}

fn inband(transaction_id: u64, payload: Vec<u8>) -> Outgoing {
    Outgoing {
        packet_type: PacketKind::Inband.raw(),
        flags: COMPLETION_REQUESTED,
        transaction_id,
        data_offset: 2,
        payload,
    }
}

/// The `vm_srb` of a completion of at least [`INITIAL_PACKET_LEN`] bytes, for a command of `opcode` that may move `asked` bytes.
fn status(p: &[u8], asked: u32, opcode: u8) -> Status {
    let scsi = p[15];
    let transferred = word(p, 24).unwrap_or(0);
    let sense = (scsi == SCSI_CHECK_CONDITION && p[21] >= 14).then(|| Sense {
        key: p[30] & 0x0f,
        asc: p[40],
        ascq: p[41],
    });
    // A host that claims more than was asked for is not believed about any of it.
    let (srb, transferred) = if transferred > asked {
        (0, 0)
    } else {
        (p[14], transferred)
    };
    // The least of a short reply that says how long the whole is: INQUIRY's byte 4, MODE SENSE(6)'s header.
    let usable = match opcode {
        0x12 => Some(5),
        0x1a => Some(4),
        _ => None,
    };
    let short = srb & !SRB_AUTOSENSE == SRB_DATA_OVERRUN
        && scsi == 0
        && usable.is_some_and(|least| transferred >= least);
    let srb = if short { SRB_SUCCESS } else { srb };
    Status {
        srb,
        scsi,
        transferred,
        sense,
    }
}

fn put(bytes: &mut [u8], at: usize, value: &[u8]) {
    bytes[at..at + value.len()].copy_from_slice(value);
}

fn word(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

#[cfg(test)]
mod tests;

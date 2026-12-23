//! Shared helpers: a guest-side driver around a `NetDevice<SwitchBackend>`.
#![allow(dead_code, clippy::cast_possible_truncation)]

pub mod driver;

use driver::{RX, TX, WANT, give_rx};
use hypervkit_netport::{SwitchBackend, SwitchHandle, SwitchPort};
use hypervkit_testkit::{QSIZE, World};
use hypervkit_virtio::net::{self, NetDevice};

pub const BCAST: [u8; 6] = [0xff; 6];

/// An Ethernet frame (type 0x0800 as in the driver helper) with `payload`.
pub fn eth(dst: [u8; 6], src: [u8; 6], payload: &[u8]) -> Vec<u8> {
    driver::frame(dst, src, payload)
}

/// Receive buffers: room for the switch's largest frame (9014) and the 12-byte header; two alternate.
const RX_LEN: u32 = 9100;

fn rx_at(i: u16) -> u64 {
    0x10000 + 0x3000 * u64::from(i % 2)
}

/// A virtio-net guest on a switch port: enumerated, brought up, with helpers to send and receive one frame.
pub struct Guest {
    pub w: World<NetDevice<SwitchBackend>>,
    pub port: SwitchPort,
    tx_n: u16,
    rx_n: u16,
    armed: bool,
}

impl Guest {
    pub fn new(handle: &SwitchHandle, mac: [u8; 6]) -> Self {
        let port = handle.attach().unwrap();
        let mut w = World::new(NetDevice::new(QSIZE, mac, SwitchBackend::new(port.clone())));
        w.enumerate(0x1041);
        w.bring_up(WANT, 2);
        Self {
            w,
            port,
            tx_n: 0,
            rx_n: 0,
            armed: false,
        }
    }

    /// Transmit one frame (two-descriptor chain) and complete it.
    pub fn send(&mut self, frame: &[u8]) {
        let slot = self.tx_n % 4;
        let i = slot * 2;
        driver::send(
            &mut self.w,
            i,
            0x8000 + 0x400 * u64::from(slot),
            0x8100 + 0x400 * u64::from(slot),
            frame,
        );
        self.tx_n += 1;
        assert!(self.w.take_used(TX).is_some(), "transmit completed");
    }

    /// Give the device a receive buffer if none is posted, pump it, and return the frame it delivered.
    pub fn recv(&mut self) -> Option<Vec<u8>> {
        if !self.armed {
            let i = self.rx_n % QSIZE;
            give_rx(&mut self.w, i, rx_at(i), RX_LEN);
            self.rx_n += 1;
            self.armed = true;
            self.w.kick(RX);
        }
        self.w.pump();
        let (id, len) = self.w.take_used(RX)?;
        self.armed = false;
        let at = rx_at(id as u16);
        let got = self.w.mem_bytes(at, len as usize);
        assert_eq!(&got[10..12], &1u16.to_le_bytes(), "num_buffers is 1");
        Some(got[net::HDR_LEN..].to_vec())
    }

    /// Drain every frame the device will deliver.
    pub fn recv_all(&mut self) -> Vec<Vec<u8>> {
        let mut v = Vec::new();
        while let Some(f) = self.recv() {
            v.push(f);
        }
        v
    }

    pub fn reset(&mut self) {
        self.w.set_status(0);
    }
}

//! The in-process switch of `--net-switch`: one switch, the guest's port, and optionally a protocol peer (ARP, ICMP echo,
//! DHCP) on a second port. `hypervkit-monitor` cannot depend on the switch crates, so this module builds the pieces and hands the
//! monitor a [`NetBackendFactory`] and a [`NetPump`] hook; the monitor calls the hook from its own thread (no thread is
//! started here).
//!
//! **Units.** The monitor gives the hook milliseconds. The switch ages MACs after 300 ticks and holds a moved address for
//! 10, both meant as seconds, so the hook converts: the switch and the peer see `millis / 1000`.

use std::fmt::Write as _;
use std::sync::{Arc, Mutex, PoisonError};

use hypervkit_monitor::legacy_pci::{LegacyLink, LegacyLinkFactory};
use hypervkit_monitor::{NetBackendFactory, NetPump};
use hypervkit_netpeer::{DhcpConfig, Peer, PeerConfig};
use hypervkit_netport::{SwitchBackend, SwitchHandle, SwitchPort};

/// The MAC of the peer (locally administered, unicast; the guest's is `hypervkit_monitor::pci_host::NET_MAC`, ending in 1).
pub const PEER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];
/// Ingress frames the switch forwards per pump call, and so per call of the hook (the peer reads at most 64 more).
pub const PUMP_BUDGET: usize = 64;
/// Default DHCP pool: first address (last octet) and size.
pub const DEFAULT_POOL: (u8, u8) = (15, 4);
/// Lease time the peer hands out, in seconds.
pub const LEASE_SECS: u32 = 3600;

/// What `--net-peer` asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerOption {
    /// The peer's IPv4 address.
    pub ip: [u8; 4],
    /// The DHCP pool as (first last-octet, size), or none.
    pub dhcp: Option<(u8, u8)>,
}

/// The pieces of one `--net-switch` run.
pub struct NetSim {
    /// The switch.
    pub handle: SwitchHandle,
    /// The guest's port.
    pub guest_port: SwitchPort,
    /// The peer, when there is one (shared with the pump hook).
    pub peer: Option<Arc<Mutex<Peer>>>,
    /// Makes the guest's virtio-net backend (a clone of the guest port).
    pub backend: NetBackendFactory,
    /// The hook for [`hypervkit_monitor::VmConfig::net_pump`].
    pub pump: NetPump,
}

/// Builds the switch, the guest's port and the peer.
///
/// # Errors
///
/// A message when the switch has no port or the peer's settings are refused.
pub fn build(peer: Option<&PeerOption>) -> Result<NetSim, String> {
    build_with_guest_mac(peer, hypervkit_monitor::pci_host::NET_MAC)
}

/// [`build`] for a guest NIC whose MAC is `guest_mac`.
///
/// # Errors
///
/// As [`build`], and when `guest_mac` is the peer's MAC: the peer's address is pinned to its own port, so a guest
/// with that address would be silent on the switch, and the run would look like a broken network.
pub fn build_with_guest_mac(
    peer: Option<&PeerOption>,
    guest_mac: [u8; 6],
) -> Result<NetSim, String> {
    if peer.is_some() && guest_mac == PEER_MAC {
        return Err(format!(
            "the guest NIC MAC {guest_mac:02x?} is the net peer's MAC: pick another guest MAC"
        ));
    }
    let handle = SwitchHandle::new();
    let guest_port = handle
        .attach()
        .map_err(|e| format!("switch port for the guest: {e:?}"))?;
    let peer = match peer {
        None => None,
        Some(option) => {
            let port = handle
                .attach_host()
                .map_err(|e| format!("switch port for the peer: {e:?}"))?;
            let cfg = PeerConfig {
                mac: PEER_MAC,
                ip: option.ip,
                dhcp: option.dhcp.map(|(first, size)| DhcpConfig {
                    pool_first: first,
                    pool_size: size,
                    router: option.ip,
                    lease_secs: LEASE_SECS,
                }),
            };
            Some(Arc::new(Mutex::new(
                Peer::new(cfg, port).map_err(|e| format!("net peer: {e:?}"))?,
            )))
        }
    };
    let backend_port = guest_port.clone();
    let backend =
        NetBackendFactory::new(move || Box::new(SwitchBackend::new(backend_port.clone())));
    let pump = NetPump::new({
        let handle = handle.clone();
        let peer = peer.clone();
        move |millis| {
            let secs = millis / 1000;
            // Guest frames to the peer, the peer's answers, and those to the guest's egress queue.
            let _ = handle.pump(secs, PUMP_BUDGET);
            if let Some(peer) = &peer {
                peer.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .poll(secs);
                let _ = handle.pump(secs, PUMP_BUDGET);
            }
        }
    });
    Ok(NetSim {
        handle,
        guest_port,
        peer,
        backend,
        pump,
    })
}

/// The legacy card's end of the guest's port: its transmitted frames go to the switch, and what the switch queued for the
/// guest is what the card receives.
struct SwitchLink(SwitchPort);

impl LegacyLink for SwitchLink {
    fn send(&mut self, frame: &[u8]) -> bool {
        // The refusal is counted on the port and in the switch.
        self.0.send(frame).is_ok()
    }

    fn take(&mut self) -> Option<Vec<u8>> {
        self.0.take()
    }
}

impl NetSim {
    /// The factory of the legacy card's link: a clone of the guest's port, as the virtio backend uses.
    #[must_use]
    pub fn legacy_link(&self) -> LegacyLinkFactory {
        let port = self.guest_port.clone();
        LegacyLinkFactory::new(move || Box::new(SwitchLink(port.clone())))
    }

    /// The switch and peer counters as report lines. The short form has a line only for what is non-zero; the long form has
    /// every counter.
    #[must_use]
    pub fn summary(&self, verbose: bool) -> String {
        let mut out = String::new();
        let totals = self.handle.counters().totals;
        let port = self.guest_port.stats();
        let active = totals.rx + totals.tx > 0 || port.tx_frames + port.rx_frames > 0;
        if active || verbose {
            let _ = writeln!(
                out,
                "net switch: frames in {} out {} (flooded {}), guest port sent {} received {} refused {}, tick regressions {}",
                totals.rx,
                totals.tx,
                totals.flooded,
                port.tx_frames,
                port.rx_frames,
                port.tx_refused,
                self.handle.tick_regressions()
            );
        }
        if verbose {
            let _ = writeln!(
                out,
                "net switch: counters {:?} port {:?} table entries {} queued bytes {}",
                self.handle.counters(),
                port,
                self.handle.table_len(),
                self.handle.queued_bytes()
            );
        }
        if let Some(peer) = &self.peer {
            let peer = peer.lock().unwrap_or_else(PoisonError::into_inner);
            let c = peer.counters();
            if c.rx_frames > 0 || verbose {
                let _ = writeln!(
                    out,
                    "net peer: frames {} replies {} (arp {}, echo {}, dhcp offer {} ack {} nak {}) drops {}",
                    c.rx_frames,
                    c.total_replies(),
                    c.arp_replies,
                    c.echo_replies,
                    c.dhcp_offers,
                    c.dhcp_acks,
                    c.dhcp_naks,
                    c.total_drops()
                );
            }
            if c.drop_not_for_us > 0 {
                let _ = writeln!(out, "net peer: not-for-us {}", peer.not_for_us());
            }
            if verbose {
                let _ = writeln!(out, "net peer: counters {c:?} leases {:?}", peer.leases());
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hypervkit_monitor::pci_host::NET_MAC;

    const PEER_IP: [u8; 4] = [10, 0, 2, 2];

    fn option() -> PeerOption {
        PeerOption {
            ip: PEER_IP,
            dhcp: Some(DEFAULT_POOL),
        }
    }

    fn arp_request(src: [u8; 6], spa: [u8; 4], tpa: [u8; 4]) -> Vec<u8> {
        let mut f = vec![0xff; 6];
        f.extend_from_slice(&src);
        f.extend_from_slice(&[0x08, 0x06, 0, 1, 8, 0, 6, 4, 0, 1]);
        f.extend_from_slice(&src);
        f.extend_from_slice(&spa);
        f.extend_from_slice(&[0; 6]);
        f.extend_from_slice(&tpa);
        f
    }

    #[test]
    fn the_hook_lets_the_peer_answer_an_arp_request_from_a_second_port() {
        let sim = build(Some(&option())).unwrap();
        // The guest's own port, used here as the sender, as the guest's virtio-net backend would use it.
        let request = arp_request(NET_MAC, [10, 0, 2, 15], PEER_IP);
        sim.guest_port.send(&request).unwrap();
        sim.pump.call(1000);
        let reply = sim.guest_port.take().expect("an ARP reply");
        assert_eq!(&reply[..6], NET_MAC, "addressed to the asker");
        assert_eq!(&reply[6..12], PEER_MAC);
        assert_eq!(&reply[12..14], [0x08, 0x06]);
        assert_eq!(&reply[20..22], [0, 2], "operation: reply");
        assert!(sim.summary(false).contains("arp 1"));
    }

    #[test]
    fn the_legacy_cards_link_exchanges_an_arp_with_the_peer() {
        use hypervkit_monitor::legacy_pci::{CARD_MAC, LegacyLink};
        let sim = build_with_guest_mac(Some(&option()), CARD_MAC).unwrap();
        // The factory makes links on the guest's port; the monitor's pump hook runs the switch and the peer.
        let card = {
            let f = sim.legacy_link();
            // `make` is private to the crate that owns the factory; the card builds it, so build a card.
            let nic = hypervkit_monitor::legacy_pci::LegacyNic {
                kind: hypervkit_monitor::legacy_pci::LegacyNicKind::Ne2000,
                mac: CARD_MAC,
                link: Some(f),
            };
            nic.build().unwrap()
        };
        // A card with a link: a frame on the card's own transmit path would need a guest; the link itself is exercised
        // through a second view of the same port.
        assert_eq!(card.counters().tx_dropped, 0);
        let mut view = super::SwitchLink(sim.guest_port.clone());
        assert!(view.send(&arp_request(CARD_MAC, [10, 0, 2, 15], PEER_IP)));
        sim.pump.call(1000);
        let reply = view.take().expect("the peer's ARP reply reaches the link");
        assert_eq!(&reply[..6], CARD_MAC);
        assert_eq!(&reply[6..12], PEER_MAC);
        assert!(view.take().is_none());
    }

    #[test]
    fn the_peer_refuses_the_cards_mac_when_it_is_the_peers_own() {
        assert!(build_with_guest_mac(Some(&option()), PEER_MAC).is_err());
    }

    #[test]
    fn a_second_switch_port_gets_its_answer_too_and_the_guest_port_stays_quiet() {
        let sim = build(Some(&option())).unwrap();
        let other = sim.handle.attach().unwrap();
        let mac = [2, 0, 0, 0, 0, 0x09];
        other
            .send(&arp_request(mac, [10, 0, 2, 9], PEER_IP))
            .unwrap();
        sim.pump.call(0);
        let reply = other.take().expect("answer on the asking port");
        assert_eq!(&reply[..6], mac);
        // The ARP request was broadcast, so the guest's port saw it; the reply was unicast and did not reach it.
        let guest_saw: Vec<_> = std::iter::from_fn(|| sim.guest_port.take()).collect();
        assert_eq!(guest_saw.len(), 1, "only the broadcast request");
    }

    #[test]
    fn millisecond_ticks_do_not_age_the_peers_mac_out_after_300_ms() {
        let sim = build(Some(&option())).unwrap();
        sim.guest_port
            .send(&arp_request(NET_MAC, [10, 0, 2, 15], PEER_IP))
            .unwrap();
        sim.pump.call(0);
        assert!(sim.guest_port.take().is_some());
        assert!(sim.handle.lookup(PEER_MAC, 0).is_some(), "peer learned");
        // 2 seconds later, in milliseconds: with ticks of ms the entry (300 ticks) would be gone; seconds keep it.
        sim.pump.call(2000);
        assert!(
            sim.handle.lookup(PEER_MAC, 2).is_some(),
            "still known after 2000 ms"
        );
        assert_eq!(sim.handle.tick_regressions(), 0);
        assert_eq!(sim.handle.tick_jumps(), 0);
    }

    #[test]
    fn a_guest_nic_with_the_peers_mac_is_refused_with_a_clear_message() {
        let err = build_with_guest_mac(Some(&option()), PEER_MAC)
            .err()
            .expect("refused");
        assert!(err.contains("net peer's MAC"), "{err}");
        assert!(
            err.contains("02, 00, 00, 00, 00, 02"),
            "names the address: {err}"
        );
        // Without a peer nothing is pinned, so the address is nobody's.
        assert!(build_with_guest_mac(None, PEER_MAC).is_ok());
        // Another MAC is fine, and the default guest MAC is not the peer's.
        assert!(build_with_guest_mac(Some(&option()), [2, 0, 0, 0, 0, 3]).is_ok());
        assert_ne!(NET_MAC, PEER_MAC);
        assert!(build(Some(&option())).is_ok());
    }

    #[test]
    fn the_guest_port_cannot_take_the_peers_address() {
        // A guest that sends from the peer's MAC is refused at the switch; the guest's backend has no way to pin.
        let sim = build(Some(&option())).unwrap();
        let spoof = arp_request(PEER_MAC, [10, 0, 2, 15], PEER_IP);
        assert!(sim.guest_port.send(&spoof).is_err());
        assert_eq!(sim.handle.counters().totals.dropped_pinned_source, 1);
    }

    #[test]
    fn without_a_peer_the_hook_still_runs_the_switch_and_the_summary_says_nothing_idle() {
        let sim = build(None).unwrap();
        assert!(sim.peer.is_none());
        sim.pump.call(5);
        assert_eq!(sim.summary(false), "");
        assert!(sim.summary(true).contains("net switch: counters"));
    }

    #[test]
    fn a_hostile_flood_is_served_in_bounded_calls() {
        let sim = build(Some(&option())).unwrap();
        for _ in 0..200 {
            let _ = sim
                .guest_port
                .send(&arp_request(NET_MAC, [10, 0, 2, 15], PEER_IP));
        }
        sim.pump.call(0);
        let peer_rx = sim
            .peer
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .counters()
            .rx_frames;
        assert!(peer_rx <= 64, "one call serves a bounded batch: {peer_rx}");
        for t in 1..=10 {
            sim.pump.call(t);
        }
        assert!(sim.guest_port.stats().tx_frames > 0);
    }

    #[test]
    fn the_report_names_frames_dropped_as_not_for_us_by_hex_fields_only() {
        let sim = build(Some(&option())).unwrap();
        let other = sim.handle.attach().unwrap();
        // A frame for a MAC nobody owns, from a second port: the switch floods it and the peer drops it.
        let mut f = vec![0x02, 0, 0, 0xaa, 0xbb, 0xcc];
        f.extend_from_slice(&[2, 0, 0, 0, 0, 9]);
        f.extend_from_slice(&[0x88, 0xb5]);
        f.extend_from_slice(&[0x07, 0x1b, 0x00, b'\n', 0x7f, 0xff, 0x1b]);
        f.resize(90, 0x07);
        other.send(&f).unwrap();
        sim.pump.call(0);
        let s = sim.summary(false);
        assert!(
            s.contains(
                "net peer: not-for-us dst 02:00:00:aa:bb:cc type 0x88b5 len 90 x1; other 0 short 0\n"
            ),
            "{s:?}"
        );
        let line = s.lines().find(|l| l.contains("not-for-us")).unwrap();
        assert!(
            line.chars().all(|c| c.is_ascii_graphic() || c == ' '),
            "only printable ASCII: {line:?}"
        );
        assert!(s.lines().all(|l| !l.chars().any(char::is_control)));
    }

    #[test]
    fn no_not_for_us_line_when_nothing_was_dropped_that_way() {
        let sim = build(Some(&option())).unwrap();
        sim.guest_port
            .send(&arp_request(NET_MAC, [10, 0, 2, 15], PEER_IP))
            .unwrap();
        sim.pump.call(0);
        assert!(!sim.summary(false).contains("not-for-us"));
    }
}

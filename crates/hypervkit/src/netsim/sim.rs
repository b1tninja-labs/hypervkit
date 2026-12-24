//! The switch itself: the half of this module that needs `-netport` and `-netpeer` (feature `test-net`).

use std::fmt::Write as _;
use std::sync::{Arc, Mutex, PoisonError};

use hypervkit_monitor::legacy_pci::{LegacyLink, LegacyLinkFactory};
use hypervkit_monitor::{NetBackendFactory, NetPump};
use hypervkit_netnat::{Counters, Dns, NatConfig, NatPort, Policy};
use hypervkit_netpeer::{DhcpConfig, MirrorConfig, Peer, PeerConfig};
use hypervkit_netport::{SwitchBackend, SwitchHandle, SwitchPort};

use super::{
    DirectorySource, LEASE_SECS, MirrorOption, NatOption, PEER_MAC, PUMP_BUDGET, PeerOption,
};

/// The pieces of one `--net-switch` run.
pub struct NetSim {
    /// The switch.
    pub handle: SwitchHandle,
    /// The guest's port.
    pub guest_port: SwitchPort,
    /// The peer, when there is one (shared with the pump hook).
    pub peer: Option<Arc<Mutex<Peer>>>,
    /// The NAT, when there is one (shared with the pump hook).
    pub nat: Option<Arc<Mutex<NatPort>>>,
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
    build_with_services(peer, guest_mac, None, None)
}

/// [`build_with_guest_mac`] with a package mirror on the peer (`--net-mirror`) and a user-mode NAT on a further port
/// (`--net-nat`). Building the NAT opens no socket; it does when the guest sends something.
///
/// # Errors
///
/// As [`build_with_guest_mac`], and when the mirror has no peer, its directory or names are refused, or the switch has no
/// port for the NAT. No message carries a path.
pub fn build_with_services(
    peer: Option<&PeerOption>,
    guest_mac: [u8; 6],
    mirror: Option<&MirrorOption>,
    nat: Option<&NatOption>,
) -> Result<NetSim, String> {
    if mirror.is_some() && peer.is_none() {
        return Err("a mirror needs a net peer".to_owned());
    }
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
            let mut peer = Peer::new(cfg, port).map_err(|e| format!("net peer: {e:?}"))?;
            if let Some(mirror) = mirror {
                let source =
                    DirectorySource::new(&mirror.dir).map_err(|e| format!("--net-mirror: {e}"))?;
                let cfg = MirrorConfig {
                    names: mirror.names.clone(),
                    http_port: mirror.port,
                };
                peer.enable_mirror(cfg, Box::new(source))
                    .map_err(|e| format!("net mirror: {e:?}"))?;
            }
            Some(Arc::new(Mutex::new(peer)))
        }
    };
    let nat = match nat {
        None => None,
        Some(option) => {
            let config = NatConfig {
                policy: if option.allow_private {
                    Policy::with_private()
                } else {
                    Policy::public_only()
                },
                dns: option.dns.map_or(Dns::HostResolver, Dns::Forward),
            };
            let nat = NatPort::attach(&handle, config).map_err(|e| format!("net nat: {e}"))?;
            Some(Arc::new(Mutex::new(nat)))
        }
    };
    let backend_port = guest_port.clone();
    let backend =
        NetBackendFactory::new(move || Box::new(SwitchBackend::new(backend_port.clone())));
    let pump = NetPump::new({
        let handle = handle.clone();
        let peer = peer.clone();
        let nat = nat.clone();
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
            if let Some(nat) = &nat {
                // The NAT's clock is in milliseconds, unlike the switch's.
                nat.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .poll(millis);
                let _ = handle.pump(secs, PUMP_BUDGET);
            }
        }
    });
    Ok(NetSim {
        handle,
        guest_port,
        peer,
        nat,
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
            write_mirror(&mut out, &peer, verbose);
        }
        if let Some(nat) = &self.nat {
            write_nat(
                &mut out,
                &nat.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .nat()
                    .counters(),
                verbose,
            );
        }
        out
    }
}

/// The mirror's report line; nothing while there is no mirror.
fn write_mirror(out: &mut String, peer: &Peer, verbose: bool) {
    if let Some(m) = peer.mirror_counters() {
        let _ = writeln!(
            out,
            "net mirror: frames {} dns (address {} no data {} nxdomain {} errors {} dropped {}) tcp (opened {} resets sent {} retransmits {} table full {}) http (requests {} ok {} partial {} not found {} rejected {}) body bytes {} read failures {}",
            m.frames,
            m.dns_addresses,
            m.dns_no_data,
            m.dns_nxdomain,
            m.dns_errors,
            m.drop_dns,
            m.tcp_opened,
            m.tcp_resets_sent,
            m.tcp_retransmits,
            m.drop_tcp_table_full,
            m.http_requests,
            m.http_ok,
            m.http_partial,
            m.http_not_found,
            m.http_rejected,
            m.body_bytes,
            m.content_read_failures
        );
        if verbose {
            let _ = writeln!(out, "net mirror: counters {m:?}");
        }
    }
}

/// The NAT's two report lines.
fn write_nat(out: &mut String, c: &Counters, verbose: bool) {
    let _ = writeln!(
        out,
        "net nat: frames in {} out {} (arp {} echo {} dhcp {}) dns {} answered {} udp flows {} datagrams out {} in {} tcp connects {} established {} failed {} timeouts {} bytes out {} in {}",
        c.rx_frames,
        c.tx_frames,
        c.arp_replies,
        c.echo_replies,
        c.dhcp_replies,
        c.dns_queries,
        c.dns_replies,
        c.udp_flows,
        c.udp_from_guest,
        c.udp_to_guest,
        c.tcp_connects,
        c.tcp_established,
        c.tcp_connect_failed,
        c.tcp_timeouts,
        c.tcp_bytes_from_guest,
        c.tcp_bytes_to_guest
    );
    let _ = writeln!(
        out,
        "net nat: refused (destination {} private {} tcp flow limit {}) dropped (udp flow limit {} dns busy {} output full {} switch refused {})",
        c.refused_destination,
        c.refused_private,
        c.refused_tcp_flow_limit,
        c.drop_udp_flow_limit,
        c.drop_dns_busy,
        c.drop_output_full,
        c.drop_switch_refused
    );
    if verbose {
        let _ = writeln!(out, "net nat: counters {c:?}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netsim::{DEFAULT_POOL, MAX_LEASES};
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

    /// A DNS query for `name` from the guest's address to the peer; the UDP checksum is zero (none).
    fn dns_query(name: &str) -> Vec<u8> {
        let mut dns = vec![0x12, 0x34, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            dns.push(u8::try_from(label.len()).unwrap());
            dns.extend_from_slice(label.as_bytes());
        }
        dns.extend_from_slice(&[0, 0, 1, 0, 1]);
        let udp_len = u16::try_from(8 + dns.len()).unwrap();
        let mut ip = vec![0x45, 0];
        ip.extend_from_slice(&(20 + udp_len).to_be_bytes());
        ip.extend_from_slice(&[0, 1, 0, 0, 64, 17, 0, 0, 10, 0, 2, 15]);
        ip.extend_from_slice(&PEER_IP);
        let sum = hypervkit_netpeer::checksum(&ip);
        ip[10..12].copy_from_slice(&sum.to_be_bytes());
        let mut f = PEER_MAC.to_vec();
        f.extend_from_slice(&NET_MAC);
        f.extend_from_slice(&[0x08, 0x00]);
        f.extend_from_slice(&ip);
        f.extend_from_slice(&[0x9c, 0x40, 0, 53]);
        f.extend_from_slice(&udp_len.to_be_bytes());
        f.extend_from_slice(&[0, 0]);
        f.extend_from_slice(&dns);
        f
    }

    #[test]
    fn the_mirror_answers_its_name_and_reports_only_when_it_is_on() {
        let mirror = MirrorOption {
            dir: std::env::temp_dir(),
            names: vec!["deb.example".to_owned()],
            port: 80,
        };
        let sim = build_with_services(Some(&option()), NET_MAC, Some(&mirror), None).unwrap();
        sim.guest_port.send(&dns_query("deb.example")).unwrap();
        sim.pump.call(0);
        let reply = sim.guest_port.take().expect("a DNS answer");
        assert_eq!(&reply[reply.len() - 4..], PEER_IP, "the A record");
        let s = sim.summary(false);
        assert!(s.contains("net mirror: frames 1 dns (address 1 "), "{s}");
        let without = build(Some(&option())).unwrap();
        without.guest_port.send(&dns_query("deb.example")).unwrap();
        without.pump.call(0);
        assert!(without.guest_port.take().is_none());
        assert!(!without.summary(true).contains("net mirror"));
    }

    #[test]
    fn a_mirror_without_a_peer_or_with_a_bad_name_or_directory_is_refused_without_the_path() {
        let mirror = MirrorOption {
            dir: std::env::temp_dir().join("no-such-secret-dir"),
            names: Vec::new(),
            port: 80,
        };
        let err = |r: Result<NetSim, String>| r.err().expect("refused");
        let e = err(build_with_services(None, NET_MAC, Some(&mirror), None));
        assert!(e.contains("needs a net peer"), "{e}");
        let e = err(build_with_services(
            Some(&option()),
            NET_MAC,
            Some(&mirror),
            None,
        ));
        assert!(
            e.starts_with("--net-mirror: ") && !e.contains("secret"),
            "{e}"
        );
        let bad = MirrorOption {
            dir: std::env::temp_dir(),
            names: vec!["not a name".to_owned()],
            port: 80,
        };
        let e = err(build_with_services(
            Some(&option()),
            NET_MAC,
            Some(&bad),
            None,
        ));
        assert!(e.contains("BadName"), "{e}");
    }

    /// Only ARP is sent: the NAT answers it itself and opens no socket.
    #[test]
    fn the_hook_lets_the_nat_answer_an_arp_request_for_the_gateway_and_reports_it() {
        let nat = NatOption {
            allow_private: false,
            dns: None,
        };
        let sim = build_with_services(None, NET_MAC, None, Some(&nat)).unwrap();
        let gateway = hypervkit_netnat::GATEWAY_IP.octets();
        sim.guest_port
            .send(&arp_request(NET_MAC, [10, 0, 2, 15], gateway))
            .unwrap();
        sim.pump.call(1000);
        let reply = sim.guest_port.take().expect("an ARP reply");
        assert_eq!(&reply[..6], NET_MAC);
        assert_eq!(&reply[6..12], hypervkit_netnat::GATEWAY_MAC);
        let s = sim.summary(false);
        assert!(s.contains("net nat: frames in 1 out 1 (arp 1 "), "{s}");
        assert!(!build(None).unwrap().summary(true).contains("net nat"));
    }

    #[test]
    fn the_pool_limit_is_the_peers() {
        assert_eq!(MAX_LEASES, hypervkit_netpeer::MAX_LEASES);
        assert_eq!(super::super::MAX_MIRROR_NAMES, hypervkit_netpeer::MAX_NAMES);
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

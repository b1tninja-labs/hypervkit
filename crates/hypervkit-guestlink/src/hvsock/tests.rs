#![allow(clippy::cast_possible_truncation)]

use super::*;

const TEMPLATE_3389: &str = "00000d3d-facb-11e6-bd58-64006a7986d3";

fn cfg(tx: usize, rx: usize, max: usize) -> HvConfig {
    HvConfig::new(tx, rx, max).unwrap()
}

fn open_conn(c: HvConfig) -> HvConn {
    let mut conn = HvConn::new(c);
    conn.on_event(Event::Offer).unwrap();
    conn.on_event(Event::ConnectRequest).unwrap();
    conn.on_event(Event::ConnectResult { accepted: true })
        .unwrap();
    assert_eq!(conn.state(), State::Open);
    conn
}

// ---- ids ----

#[test]
fn guid_text_round_trips_and_wire_order_is_mixed_endian() {
    let id = ServiceId::parse("91546693-5ed0-457d-a6fb-eb9646751e08").unwrap();
    assert_eq!(
        id.to_wire(),
        [
            0x93, 0x66, 0x54, 0x91, 0xd0, 0x5e, 0x7d, 0x45, 0xa6, 0xfb, 0xeb, 0x96, 0x46, 0x75,
            0x1e, 0x08
        ]
    );
    assert_eq!(id.to_string(), "91546693-5ed0-457d-a6fb-eb9646751e08");
    assert_eq!(ServiceId::from_wire(id.to_wire()), id);
    let (d1, d2, d3, d4) = id.to_fields();
    assert_eq!(ServiceId::from_fields(d1, d2, d3, d4), id);
}

#[test]
fn guid_parse_accepts_braces_and_upper_case() {
    let a = ServiceId::parse("{90DB8B89-0D35-4F79-8CE9-49EA0AC8B7CD}").unwrap();
    assert_eq!(a, HV_GUID_CHILDREN);
    assert_eq!(a.to_string(), "90db8b89-0d35-4f79-8ce9-49ea0ac8b7cd");
}

#[test]
fn guid_parse_refuses_malformed_text() {
    assert_eq!(ServiceId::parse(""), Err(ParseIdError::Length(0)));
    assert_eq!(
        ServiceId::parse("000000000000000000000000000000000000"),
        Err(ParseIdError::Hyphen(8))
    );
    assert_eq!(
        ServiceId::parse("0000000g-0000-0000-0000-000000000000"),
        Err(ParseIdError::NotHex(7))
    );
    assert_eq!(
        ServiceId::parse("00000000-0000-0000-0000-00000000000"),
        Err(ParseIdError::Length(35))
    );
    assert_eq!(
        ServiceId::parse("{00000000-0000-0000-0000-000000000000"),
        Err(ParseIdError::Length(37))
    );
    // a hyphen where a digit belongs
    assert_eq!(
        ServiceId::parse("0000000-00000-0000-0000-000000000000"),
        Err(ParseIdError::Hyphen(7))
    );
}

#[test]
fn well_known_table_matches_the_bytes_read_from_hvsocket_sys() {
    let expect = [
        ("HV_GUID_ZERO", "00000000-0000-0000-0000-000000000000"),
        ("HV_GUID_LOOPBACK", "e0e16197-dd56-4a10-9195-5ee7a155a838"),
        ("HV_GUID_CHILDREN", "90db8b89-0d35-4f79-8ce9-49ea0ac8b7cd"),
        ("HV_GUID_BROADCAST", "ffffffff-ffff-ffff-ffff-ffffffffffff"),
        ("HV_GUID_SILOHOST", "36bd0c5c-7276-4223-88ba-7d03b654c568"),
        ("HV_GUID_PARENT", "a42e7cda-d03f-480c-9cc2-a4de20abb878"),
    ];
    assert_eq!(WELL_KNOWN.len(), expect.len());
    for ((name, id), (ename, text)) in WELL_KNOWN.iter().zip(expect) {
        assert_eq!(*name, ename);
        assert_eq!(id.to_string(), text, "{name}");
        assert_eq!(ServiceId::parse(text).unwrap(), *id);
        assert_eq!(well_known_name(*id), Some(ename));
        assert!(!is_vm_id(*id));
    }
    assert_eq!(WELL_KNOWN[0].1, ServiceId::ZERO);
    assert_eq!(WELL_KNOWN[3].1.to_wire(), [0xff; 16]);
}

#[test]
fn an_ordinary_id_is_a_vm_id() {
    let id = ServiceId::parse("11111111-2222-3333-4444-555555555555").unwrap();
    assert!(is_vm_id(id));
    assert_eq!(well_known_name(id), None);
}

#[test]
fn template_maps_ports_both_ways() {
    assert_eq!(port_to_service_id(3389).to_string(), TEMPLATE_3389);
    assert_eq!(
        port_to_service_id(5000).to_string(),
        "00001388-facb-11e6-bd58-64006a7986d3"
    );
    for port in [0, 1, 3389, 5000, 0x7FFF_FFFF, 0x8000_0000, u32::MAX] {
        assert_eq!(service_id_to_port(port_to_service_id(port)), Some(port));
    }
}

#[test]
fn a_non_template_id_has_no_port() {
    assert_eq!(service_id_to_port(HV_GUID_PARENT), None);
    assert_eq!(
        service_id_to_port(ServiceId::parse("91546693-5ed0-457d-a6fb-eb9646751e08").unwrap()),
        None
    );
    // one byte off in each tail position
    let good = port_to_service_id(7).to_wire();
    for i in 4..16 {
        let mut b = good;
        b[i] ^= 1;
        assert_eq!(
            service_id_to_port(ServiceId::from_wire(b)),
            None,
            "byte {i}"
        );
    }
}

#[test]
fn config_bounds() {
    assert!(HvConfig::new(1, 1, 1).is_ok());
    assert_eq!(HvConfig::new(0, 1, 1), Err(HvError::BadConfig));
    assert_eq!(HvConfig::new(1, 0, 1), Err(HvError::BadConfig));
    assert_eq!(HvConfig::new(1, 4, 5), Err(HvError::BadConfig));
    assert_eq!(HvConfig::new(1, 4, 0), Err(HvError::BadConfig));
    assert_eq!(HvConfig::new(MAX_RING + 1, 4, 4), Err(HvError::BadConfig));
    assert!(HvConfig::new(MAX_RING, MAX_RING, MAX_RING).is_ok());
    let d = HvConfig::default();
    assert!(HvConfig::new(d.tx_ring, d.rx_ring, d.max_data).is_ok());
}

// ---- the happy path and the edges ----

#[test]
fn offer_request_result_open() {
    let mut c = HvConn::new(HvConfig::default());
    assert_eq!(c.state(), State::New);
    c.on_event(Event::Offer).unwrap();
    assert_eq!(c.state(), State::Offered);
    c.on_event(Event::ConnectRequest).unwrap();
    assert_eq!(c.state(), State::Connecting);
    c.on_event(Event::ConnectResult { accepted: true }).unwrap();
    assert_eq!(c.state(), State::Open);
}

#[test]
fn a_refused_connection_is_refused_and_absorbing() {
    let mut c = HvConn::new(HvConfig::default());
    c.on_event(Event::Offer).unwrap();
    c.on_event(Event::ConnectRequest).unwrap();
    c.write(b"queued while connecting").unwrap();
    c.on_event(Event::ConnectResult { accepted: false })
        .unwrap();
    assert_eq!(c.state(), State::Refused);
    assert_eq!(c.tx_pending(), 0);
    assert_eq!(c.take_tx(100), b"");
    assert_eq!(
        c.on_event(Event::Data(b"x")),
        Err(HvError::AlreadyClosed(EventKind::Data))
    );
    assert_eq!(c.write(b"x"), Err(HvError::AlreadyClosed(EventKind::Data)));
    assert_eq!(c.state(), State::Refused);
}

#[test]
fn data_flows_and_is_counted() {
    let mut c = open_conn(cfg(100, 100, 50));
    c.on_event(Event::Data(b"hello")).unwrap();
    c.on_event(Event::Data(b" world")).unwrap();
    assert_eq!(c.read(4), b"hell");
    assert_eq!(c.read(100), b"o world");
    assert_eq!(c.read(100), b"");
    assert_eq!(c.write(b"abc").unwrap(), 3);
    assert_eq!(c.take_tx(2), b"ab");
    assert_eq!(c.take_tx(2), b"c");
    let s = c.stats();
    assert_eq!((s.bytes_in, s.bytes_out), (11, 3));
    assert_eq!(s.peak_rx, 11);
}

#[test]
fn writes_wait_in_the_budget_while_connecting_but_are_not_delivered() {
    let mut c = HvConn::new(cfg(8, 8, 8));
    assert_eq!(c.write(b"x"), Err(HvError::NotOpen));
    c.on_event(Event::Offer).unwrap();
    c.on_event(Event::ConnectRequest).unwrap();
    assert_eq!(c.write(b"abcd").unwrap(), 4);
    assert!(c.take_tx(10).is_empty(), "nothing is delivered before open");
    c.on_event(Event::ConnectResult { accepted: true }).unwrap();
    assert_eq!(c.take_tx(10), b"abcd");
}

#[test]
fn ring_back_pressure_is_a_byte_budget() {
    let mut c = open_conn(cfg(10, 10, 10));
    assert_eq!(c.write(&[1u8; 25]).unwrap(), 10);
    assert_eq!(c.tx_free(), 0);
    assert_eq!(c.write(&[2u8; 5]).unwrap(), 0, "full: not an error");
    assert_eq!(c.stats().short_writes, 2);
    assert_eq!(c.take_tx(4).len(), 4);
    assert_eq!(c.tx_free(), 4);
    assert_eq!(c.write(&[3u8; 9]).unwrap(), 4);
    let rest = c.take_tx(100);
    assert_eq!(rest, [1, 1, 1, 1, 1, 1, 3, 3, 3, 3]);
    assert_eq!(c.stats().peak_tx, 10);
}

#[test]
fn receive_budget_frees_as_the_host_reads() {
    let mut c = open_conn(cfg(10, 10, 10));
    c.on_event(Event::Data(&[1u8; 10])).unwrap();
    assert_eq!(c.rx_free(), 0);
    assert_eq!(c.read(6).len(), 6);
    assert_eq!(c.rx_free(), 6);
    c.on_event(Event::Data(&[2u8; 6])).unwrap();
    assert_eq!(c.rx_pending(), 10);
}

// ---- half close, close, cancel, timeout ----

#[test]
fn half_close_local_first_then_peer_is_clean() {
    let mut c = open_conn(HvConfig::default());
    c.write(b"tail").unwrap();
    c.shutdown().unwrap();
    assert_eq!(c.state(), State::HalfClosed(Half::LocalDone));
    c.shutdown().unwrap();
    assert_eq!(c.write(b"x"), Err(HvError::WriteShut));
    c.on_event(Event::Data(b"reply")).unwrap();
    assert_eq!(c.take_tx(10), b"tail", "queued bytes still drain");
    c.on_event(Event::Close { graceful: true }).unwrap();
    assert_eq!(c.state(), State::Closed(Cause::Clean));
    assert_eq!(
        c.read(10),
        b"reply",
        "a clean close keeps what the peer sent"
    );
    assert!(c.at_eof());
}

#[test]
fn half_close_peer_first_then_local_is_clean_and_keeps_queued_bytes() {
    let mut c = open_conn(HvConfig::default());
    c.on_event(Event::Data(b"abc")).unwrap();
    c.on_event(Event::Close { graceful: true }).unwrap();
    assert_eq!(c.state(), State::HalfClosed(Half::PeerDone));
    assert!(!c.at_eof(), "bytes are still unread");
    assert_eq!(c.write(b"last").unwrap(), 4, "the host may still send");
    c.shutdown().unwrap();
    assert_eq!(c.state(), State::Closed(Cause::Clean));
    assert_eq!(c.take_tx(10), b"last");
    assert_eq!(c.read(10), b"abc");
    assert!(c.at_eof());
}

#[test]
fn an_abrupt_close_discards_buffers_and_is_a_reset() {
    let mut c = open_conn(HvConfig::default());
    c.on_event(Event::Data(b"abc")).unwrap();
    c.write(b"def").unwrap();
    c.on_event(Event::Close { graceful: false }).unwrap();
    assert_eq!(c.state(), State::Closed(Cause::Reset));
    assert_eq!(c.read(10), b"");
    assert_eq!(c.take_tx(10), b"");
    assert!(!c.at_eof());
}

#[test]
fn a_close_before_open_is_a_reset_not_a_violation() {
    for graceful in [true, false] {
        for steps in 0..3 {
            let mut c = HvConn::new(HvConfig::default());
            let pre = [Event::Offer, Event::ConnectRequest];
            for ev in pre.iter().take(steps) {
                c.on_event(*ev).unwrap();
            }
            c.on_event(Event::Close { graceful }).unwrap();
            assert_eq!(c.state(), State::Closed(Cause::Reset));
            assert_eq!(c.stats().violations, 0);
        }
    }
}

#[test]
fn cancel_from_every_live_state() {
    for setup in 0..6 {
        let mut c = HvConn::new(HvConfig::default());
        let seq = [
            Event::Offer,
            Event::ConnectRequest,
            Event::ConnectResult { accepted: true },
            Event::Close { graceful: true },
        ];
        for ev in seq.iter().take(setup.min(4)) {
            c.on_event(*ev).unwrap();
        }
        if setup == 5 {
            // local-first half close
            let mut d = open_conn(HvConfig::default());
            d.shutdown().unwrap();
            c = d;
        }
        c.on_event(Event::Cancel).unwrap();
        assert_eq!(c.state(), State::Closed(Cause::Cancelled), "setup {setup}");
    }
}

#[test]
fn timeout_ends_an_opening_connection_and_is_stale_on_an_open_one() {
    let mut c = HvConn::new(HvConfig::default());
    c.on_event(Event::Offer).unwrap();
    c.on_event(Event::ConnectRequest).unwrap();
    c.on_event(Event::Timeout).unwrap();
    assert_eq!(c.state(), State::Closed(Cause::Timeout));

    let mut o = open_conn(HvConfig::default());
    o.on_event(Event::Timeout).unwrap();
    assert_eq!(o.state(), State::Open, "a stale timer changes nothing");
    o.on_event(Event::Close { graceful: true }).unwrap();
    o.on_event(Event::Timeout).unwrap();
    assert_eq!(o.state(), State::HalfClosed(Half::PeerDone));
}

#[test]
fn a_timeout_with_the_result_in_flight_loses_to_a_late_result() {
    let mut c = HvConn::new(HvConfig::default());
    c.on_event(Event::Offer).unwrap();
    c.on_event(Event::ConnectRequest).unwrap();
    c.on_event(Event::Timeout).unwrap();
    assert_eq!(
        c.on_event(Event::ConnectResult { accepted: true }),
        Err(HvError::AlreadyClosed(EventKind::ConnectResult))
    );
    assert_eq!(c.state(), State::Closed(Cause::Timeout));
}

#[test]
fn shutdown_while_opening_is_not_open() {
    let mut c = HvConn::new(HvConfig::default());
    assert_eq!(c.shutdown(), Err(HvError::NotOpen));
    c.on_event(Event::Offer).unwrap();
    assert_eq!(c.shutdown(), Err(HvError::NotOpen));
    c.on_event(Event::Cancel).unwrap();
    assert_eq!(c.shutdown(), Err(HvError::AlreadyClosed(EventKind::Close)));
}

// ---- hostile events ----

#[test]
fn out_of_order_events_reset_the_connection() {
    let all = [
        Event::Offer,
        Event::ConnectRequest,
        Event::ConnectResult { accepted: true },
        Event::ConnectResult { accepted: false },
        Event::Data(b"x"),
        Event::Close { graceful: true },
    ];
    // (state reached by the prefix, events illegal there)
    let prefixes: [(&[Event<'_>], &[usize]); 4] = [
        (&[], &[1, 2, 3, 4]),
        (&[Event::Offer], &[0, 2, 3, 4]),
        (&[Event::Offer, Event::ConnectRequest], &[0, 1, 4]),
        (
            &[
                Event::Offer,
                Event::ConnectRequest,
                Event::ConnectResult { accepted: true },
            ],
            &[0, 1, 2, 3],
        ),
    ];
    for (prefix, illegal) in prefixes {
        for i in illegal {
            let mut c = HvConn::new(HvConfig::default());
            for ev in prefix {
                c.on_event(*ev).unwrap();
            }
            let before = c.state();
            let err = c.on_event(all[*i]).unwrap_err();
            assert_eq!(
                err,
                HvError::OutOfOrder {
                    event: all[*i].kind(),
                    state: before
                }
            );
            assert!(err.is_violation());
            assert_eq!(c.state(), State::Closed(Cause::Violation));
            assert_eq!(c.stats().violations, 1);
        }
    }
}

#[test]
fn data_before_open_is_a_violation_and_stores_nothing() {
    for prefix in [0, 1, 2] {
        let mut c = HvConn::new(HvConfig::default());
        let seq = [Event::Offer, Event::ConnectRequest];
        for ev in seq.iter().take(prefix) {
            c.on_event(*ev).unwrap();
        }
        assert!(c.on_event(Event::Data(b"early")).is_err());
        assert_eq!(c.state(), State::Closed(Cause::Violation));
        assert_eq!(c.rx_pending(), 0);
        assert_eq!(c.stats().bytes_in, 0);
    }
}

#[test]
fn double_close_is_a_violation_then_absorbed() {
    let mut c = open_conn(HvConfig::default());
    c.on_event(Event::Close { graceful: true }).unwrap();
    // a second graceful close from the peer: it already said it was done
    let e = c.on_event(Event::Close { graceful: true }).unwrap_err();
    assert!(matches!(
        e,
        HvError::OutOfOrder {
            event: EventKind::Close,
            ..
        }
    ));
    assert_eq!(c.state(), State::Closed(Cause::Violation));
    // and every further event bounces without changing anything
    for ev in [
        Event::Close { graceful: false },
        Event::Close { graceful: true },
        Event::Cancel,
        Event::Timeout,
        Event::Offer,
        Event::Data(b"x"),
    ] {
        assert_eq!(c.on_event(ev), Err(HvError::AlreadyClosed(ev.kind())));
        assert_eq!(c.state(), State::Closed(Cause::Violation));
    }
    assert_eq!(c.stats().violations, 1);
}

#[test]
fn data_after_the_peer_said_it_was_done_is_a_violation() {
    let mut c = open_conn(HvConfig::default());
    c.on_event(Event::Close { graceful: true }).unwrap();
    assert!(c.on_event(Event::Data(b"late")).unwrap_err().is_violation());
    assert_eq!(c.state(), State::Closed(Cause::Violation));
}

#[test]
fn double_clean_close_from_both_sides_is_absorbed_not_a_violation() {
    let mut c = open_conn(HvConfig::default());
    c.shutdown().unwrap();
    c.on_event(Event::Close { graceful: true }).unwrap();
    assert_eq!(c.state(), State::Closed(Cause::Clean));
    assert_eq!(
        c.on_event(Event::Close { graceful: true }),
        Err(HvError::AlreadyClosed(EventKind::Close))
    );
    assert_eq!(c.state(), State::Closed(Cause::Clean));
    assert_eq!(c.stats().violations, 0);
}

#[test]
fn oversize_data_is_a_violation() {
    let mut c = open_conn(cfg(100, 100, 10));
    c.on_event(Event::Data(&[0u8; 10])).unwrap();
    let e = c.on_event(Event::Data(&[0u8; 11])).unwrap_err();
    assert_eq!(e, HvError::Oversize { len: 11, max: 10 });
    assert_eq!(c.state(), State::Closed(Cause::Violation));
    assert_eq!(
        c.rx_pending(),
        0,
        "the buffer is dropped with the connection"
    );
}

#[test]
fn a_flood_stops_at_the_budget_and_resets() {
    let mut c = open_conn(cfg(10, 64, 16));
    let mut accepted = 0;
    let mut i = 0;
    let err = loop {
        match c.on_event(Event::Data(&[7u8; 16])) {
            Ok(()) => accepted += 16,
            Err(e) => break e,
        }
        i += 1;
        assert!(i < 100, "the flood must be refused");
        assert!(c.rx_pending() <= 64);
    };
    assert_eq!(accepted, 64);
    assert_eq!(err, HvError::Overrun { len: 16, free: 0 });
    assert_eq!(c.state(), State::Closed(Cause::Violation));
    assert!(c.stats().peak_rx <= 64);
}

#[test]
fn a_flood_of_one_byte_events_is_bounded_too() {
    let mut c = open_conn(cfg(4, 32, 4));
    let mut n = 0u32;
    while c.on_event(Event::Data(&[1])).is_ok() {
        n += 1;
        assert!(n <= 32);
    }
    assert_eq!(n, 32);
}

#[test]
fn zero_length_data_is_ignored_and_counted() {
    let mut c = open_conn(HvConfig::default());
    for _ in 0..1000 {
        c.on_event(Event::Data(&[])).unwrap();
    }
    assert_eq!(c.stats().empty_data, 1000);
    assert_eq!(c.rx_pending(), 0);
    assert_eq!(c.state(), State::Open);
}

#[test]
fn local_flood_of_writes_stays_inside_the_send_budget() {
    let mut c = open_conn(cfg(16, 16, 16));
    let mut taken = 0;
    for _ in 0..1000 {
        taken += c.write(&[5u8; 7]).unwrap();
        assert!(c.tx_pending() <= 16);
    }
    assert_eq!(taken, 16);
}

// ---- deterministic fuzz ----

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[test]
fn fuzz_random_events_keep_the_invariants() {
    for seed in 1..=300u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let c = cfg(
            1 + rng.below(64) as usize,
            1 + rng.below(64) as usize + 8,
            1 + rng.below(8) as usize,
        );
        let mut conn = HvConn::new(c);
        let mut was_terminal = false;
        let mut resets = 0;
        let mut after_terminal = 0;
        let mut terminal_state = None;
        let mut data = vec![0u8; 80];
        for b in &mut data {
            *b = rng.below(256) as u8;
        }
        for _ in 0..400 {
            let before = conn.state();
            let n = rng.below(12) as usize;
            let mut op = rng.below(12);
            // Half the time on a connection that is still opening, take the legal next step so the fuzz
            // spends its time in the open states and not in the first violation.
            if matches!(before, State::New | State::Offered | State::Connecting)
                && rng.below(2) == 0
            {
                op = match before {
                    State::New => 0,
                    State::Offered => 1,
                    _ => 2,
                };
            }
            match op {
                0 => {
                    let _ = conn.on_event(Event::Offer);
                }
                1 => {
                    let _ = conn.on_event(Event::ConnectRequest);
                }
                2 | 3 => {
                    let _ = conn.on_event(Event::ConnectResult {
                        accepted: op == 2 || rng.below(4) != 0,
                    });
                }
                4..=6 => {
                    let _ = conn.on_event(Event::Data(&data[..n]));
                }
                7 => {
                    let _ = conn.on_event(Event::Close {
                        graceful: rng.below(2) == 0,
                    });
                }
                8 => {
                    let _ = conn.on_event(if rng.below(2) == 0 {
                        Event::Cancel
                    } else {
                        Event::Timeout
                    });
                }
                9 => {
                    let _ = conn.write(&data[..n]);
                }
                10 => {
                    let _ = conn.take_tx(n);
                    let _ = conn.read(n);
                }
                _ => {
                    let _ = conn.shutdown();
                }
            }
            assert!(conn.tx_pending() <= c.tx_ring, "seed {seed}");
            assert!(conn.rx_pending() <= c.rx_ring, "seed {seed}");
            assert_eq!(conn.tx_free() + conn.tx_pending(), c.tx_ring);
            assert_eq!(conn.rx_free() + conn.rx_pending(), c.rx_ring);
            if before.is_terminal() {
                assert_eq!(conn.state(), before, "terminal states absorb, seed {seed}");
            }
            if was_terminal {
                assert_eq!(Some(conn.state()), terminal_state);
            }
            if conn.state().is_terminal() && !was_terminal {
                was_terminal = true;
                terminal_state = Some(conn.state());
            }
            if let State::Closed(cause) = conn.state() {
                if cause != Cause::Clean {
                    assert_eq!(conn.rx_pending() + conn.tx_pending(), 0);
                }
            }
            assert!(conn.stats().violations <= 1);
            if was_terminal {
                after_terminal += 1;
            }
            if after_terminal > 6 {
                // the terminal state absorbed six more events: start a fresh connection and keep going
                after_terminal = 0;
                conn = HvConn::new(c);
                was_terminal = false;
                terminal_state = None;
                resets += 1;
            }
        }
        assert!(resets < 400);
    }
}

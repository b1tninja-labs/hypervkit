//! Fixed-seed randomized checks of the invariants. No dependencies: a small xorshift generator.
#![allow(
    clippy::cast_possible_truncation,
    clippy::needless_range_loop,
    clippy::many_single_char_names
)]

use hypervkit_netswitch::{
    MAC_TABLE_CAP, MAX_FRAME, MAX_PORTS, MIN_FRAME, POLL_BUDGET, PortId, QUEUE_BYTES, QUEUE_FRAMES,
    SendError, Switch, TOTAL_MEMORY_CAP,
};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn random_frame(r: &mut Rng, macs: u64) -> Vec<u8> {
    let len = match r.below(10) {
        0 => 0,
        1 => usize::try_from(r.below(14)).unwrap(),
        2 => MAX_FRAME + 1 + usize::try_from(r.below(100)).unwrap(),
        3 => MAX_FRAME,
        _ => MIN_FRAME + usize::try_from(r.below(200)).unwrap(),
    };
    let mut f = vec![0u8; len];
    for b in &mut f {
        *b = u8::try_from(r.below(256)).unwrap();
    }
    if len >= 12 {
        // Pick addresses from a pool so unicast hits happen; sometimes broadcast or group bit set.
        let d = r.below(macs + 2);
        let s = r.below(macs);
        f[0..6].copy_from_slice(&[0x02, 0, 0, 0, (d >> 8) as u8, d as u8]);
        f[6..12].copy_from_slice(&[0x02, 0, 0, 0, (s >> 8) as u8, s as u8]);
        match r.below(8) {
            0 => f[0..6].fill(0xff),
            1 => f[6] |= 1,
            _ => {}
        }
    }
    f
}

fn check_bounds(s: &Switch, ports: &[PortId]) {
    assert!(s.table_len() <= MAC_TABLE_CAP);
    assert!(s.queued_bytes() <= TOTAL_MEMORY_CAP);
    for p in ports {
        assert!(s.pending(*p) <= QUEUE_FRAMES);
        assert!(s.ingress_pending(*p) <= QUEUE_FRAMES);
    }
    assert!(s.port_count() <= MAX_PORTS);
}

#[test]
fn random_traffic_keeps_every_bound_and_never_echoes() {
    for seed in [1u64, 0x9e37_79b9_7f4a_7c15, 0xdead_beef, 42] {
        let mut r = Rng(seed);
        let mut s = Switch::with_age_ticks(50);
        let mut ports: Vec<PortId> = (0..MAX_PORTS).map(|_| s.add_port().unwrap()).collect();
        let mut now = 0u64;
        for step in 0..4000u64 {
            match r.below(20) {
                0 => {
                    let i = usize::try_from(r.below(ports.len() as u64)).unwrap();
                    s.remove_port(ports[i]);
                    ports[i] = s.add_port().unwrap();
                }
                1..=3 => {
                    now = now.saturating_add(r.below(40));
                    let budget = usize::try_from(r.below(100)).unwrap();
                    let before = s.counters().totals;
                    let d = s.poll(now, budget);
                    assert!(d.len() <= POLL_BUDGET * (MAX_PORTS - 1));
                    for x in &d {
                        assert_ne!(x.to, x.from, "echo to ingress");
                    }
                    let after = s.counters().totals;
                    assert_eq!(after.tx - before.tx, d.len() as u64);
                }
                4..=6 => {
                    let i = usize::try_from(r.below(ports.len() as u64)).unwrap();
                    while let Some(f) = s.take(ports[i]) {
                        assert!((MIN_FRAME..=MAX_FRAME).contains(&f.len()));
                        assert_eq!(f[6] & 1, 0, "group source delivered");
                        if r.below(4) == 0 {
                            break;
                        }
                    }
                }
                _ => {
                    let i = usize::try_from(r.below(ports.len() as u64)).unwrap();
                    let f = random_frame(&mut r, 400);
                    let res = s.send(ports[i], &f);
                    if f.len() > MAX_FRAME || f.len() < MIN_FRAME {
                        assert!(matches!(res, Err(SendError::Dropped(_))));
                    }
                }
            }
            if step % 50 == 0 {
                check_bounds(&s, &ports);
            }
        }
        check_bounds(&s, &ports);
        let c = s.counters();
        assert!(c.totals.rx > 0 && c.totals.tx > 0);
        assert!(c.totals.dropped_total() > 0);
    }
}

#[test]
fn table_cap_holds_under_many_sources() {
    let mut r = Rng(7);
    let mut s = Switch::new();
    // Two ports own at most 2 * PORT_MAC_QUOTA entries; lift the quota to exercise the global cap.
    s.set_port_mac_quota(MAC_TABLE_CAP + 1);
    let a = s.add_port().unwrap();
    let b = s.add_port().unwrap();
    for n in 0..5000u64 {
        let mut f = vec![0u8; 60];
        f[0..6].fill(0xff);
        f[6..12].copy_from_slice(&[0x02, 0, 0, (n >> 16) as u8, (n >> 8) as u8, n as u8]);
        s.send(if r.below(2) == 0 { a } else { b }, &f).unwrap();
        s.poll(n, 1);
        while s.take(a).is_some() || s.take(b).is_some() {}
        assert!(s.table_len() <= MAC_TABLE_CAP);
    }
    assert_eq!(s.counters().evicted, 5000 - MAC_TABLE_CAP as u64);
}

#[test]
fn arbitrary_bytes_never_panic() {
    let mut r = Rng(99);
    let mut s = Switch::new();
    let a = s.add_port().unwrap();
    let _b = s.add_port().unwrap();
    for _ in 0..20000 {
        let len = usize::try_from(r.below(64)).unwrap();
        let f: Vec<u8> = (0..len)
            .map(|_| u8::try_from(r.below(256)).unwrap())
            .collect();
        let _ = s.send(a, &f);
        if r.below(8) == 0 {
            s.poll(r.next(), usize::try_from(r.next() % 200).unwrap());
        }
    }
    assert!(s.queued_bytes() <= 2 * QUEUE_BYTES * 2);
}

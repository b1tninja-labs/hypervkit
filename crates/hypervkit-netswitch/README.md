# hypervkit-netswitch

A pure, in-process learning Ethernet switch (`docs/ethernet-nic-plan.md`, section 3.1, option A, milestone M0). No sockets,
no OS networking, no partitions, no clock, no `unsafe`, no dependencies. The caller passes a monotonic `now` tick to
`poll`, so aging and eviction are deterministic.

## API

    let mut sw = Switch::new();                  // or Switch::with_age_ticks(n)
    let a = sw.add_port()?;                      // PortId; at most 8; a reused slot gets a new generation
    sw.send(a, &frame)?;                         // validate, copy once into a's ingress queue
    let deliveries = sw.poll(now, 64);           // forward <= 64 ingress frames; Vec<Delivery { to, from, len }>
    let frame = sw.take(b);                      // Option<Vec<u8>>, oldest frame delivered to b
    sw.remove_port(a);                           // drops its queues and learned addresses

Also: `clear_egress`, `set_move_hold_ticks`, `set_port_mac_quota`, `pending`, `ingress_pending`, `port_counters`, `counters`, `lookup`, `table_len`, `queued_bytes`.

A later NIC model calls `send` with what the guest transmitted and `take` when the guest has a receive buffer; a frame
with no buffer simply stays in the egress queue, bounded and counted.

## Bounds

| What | Bound | On exceeding |
|---|---|---|
| Ports | 8 (`MAX_PORTS`) | `SwitchError::PortLimit` |
| Frame length | 14..=9014 (`MIN_FRAME`, `MAX_FRAME`) | `dropped_empty` (0), `dropped_runt`, `dropped_oversize` |
| Source MAC | group bit clear, not all zero | `dropped_bad_source`, `dropped_zero_source` |
| Destination | not 01-80-C2-00-00-00..0F (link-local group, never relayed; range unconfirmed against 802.1Q, see the plan) | `dropped_link_local` |
| Ingress queue per port | 256 frames and 1 MiB | `queue_full`, newest frame refused |
| Egress queue per port | 256 frames and 1 MiB | `egress_full` on the receiving port, newest refused |
| Group frames per egress queue | 64 (`EGRESS_GROUP_FRAMES`, chosen) | `storm_dropped` on the receiving port |
| MAC table | 256 entries | oldest `last_seen` evicted, `evicted` |
| MAC entries per port | 32 (`PORT_MAC_QUOTA`, chosen) | that port's own oldest evicted, `quota_evicted` |
| Move of an address | not within 10 ticks (`DEFAULT_MOVE_HOLD_TICKS`, chosen) of its last refresh on another port | move refused, `move_refused` (the frame is still forwarded) |
| Poll | 64 ingress frames, round-robin one per port | remainder stays queued |
| Queued bytes, whole switch | 8 ports x 1 MiB x 2 = 16 MiB (`TOTAL_MEMORY_CAP`) | follows from the above |

Frames are copied once (into an `Arc<[u8]>`); a flood shares it between egress queues, and each queue still charges the full
length, so the cap is conservative. `take` copies out.

## Behaviour

- Source address learned on every accepted frame; an address seen on another port moves (`moved`) only once the hold-down
  has passed, so a port cannot steal an address the owner is still using.
- Destination with the group bit set (broadcast, multicast) or unknown or expired: flood to every present port except the
  ingress port (`flooded`). Known unicast: that port only. Known unicast on the ingress port itself: filtered (`filtered`),
  never echoed. The switch never re-ingests what it emits, so it cannot loop.
- Aging: an entry is live while `now - last_seen <= age_ticks` (default 300); a `now` that runs backwards ages nothing.
- Eviction rule (table full, new address): first remove every expired entry (`aged`); if still full, evict the entry with the
  smallest `last_seen`, ties to the earliest inserted (`evicted`). Learning never fails. This differs from the plan's
  "overflow stops learning"; the plan section 'Switch crate' records the change.

## Tests

`cargo test -p hypervkit-netswitch`: unit tests in `src/tests.rs`, fixed-seed randomized tests in `tests/properties.rs`.

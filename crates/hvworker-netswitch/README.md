# hvworker-netswitch

A pure, in-process learning Ethernet switch (`docs/ethernet-nic-plan.md`, section 3.1, option A, milestone M0). No sockets,
no OS networking, no partitions, no clock, no `unsafe`, no dependencies. The caller passes a monotonic `now` tick to
`poll`, so aging and eviction are deterministic.

## API

    let mut sw = Switch::new();                  // or Switch::with_age_ticks(n)
    let a = sw.add_port()?;                      // PortId; at most 8, slots are reused
    sw.send(a, &frame)?;                         // validate, copy once into a's ingress queue
    let deliveries = sw.poll(now, 64);           // forward <= 64 ingress frames; Vec<Delivery { to, from, len }>
    let frame = sw.take(b);                      // Option<Vec<u8>>, oldest frame delivered to b
    sw.remove_port(a);                           // drops its queues and learned addresses

Also: `pending`, `ingress_pending`, `port_counters`, `counters`, `lookup`, `table_len`, `queued_bytes`.

A later NIC model calls `send` with what the guest transmitted and `take` when the guest has a receive buffer; a frame
with no buffer simply stays in the egress queue, bounded and counted.

## Bounds

| What | Bound | On exceeding |
|---|---|---|
| Ports | 8 (`MAX_PORTS`) | `SwitchError::PortLimit` |
| Frame length | 14..=9014 (`MIN_FRAME`, `MAX_FRAME`) | `dropped_empty` (0), `dropped_runt`, `dropped_oversize` |
| Source MAC | group bit clear | `dropped_bad_source` |
| Ingress queue per port | 256 frames and 1 MiB | `queue_full`, newest frame refused |
| Egress queue per port | 256 frames and 1 MiB | `egress_full` on the receiving port, newest refused |
| MAC table | 256 entries | oldest `last_seen` evicted, `evicted` |
| Poll | 64 ingress frames, round-robin one per port | remainder stays queued |
| Queued bytes, whole switch | 8 ports x 1 MiB x 2 = 16 MiB (`TOTAL_MEMORY_CAP`) | follows from the above |

Frames are copied once (into an `Arc<[u8]>`); a flood shares it between egress queues, and each queue still charges the full
length, so the cap is conservative. `take` copies out.

## Behaviour

- Source address learned on every accepted frame; an address seen on another port moves (`moved`).
- Destination with the group bit set (broadcast, multicast) or unknown or expired: flood to every present port except the
  ingress port (`flooded`). Known unicast: that port only. Known unicast on the ingress port itself: filtered (`filtered`),
  never echoed. The switch never re-ingests what it emits, so it cannot loop.
- Aging: an entry is live while `now - last_seen <= age_ticks` (default 300); a `now` that runs backwards ages nothing.
- Eviction rule (table full, new address): first remove every expired entry (`aged`); if still full, evict the entry with the
  smallest `last_seen`, ties to the earliest inserted (`evicted`). Learning never fails. This differs from the plan's
  "overflow stops learning"; the plan section 'Switch crate' records the change.

## Tests

`cargo test -p hvworker-netswitch`: unit tests in `src/tests.rs`, fixed-seed randomized tests in `tests/properties.rs`.

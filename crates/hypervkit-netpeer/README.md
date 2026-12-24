# hypervkit-netpeer

A pure protocol peer for the in-process switch (milestone M1 of `docs/ethernet-nic-plan.md`, section 11). A `Peer` is one
more `hypervkit_netport::SwitchPort`. No partition, no socket, no thread, no clock read, no logging, no `unsafe`.

## API

```rust
let handle = SwitchHandle::new();
let mut peer = Peer::new(PeerConfig { mac, ip, dhcp: Some(DhcpConfig { pool_first, pool_size, router, lease_secs }) },
                         handle.attach_host()?)?;   // a HostPort: the only port type that can pin a MAC
// per round, the caller's loop:
handle.pump(tick, 64);          // switch forwards the guest's frames to the peer's port
peer.poll(now_secs);            // peer takes <= 64 frames, answers, queues replies on its port
handle.pump(tick + 1, 64);      // switch forwards the replies
```

* `Peer::new(cfg, host_port) -> Result<Peer, ConfigError>`; `poll(now) -> PollReport`; `process_frame(&[u8], now) -> Option<Vec<u8>>`
  (one frame, no port, no source budget) and `process_frame_from(&[u8], now, Some(source_port))` (what `poll` calls); `counters() -> PeerCounters`; `leases() -> &[LeaseInfo]`; `checksum(&[u8]) -> u16`.
* `now` is the caller's clock in seconds. Lease rows are gone at `expires` (`now >= expires`). A lower `now` only delays expiry; a step forward above `MAX_NOW_STEP` (2^32) is refused and counted (`now_jumps_refused`). A port may hold at most `max(1, pool_size / 4)` leases (`drop_dhcp_source_cap`); see `docs/ethernet-nic-plan.md` section 17 for what that does and does not protect.
* Replies are unpadded (an ARP reply is 42 bytes); the switch accepts 14..=9014.

## Supported protocols

| Protocol | What | Source (`rfc_*`, read 2026-12-19) |
|---|---|---|
| Ethernet | accept destination = peer MAC or broadcast; drop group-bit source; ethertypes 0x0800 and 0x0806 | IANA ethertypes (`ieee-802-numbers§ieee-802-numbers-1`) |
| ARP | request for the peer's IPv4 address gets a reply to the sender; checks hrd 1, pro 0x0800, hln 6, pln 4; sender MAC must equal the Ethernet source (chosen) | `RFC826#section-u.abstract-19` (format), `#section-u.abstract-24` (reception) |
| IPv4 | version 4, IHL >= 5 and within the frame, total length >= IHL and within the frame, header checksum verified, fragments (MF or offset) dropped | `RFC791§3.1¶9` (IHL), `§3.1¶22` (total length), `§3.1¶28`, `§3.1¶33` (flags, offset), `§3.1¶41` (checksum) |
| ICMPv4 echo | type 8 code 0 gets type 0, same id, sequence and data, checksum verified then recomputed, addresses swapped; payload cap 1472 | `RFC792:774-850` (Echo or Echo Reply); protocol 1 (IANA protocol-numbers) |
| UDP | length 8..=datagram, checksum verified when non-zero (zero = none), destination port 67 only | `RFC768` (format, fields, checksum, protocol 17) |
| DHCPv4 | DISCOVER to OFFER; REQUEST to ACK or NAK or silence; options type 53, server id 54, lease 51, mask 1, router 3, end 255; accepts 50, 54, 53; message size and parameter-request list ignored | `RFC2131§2` (format, 236 octets), `§3¶2` (cookie), `§4.1¶5` and `¶12` (reply addressing), `§4.3.1`, `§4.3.2`, table 3; `RFC2132§2`, `§3.1`-`§3.5`, `§9.1`, `§9.2`, `§9.6`, `§9.7` |

DHCP rules implemented: DISCOVER picks the client's current binding, else the requested address if in the pool and free, else the
first free pool address (4.3.1). A REQUEST that names this server and the offered address is ACKed and bound; one that names a
different address is NAKed (broadcast, no lease time); one that names another server releases our offer and gets silence. A
REQUEST without a server id (INIT-REBOOT, RENEWING, REBINDING) from a client with no record is met with silence (4.3.2), with a
record for another address with a NAK, else an ACK that extends the lease. Replies go to `ciaddr` if set, else broadcast if the
client's BROADCAST flag is set, else unicast to `chaddr` and `yiaddr`; a NAK is always broadcast (4.1). The client key is
`chaddr`, which must equal the Ethernet source (chosen); the client-identifier option is not used.

## Bounds

All **chosen** by this project (not observed), except where a field's width fixes them.

| Quantity | Bound | Over the bound |
|---|---|---|
| Frames per `poll` | 64 (`MAX_POLL_FRAMES`) | rest wait on the port's bounded queue (256 frames, 1 MiB); `polls_limited` |
| Replies per frame | at most 1 | |
| Lease table | pool size, <= 16 (`MAX_LEASES`) | 17th client: no reply, `drop_dhcp_pool_exhausted` |
| Offer hold | 60 s (`OFFER_HOLD_SECS`) | row removed, `leases_expired` |
| Echo payload | 1472 (`MAX_ECHO_PAYLOAD`) | dropped, `drop_echo_oversize` (never truncated) |
| DHCP options walked | 64 (`MAX_DHCP_OPTIONS`), and never past the UDP length | `drop_dhcp_malformed` |
| Work per frame | one pass over the frame, a linear scan of <= 16 leases, one reply allocation <= frame size + 300 | |
| Pool | /24 of the peer address, `.pool_first` for `pool_size`, <= `.254`, must not contain the peer | `ConfigError` |

## Counters

`PeerCounters`: `rx_frames`; replies `arp_replies`, `echo_replies`, `dhcp_offers`, `dhcp_acks`, `dhcp_naks`; one `drop_*` field per
reason (runt, bad source, not for us, ethertype, ARP malformed / unsupported op / not for us / sender mismatch, IP malformed /
bad checksum / fragment / not for us / bad source / protocol, ICMP malformed / bad checksum / unsupported, echo oversize, UDP
malformed / bad checksum / port, DHCP disabled / malformed / relay / chaddr mismatch / unsupported type / other server / unknown
client / pool exhausted); `tx_refused` (the switch refused a reply), `polls_limited`, `leases_expired`. Invariant, tested:
`rx_frames == total_replies() + total_drops()`. No payload is logged or stored.

## Package mirror (off by default)

`peer.enable_mirror(MirrorConfig { names, http_port }, Box<dyn ContentSource>)` adds, for frames to the peer's address:

| What | Behaviour | Source |
|---|---|---|
| DHCP | the OFFER and ACK carry option 6 (name server) with the peer's address | `RFC2132§3.8` |
| DNS, UDP 53 | one question; a listed name gets an A record (TTL 60) or, for another type, no data; any other name NXDOMAIN; other opcodes NOTIMP; no compression pointers, EDNS records ignored | `RFC1035§2.3.4`, `§4.1`, `§4.2.1` |
| TCP | passive open on `http_port`, RST for any other port; MSS option only; in-order receive; go-back-N on timeout (2 s doubling to 16 s, 6 retries) or third duplicate ACK; congestion window 3 to 8 segments; zero-window probe | `RFC9293§3.1`, `§3.7.1`, `§3.10.7` |
| HTTP/1.1 | GET and HEAD, persistence and pipelining, one `bytes` range (206, 416), absolute-form targets; 400, 404, 431, 501, 505; no `Date` or validators, so `If-Range` makes the whole file be sent; a request with a body is refused | `RFC9112§2.2`, `§3.2`; `RFC9110§6.6.1`, `§13.1.5`, `§14.2` |

`ContentSource` is `size(&CheckedPath) -> Option<u64>` and `read(&CheckedPath, offset, buf) -> usize`, called on the
thread that polls. `CheckedPath` is relative, printable ASCII, with no `.` or `..` segment, none of `\ : < > " | ? *`, no
segment ending in a dot or a space and no Windows device name. Symbolic links below the root are the caller's concern.

Peers reachable over the mirror must be in the peer's /24 (there is no router). Mirror frames are counted in
`MirrorCounters` (`mirror_counters()`), so `rx_frames == total_replies() + total_drops() + mirror.frames`.
Bounds (chosen): 16 names, 16 connections (8 per station), 8 KiB request buffer and 16 KiB send buffer per connection,
32 mirror frames per `poll`, 16 source reads and 8 requests per connection per fill, 120 s idle. TCP initial sequence
numbers are predictable: the only clients are guests on the in-process switch.

## Not done (future)

ICMPv6 neighbor solicitation and echo; DHCP DECLINE, RELEASE, INFORM, relay (`giaddr`), option overload, the maximum-message-size
and parameter-request-list options, `siaddr`/`file` boot fields (PXE); gratuitous or periodic ARP; ARP cache; UDP echo; TCP window scaling, selective acknowledgment, out-of-order receive; HTTPS;
reply padding to 60 bytes; any traffic that leaves the process.

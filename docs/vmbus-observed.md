# VMBus as observed in Microsoft's binaries

Status: **observed in binaries on one Windows build (this development host, 2026-12-17), not catalogue-backed, not
checked against a guest or a Microsoft document.** Everything here was read from `vmbus.sys`, `vmbusr.sys`,
`vmbkmcl.sys`, `winhvr.sys`, `vmwp.exe`, `vmicvdev.dll`, `vmiccore.dll`, `vmbuspiper.dll` and `vid.dll`, opened
read-only in Ghidra. Nothing was run, loaded or debugged. The working notes (findings, addresses, confidence) are in
the shared notes folder as `ghidra-*.md`; this page keeps only constants and offsets, no code or dumps.
The integration-service layer is in `hyperward/docs/guest-service-re.md`.

## Hypercalls and SynIC (`winhvr.sys`, high confidence)

| Item | Value |
|---|---|
| HvPostMessage | code 0x5C; input: connection id u32 at +0, message type at +8, payload size at +0xC, payload from +0x10, at most 0xF0 bytes |
| HvSignalEvent | code 0x5D, fast form; connection id and flag number in registers |
| HvConnectPort / HvCreatePort | 0x96 (the TLFS 6.0b PDF text is garbled; Learn says 0x0096) / 0x95 |
| HvPostMessageDirect | 0xC1 |
| How issued | through the kernel's hypercall helper; no hypercall page in the image |
| SINT register | MSR 0x40000090 + n; message slot and event-flag slot are each 0x100 bytes per SINT in the per-CPU page |

## Guest connection to the host (`vmbus.sys`, high unless noted)

- Message connection id **1**; the guest uses **SINT 2**. The event connection id is not found: each channel's id
  comes from its offer.
- Versions the guest tries, in order: 6.0, 5.3, 5.2, 4.1, 4.0, 3.0, 2.4, 1.1, 0.13 (u32 = `major << 16 | minor`;
  a guest flag limits it to the first three). The host (`vmbusr.sys`) accepts 6.0, 5.3, 5.2, 5.1, 5.0, 4.1, 4.0,
  3.0, 2.4, 1.1 and 0.13.
- Channel message: type u32 at +0, +4 unread, body from +8. Offsets below are from the start of the message.

| Type | Direction | Meaning | Notes |
|---|---|---|---|
| 1 | host to guest | offer | 0xc4 bytes, layout below |
| 2 | host to guest | rescind | relid at +8 |
| 3 | guest to host | request offers | no body (high) |
| 4 | host to guest | all offers delivered | |
| 5 | guest to host | open | 0x9C bytes: relid +8, open id +0xC, ring GPADL +0x10, target vCPU +0x14, downstream offset +0x18, user data +0x1C |
| 6 | host to guest | open result | relid +8, open id +0xC, status +0x10 (inferred) |
| 7 | guest to host | close | relid +8 |
| 8 | guest to host | GPADL header | relid +8, gpadl +0xC, range length u16 +0x10, range count u16 +0x12, ranges from +0x14 |
| 9 | guest to host | GPADL body | gpadl +0xC, data from +0x10 |
| 10 | host to guest | GPADL created | relid +8, gpadl +0xC, status +0x10 |
| 11 | guest to host | GPADL teardown | type high; relid +8, gpadl +0xC medium |
| 12 | host to guest | GPADL torndown | gpadl +8 |
| 13 | guest to host | relid released | relid +8 |
| 14 | guest to host | initiate contact | 0x28 bytes: version +8, vCPU +0xC, interrupt page (below 3.0) +0x10, feature flags +0x14, monitor pages +0x18 and +0x20 |
| 15 | host to guest | version response | accepted byte +8, feature flags +0x14 |
| 16 / 17 | guest to host / host to guest | unload / unload response | |

Not decoded: types 18 to 26 beyond the dispatcher's minimum lengths, including 21 and 23.

Offer (type 1), from message start: class GUID +0x08, instance GUID +0x18, flags u16 +0x38 (mask 0xdfee fast-fails above
version 5.1), user data 120 bytes at +0x3C, sub-channel index u16 +0xb4 (above 2.3), child relid u32 +0xb8, monitor id
u8 +0xbc (0xff if the allocated bit is clear), monitor-allocated bit +0xbd bit 0, dedicated-interrupt bit +0xbe bit 0,
connection id u32 +0xc0 (constant 2 for 1.1 and below). The earlier offsets +0x14/+0x24/+0x3a belong to the 0xb0-byte
IOCTL struct of `vmbuspiper.dll`, not the wire message.

## Rings and packets (`vmbkmcl.sys`, high; names medium)

- Ring header is one 0x1000-byte page, data from header + 0x1000: write index +0, read index +4, interrupt mask +8,
  pending-send size +0xC, feature bits +0x40 (bit 0 set at init). Indices are 8-aligned byte offsets modulo the data
  size, 8 bytes always stay free, data pages are mapped twice back to back, maximum packet 0x7fff8. The GPADL holds the
  send ring first and the receive ring after.
- Packet: u16 type, u16 data offset and u16 length (8-byte units), u16 flags (bit 0 completion requested), u64
  transaction id; padded to 8 bytes with an 8-byte trailer of the old write index shifted left by 32. Types 6 inband,
  7 transfer pages, 9 GPA direct, 0xb completion.
- Signalling: after a send, signal the host if the old write index equalled the read index and the mask is 0; a reader
  signals when free space rises past the pending-send size. `vmbkmcl.sys` makes no hypercall itself.
- Open: IOCTL 0x3ec024 (channel info), 0x3ec02e (ring GPADL: total pages, downstream offset = send pages + 1),
  0x3ec034 (open: 120 bytes user data, target processor at +0x78, u32 at +0x7c).

- IC messages (heartbeat, negotiation and the rest) on a ring are preceded by an 8-byte pipe header: u32 flags (1) and u32
  size of the IC message that follows. Observed from a real Linux `hv_utils` reply on 2026-12-18; the host DLLs were not read for it.

## Unknown

- (Resolved 2026-12-18 on Linux 6.6.87.2) How the guest signals the host: HvSignalEvent, fast form (control `0x1005d`), with RDX = the offer's
  connection id (0x11 for relid 1 in the test, offer connection id `0x10 + relid`); one signal per reply. Monitor pages were not used (the offer
  had a dedicated interrupt). The flag number register was not logged.
- How the host interrupt reaches the guest's handler; the SIMP, SIEFP and SCONTROL writes.
- Meaning of ring feature bit 0, of the u32 at +0x7c, and of flags beyond bit 0; whether +0x78 is a VP index.
- The device class GUID values: most were found by searching for remembered values, so treat them as medium
  confidence at best (see the hyperward note).

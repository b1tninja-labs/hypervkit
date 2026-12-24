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
- (Ring feature bit 0 is the pending-send-size feature: `docs/sources.md` S13, read from Linux, not from these binaries.)
- Meaning of the u32 at +0x7c, and of flags beyond bit 0; whether +0x78 is a VP index.
- The device class GUID values: most were found by searching for remembered values, so treat them as medium
  confidence at best (see the hyperward note).

## Shutdown and KVP integration components on a real Linux guest (2026-12-19, WSL2 kernel, 1 vCPU, 256 MiB)

Observed with `hvmkit-monitor` (`crates/hvmkit-monitor/tests/linux.rs`: `shutdown_request_powers_the_guest_off`,
`kvp_channel_opens_and_the_guest_never_answers_without_a_daemon`), kernel `C:\Program Files\WSL\tools\kernel` (Linux
6.6.87.2 as in the earlier sections), no disk and no network. The values come from the guest's own console and from the
host-side log; nothing here was read from a Microsoft binary.

**Classes offered.** Shutdown `0e0b6031-5213-4934-818b-38d90ced39db` (relid 3) and data exchange
`a9a0f4e7-5a45-4d96-b827-8a841e8c03e6` (relid 4), as mixed-endian bytes. The Linux guest bound the shutdown class to
`hv_utils` (`hv_utils: Shutdown IC version 3.2`), which settles the hyperward note's open naming conflict (H4) for the
guest's side: `0e0b6031-...` is shutdown, as far as `hv_utils` is concerned. `b6650ff7-...` was not offered.

**Shutdown negotiation.** The host offered frame versions 1.0 and 3.0 and message versions 1.0, 3.0, 3.1 and 3.2. The
guest replied with status 0 and chose frame 3.0 (the first entry of its reply; its console says IC version 3.2 for the
message). The negotiation reply carries one frame and one message version, as the other components' do.

**Shutdown request.** Sent 2 s after the channel opened: pipe header, IC header (frame 3.0, message version as chosen,
type 3, flags 3, transaction id 1), then the 2060-byte payload (reason code 0, timeout 30 s, flags 0, message
"hvmkit shutdown request"). The layout in `hvmkit_hv::ic::shutdown` (reason u32, timeout u32, flags u32, 2048-byte
message) was therefore accepted by a real guest, which closes the "unconfirmed" on the layout for this guest.

- The guest answered at once with a reply of type 3, flags 5, **status 0**, payload size 2060 (the payload begins
  `00 00 00 00 1e 00 00 00`: the request echoed, reason 0 and timeout 30), and signalled with HvSignalEvent as it does for
  every reply.
- Its console then printed `hv_utils: Shutdown request received - graceful shutdown initiated`. About 1 ms later the
  helper `/sbin/poweroff` of the test initramfs ran (the kernel's `orderly_poweroff` runs `/sbin/poweroff` as a
  usermode helper with no standard streams, so the helper opens its own console) and about 120 ms after that the kernel
  printed `reboot: System halted`:

      [    3.249484] hv_utils: Shutdown request received - graceful shutdown initiated
      [    3.250419] hvmkit-helper: /sbin/poweroff ran
      [    3.372539] reboot: System halted

- The helper calls `reboot(2)` with `LINUX_REBOOT_CMD_POWER_OFF`. The line is "System halted", not "Power down":
  this machine has no ACPI power-off (the tables hvmkit builds declare no `_S5`, no PM1 control block), and the
  `reboot` system call turns a power-off into a halt when the kernel has no power-off handler. The kernel then stops
  every processor with `cli; hlt`.
- **That halt produces no exit.** With the hypervisor's local APIC emulation a processor in `hlt` with interrupts off is
  parked inside `WHvRunVirtualProcessor`; no `WHvRunVpExitReasonX64Halt` arrives, and the run went on to its 60 s
  deadline (first run, which also had the helper's marker missing, see below). The monitor therefore recognises the end
  from the guest's own announcement: once a shutdown reply with status 0 has been seen, a console line `reboot: System
  halted` or `reboot: Power down` ends the run as `Ending::GuestPoweredOff` (the monitor polls every 50 ms while it
  watches, because nothing else would wake it). A run: `ended: guest powered off after 43421 exits, 4.07 s`.
  A guest that halts without announcing it, or a kernel that prints other text, is not recognised and runs to the
  deadline; `reboot: Restarting system` is deliberately not treated as a power-off.
- **A tty write is not enough for the marker.** The first helper wrote its marker line to `/dev/console` (the serial tty)
  and nothing appeared, although the same run showed `System halted` 4 ms after the request. A write to a tty is queued
  for the serial driver, which sends it from the transmitter-empty interrupt, and the machine halted first. Writing to
  `/dev/kmsg` (character device 1:11) makes the kernel `printk` it, which reaches the console at once, and the marker
  appeared. It is unconfirmed that the missing line was the transmitter interrupt (the UART model's interrupt behaviour was
  not examined); what is observed is only that the `/dev/console` write was lost and the `/dev/kmsg` write was not.

**KVP negotiation: not answered.** The guest opened the channel (relid 4) and the host wrote its negotiation request
(frame 1.0 and 3.0; message 3.0, 4.0 and 5.0, the list the hyperward note read from the host's constructor) and raised
the event flag, exactly as for the other components, but **the guest never read the packet and never answered**: after
3.04 s the host's ring header showed write index 80 and the guest's read index 0, and that stayed so until the 15 s
deadline. No `hv_utils: KVP IC version` line was printed (heartbeat, time sync and shutdown each print theirs). The
channel stayed at stage 1, so no host-initiated request (the enumerate probe) was ever sent and there is no reply or
failure status to report: the question "what does the guest do with an enumerate request" has the answer "nothing
reachable without a daemon: the driver does not even take the negotiation". This differs from the expectation that the
channel negotiates and only requests fail. Heartbeat and time sync, offered beside it, answered as before. The cause is
not confirmed: the guest-side `hv_kvp` driver is built into this kernel and registers a character device for a
userspace daemon; the observation is consistent with its channel callback returning before it reads anything while no
daemon is registered, but the kernel source was not read for this and no daemon was run (none was invented). A daemon
inside the guest, which this prototype does not have, is the first thing to try next.

## ACPI soft-off on a real Linux guest (2026-12-19, WSL2 kernel 6.6.87.2, 1 vCPU, 256 MiB)

Observed with `shutdown_request_powers_the_guest_off` after `hvmkit-boot` gained `acpi::build_with_pm`. Specification
reads (ACPI 6.6 via `primarysource` `uefi_read`): §5.2.9 Tables 5.9 and 5.10 (FADT fields and flags), §4.8.3.2.1 Table 4.13
(PM1 control: SCI_EN bit 0, SLP_TYP bits 12:10, SLP_EN bit 13), §4.8.3.1.1 Table 4.11, §4.8.3.7 Tables 4.19 and 4.20 (sleep
control register: SLP_TYP bits 4:2, SLP_EN bit 5; status WAK_STS bit 7), §7.4.2 Table 7.11 (`_Sx` package), §20.2.5.4
(`DefPackage`). Unconfirmed: the Generic Address Structure layout (§5.2.3.2 was not read; the field order is from memory).

**Attempt 1, legacy PM1a (not hardware-reduced).** FADT with `HW_REDUCED_ACPI` clear, `PM1a_EVT_BLK` 0x600, `PM1a_CNT_BLK`
0x604, `PM1_EVT_LEN` 4, `PM1_CNT_LEN` 2, `SCI_INT` 9, `SMI_CMD` 0, and `\_S5_` in the DSDT. The guest did not get as far as
sleeping:

    ACPI BIOS Warning (bug): 32/64X length mismatch in FADT/Pm1aEventBlock: 32/16
    ACPI: OSL: SCI (IRQ9) allocation failed
    ACPI Error: AE_NOT_ACQUIRED, Unable to install System Control Interrupt handler
    ACPI: Unable to start the ACPI Interpreter

(the first line: the kernel's table code expects the GAS bit width of the event block to be `PM1_EVT_LEN * 8`, 32, not 16;
fixed). With no I/O APIC and no 8259 model the kernel cannot allocate any SCI interrupt, so the interpreter is not started,
`_S5_` is never read and the run went to the deadline with `System halted` absent. **A legacy-PM1 FADT needs a usable SCI
(an interrupt controller); this machine has none.** The tables are still produced (`PowerManagement { hw_reduced: false }`,
tested in `acpi.rs`) and the `Pm1a` device model exists, but neither is used.

**Attempt 2, hardware-reduced sleep registers (what runs).** `HW_REDUCED_ACPI` stays set (the guest installs no SCI handler),
`SLEEP_CONTROL_REG` is I/O port 0x608 (8 bits), `SLEEP_STATUS_REG` 0x609, and `\_S5_` = `Package(){5, 0, 0, 0}`
(`08 5F 53 35 5F 12 07 04 0A 05 00 00 00`). The guest:

    ACPI: Interpreter enabled
    ACPI: PM: (supports S0 S5)
    hv_utils: Shutdown request received - graceful shutdown initiated
    ACPI: PM: Preparing to enter system sleep state S5
    reboot: Power down

and the monitor saw the guest write SLP_EN with SLP_TYP 5 to port 0x608: `ended: guest powered off after 43567 exits,
4.84 s`, `pm1a power-off write seen: true` (the report field `pm1a_powered_off`, true for either register set). No
`System halted`. The task asked for PM1a_CNT; the sleep control register is the hardware-reduced equivalent (§4.8.3.7:
"a replacement for the SLP_TYP, SLP_EN and WAK_STS registers in the PM1_BLK").

**Ordering.** The kernel prints `reboot: Power down` *before* the register write (a few ms). The text fallback, checked on
every exit, therefore always won the first version of this change and the report said no port write was seen. The fallback
now waits 300 ms of wall time after it first sees the line (`POWER_OFF_GRACE`); the port write ends the run first. A kernel
that prints `System halted` (no ACPI power-off) is still recognised, 300 ms late.

## 2026-12-19: the probe channel attached to the monitor (nothing observed)

`VmConfig::probe` (a list of `ProbeSpec`: class bytes, instance bytes, name, optional responder factory) offers each probe
through `Host::offer_probe` after the integration components. The monitor polls the open probes in the same servicing pass
that steps the IC channels (every exit and every wake-up), plus a 50 ms look while any probe is open, because a probe never
says when the guest will write. Records are drained into `RunReport::probe_log`, capped for the whole run at the probe's own
numbers (4096 packets, 1024 other records, 1 MiB); what does not fit is counted in `RunReport::probe_dropped`. A probe whose
responder wrote replies gets an `HvSignalEvent`-style event flag signal on the vp the channel's OPEN named. This is host
code under fake-platform tests only: **no guest has used it yet**, and the SCSI class GUID in `tests/probe_linux.rs` is the
unconfirmed candidate of `docs/vmbus-storage-plan.md`.

## KVP negotiation once a userspace daemon registers (2026-12-19, WSL2 kernel, 1 vCPU, 256 MiB)

Observed with `crates/hvmkit-monitor/tests/kvp_linux.rs` (`kvp_negotiates_once_a_daemon_registers`,
`kvp_request_a_silent_daemon_leaves_unanswered_is_failed_by_the_driver`) and the initramfs of
`hvmkit_monitor::initrd::kvp_daemon_initrd`, whose `/init` mounts devtmpfs, opens `/dev/vmbus/hv_kvp` and writes 7,432 bytes
with byte 0 = 100. Reasoning in `docs/kvp-investigation.md`, section 8.

- The write was accepted (7,432), the driver returned a 7,432-byte message whose first byte is 100, and 90 ms later the
  guest printed `hv_utils: KVP IC version 4.0`: the guest answered the data-exchange negotiation with status 0, frame
  version 3.0 and message version 4.0 (host log: `ic Kvp negotiation reply status 0x0 chose (3.0, 4.0)`). Without the
  registration the same channel stays unread (the section above this one).
- The host then wrote its enumerate request; the daemon read a 7,432-byte message whose first byte is 3.
- A daemon that does not answer it: the guest wrote a reply to the host with IC header status `0x80004005`, message type 2,
  payload size 2,580 bytes, the first byte of the payload 3 and the rest of the first 16 bytes zero. Seen within a 40 s run;
  the delay was not measured.
- The registration line `hv_utils: KVP: userspace daemon registered` was **not** printed at `loglevel=8`.

## 2026-12-19: probe channel offered with the candidate SCSI, network and shutdown classes (WSL2 6.6.87.2, 1 vCPU, 256 MiB, 60 s each, one partition at a time, no disk or network)

Observed with `crates/hvmkit-monitor/tests/probe_linux.rs` (three `#[ignore]` tests, run once each). Instance id `5c5c...` for every probe. Logs: `D:\temp\claude\s\783438191693\scratchpad\probe-scsi.log`, `probe-net.log`, `probe-shutdown.log`. Each run ended at the 60 s deadline. A first network run used wrongly typed bytes (the last six bytes scrambled, my typing error); the guest printed `hv_vmbus: Unknown GUID: f8615163-df3e-46c5-913f-f2d965f20ed0` and recorded nothing; it is kept as `probe-net-wrongbytes.log` and not counted. The constants are now checked against the textual GUIDs by a non-ignored test.

**SCSI candidate `ba6163d9-04a1-4d29-b605-72e2ffb1dc7f` (relid 3).** The guest bound `hv_storvsc` to it. Records: GPADL 0xe1e10 of 64 pages (256 KiB: upstream ring 32 pages including header page, `downstream=32` pages), then OPEN (`vcpu=0`, 120 bytes of user data, all zero), then exactly one packet and nothing else for the rest of the run: type 6 (inband), flags 0x0001, txid `0xfffffffffffffffd`, data offset 2, length 10 (80 bytes), payload 64 bytes:

    06 00 02 00 0a 00 01 00 fd ff ff ff ff ff ff ff
    07 00 00 00 01 00 00 00 00 00 ... (all zero to the end)

Console, with the host never replying: `hv_vmbus: probe failed for device 5c5c5c5c-5c5c-5c5c-5c5c-5c5c5c5c5c5c (-110)` and `hv_storvsc: probe of 5c5c5c5c-... failed with error -110` at 6.16 s (the open was about 1 s into guest time); -110 is ETIMEDOUT. No repeated packet, no close record. Heartbeat and time sync, offered beside it, opened after the probe failed. **Confirmed (bytes and console): the class bytes are the class `hv_storvsc` binds; the guest sends one request on open and gives up after about 5 s without a reply.** Inferred, from my memory of the Linux driver and not read from any source here: the payload is a 64-byte request whose first u32 (7) is an operation code "begin initialization" and second u32 (1) a request-completion flag, and the txid is the driver's reserved init id. Unconfirmed: all of that, the meaning of the remaining zero bytes, and what a reply must contain. No responder was written: the first packet is not shown to be a version negotiation by any document read.

**Network candidate `f8615163-df3e-46c5-913f-f2d2f965ed0e` (relid 3).** The guest opened it and logged `hv_vmbus: registering driver hv_netvsc` around then, with no `Unknown GUID` line. Records: GPADL 0xe1e10 of 256 pages (1 MiB, `downstream=128`), OPEN (`vcpu=0`, user data zero), then one packet: type 6 (inband), flags 0x0001, txid 0x1, data offset 2, length 7 (56 bytes), payload 40 bytes:

    06 00 02 00 07 00 01 00 01 00 00 00 00 00 00 00
    01 00 00 00 01 00 06 00 01 00 06 00 00 00 00 00
    00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
    00 00 00 00 00 00 00 00

Before the open the guest sent eight GPADL body messages (a 1 MiB table). **Differently from the SCSI run, within the 60 s the console printed nothing after `registering driver hv_netvsc` (last line 1.9 s) and the heartbeat and time sync channels never opened** (`channels: []`): the guest stayed in this device's probe, waiting for a reply, with no timeout line and no repeated packet seen. Confirmed: class bytes are bound by `hv_netvsc` in the sense that the guest opened the channel after the offer. Inferred from memory only: the payload is `type 1` followed by two u32 `0x00060001` (an init message with a minimum and maximum protocol version). Unconfirmed: that reading, and why the guest does not time out (not read from kernel source).

**Shutdown class `0e0b6031-5213-4934-818b-38d90ced39db` as a bare probe (control).** Record: GPADL 0xe1e12 of 8 pages (`downstream=4`), OPEN, and no packet in 60 s: the guest's `hv_utils` opens the channel and waits for the host's negotiation, as the section above says. This shows the probe sees a real guest's GPADL and OPEN; it does not show a guest packet through the probe other than the two above.

**Both runs:** `vmbus: post to vp 0 failed: HResult(-1070268391)` (0xC0350019) was logged 54 times in each of the SCSI and network runs; not examined and not in the shutdown-control tail I read.

## 2026-12-19: what `post to vp 0 failed: HResult(-1070268391)` is (log reading only, no new run)

Read from the existing host logs; no partition was started for this section and no code changed.

- **The value.** -1070268391 is 0xC0350019, `STATUS_HV_OBJECT_IN_USE` (`Include/10.0.26100.0/shared/ntstatus.h:23300`, also `ERROR_HV_OBJECT_IN_USE` in `winerror.h:53100`), "the object or value was either already in use or being used for a purpose that would not permit completing the operation". The low word 0x19 follows the hypervisor status numbering of its neighbours in that header (0x14 `NOT_ACKNOWLEDGED`, 0x18 `INVALID_SYNIC_STATE`). I did not find a Microsoft page through `msdocs`/`openspecs` that ties it to `WHvPostVirtualProcessorSynicMessage` by name, so "the refusal of a post to an occupied message slot" is the reading that fits `crates/hvmkit-hv/src/synic.rs` (`Delivery::SlotOccupied`, TLFS 6.0b 11.4) and the order below; it is not read from a page that says so.
- **The call.** Only `post_next` in `crates/hvmkit-monitor/src/vm.rs` writes that text, from `hv.post_synic_message(vp, SINT, message)` (`WHvPostVirtualProcessorSynicMessage`, `WinHvPlatform.h:633`). Event-flag signals log their own result lines (`signal event flag N: Ok(true)`) and none failed.
- **Why.** The guest's SINT 2 message slot still holds the previous host message until the guest's end-of-message write; that write is handled by the hypervisor and produces no exit. `post_next` leaves the message at the front of the processor's outbox on a refusal and tries again at the next exit, after every hypercall and 10 ms after the last service pass (`OUTBOX_RETRY`, `next_due`). The guest's first reaction to an offer takes a while, so the second offer's post is refused repeatedly.
- **Order in the logs (SCSI, network, shutdown-control and an IC-only run alike).** `host channel message 15` (version response), guest `Some(3)` (request offers), `host channel message 1` (offer), refusals, `host channel message 1` (second offer), refusals, then `host channel message 1` (third offer, in the probe runs) and `host channel message 4` (all offers delivered), after which the guest's `Some(8)` GPADL, `Some(9)` bodies and `Some(5)` open follow and `host channel message 10` (GPADL created) and `6` (open result) are delivered. Every message queued was posted, once, in order; none was dropped. This also happened in the IC-only run (`the_host_kernel_boots_and_answers_the_integration_components.log`: the same 54 lines) and in the shutdown control (`probe-shutdown.log`), so it is not specific to the SCSI and network probes.
- **Why exactly 54.** It is not a count of refusals. `post_next` stops writing the line once `vmbus_log` holds 60 entries (`self.vmbus_log.len() < 60`), and 6 vmbus lines precede the first refusal, so the log fills at 6 + 54 = 60. Every log that has the line has 54 (55 in a few with one extra line); the true number of refusals is unknown, and the log cannot say how long the slot stayed occupied.
- **Does it explain the probe stalls?** No. The offers, the GPADL and OPEN replies reached the guest (the SCSI and network guests sent their GPADL, OPEN and first packet after the refusals), so the storvsc timeout (-110) and the netvsc wait come from the absence of a responder for those classes, as the section above says, not from a lost VMBus message. No fix was made, and the probe tests were not re-run for this reason.

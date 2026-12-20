# Ghidra findings: Windows guest synthetic video, keyboard and mouse drivers

Read-only reverse engineering of three Microsoft guest drivers found on the development host, done 2026-12-19 through
the Ghidra MCP (project `hyperv`) with the owner's permission given in chat. Companion to `ghidra-vmbus-guest-findings.md`
(same method and confidence words). The purpose is to replace the "no spec, all unconfirmed" status of Option C in
`graphics-plan.md` with facts read from the guest binaries, and to give `dev.synthvid` and `dev.synthinput` something to
test against.

Confidence words: **high** (read directly in code or INF), **medium** (read, but one inference step), **low** (inferred or
partly read). A claim marked *(memory)* comes from recollection of Linux driver enums and is a hint for a later check
against the binary, never evidence.

## 1. Process facts

- Host files (names and sizes only were listed; versions 10.0.26100.x), all in `C:\Windows\System32\drivers`:
  `HyperVideo.sys` (79,160 bytes), `VMBusHID.sys` (71,072), `hyperkbd.sys` (62,784).
- Imported read-only, then `run_analysis` once and `analysis_status` polled. The `/guest` destination was ignored; the
  programs landed at the project root (`/HyperVideo.sys`, `/VMBusHID.sys`, `/hyperkbd.sys`).
- Analysis state: `HyperVideo.sys` finished. For `VMBusHID.sys` (55 functions) and `hyperkbd.sys` (44 functions) the
  status kept `analyzing: true` through the whole session, so **analysis did not complete for those two and every result
  for them is from decompile only**, over the functions Ghidra had created. A function missed by the partial analysis
  would not appear here.
- No renames, retypes, comments, saves, symbol-server or PDB downloads. The originals were never run or patched. No
  Ghidra tool or safeguard refused anything.
- Image base of all three is 0x1c0000000, so every address below is in that space. `vmbus.sys` addresses are in its own
  program (base 0x140000000).
- None of the three binaries contains its VMBus class GUID. Binding is by the hardware ID in the driver's INF (section 2).

## 2. Class GUIDs (from the INFs in the driver store)

| Device | Hardware ID in INF | INF | Setup class | Confidence |
|---|---|---|---|---|
| Synthetic video | `VMBUS\{DA0A7802-E377-4AAC-8E77-0558EB1073F8}` | `wvmbusvideo.inf` | Display, service `HyperVideo`, load group Video | high |
| Synthetic input (mouse and HID) | `VMBUS\{CFA8B69E-5B4A-4cc0-B98B-8BA1A1F3F95A}` | `wvmbushid.inf` | HIDClass, "Microsoft Hyper-V Input" | high |
| Synthetic keyboard | `VMBUS\{f912ad6d-2b17-48ea-bd65-f927a61c7684}` | `whyperkbd.inf` | Keyboard, needs KbdClass | high |

The text form is the usual one, so the on-the-wire little-endian byte order follows the playbook section 5 rule when
this is turned into an offer. Which of the two input devices is "the mouse" is by name only: the `VMBusHID.sys` driver is
a HID miniport and carries whatever report descriptor the host sends (section 5), so it is the mouse driver in practice.

## 3. Synthetic video (`HyperVideo.sys`)

A WDDM display miniport (DxgKrnl init version 0x11007). It does not use the `Vmb*` KMCL API (no such imports). It talks to
the channel through IRPs sent to the lower VMBus device object, plus a ring fast path (3.4).

### 3.1 Framing and flow

- Every message is `{u32 type, u32 size}`; **size includes the 8-byte header**. high.
- Writes are IRP_MJ_WRITE and reads IRP_MJ_READ to the lower device (`FUN_1c000b938`). Send buffer 0x201a bytes maximum,
  receive buffer 0x18b bytes. The `vmbus.sys` write path (`FUN_140002b70`, 0x140002b70) adds a 16-byte VMPACKET
  descriptor `{type 6, data offset 2 qwords, length in qwords, flags 0}` and, for pipe-mode channels, an extra 8-byte
  header `{u32 1, u32 payload size}`. Writes above 0x4000 bytes are refused unless the channel allows chunking. high.
- Request/response helper `FUN_1c000ba34` (0x1c000ba34): send, then an **infinite** `KeWaitForSingleObject`. The read
  completion `FUN_1c0001e20` handles host-initiated type 9 itself; any other type is copied without a type or
  transaction check into the pending request buffer, and the read is re-armed by work item `FUN_1c000b850`. high.

### 3.2 Guest to host messages

| Type | Meaning | Size | Layout after the 8-byte header | Function | Conf. |
|---|---|---|---|---|---|
| 1 | version request | 0xc | u32 version = 0x50003 | `FUN_1c000b038` | high |
| 3 | VRAM location | 0x19 | +8 u64 user context (the GPA); +0x10 u8 gpa-specified; +0x11 u64 vram GPA | `FUN_1c000b1e8` | high |
| 5 | situation update | 0x23 | +8 u64 user context (0); +0x10 u8 output count (1); +0x11 one 18-byte entry: u8 active (1), u32 vram offset (0), u8 depth (0x20), u32 width, u32 height, u32 pitch (width*4) | `FUN_1c000b130` | high |
| 7 | pointer position | 0x12 | +8 u8 visible; +9 u8 video output (0); +0xa i32 x; +0xe i32 y | `FUN_1c0009320` | high |
| 8 | pointer shape | up to 0x201a | +8 u8 part index (0xff on the last or only chunk); +9 u8 is_argb (0 mono, 1 ARGB); +0xa u32 width; +0xe u32 height; +0x12 u32 hot x; +0x16 u32 hot y; +0x1a pixel data (at most 0x2000 bytes per chunk). Mono data is AND mask then XOR mask, `2*height*((width+7)>>3)` bytes; ARGB is `width*4*height` | `FUN_1c000b64c` | high |
| 10 (0xa) | dirty rectangles | 0xa + 16*n | +8 u8 video output (0); +9 u8 count; then n rectangles of 4 x i32 (x1, y1, x2, y2). The guest merges rectangles into one bounding box at 0xff entries | `FUN_1c000ac40`, `FUN_1c000b5e0` | high |
| 11 (0xb) | unnamed request, only if version > 3.3 | 8 | none | `FUN_1c000b288` | medium (name unknown) |
| 13 (0xd) | resolution request, version > 3.3 | 9 | +8 u8 maximum count = 0x40 | `FUN_1c000b404` | high |
| 15 (0xf) | capability request, version > 3.4 | 8 | none | `FUN_1c000b350` | high |

Replies the guest waits for (host to guest):

| Reply to | Type | Size | Layout | Conf. |
|---|---|---|---|---|
| 1 | version response | 0xe | +8 u32 version; +0xc u8 is_accepted; +0xd u8 max video outputs | high |
| 3 | VRAM ack | 0x10 | +8 u64 user context | high |
| 5 | situation ack | 0x10 | +8 u64 user context | high |
| 11 | unnamed | 0x18 | +8 u32 (bit 0 kept as a flag); +0xc u32; +0x10 u64 | medium |
| 13 | resolution response | 0x18b | +8 128-byte EDID base block; +0x88 u8 resolution count (0 is an error); +0x89 u8 default index; +0x8a u8 is_standard; +0x8b array of `{u16 width, u16 height}` up to 64 | high |
| 15 | capability response | 0x48 | +8 u8, bit 0 = lock on disconnect | medium |

Host-initiated, no reply:

| Type | Meaning | Layout | Function | Conf. |
|---|---|---|---|---|
| 9 | feature change | +8 u8 dirt needed; +9 u8 pointer position needed; +0xa u8 pointer shape needed; +0xb u8 situation needed. All four default to 1 until the host says otherwise. A message longer than 0xc bytes (when a product-info flag is set) carries a 0x80-byte monitor description from +0xc | `FUN_1c0001c44` | high (flags), low (monitor description) |

Sequence seen in StartDevice `FUN_1c0009aa0` and the display-enable path: version request, then (version > 3.3) type 11
and type 13, (version > 3.4) type 15, VRAM location, situation update, then a blank pointer shape (mono, 16x2, hot 0,0).
medium: the order is read from call order, not from a trace.

### 3.3 Versions

- The guest requests **one** version only, 3.5, encoded `(minor<<16)|major` = 0x50003. There is no fallback list. high.
- Reply handling: a zero `is_accepted` returns 0xc0000001. Otherwise the major is the low u16 of the reply version. The
  stored minor is 0 when `is_accepted` is 1 and the reply's high u16 otherwise; this reads like an oddity and is **low**
  confidence. Later gates compare the combined value: resolution request above 3.3, capability request above 3.4.
- The polled variant `FUN_1c00019e0` (0x1c00019e0, used by the system-display-enable callback `FUN_1c0001570`) requires
  reply type 2 and `is_accepted` exactly 2. medium. This is a different field than the interrupt path tests; a host that
  answers `1` satisfies one path and not the other. Open question U-V2.

### 3.4 Rings and memory

- StartDevice builds IOCTL 0x3ec080 with input `{6, 6, 0, 0}` (0x10 bytes) and a 0x30-byte output. The `vmbus.sys`
  handler `FUN_14002a150` (0x14002a150) calls `FUN_14002efe4`, which allocates `(6+2+6) * 0x1000` = 14 pages: two
  7-page rings, each 6 data pages plus 1 header page. high.
- The call returns a table `{channel context, five functions}`; the send function is used with a retry of 20000 x 50 us.
  It fails with 0xc0000708 when the channel's ring object already exists. high.
- GPADL size: **not read**. The mechanism that issues the actual channel open for video was not found (HyperVideo never
  calls IOCTLs 0x3ec02e or 0x3ec034 and its IRPs carry no file object). Open U-V1.
- VRAM comes from the first memory resource in the PnP resource list (the device's MMIO or RAM window), not from a
  GPADL. high.

### 3.5 If the host does not answer

- Interrupt-driven request/response and the write path wait with no timeout, so a silent host leaves StartDevice
  blocked. high.
- Only the polled path times out: 20000 iterations of a 50 microsecond stall, about 1 s, then 0xc0000001. When no ring
  interface exists the display-enable callback falls back to legacy VGA ports (0x3cc and 0x3b4) at 640x480. medium.

### 3.6 Registry configuration read by the driver

Key `Video\Virtualization`: MonitorCount, HorizontalSizeInCm, VerticalSizeInCm, InternalDisplay, VirtualModeSupport,
MaskWidth, HorizontalResolution, VerticalResolution (and Auxiliary variants). Resolutions must be at least 100 and even.
The 128-byte EDID default monitor name is "HyperVMonitor". medium.

## 4. Synthetic keyboard (`hyperkbd.sys`)

KMDF driver on the `Vmb*` KMCL API. Analysis incomplete (section 1).

| Fact | Detail | Function | Conf. |
|---|---|---|---|
| Channel setup | `VmbChannelAllocate`; maximum packet size 0x100; ring buffer page count (1, 1), so **one page each way** | `FUN_1c00014b0` | high |
| Callbacks | opened `FUN_1c0008010`, closed `FUN_1c0008120`, packet `FUN_1c0001020` | same | high |
| Protocol request | on open, a synchronous request of 8 bytes `{u32 type 1, u32 version 0x00010000}`, i.e. version 1.0 | `FUN_1c0008010` | high |
| Protocol response | type 2, at least 8 bytes; bit 0 of the status word means accepted; a refusal fails the device | `FUN_1c0001020` | high |
| Key event | type 3, at least 0xc bytes: u16 make code at +4, u32 info at +8. Info bits: 0 unicode, 1 break, 2 E0 prefix, 3 E1 prefix | `FUN_1c0001020`, `FUN_1c0001ccc` | high |
| LED message | guest to host, 8 bytes `{u32 type 4, u16 indicator flags, u16 pad}` through the synchronous request | `FUN_1c00080bc` | high |
| Malformed packet | a fast-fail, not a soft error | `FUN_1c0001020` | medium |
| Delivery | key events reach the class driver callback at DISPATCH_LEVEL; a rate limiter with a 250 ms timer and a registry divisor (default 0x19) defers through a DPC that polls the ring | `FUN_1c0001ccc`, `FUN_1c0001e80` | medium |
| Reported attributes | keyboard type 0x51 (101-key layout), input queue 0x400, from registry defaults | `FUN_1c00016a0` | medium |

Host silence: the version request is sent with a timeout argument of 0. In `vmbkmcl.sys` the wait helper
(`FUN_1400096bc`) installs a timer only for a non-zero timeout, so 0 appears to mean wait without a bound. **low**: the
timeout convention is inferred from a caller, not from the API contract. Open U-K1.

## 5. Synthetic input / mouse (`VMBusHID.sys`)

A HID miniport registered with `HidRegisterMinidriver` (`FUN_1c000b078`, 0x1c000b078). Like video it talks to the
channel by IRPs to the lower device, not through `Vmb*`. Analysis incomplete (section 1). The read loop posts a 0x240
(576-byte) read (`FUN_1c0002934`); its completion `FUN_1c0002d90` dispatches on a u32 message type below 5 through a
table at 0x1c0005000. The table holds three live entries (read directly from the image): type 1 `FUN_1c0002220`, type 2
`FUN_1c0001d60`, type 4 `FUN_1c0001f70`; types 0 and 3 have no handler. high.

Framing differs from video: the header is `{u32 type, u32 size}` where **size is the payload size after the 8-byte
header** (the protocol request has size 4 and is 0xc bytes long; the info acknowledgement has size 1 and is 9 bytes long).
high.

| Type | Direction | Layout | Function | Conf. |
|---|---|---|---|---|
| 0 | guest to host, protocol request | `{type 0, size 4, u32 version = 0x20000}`, 0xc bytes, i.e. version 2.0 (`(major<<16)\|minor`) | `FUN_1c000a53c` (0x1c000a53c) | high |
| 1 | host to guest, protocol response | +8 u32 version; +0xc u8 approved. Approved sets the "ready" flag and wakes the waiter; zero fails with 0xc0000001 | `FUN_1c0002220` | high |
| 2 | host to guest, device info | +8 five u32/u16 words kept as vendor, product, version identifiers (HID attributes: u16 at 0x8c, 0x8e, 0x90 of the device object); +0x28 the HID descriptor (its first byte is the length; the report descriptor length is the u16 at descriptor+7); then the report descriptor bytes. Both are copied to pool and cached | `FUN_1c0001d60` | high (shape), medium (field names) |
| 3 | guest to host, device info ack | `{type 3, size 1, u8 0}`, 9 bytes, sent right after the copy | `FUN_1c0001d60` | high |
| 4 | host to guest, input report | +4 u32 report length; +8 the raw HID input report. Delivered to a pending HID read IRP or queued (ring of 100 entries); a report longer than the pending read buffer completes with an error | `FUN_1c0001f70`, `FUN_1c0001afc` | high |

- The HID IOCTLs answered locally are 0xb0003 (device descriptor), 0xb0007 (report descriptor), 0xb000b (read report) and
  0xb0027 (device attributes, 0x20 bytes) (`FUN_1c00018a8`). high.
- **The mouse report layout is not in this driver.** The report descriptor and the report bytes are opaque host data that
  the driver forwards to the HID class driver, so what a mouse event looks like on the wire is whatever descriptor the host
  chooses to send in the type 2 message. For hvworker this means: choose a descriptor (for example a relative or an
  absolute pointer) and emit reports that match it. high for the forwarding behaviour; the descriptor the real host sends
  was not observed.
- Host silence: `FUN_1c000a53c` waits on an event with no timeout after sending the request and reposting the read;
  `FUN_1c000a668` also waits with no timeout for the device-info event. A silent host leaves the HID device never
  starting. high for the wait, medium that nothing else times it out.
- Ring and GPADL sizes: **not read** (no `Vmb*` calls and the open path is the same unresolved IRP/IOCTL route as video).
  Open U-I1.

## 6. Comparison with the repository documents

| Statement in repo | Finding | Confidence |
|---|---|---|
| `graphics-plan.md` Option C: no spec, class GUID, versions, messages, pointer shape and dirty rectangle layouts all unconfirmed | Class GUIDs for all three devices are now known from INFs. Video versions and message layouts for types 1, 3, 5, 7, 8, 9, 10, 11, 13, 15 are read from the binary (section 3). Keyboard layouts are read (section 4). | high |
| `graphics-plan.md` cursor structure layouts unconfirmed | Pointer position (type 7) and pointer shape (type 8) layouts are now known, including the mono mask layout and the chunk size | high |
| `graphics-plan.md` and `ROADMAP.md` (`dev.synthvid`, `dev.synthinput`): "class GUID and packet layouts from a silent probe then the kernel image" | The Windows guest binaries are a second source and agree in structure with the Linux enums *(memory)* for video type numbers 1, 3, 5, 7, 8, 9, 10 and for the HID types 0 to 4. The silent-probe step is still wanted to confirm the Linux guest's own offer, but the layouts need not wait for it | medium |
| Video version: Linux negotiates a list *(memory)* | The Windows driver asks for exactly 3.5 and has no fallback, so a host that offers only an older version cannot serve a Windows guest | high |
| `windows-guest-services-plan.md` U14: are synthetic video, keyboard and mouse required for enhanced session | Still open. These drivers show what the guest needs *when they bind* and that the video driver tolerates a missing ring interface by falling back to VGA ports for the display-enable path only. Nothing here tests Windows boot without them | low |
| `windows-guest-services-plan.md` 2.3 lists `VMBusHID.sys` and `HyperVideo.sys` as guest binaries | Confirmed, and `hyperkbd.sys` is the third (the keyboard is a separate channel from HID input) | high |
| Installed Linux kernel has `hyperv_keyboard` built in, `hyperv_fb` and `hid_hyperv` as modules (`graphics-plan.md`) | Consistent with the keyboard protocol 1.0 here; the module builds were not checked | low |

Divergence worth designing for: video message sizes include the header, HID message sizes do not, and the keyboard messages
are fixed 8-byte or 0xc-byte records. One shared "message header" helper would get one of them wrong.

## 7. Open items

| ID | Question | Where to look next |
|---|---|---|
| U-V1 | How and where the video channel is opened (GPADL size, ring sizes the host must accept) | `vmbus.sys` IOCTL handlers other than 0x3ec080; the lower device object created for the PDO; a live offer from a Windows guest |
| U-V2 | `is_accepted` meaning: the interrupt path and the polled path test different values, and the stored minor for value 1 looks odd | trace both callers; test against a scripted host that answers 1 and 2 |
| U-V3 | Name and meaning of video type 11 (u32, u32, u64 reply) | callers of `FUN_1c000b288` |
| U-V4 | Monitor-description variant of type 9 | the notify callback at object +0x22e0 |
| U-K1 | Keyboard synchronous request timeout convention | `vmbkmcl.sys` request API and its documented behaviour |
| U-I1 | HID ring and GPADL sizes; the descriptor the real host sends | same as U-V1; a live Windows guest offer |
| U-A | Complete analysis for `VMBusHID.sys` and `hyperkbd.sys` (status stayed analyzing) and re-read for missed functions | re-run after Ghidra finishes |

## 8. Proposed tests (for `dev.synthvid` and `dev.synthinput`, not written)

- A scripted host that answers video type 1 with each of `is_accepted` 0, 1 and 2, and asserts the guest-side outcome.
- Layout round-trip tests for video types 3, 5, 7, 8 and 10 with the sizes in section 3.2 (header included), and for HID
  types 0 to 4 with sizes in section 5 (header excluded).
- A silent-host test that checks the worker neither hangs its own thread nor panics when a guest never sends a protocol
  request, and that it does not answer a request it did not understand.
- A keyboard test that decodes the info bits of type 3 into make code, break, E0 and E1.

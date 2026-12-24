# Refactoring plan: crates, one device interface, features, names (2026-12-23)

**Proposal, being built: steps 1 to 32 of section 7 are done** (started on the owner's word, 2026-12-23). Read at HEAD `17b6f65`; nothing was compiled or run. Paths are under
`crates/`; `mon/` is `hypervkit-monitor/src/`. The vmbus, netvsc and guestlink facts added for the host and guest split
were read at `4af16ff`. The owner's direction: an independently useful part is a crate that builds
alone (perhaps with a CLI), otherwise a module; optional parts are Cargo features; the current structure is no reason not
to move. Names are Microsoft's where there is a real counterpart, the plain word otherwise, and a clear name is left
alone. netvsc and storvsc get a host and a guest side.

**Sides are separate crates** (vmbus, netvsc, storvsc), with the shared wire formats in a third. The owner asked for
this to be decided from research on Rust practice (2026-12-23). The reason: a host device in the worker and a driver
inside a guest are different programs, with different targets and dependencies. Features would not keep them apart,
because Cargo takes the union of features across a workspace build. Modules remain the default elsewhere, so `ic` and
`vmui` stay one crate each until a guest side of ours is written. Projects do not agree on this (some use modules or
features for two sides), so it is a judgement.

It would supersede D2 of `docs/architecture-layering-2026-12-20.md` ("modules first, no new crate") and the module moves
of its M5. It keeps D4: **no exit-loop change before the cost of an exit is measured and recorded.**

## Sides

**Owner, 2026-12-23:** this one codebase will hold the host, the guest and the client sides. The worker is what is being built now. Sides were checked at `63840f7`.
`D:` is `docs/hypervkit-design.md`; "§n" is this plan.

- **Protocol:** bytes and identifiers that two sides must agree on. No I/O, no side.
- **Host:** the worker and what serves it: device models, VMBus host, hypervisor access, supervisor, broker.
- **Guest:** code that runs inside a VM, of two kinds. *Agents* are userland programs for Linux and Windows using the guest OS's own drivers (D:504-545; the Windows
  one cannot be tried yet, D:532). *Drivers* are our own device drivers, possibly for the Hurd; §3 plans their Rust form and §7 says what limits a real one.
- **Client:** three unrelated things.
  1. *Console viewer* of a VM run by Microsoft's stack: RDP to `vmms` on TCP 2179. The preconnection PDU (MS-RDPEPS §2.2.1.1) and RDP (MS-RDPBCGR) are published; the
     port and the TLS and CredSSP sequence are what rdpkit observed (`docs/windows-guest-services-plan.md:73-76`). rdpkit holds that code; no crate is planned here.
  2. *VM management:* our library and CLI over our control protocol (D:136-148), with a console and then a display viewer (D:568); separately, Windows' own APIs
     (WMI, HCS) for Hyper-V VMs, which the design leaves out (D:601).
  3. *Offline reading* of saved state and dumps. Microsoft offers an API and no published saved-state format.

| Facility | protocol | host | guest | client |
|---|---|---|---|---|
| VMBus | planned `vmbus-protocol` (§3) | `-vmbus`, `-monitor` | planned `-vmbus-guest` (§3) | none |
| Network | planned `netvsc-protocol` (§3) | `-netvsc` (to `-netvsp`), `-netport`, `-netpeer`, `-netswitch` | planned `-netvsc` (§3) | NIC ops planned (D:85) |
| Storage | planned `storvsc-protocol` (§3) | `-monitor` `storvsc` (to `-storvsp`) | planned `-storvsc` (§3) | none |
| Integration services | `ic::proto` (§3) | `-hv` `ic`, `-monitor` `services` (to `-ic`) | OS drivers; a KVP daemon initrd (`mon/initrd.rs:449`) | guest info planned (D:79) |
| Video, keyboard, mouse | `vmui::proto` (§3) | `-monitor` `synthdev` (to `-vmui`) | none | thumbnail, input, viewer planned (D:77-78, D:568) |
| Console stream | `-protocol` (`frame.rs:29-41`) | `-monitor`, `-supervisor` | none | `-client` planned (D:568) |
| Agent channel (vsock, hvsock) | planned `agent-protocol` (D:523) | `-guestlink`, `-virtio` | agents planned (D:510, D:532) | `guest_*` planned (D:470-471) |
| Control plane | `-protocol` | `-broker`, `-supervisor`; `-worker` planned (layering:271) | none | `-client`, CLI planned (D:136-148) |
| virtio, PCI, chipset, legacy | none | `-virtio`, `-pci`, `-chipset`, `-nic-legacy` | `-testkit` (test driver only) | none |
| Enhanced session | none (RDP is published) | RDV offer only (`mon/vm/offers.rs:63`) | the OS | none (rdpkit) |
| Dynamic memory, vPCI, VMBus pipes | none | none | none | none |
| Saved state, dumps | none | `-monitor` `guest_dump` (our dumps only) | none | none |

No published specification was found for the VMBus, NVSP, `vstor`, integration-service or synthetic video channels, so a protocol crate or `proto` module holds what
was read from images or observed, with its confidence. It is not a specification.

### Roles and the layer check

Every crate declares one role: **protocol, host, guest, client**, or **common** (a library that belongs to no side).

| Role | Crates (present and planned) | May depend on |
|---|---|---|
| protocol | `vmbus-protocol`, `netvsc-protocol`, `storvsc-protocol`, `agent-protocol`, `protocol`, `hv` | protocol, common |
| common | `mem`, `blk`, `machine`, `netswitch`, `initrd`, `term`, `winsys` | common, protocol |
| host | `whv`, `monitor`, `vmbus`, `netvsp`, `storvsp`, `ic`, `vmui`, `virtio`, `pci`, `chipset`, `nic-legacy`, `boot`, `netport`, `netpeer`, `guestlink`, `supervisor`, `broker`, `worker`, the `hypervkit` binary | host, protocol, common |
| guest | `vmbus-guest`, `netvsc`, `storvsc`, `agent-linux`, `agent-windows` | guest, protocol, common |
| client | `client` | client, protocol, common |

**To be enforced in `mon/../tests/layer_check.rs`:** a `ROLES` table beside `CRATES`; a workspace crate without a row fails, as a crate without a layer does today. Edges
are judged by the last column. So no guest or client crate reaches a host crate or `whv`, and no protocol crate reaches a sided one. For protocol, guest and client
crates the check includes **dev** edges (today's covers normal and build only); host crates may dev-depend on guest ones for round trips. In `-ic` and `-vmui`, a text
check: `proto` names no other module of its crate. `testkit` stays test support. `viewer` is outside the workspace, so the check does not see it. Roles are not layers:
both tables apply. This role test is this project's own idea: the research on how Rust projects organise sides found no project documenting one.

## 1. Where the proposed target was wrong

| Proposed | What the code says | This plan |
|---|---|---|
| Fold netport into netpeer | netpeer uses only `HostPort` and `PortId` (`hypervkit-netpeer/src/lib.rs:17`). netport is the virtio/netvsc adapter, also used by the CLI (`hypervkit/src/netsim.rs:15`) and two tests. Folding gives the pure peer the NIC models | Opposite cut: the shared switch handle and ports move down into netswitch; netpeer drops netport; netport stays an adapter |
| MSR logic into `-hv` | The table is OSVW_ID_LENGTH, NB_CFG, HWCR (AMD registers, not Hyper-V) and uses `hypervkit_sys::{MsrAccess, ..}` (`mon/msr.rs:18`) | Stays in the monitor |
| Integration services into `-hv` | `services.rs` needs VMBus rings (`mon/services.rs:21`); `-hv` has no dependency and `-sys` dev-depends on it | Codec from `hv::ic` to `ic::proto`; engine and channel host to the rest of `hypervkit-ic` |
| Hypercall decoder into `-hv` | It drives the VMBus `Host` (`mon/hypercall.rs:11-13,221-251`) | `hypervkit-vmbus::hypercall`, using the constants crate |
| Multiboot code into `-boot` | Only part is partition-free in the needed sense: `multiboot_entry::entry32` returns `hypervkit_sys::Entry32` (`mon/multiboot_entry.rs:15-18`); `multiboot_boot.rs` also writes registers, maps memory and opens files | Layout, loading, SMP planning and GDT placement go to `-boot`; register conversion stays; file opening goes to `-blk` |
| storvsc is self-contained enough | Needs `BlockBackend` from `-virtio` (`mon/storvsc/disk.rs:63`); the file backend and path policy sit in `vm/config.rs` | New `hypervkit-blk` first |
| synthdev is a device crate as it is | The responders are; the wiring that makes them devices is in `vm/synthdev_wiring.rs` | Move wiring with them |
| vm/ needs one plug-in interface | VMBus devices already have one: `vmbus::probe::ProbeResponder`. The missing one is for port/MMIO devices | Two interfaces, section 4 |

Supported as proposed: `hypervkit-initrd`, `-storvsc` (its host side as `-storvsp`), `-synthdev` (as `-vmui`).
Supervisor becomes a module of broker: only the broker uses it (`hypervkit-broker/src/broker.rs:17`) and the design runs
them as one service process (`docs/hypervkit-design.md` 3.1).

## 2. Names (do these first, one commit each)

**The rule.** Plain words; Microsoft's name where there is a real counterpart; no cosmetic renames.

- Where both sides are written (host and guest are different programs): shared wire format `X-protocol`, host and guest in crates of their own.
- Where Microsoft names both ends: `Xvsp` (host), `Xvsc` (guest), `Xvsc-protocol` (the netvsp, netvsc, netvsc-protocol pattern).
- Elsewhere the bare name is the host side (`vmbus`, `ic`, `vmui`) and `X-guest` the guest driver. With one side only (`ic`, `vmui`) the formats are a module `proto`.
- Programs and libraries keep the names already decided (layering:271): `-worker` (host), `-client` (client), `-agent-linux`, `-agent-windows` (guest), `-winsys`
  (Win32). The design's `hvkit-frame` (D:523-531) becomes `-agent-protocol`; the CLI stays inside `hypervkit`.
- A role is declared in the layer check, not necessarily spelled in the name.

Evidence for Microsoft names is PDB public symbols, searched as strings in the cache of
`docs/ghidra-symbols-2026-12-20.md`. **VSC is the guest driver, VSP the host provider.** Today's netvsc crate and storvsc
module answer the guest, so both are the host side.

### Microsoft-aligned

| Crate | Holds | Evidence | Confidence |
|---|---|---|---|
| `-netvsp` (new name for today's `-netvsc`) | host side; `Netvsc*` types become `NetVsp*` | guest `netvsc.sys` symbols `Nvsc*`; the guest's Linux driver calls its peer NetVSP (`docs/netvsc-from-kernel-image.md:224`). No host binary symbol: `vmswitch.sys` has no PDB in the cache | medium-high |
| `-netvsc` (new) | guest side | `netvsc.sys` | high |
| `-storvsp` (from the storvsc module) | host side; `StorvscResponder`, `StorvscStats` become `StorVsp`, `StorVspStats` | `storvsp.sys`: `StorVspSendClientMediaNotification`, `VspAdapterHandleInquiry` | high |
| `-storvsc` (new) | guest side | `storvsc.sys`: `VscStartIO`, `VscSrbCompletion` | high |
| `-vmui` (from `synthdev`) | host side; type names unchanged | `VmUiDevices.dll`: `VideoDevice`, `SynthKeyboardDevice`, `SynthMouseDevice` | high for the family |
| `-ic` | host side: codec (`proto`), engine, KVP store, channel host | `vmiccore`: `ICHeartbeatParent`, `ICShutdownParent`, `ICTransportVMBus` | high for "ic" |
| `vmbus`, `chipset` | unchanged | `vmbus.sys`, `vmchipset.dll` | high |

The `Netvsc*` and `Storvsc*` type renames are part of the split, not cosmetic: the plain "vsc" names must be free for the
guest crates. **Stay "vsc"** too: every mention of the guest's `netvsc.sys`, `storvsc.sys`, `hv_netvsc`, `hv_storvsc`,
and the guest tests `tests/netvsc_linux.rs`, `tests/storvsc_linux.rs`.

### Readability (no Microsoft evidence used)

| Current | Proposed | Why |
|---|---|---|
| `hypervkit-sys` | `hypervkit-whv` | It wraps the `WHv*` API of the Windows Hypervisor Platform (owner, 2026-12-23); "sys" does not say which system |
| (new) | `hypervkit-initrd`, `-mem`, `-blk` | Plain words |
| `hypervkit-supervisor` | module `broker::supervisor` | Section 1 |

`hypervkit-guestlink` keeps its name. It is the host relay; `-vsock` is a neutral name that would repeat the `netvsc` trap, and the one thing agents need from it,
the frame codec, moves to `-agent-protocol`.

Every other crate (`hv`, `machine` with its JSON reader inside, `protocol`, `netport`, `testkit`) and every monitor
module and type name keeps its name, except the types that leave with netvsp and storvsp above.

**Must not change:** class and instance GUID bytes, `WINDOWS_DISK_ID` (`hvworker-wdisk-0`, `mon/vm/config.rs:241`), INQUIRY
vendor/product/revision, initrd marker strings, report lines ("windows netvsc:"), CLI flags (`--netvsc-trailing-pad`), and
`VmConfig` field and profile-text member names (`windows_netvsc`, `netvsc_*`: they are in the goldens). Constants holding
such values may be renamed.

## 3. Moves and what blocks each

| Target | Blocking uses found | Cut first |
|---|---|---|
| `-initrd` (`initrd`, `_net`, `_tty`) | `initrd.rs:155` `crate::pci_host::NET_MAC`. `_net:12` and `_tty:10` use only `initrd` | Literal MAC in the new crate; a monitor test asserts it equals `NET_MAC` |
| `-mem` (new, no deps) | Four guest-memory traits: `virtio/src/memory.rs:5`, `boot/src/elf.rs:98`, `nic-legacy/src/lib.rs:22`, `vmbus/src/ring.rs:12`; plus `StringMemory` and `storvsc.rs:219` `GuestWrite` | One trait; adapters `Mem`, `VirtioMem`, `LegacyMem`, `SysMemory`, `GuestStringMemory` collapse. Needed by section 4 |
| `-blk` (`BlockBackend`, memory backend; feature `file`) | `vm/config.rs:283-564`: path policy, `open_judged` (uses `hypervkit_sys::final_path_of_file`, `:494`), `ReadOnlyFile`; `vm/multiboot_boot.rs:738-922`: capped reads, `link_points_to_network` (`:831`), `ide_factory_from_file` | Move trait out of `virtio::blk` (re-export); file code to `-blk::file`, error text identical |
| `-storvsp`, `-storvsc-protocol` | `storvsc.rs:117`, `disk.rs:64` vmbus (fine); `storvsc.rs:121` `crate::vm::{ProbeResponderFactory, ProbeSpec}` (only re-exports of `vmbus::probe_spec`); `disk.rs:63` virtio | Wire formats to `-storvsc-protocol` first; then import from vmbus and `-blk`. `DiskReporting` (`vm/config.rs:568-607`) moves too |
| `-vmui` | `synthdev.rs:27`, `hid.rs:46`, `video.rs:44`: vmbus only. Video and HID layouts exist only as host builders inside the responders. Wiring: `vm/synthdev_wiring.rs:14` `offers::guid`, `:15` `DisplayReport`, `:16,140-202` `Request`/`WakeReason` | Layouts to a `proto` module first; `guid` to `-vmbus-protocol`; `DisplayReport` moves with `-vmui`; input wakes through an `Arc<dyn Fn()>` |
| `-ic` | Host code sits in the constants crate: `hv/src/ic/engine.rs:91,471` (`HostPolicy`, `IcEngine`), `kvp.rs:382` (`KvpStore`), `timesync.rs:120` (`SystemClock`, `std::time` at `:23`). `services.rs:15` uses `vm`; `:16-21` hv and `Ring`, `PageMemory` | Codec and the `ClockSource` trait to `ic::proto`; those three and `services.rs` to `-ic` with the four `vm` items; `vm` re-exports |
| `vmbus::hypercall` (with `status`; host crate) | `hypercall.rs:8-10`, `status.rs:9` hv constants | `-vmbus` gains a dependency on `-hv` (which has none); keep it out of the guest graph |
| `-boot` (multiboot) | `multiboot_entry.rs:15-18`; `multiboot_boot.rs:30` sys, `:31` virtio blk, `:499` `chipset_host::IOAPIC_BASE`, `:441` `impl RegisterWriter for Partition`, `:678-690` sys memory | `-mem`, `-blk`; pass IOAPIC base in; `-boot` returns its own `EntryState`; `entry32`, `RegisterWriter`, `Prepared::apply` stay |
| class GUIDs | In the monitor: `services.rs:26-45`, `storvsc.rs:125`, `vm/synthdev_wiring.rs:29-43`, `vm/offers.rs:63` (RDV) and the helper `guid` (`:12`). `netvsc/src/lib.rs:150` already sits in its crate | Each to its protocol crate or `proto` module; `guid` and the RDV class to `-vmbus-protocol`. A test pins the bytes |
| `-agent-protocol` | `guestlink/src/frame.rs` uses only `std`, but `guestlink` depends on `-virtio` and `-vmbus` (`Cargo.toml:10-12`) | Move the file (D:529-531). `CloseCause` carries a virtio `CloseReason` (`channel.rs:3`) and stays host |
| `-winsys`, `-term` | A client would link WHP and the monitor for console handling: raw mode is in `sys/src/console_mode.rs` (exported `sys/src/lib.rs:280`; `sys` links `WinHvPlatform`), the output filter in `mon/follow/terminal.rs:73`, the escape filter in the CLI binary (`hypervkit/src/serial_attach.rs:34`) | Raw mode to `-winsys` (WHP-free, holds its `unsafe`; D:150 already plans a second such crate); both filters to `-term` (no `unsafe`). Before `console_attach` is built |
| switch handle into netswitch | `netport/src/lib.rs` `SwitchHandle`, `SwitchPort`, `HostPort` (`:353`) | Move them; netswitch gains `Arc`/`Mutex` but no threads |

Not moved to crates (modules of the monitor): `chipset_host`, `virtio_pci`, `legacy_nic_bus`, `empty_pci`, `port_bus` and
stubs (they exist to join one VM's devices; `bus.rs:3-6`, `chipset_host.rs:68-70`), `msr_policy`, `framebuffer`, and the
instruction emulation (`string_io.rs:34` needs the `Hypervisor` trait).

### When a shared part gets its own crate

- **Both sides written** (host and guest are different programs): separate crates for the shared formats, the host and the guest. So vmbus, netvsc, storvsc, and the
  agent channel (`agent-protocol`; `-guestlink` and the agents).
- **Elsewhere a module by default** (`ic`, `vmui`). A crate is split off when a consumer needs it alone, `no_std`, target or `unsafe` policy differs (lints are per
  crate), Cargo must enforce the direction, it is published apart, or **build time** demands it (measured; none is yet).
- **A feature only to drop an unwanted extra dependency** (section 6), not to separate sides.
- **A crate is added only when its code is written. No empty crates:** every new name in this plan is only a plan until then.

### Protocol, host and guest crates

| Protocol (shared) | Host | Guest (new) |
|---|---|---|
| `-netvsc-protocol`: NVSP, RNDIS, class GUID, data framing | `-netvsp`: what `-netvsc` holds now | `-netvsc` |
| `-storvsc-protocol`: `vstor_packet`, SCSI class GUID | `-storvsp` | `-storvsc` |
| `-vmbus-protocol`: `message`, `synic`, `ring`, packet descriptor, version list | `-vmbus` (name kept): `Host`, `probe`, `probe_spec`, `hypercall` | `-vmbus-guest` |
| module `ic::proto`: negotiation, header, each service's messages, class GUIDs | `-ic`: engine, KVP store, channel host | none planned (OS drivers) |
| module `vmui::proto`: video, keyboard, HID messages, class GUIDs | `-vmui`: responders | none planned |
| `-agent-protocol`: the agent frames | `-guestlink` | the agents |

Protocol crates for balloon, vPCI, VMBus pipes and hvsocket, and the preconnection PDU come later, if a second side of each is taken on. **None** for saved state and
dumps, WMI and HCS, virtual SMB and 9P (external protocols), or serial.

**vmbus: three crates, as above.** `-vmbus` keeps its name and meaning (the host side). The guest graph compiles neither the host state machine nor, after
`hypercall` moves in, `-hv`.

The fake guest is for driving a host side through the whole exchange without a VM, as `testkit` does for virtio. It is
pure and free of I/O: messages in, messages out, and reads and writes of guest memory through the memory trait.
**Limit:** a fake guest written from the same notes as the host cannot show that either matches real Windows or Linux.

**What vmbus has and lacks for a guest** (`-vmbus` at `4af16ff` holds only the host state machine, `lib.rs:1-4`):

| Need | State today |
|---|---|
| Encode guest messages, parse host messages | Present: `message.rs:286` (contact), `:498` (open), `:650` (`GuestMessage`), `:702` (`HostMessage::parse`), `:731`, `:831` (GPADL) |
| Ring write and read, ring split, SynIC slot | Present and usable from either end: `ring.rs:82,203,303`; `synic.rs`. The test fake uses them (`tests/common/mod.rs:56,70`) |
| Connection state: version walk, offers, GPADL handles, open, close, teardown, unload, rescind and release | Missing. Only `Host` (`host.rs:228`, `handle` `:579`) |
| Version list, `GPADL_FAILED`, `OPEN_REFUSED` | In the host module (`host.rs:13,33,37`); move to protocol |
| Packet descriptor | `Packet::from_bytes` sits in the host's `probe.rs:148`; move to protocol. The host's write type is `Reply` (`:184`) |
| Transfer-page (type 7) and GPA-direct (type 9) bodies | Only inside netvsc: built at `responder.rs:777-801`, parsed from `:521`; layouts unconfirmed (`probe.rs:12-13`). Move to protocol, with both encode and parse |
| Page allocator for rings and buffers | Missing |
| Interrupt mask and pending-send size in the ring | Not handled in `ring.rs`; a fake does not need them, a real driver would |
| Starting material | Test-only fakes: `tests/common/mod.rs:16`, `tests/guest_conformance.rs:81`, netvsc `src/tests.rs:215` |

**`no_std`** for protocol and guest crates (and `-mem`, which they use): cheap as far as read, not compiled. `#![no_std]`
with `alloc`; `std::fmt` and `std::error` become `core` (`core::error::Error` is within MSRV 1.85); `SparseMemory` uses
`HashMap` (`ring.rs:8,22`), so it takes `BTreeMap` or goes behind a `std` feature; the `Mutex` users (`probe.rs`, netvsc
`link.rs`, `sink.rs`) stay on the host side. What still stands in the way of Hurd: every API returns `Vec`, so an
allocator and a panic handler are needed; a freestanding target; and a C ABI, which needs `unsafe` that the workspace
forbids. `-hv` is not `no_std` today (`hv/src/ic/timesync.rs:23` uses `Instant`, `SystemTime`); it can be once `ic` leaves.

### CLI tools

| Crate | Tool | Worth it? |
|---|---|---|
| `-initrd` | list built-ins; write one to a cpio file; print its expected console markers. Usable with any VMM | yes |
| `-boot` | inspect a kernel: bzImage header or Multiboot header, planned memory map, SMP tables; no partition | yes |
| `-vsock` | none yet: it has no carrier outside a running monitor | no |
| `-netswitch`/`-netpeer` | none: in-process only, no host network by design | no |
| VSP, VSC, `-vmui`, `-ic` | none: they need a guest channel. A packet-trace replayer only if captures exist | no |
| `-machine` | print/check a profile's text form | later, after the form is accepted |

## 4. The device interface

Today `vm/` names each device. Calls, from `vm/exits.rs`, `schedule.rs`, `monitor.rs`, `run_loop.rs`:

| Event | Calls, in order |
|---|---|
| port (also each string-I/O element, `exits.rs:481-507`) | chipset `claims_port_here`/`serve_port(&mut bus, ..)`; else PCI `claims_port`/`port_io`; else `PortBus::handle` (`exits.rs:314-323`) |
| MMIO | chipset if `claims_mmio` (final, even if `None`); else legacy NIC; else PCI (`:273-304`). No PCI, NIC or chipset hit ends the run (`:195-201`) |
| after MMIO | `pump_net`, `pump_console` (`:107-111`) |
| interrupts | PCI `take_messages` then MSI decode, per-device counts (`:152-181`); NIC `pump`, its line into the chipset, `chipset.sync`, `request_failed` (`:135-148`) |
| EOI, window, ExtINT | `chipset.eoi`, `extint_window_exit` (`:74-89`); `vm/extint.rs` reads vCPU registers and cancels processor 0 |
| timers | `next_due` of chipset, IC channels, engine; fixed polls for net pump and probes (`schedule.rs:78-131`) |
| stop | after port exits only: `pm1a_powered_off`, `pc_reset_requested` (`:113-125`) |
| host input | `push_input`, `set_balloon_target`, `push_com1_input` (`monitor.rs:363-403`) |
| report | `monitor.rs:417-527` reads each device by name |

```rust
pub trait Device {                              // port and MMIO devices
    fn claims_port(&self, port: u16) -> bool { false }
    fn port_in(&mut self, port: u16, size: u8, cx: &mut Cx<'_>) -> u32 { u32::MAX }
    fn port_out(&mut self, port: u16, size: u8, value: u32, cx: &mut Cx<'_>) {}
    fn mmio_read(&mut self, gpa: u64, size: usize, cx: &mut Cx<'_>) -> Option<u64> { None }
    fn mmio_write(&mut self, gpa: u64, size: usize, value: u64, cx: &mut Cx<'_>) -> bool { false }
    fn pump(&mut self, cx: &mut Cx<'_>) {}
    fn drain_interrupts(&mut self, out: &mut dyn InterruptSink) {}
    fn next_due(&self) -> Option<Duration> { None }
    fn stop_request(&self) -> Option<Stop> { None }       // PoweredOff | Reset
}
pub struct Cx<'a> { pub mem: &'a mut dyn GuestMemory, pub now: Duration,
                    pub console: &'a mut dyn ConsoleSink, pub lines: &'a mut IrqLines }
pub trait InterruptSink {                       // result comes back: counts and drop reasons
    fn message(&mut self, address: u64, data: u32) -> Result<(), DeliveryError>;
    fn fixed(&mut self, control: InterruptControl) -> Result<(), DeliveryError>;
}
pub trait InterruptController: Device {         // the chipset only
    fn sync(&mut self, out: &mut dyn InterruptSink);
    fn eoi(&mut self, vector: u8);
    fn extint(&mut self) -> Option<&mut dyn ExtInt>;      // peek, injected, deferred, window
}
// VMBus devices: the existing vmbus::probe::ProbeResponder (on_packet, on_packet_with_memory, on_poll), plus
pub trait VmbusPlugin {
    fn offers(&mut self, wake: Waker) -> Vec<ProbeSpec>;     // ProbeSpec carries the factory
}
```

`vm/` holds `Vec<Box<dyn Device>>` in the order above (order is behaviour) and `Option<Box<dyn InterruptController>>`.
A small `assemble` module, the only one naming device types, builds them from `VmConfig`. VMBus plug-ins come from `-netvsp`, `-storvsp` and `-vmui`; `VmbusPlugin`
lives in `-vmbus`.

**What does not fit, and the handling:**
- `serve_port` writes into `PortBus`'s UART (COM1 merge, `chipset_host.rs:713-762`): replaced by `Cx::console`. Port
  `0x43` is also forwarded to the bus (`:768-777`): the assembly keeps that special case.
- NIC interrupt line into the PIC: `Cx::lines`.
- PCI devices need guest memory on MMIO but not on configuration ports; `Cx` always carries it.
- IC channels are not `ProbeResponder`s (they own both rings, deadlines, an engine): `-ic` stays a named monitor service.
- Reserve, do not build: one sentence in the trait documentation for save and restore with a state version (`arch.snapshot.reserve`, `ROADMAP.md:193`), and one
  saying where a device emits output a client sees (the console tap now; display and input are reserved channels, `protocol/src/frame.rs:37-39`).
- MSRs and hypercalls have one handler each and no device claims them: no trait method. Microsoft's chipset has
  `IMsrEmulation`; add one only when a device needs it.
- SynIC posting and signalling (`vm/channels.rs`) stay in the monitor.
- Host input handles stay typed; a generic command channel buys nothing.
- `RunReport` is a typed struct built literally by tests: each device keeps a typed report and `assemble` copies it in.
  So `monitor.rs` still names report types; only behaviour is generic.
- Dynamic dispatch on port exits is what D4 tells us to measure first.

## 5. Graph after (normal dependencies, new names)

```text
(none)      mem*  hv  pci  chipset  netswitch  whv  initrd  machine  netvsc-protocol*  agent-protocol  term  winsys
vmbus-protocol* -> mem
storvsc-protocol* -> vmbus-protocol        (the GUID helper)
blk         -> mem            [file: whv]
boot        -> mem
vmbus-guest*    -> vmbus-protocol
netvsc*         -> netvsc-protocol, vmbus-guest, vmbus-protocol
storvsc*        -> storvsc-protocol, vmbus-guest, vmbus-protocol
vmbus       -> vmbus-protocol, hv
netvsp      -> netvsc-protocol, vmbus, vmbus-protocol
storvsp     -> storvsc-protocol, vmbus, vmbus-protocol, blk
ic          -> vmbus-protocol
vmui        -> vmbus, vmbus-protocol
virtio      -> mem, blk, pci
nic-legacy  -> mem, pci
netport     -> netswitch      [virtio] [netvsp]
netpeer     -> netswitch
guestlink   -> virtio, vmbus-protocol
monitor     -> whv, mem, blk, boot, hv, vmbus, vmbus-protocol, ic, netvsp, storvsp, vmui, pci, virtio, chipset, machine,
               term, initrd (dev)   [nic-legacy]
hypervkit   -> monitor, initrd, whv, winsys, term   [netport, netpeer]
protocol -> machine; broker (with supervisor) -> protocol
later: client -> protocol, term, winsys; worker -> monitor, protocol; agent-* -> agent-protocol
```

`*` = `no_std`. `[x]` = behind a feature. Role rules are under Sides; round-trip tests live in the host crates, which dev-depend on the guest ones.

`blk/file` needs `whv` today (`final_path_of_file`), and `blk` is common: that call moves to `winsys` with step 11 (the `file` feature then drops nothing and goes), or `blk` becomes host. Decide at step 11.

## 6. Features

A feature exists only to drop an unwanted extra dependency; sides are crates, and guest code is in crates the monitor never depends on. **Types always, behaviour
gated:** `VmConfig` and `RunReport` are identical in every build (the goldens render every field). A build lacking a feature refuses the setting at boot with a named
error; flags still parse. Features are additive: none removes anything, and no two exclude each other.

| Feature | Drops when off | CLI effect |
|---|---|---|
| monitor `legacy-nic` (default on) | `nic-legacy`, and `legacy_nic_bus` | NIC option refused |
| CLI `test-net` (default on) | `netport`, `netpeer`, and `netsim` | `--net-switch`, `--net-peer`, `--net-dhcp` refused |
| `netport` `virtio`, `netvsp` (default on) | that NIC crate | none |
| `blk` `file` (off) | `whv` | none |

No monitor feature for `netvsp`, `storvsp` or `vmui`: their config and report types are always needed, so the crate stays a dependency and nothing is dropped.
`legacy-nic` stays only if the report types of `nic-legacy` can live in the monitor (not read).

**Checks.** Cargo unifies features over a workspace build, so a green workspace says nothing about one combination. Workspace: the four gates, with `--all-features`.
Then one package at a time, `-p <pkg> --no-default-features [--features ..]`: `clippy --all-targets -- -D warnings`, `test`, `cargo +1.85 check --all-targets`, and
`check --lib` without dev-dependencies, which can switch features on in test builds (`netport` dev-depends on the monitor).

| Package | Cells: none, all, each interacting combination |
|---|---|
| `monitor` | none; `legacy-nic` |
| `hypervkit` | none; `test-net` |
| `netport` | none; `virtio`; `netvsp`; both |
| `blk` | none; `file` |

**`no_std` proof:** `cargo check -p <pkg> --lib --target x86_64-unknown-none` for each protocol and guest crate and `mem` (`agent-protocol` if made `no_std`). A bare
target fails where the host target would silently link `std`. It is installed on this host (`rustup target list --installed`, 2026-12-23).

Add `-Features` to `scripts/gate.ps1` and the matrix to `.github/workflows/ci.yml`.

## 7. Steps

Every step is one commit and must pass, on a `git archive` copy with a fresh target directory and a quiet tree: fmt,
clippy, test, doc, `cargo +1.85 check`, and the checks of section 6 for the crates and features that exist. Invariants for all: **guest-visible bytes unchanged; `linux_golden*`,
`resolved_config`, profile-text and capabilities goldens unedited**; test count not lower (counted with all features); no `#[ignore]` test run.
Public API changes are expected, so test `use` lines may change and nothing else in them. "LC" is
`mon/../tests/layer_check.rs`. No `pub use` shims unless an outside consumer appears.

| # | Step | Proves beyond the common list | LC rows |
|---|---|---|---|
| 1 | roles in LC (today's crates) | a deliberate guest-to-host edge and an unlisted crate each fail | `ROLES` |
| 2 | sys to whv | `git diff -M` shows renames; `unsafe` still only there | `CRATES`, `L0_DEV_UPWARD`, pure-profile ban list |
| 3 | `-mem`, `no_std` (see below the table) | one byte-access trait; bounds tests (out of range, wrap) fail first when broken | +crate (Core, common); +`memory` module |
| 4 | split out `-vmbus-protocol` (constants, ring, packet descriptor, `guid`, RDV class) | host tests unedited; builds `no_std` | +crate |
| 5 | netvsc to `-netvsp` and `-netvsc-protocol` (types `NetVsp*`; type 7/9 bodies to `-vmbus-protocol`) | INQUIRY/NVSP golden tests unchanged | `CRATES`, `MODULE_ALLOW` |
| 6 | new `-ic`: `hv::ic` codec to `proto`; engine, store, clock and `services` beside it | `ic_conformance` moves unedited; `-hv` has no `ic` | +crate; `L0_DEV_UPWARD`; -`services`; row replaced |
| 7 | `-storvsc-protocol` out of the `storvsc` module | SCSI reply bytes equal | +crate |
| 8 | video and HID layouts into a `proto` module of `synthdev` | message bytes pinned before, equal after | module rule |
| 9 | `-agent-protocol` from `guestlink/src/frame.rs` | frame tests move unedited | +crate |
| 10 | `-initrd` with CLI | cpio bytes of each built-in pinned before the move, equal after | +crate; -`initrd*` modules |
| 11 | `-blk` and `file` | `disk_open_hardening`, `input_policy` unchanged; error texts equal | +crate; -(`storvsc`,virtio) |
| 12 | storvsc module to `-storvsp` | `fuzz2_disk`, storvsc tests move; `-p` build alone | +crate; -`storvsc`; +(`vm`,crate), dated |
| 13 | `synthdev` and its `proto` to `-vmui` | builds alone; queue caps tests | +crate; -`synthdev`; `MODULE_ALLOW` row becomes the crate |
| 14 | `-winsys` (raw mode) and `-term` (filters) | filter and raw-mode tests move; neither names `whv` | +crates; `unsafe` rule names two crates |
| 15 | `vmbus::hypercall` | `survivors5_hypercall`, `survivors6_status` | -`hypercall` and its row |
| 16 | multiboot layout into `-boot`; `-boot` CLI | `multiboot_boot/tests` split, same count; entry registers equal | row `multiboot_entry` stays or goes |
| 17 | switch handle into netswitch | netpeer builds without virtio (`cargo tree`) | none; netpeer edge changes |
| 18 | supervisor into broker | `no_os.rs` covers both | -supervisor |
| 19 | **measure exit cost on a real partition** (`crates/hypervkit/tests/exit_cost_real.rs`): before step 20 and again after step 22; no simulated figure gates anything (1) | a dated doc with the figures of both runs; the second read against the first | none |
| 20 | `Device` trait; adapters for stubs, PCI, legacy NIC (exit loop) | `exits/dispatch_tests` record identical call order; step 19's first run is recorded before it starts | new module `assemble` |
| 21 | `InterruptController`, chipset behind it | `ide_irq` unedited; `extint/tests` edited only where they name the chipset's type | -(`vm`,`chipset_host`) |
| 22 | `VmbusPlugin` for storage, net, display | report text byte-identical on the fake run; then step 19's second run | -`vm` to device-crate rows |
| 23 | LC test: `vm/` names no device type outside `assemble` | fails when one is added | allow-list shrinks |
| 24-25 | one feature per commit (`legacy-nic`, `test-net`) | the matrix of section 6; a refusal test per absent feature | none |
| 26 | docs: `layout.md`, `AGENTS.md` (no heading deleted), architecture note | stale-path grep | none |
| 27 | `-vmbus-guest`: connection state | round trip with `vmbus::Host`: contact, offers, rescind, unload | +crate; role guest |
| 28 | `-vmbus-guest`: GPADL, open, rings, page allocator, close | round trip with `Host` and a probe, packets both ways | none |
| 29 | `-netvsc`: NVSP, buffers, RNDIS, frames | unit tests; builds alone, `no_std` | +crate |
| 30 | round-trip test in `-netvsp` | handshake to a frame each way; fails when either side is broken | dev edge only |
| 31 | `-storvsc`: init, INQUIRY, capacity, reads | unit tests; builds alone, `no_std` | +crate |
| 32 | round-trip test in `-storvsp` | init to a disk read; a write is refused | dev edge only |

**Step 3 as built** (changed from the first draft, which wanted one trait for all six; decided in the session that runs
this plan, 2026-12-23, not by the owner). `-mem` holds `GuestMemory`, `read` and `write` on a buffer (with `read_vec`,
overridable, so that a range is refused without allocating), the wrap-checked forms and `VecMemory`. `virtio`,
`nic-legacy` and the VMBus ring code use it; `boot::elf::BootMemory` extends it with `size` and `zero`. `StringMemory`
(guest-virtual addresses, a fault) and `GuestWrite` (write-only) stay. The monitor's three adapters are one,
`memory::Mem`; `SysMemory` stays because it bounds by the mapped size. Test implementations were edited, so this step
is the exception to "only `use` lines"; assertions and test count are unchanged.

**Step 5 as built** (decided in the session that runs this plan, 2026-12-23, not by the owner): the type-7 body is
`hypervkit_vmbus_protocol::transfer_page` (`encode`, `parse`) and the type-9 body `gpa_direct` (`encode`, `ranges`). The
type-9 reader yields one checked range at a time, so the host still reads each range's memory before the next is
checked and counts the same error first. The host does not parse a type-7 body and does not encode a type-9 one; those
halves are exercised by their own tests until a guest exists. The monitor's re-export is now `hypervkit_monitor::netvsp`.
The crate has no `no_std` user yet; `hypervkit-netvsc-protocol` builds for `x86_64-unknown-none`.

**Step 6 as built** (decided in the session that runs this plan, 2026-12-23, not by the owner). `-ic` has the modules
`proto`, `engine`, `store`, `clock`, `channel` (the former `services`) and `report`. The monitor re-exports `IcChannel`,
`IcKind` and `IcResults` at its root, as before. Departures from the row: the conformance suite and the other codec
suites moved to `hypervkit-ic/tests` and changed in their `use` lines and in two paths, `kvp::KvpStore` and
`kvp::MAX_ITEMS_PER_POOL`, now at the crate root, since `proto` may not name the store; the three suites that test `-hv`
and the codec together moved too, because `-hv` is a common crate and may not dev-depend on a host one (`-ic` dev-depends
on `-hv`); the three store tests and the system clock test moved beside their code; `KvpReply::status_only` is now
public.

**Step 7 as built** (decided in the session that runs this plan, 2026-12-23, not by the owner): the crate holds
constants and payload builders. The host's own choices (`MAX_TRANSFER_BYTES`, the served versions, `StorProfile`) and the
parsing of requests stay in the `storvsc` module. `completion` is now public and `enumerate_bus_payload` is new, under
`enumerate_bus_packet`.

**Step 8 as built** (decided in the session that runs this plan, 2026-12-23, not by the owner):
`hypervkit_monitor::synthdev::proto` holds the class GUIDs, message numbers, size limits and payload builders; the EDID,
the report descriptors and the host's own limits stay with the responders. The bytes are pinned by
`hypervkit-monitor/tests/synthdev_bytes.rs`, recorded before the move and unchanged after it. The `proto` text check now
covers this module as well as `-ic`'s.

**Step 9 as built** (decided in the session that runs this plan, 2026-12-23, not by the owner): `frame.rs` is the
whole of `hypervkit-agent-protocol`, `no_std`. Nothing in `-guestlink` outside its tests used it, so the edge is a dev
one. Its unit tests and `fuzz_frame` moved with it; `relay_hardening`, which also tests the relay, stayed. Its layer is
Core.

**Step 10 as built** (decided in the session that runs this plan, 2026-12-23, not by the owner): `initrd` is the root of `hypervkit-initrd`, `initrd_net` and `initrd_tty` are its modules `net` and `tty`, and `catalog` names the seven built-ins for the tool (`list`, `write`, `markers`). The monitor names the crate only in tests (a dev edge). The bytes are pinned by `hypervkit-initrd/tests/bytes.rs`, recorded before the move. Role common, layer Core.

**Step 11 as built** (decided in the session that runs this plan, 2026-12-23, not by the owner). Of the two ways section 5 leaves open, `-blk` is a **host** crate (not common) and keeps `file` as a feature, off by default, that pulls `-whv` for the final path of an open handle; `-winsys` still arrives with step 14 and `-whv` stays the only crate with `unsafe` until then. The crate does not depend on `-mem` (nothing in it touches guest memory). `WindowsDiskError` is `DiskImageError` in `-blk`, re-exported under its old name, as are `ReadCapError`, `read_capped`, `read_file_capped`, `read_files_within` and `check_input_path`, so `disk_open_hardening` and `input_policy` are unedited. `ide_factory_from_file` stays in the monitor. CI checks `-blk` without the feature.

**Step 12 as built** (decided in the session that runs this plan, 2026-12-23, not by the owner): the module is the root of `hypervkit-storvsp`, with `disk` beside it; `StorvscResponder` and `StorvscStats` are `StorVsp` and `StorVspStats`, so the verbose report's line reads `windows disk storvsc: StorVspStats {..}` (its prefix unchanged, as with step 5's `NetVspStats`) and two assertions in `report/tests.rs` name the new type. `DiskReporting` moved too. The monitor does not re-export the module.

**Step 13 as built** (decided in the session that runs this plan, 2026-12-23, not by the owner): the module is `hypervkit-vmui` with `hid`, `video`, `proto` and `wiring` (the former `vm::synthdev_wiring`, with `DisplayReport`); a `DisplayInput` wakes its owner through an `Arc<dyn Fn() + Send + Sync>`. The monitor's `vm` re-exports the items that are part of its own API (`DisplayInput`, `DisplayReport`, the instance GUIDs, the two queue limits and the class GUIDs), so tests of the monitor are unedited but for `use` lines. A new test in the crate holds the queue limit; the per-poll limit stays tested through the monitor.

**Step 14 as built** (decided in the session that runs this plan, 2026-12-23, not by the owner): `console_mode` is `hypervkit-winsys`; the two filters are `hypervkit_term::output` and `::input`, and the pump that reads standard input stays in the program's `serial_attach`. The unsafe rule is now a test (`layer_check`, `only_whv_and_winsys_may_hold_unsafe`): every other crate takes the workspace lints. `final_path` stays in `-whv`, as decided at step 11. (Superseded 2026-12-23: `final_path` is in `-winsys`, and `-blk` with `file` depends on `-winsys`, not `-whv`.)

**Step 15 as built** (decided in the session that runs this plan, 2026-12-23, not by the owner): `hypercall` and `status` are `hypervkit_vmbus::hypercall`, with their tests and `survivors5_hypercall` and `survivors6_status`. The monitor re-exports, at its root, the types its own API names (`Disposition`, `Effect`, `HypercallHandler`, `HypercallOutcome`, `HypercallProfile`).

**Step 16 as built** (decided in the session that runs this plan, 2026-12-23, not by the owner): the pure half is `hypervkit_boot::multiboot_layout`; it returns the loader's `EntryState` and the GDT address, and takes the I/O APIC base as an argument. `entry32`, `Prepared`, `RegisterWriter` and the guest-memory adapter stay in the monitor, so its row `multiboot_entry` stays. `EntryError` moved whole, its `StateMismatch` variant included. `hypervkit-boot inspect <kernel> [--ram-mib <n>] [--cpus <n>]` reads the file with the standard library (a size cap, no other path policy), so that `-boot` does not depend on `-blk`.

**Step 17 as built** (decided in the session that runs this plan, 2026-12-23, not by the owner): `SwitchHandle`, `SwitchPort`, `HostPort`, `PortStats`, `PumpReport` and `MAX_TICK_STEP` are in `hypervkit-netswitch`, and `-netport` re-exports them because its own API takes them. The netvsc adapter reached into a port's private fields, so `SwitchPort` gained three public methods for it: `count`, `delivery_slot` and `delivery_held` (one assertion in a `-netport` test uses the last). `cargo tree -p hypervkit-netpeer -e normal` lists `-netswitch` only.

**Step 18 as built** (decided in the session that runs this plan, 2026-12-23, not by the owner): `hypervkit-supervisor` is `hypervkit_broker::supervisor`; its worker table, which was the inner module `supervisor`, is `supervisor::table`, so the path does not say the word twice. Its test is `-broker`'s `tests/supervisor.rs`, and `no_os.rs` reads the module with the rest of the crate, which may now depend on `hypervkit-protocol` alone.

**Step 20 as built** (decided in the session that runs this plan, not by the owner): `vm::assemble` holds `Device` (a port claim and access, a load, a store) with adapters for the chipset, the legacy card and the PCI host, and `Route`, which asks them in order; the port bus and its stubs are the last resort of a port access. It is not the `Vec<Box<dyn Device>>` of section 4: the devices stay typed fields of the monitor, because the report, the host inputs and the tests read them by type, and a route borrows them as `&mut dyn Device` for one access. The 'claimed but answers nothing' rule of the chipset cannot happen (it answers every access in its pages, a refused one with all ones), so there is no method for it. `pump`, the interrupt drains, `next_due` and `stop_request` stay direct calls. The order was not pinned by the existing tests (three deliberate breaks passed them); `vm/assemble/tests.rs` pins it with windows the guest has made overlap.

**Before step 21** (decided by the session that runs this plan, not by the owner; the first draft of this paragraph said steps 21 and 22 could not meet their rows, and the standing direction is that the present structure is no reason not to refactor): the configuration, the Multiboot boot, the clock mask, the set-up of the VMBus offers, `Vm`, `RunReport` and its renderers left `vm/` for a module `assemble` (layer 3) that `vm/` does not name. `vm::assemble` became `vm::route`, `vm` kept `Ending`, `WakeCounts` and `NetPump`, and the public paths `hypervkit_monitor::vm::X` and `::report` became `hypervkit_monitor::assemble`. Seven rows left `MODULE_ALLOW`.

**Step 21 as built** (same): the module `device` holds `Device` (moved from `vm::route`), `InterruptController`, `InterruptSink` and `ExtInt`, and the monitor holds `Option<Box<dyn InterruptController>>`; `ChipsetHost` implements them in its own module. Against the sketch of section 4: `InterruptSink` has `fixed` only, because nothing sends a message through the chipset (the PCI host's MSI delivery is not part of this step), and the trait also has what the monitor asked the chipset for by name (the NIC line, the serial input, the reset request, the timer precision). `ide_irq` is unedited. The tests of `vm/` are not: where they assign the chipset they box it, and where they read it they ask for the concrete type (`host()`, `host_mut()`, test builds only); assertions and test count are unchanged.

**Step 19, second run** (made by the session that runs this plan, on the owner's word for this measurement): no difference is visible against the build from before step 20; median pair difference +0.7 % (`docs/exit-cost-2026-12-23.md`).

**Step 22 as built** (decided by the session that runs this plan, not by the owner): `hypervkit_vmbus::plugin` holds `VmbusPlugin` (`offers`, `as_any`), `PluginOffer` and `Waker`; `StorVspPlugin`, `NetVspPlugin` and `DisplayPlugin` implement it in their crates, `assemble` builds them, and `Monitor::attach` offers what they give in the order the channels had. `vm` names no device crate: its rows for `-netvsp`, `-storvsp` and `-vmui` left `MODULE_ALLOW` (the virtio and wire-format rows had gone with `assemble`). `-ic` stays, a named monitor service (section 4), as do `-vmbus`, `-boot`, the legacy card and the PCI host. Against the sketch of section 4, `offers` returns each channel with its responder already made, not a `ProbeSpec` with a factory, because the disk and display responders are built once. The report text was compared by dumping it from every monitor test that asks for a report, before and after (57 tests' dumps, the disk, network and display lines among them): byte-identical.

**Step 23 as built** (decided by the session that runs this plan, not by the owner): a device type is one that implements `Device`, `InterruptController`, `VmbusPlugin`, `ProbeResponder` or `VirtioDevice` anywhere in the workspace, read from the sources, so a new device is covered without a list to keep. `vm_names_no_device_type` refuses such a name in the production code of `vm/`; two are allowed, dated, `LegacyPci` and `PciHost`. It is a word search: an alias or a re-export under another name gets past it.

**Step 24 as built** (decided by the session that runs this plan, not by the owner): `legacy-nic` (default on) drops `nic-legacy`. There is no `legacy_nic_bus` crate or module: the card bus is `legacy_pci`, whose types (`LegacyNic`, its kind, link and counters) stay in every build; `LegacyPci` itself is in `legacy_pci/card.rs`, or, without the feature, a type with no value. A configured card is refused by `check_legacy`, which names the feature. Nothing of `nic-legacy` is in `VmConfig` or `RunReport`. `scripts/gate.ps1 -Features` runs the matrix.

**Step 25 as built** (decided by the session that runs this plan, not by the owner): `test-net` (default on) drops `-netport` and `-netpeer`. The options still parse; `--net-switch` is refused when the run starts, by the feature's name (`--net-peer` and `--net-dhcp` need it). The rest of `netsim` moved to `netsim/sim.rs`. `netport`'s `virtio` and `netvsp` features, in section 6's table and matrix but in no row of this one, are a second commit.

**Step 25, `netport`** (same): `virtio` and `netvsp` (both default on) drop that NIC crate; `SwitchBackend` is in `netport/src/virtio.rs`, and the netvsc port, sink and pump are in `vsp.rs`. The integration tests are built with the features they use.

**Step 26 as built** (decided by the session): the older crate table and measurement paragraphs in `layout.md`, `AGENTS.md` and `README.md` are dated history and keep their names; a current map was added above them, and only present-tense statements that had become false were changed.

**Step 27 as built** (decided by the session): `hypervkit-vmbus-guest` has `Connection` (version walk, offers, rescind, relid release, unload). The round trip is `hypervkit-vmbus/tests/guest_driver.rs`, a host dev-dependency on the guest crate. The `no_std` check of section 6 is now a step of `scripts/gate.ps1 -Features` and of CI. INITIATE_CONTACT fields other than the version are the caller's.

**Step 28 as built** (decided by the session): `PageAllocator` (first fit over frames the caller sets aside), `ChannelRings` (both rings, send and receive) and `Connection::{create_gpadl, open, close, teardown}`. The connection refuses a release while a channel or GPADL of the relid remains, and a teardown under an open channel. Not done: the ring's interrupt mask and pending send size, and signalling (the caller's).

**Step 29 as built** (decided by the session): `hypervkit-netvsc` is a state machine over channel packets (`NetVsc::{start, handle, send}`), written from `netvsc-from-kernel-image.md`; its unit tests answer from that note, not from our host. It asks a subset of what the observed Linux guest asks (frame size, permanent MAC, media state, packet filter; no offloads, no receive-side scaling), sends frames through the send buffer, and does not tear down or revoke. `Outgoing` and `ChannelRings::post` were added to `-vmbus-guest` for it and `-storvsc`.

**Step 30 as built** (decided by the session): `hypervkit-netvsp/tests/guest_driver.rs` opens the channel through both VMBus ends, brings the device up and sends 200 frames each way, over the Linux-observed profile only. Changing the host's send section size or the guest's control channel type makes it fail. Our two ends agreeing says nothing about a layout both got wrong.

**Step 31 as built** (decided by the session): `hypervkit-storvsc` is a state machine over channel packets that touches no guest memory: the caller names data pages and reads them when the command completes. Its handshake is the Windows guest's (48-byte packets until a version is accepted, 64 after) with the Linux guest's version list, because our host serves a disk only to that shape; a Linux guest's 64-byte first packet is not what it sends. No sub-channels, no reset handling. `execute` sends any CDB, so a write can be tried and seen refused.

**Step 32 as built** (decided by the session): `hypervkit-storvsp/tests/guest_driver.rs` opens the channel, initialises, asks INQUIRY and both capacities, reads one sector, 64 KiB and 300 more, is refused a read past the end and a write (DATA PROTECT), and reads unchanged data after. The Windows-shaped profile only, the one that serves a disk. Dropping the host's WRITE(10) arm or changing the guest's READ opcode makes it fail. Our two ends agreeing says nothing about a layout both got wrong.

Steps 4 to 9 take the shared formats out before later steps reshape the host code around them. Steps 27 to 32 are the guest drivers; they need steps 4, 5 and 7 (the
disk round trip also 12) and may run earlier. Each ends by updating the crate map. `-client`, `-worker` and the agents are not steps here: each appears with its
design stage (D:470-473), with content. Step 14 is due before the client's `console_attach`.

LC cannot see `super::` escapes or aliases (its own header), so step 23 is a text check, not proof. `MODULE_ALLOW` "only shrinks": steps 6 to 15 replace rows with
new ones, each with a dated reason.

### Later phase: GNU/Hurd guest interfaces

Possibly, after step 32. A Hurd driver would have to live inside the Hurd (gnumach or its userland drivers, likely C). So what these Rust crates can give it directly
is the wire-format reference and a test peer (the host side), unless Rust can be built into it, which is unexamined. Nothing in steps 1 to 32 depends on it. Agents
are the other kind of guest code (Sides) and do not wait for this.

## 8. Risks

- Partition behaviour is not covered by any gate here. Steps 20 to 22 can pass every test and still differ on real WHP; one owner-approved run after step 22 is
  advisable.
- Device order and the "claimed but returns `None`" MMIO rule are easy to lose; pin them before step 20.
- Feature-off builds rot unless CI runs the matrix; it adds gate time (unmeasured).
- Test files naming old paths are large (`vm/monitor_tests.rs` 5012 lines, `linux_golden.rs` 2134); concurrent agents will
  conflict. Do renames in one quiet window.
- Old names remain all over `docs/`; records keep them, with one path map added.
- More crates, more public API to keep; publishing needs versions for every path dependency.
- `-blk/file` pulls `-whv` into storage users who want files; whether `-whv` builds off Windows is unknown.
- `hypervkit-netvsc` changes meaning from host to guest: older documents and branches that name it will mislead.
- A round trip between our two sides can agree on the same wrong layout (section 3).
- Agents need `unsafe` or a binding crate and a Linux target; the workspace forbids the first and gates on Windows only.

(1) Step 19 was decided by the session running this plan, on 2026-12-23, after the user said of a first version timed against a recording `Hypervisor`: "we need real measurements not fake simulations". That version is reverted. The owner approved the partition runs the same day ("dont ask just run"). The test covers port I/O and chipset and legacy-NIC MMIO from a Multiboot stub. It does not cover virtio PCI devices (a Multiboot guest is given none) or the VMBus post and signal paths that step 22 moves (the guest would need long mode, the hypercall page, a `SynIC` and the channel handshake).

## 9. Open decisions for the owner

1. Accept the corrections of section 1 (no netpeer fold; MSR stays; `ic` a crate apart from `hv`)?
2. Features: `legacy-nic` and `test-net` on by default (plan), or off?
3. "Types always, behaviour gated" (plan), or gate the fields and accept different `RunReport` shapes?
4. What difference between the two runs of step 19 counts as a regression? (The owner approved the runs themselves on 2026-12-23.)
5. Which CLI tools: initrd and boot (plan)?
6. Does "guest" mean agents, our own drivers (Hurd, test guests), or both? If drivers for the Hurd, is building Rust into gnumach or its drivers to be examined?
7. Which clients: the control-protocol library and CLI only, or also a console viewer for Microsoft-run VMs (rdpkit), Windows' own management APIs (reverses D:601)
   and offline saved-state or dump reading?
8. Are snapshots and save/restore in scope? The design says never for now (D:91); `machinekit` proposes a per-device trait.
9. A management-only CLI would carry `-monitor` and `whv` inside `hypervkit`: a feature of that binary, or a binary of its own?
10. Agents: workspace members with a Linux target and one `unsafe` module each, or a separate workspace like `viewer`?

## 10. Not read

Comments were stripped from the monitor sources read. Not read, or only searched: most of `devices.rs`, `fb.rs`,
`follow*.rs`, `legacy_pci.rs`, `pci_host.rs` types, `services.rs`, `storvsc*.rs`, `synthdev/*.rs`, `initrd*.rs` bodies,
`machine*.rs`, `vm/run_report.rs`, `seam.rs`, `string_io.rs`, `mmio_*.rs`, `multiboot_boot.rs`, `guest_dump.rs`,
`stop_state.rs`, `offers.rs`; the inside of every other crate beyond manifests, `use` lines and type names (for the host and
guest split, parts of `-vmbus` and `-netvsc` were read, `storvsc.rs` only at its head); the test files
other than `layer_check.rs` and the fakes named in section 3; `docs/control/`. No symbol was looked up in Ghidra; nothing was downloaded. Every dependency
claim is from text search, so a `super::` or macro path may be missed, and nothing was compiled; the Cargo behaviour section 6 relies on was not tried. The research
on Rust project layouts read default branches, not pinned commits, and no project's full CI configuration.

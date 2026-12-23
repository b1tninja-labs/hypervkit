# Refactoring plan: crates, one device interface, features, names (2026-12-23)

**Proposal. Nothing here is decided or built.** Read at HEAD `17b6f65`; nothing was compiled or run. Paths are under
`crates/`; `mon/` is `hypervkit-monitor/src/`. The vmbus, netvsc and guestlink facts added for the host and guest split
were read at `4af16ff`. The owner's direction: an independently useful part is a crate that builds
alone (perhaps with a CLI), otherwise a module; optional parts are Cargo features; the current structure is no reason not
to move. **Owner, 2026-12-23:** names are Microsoft's where there is a real counterpart, the plain word otherwise, and
a clear name is left alone; netvsc and storvsc get a host and a guest side in separate crates, with the shared wire
formats in a third, so the guest side builds on its own.

It would supersede D2 of `docs/architecture-layering-2026-12-20.md` ("modules first, no new crate") and the module moves
of its M5. It keeps D4: **no exit-loop change before the cost of an exit is measured and recorded.**

## 1. Where the proposed target was wrong

| Proposed | What the code says | This plan |
|---|---|---|
| Fold netport into netpeer | netpeer uses only `HostPort` and `PortId` (`hypervkit-netpeer/src/lib.rs:17`). netport is the virtio/netvsc adapter, also used by the CLI (`hypervkit/src/netsim.rs:15`) and two tests. Folding gives the pure peer the NIC models | Opposite cut: the shared switch handle and ports move down into netswitch; netpeer drops netport; netport stays an adapter |
| MSR logic into `-hv` | The table is OSVW_ID_LENGTH, NB_CFG, HWCR (AMD registers, not Hyper-V) and uses `hypervkit_sys::{MsrAccess, ..}` (`mon/msr.rs:18`) | Stays in the monitor |
| Integration services into `-hv` | `services.rs` needs VMBus rings (`mon/services.rs:21`); `-hv` has no dependency and `-sys` dev-depends on it | New `hypervkit-ic` (codec from `hv::ic` plus the channel host) |
| Hypercall decoder into `-hv` | It drives the VMBus `Host` (`mon/hypercall.rs:11-13,221-251`) | `hypervkit-vmbus::hypercall`, using the constants crate |
| Multiboot code into `-boot` | Only part is partition-free in the needed sense: `multiboot_entry::entry32` returns `hypervkit_sys::Entry32` (`mon/multiboot_entry.rs:15-18`); `multiboot_boot.rs` also writes registers, maps memory and opens files | Layout, loading, SMP planning and GDT placement go to `-boot`; register conversion stays; file opening goes to `-blk` |
| storvsc is self-contained enough | Needs `BlockBackend` from `-virtio` (`mon/storvsc/disk.rs:63`); the file backend and path policy sit in `vm/config.rs` | New `hypervkit-blk` first |
| synthdev is a device crate as it is | The responders are; the wiring that makes them devices is in `vm/synthdev_wiring.rs` | Move wiring with them |
| vm/ needs one plug-in interface | VMBus devices already have one: `vmbus::probe::ProbeResponder`. The missing one is for port/MMIO devices | Two interfaces, section 4 |

Supported as proposed: `hypervkit-initrd`, `-storvsc` (its host side as `-storvsp`), `-synthdev` (as `-vmui`).
Supervisor becomes a module of broker: only the broker uses it (`hypervkit-broker/src/broker.rs:17`) and the design runs
them as one service process (`docs/hypervkit-design.md` 3.1).

## 2. Names (do these first, one commit each)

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
| `-ic` | codec from `hv::ic` plus the channel host | `vmiccore`: `ICHeartbeatParent`, `ICShutdownParent`, `ICTransportVMBus` | high for "ic" |
| `vmbus`, `chipset` | unchanged | `vmbus.sys`, `vmbusr.sys`, `vmchipset.dll` | high |

The `Netvsc*` and `Storvsc*` type renames are part of the split, not cosmetic: the plain "vsc" names must be free for the
guest crates. **Stay "vsc"** too: every mention of the guest's `netvsc.sys`, `storvsc.sys`, `hv_netvsc`, `hv_storvsc`,
and the guest tests `tests/netvsc_linux.rs`, `tests/storvsc_linux.rs`.

### Readability (no Microsoft evidence used)

| Current | Proposed | Why |
|---|---|---|
| `hypervkit-sys` | `hypervkit-whv` | It wraps the `WHv*` API of the Windows Hypervisor Platform (owner, 2026-12-23); "sys" does not say which system |
| `hypervkit-guestlink` | `hypervkit-vsock` | It relays vsock and Hyper-V sockets to local clients |
| (new) | `hypervkit-initrd`, `-mem`, `-blk` | Plain words |
| `hypervkit-supervisor` | module `broker::supervisor` | Section 1 |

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
| `-storvsp`, `-storvsc-protocol` | `storvsc.rs:117`, `disk.rs:64` vmbus (fine); `storvsc.rs:121` `crate::vm::{ProbeResponderFactory, ProbeSpec}` (only re-exports of `vmbus::probe_spec`); `disk.rs:63` virtio | Import from vmbus; `-blk`. `DiskReporting` (`vm/config.rs:568-607`) moves too; wire formats split out |
| `-vmui` | `synthdev.rs:27`, `hid.rs:46`, `video.rs:44`: vmbus only. Wiring: `vm/synthdev_wiring.rs:14` `offers::guid`, `:15` `DisplayReport`, `:16,140-202` `Request`/`WakeReason` | `guid` to vmbus; `DisplayReport` moves with the crate; input wakes through an `Arc<dyn Fn()>` |
| `-ic` | `services.rs:15` `crate::vm::{EngineReport, HarvestedPool, MAX_ENGINE_HARVESTS, MAX_ENGINE_LOG_LINES}`; `:16-21` hv and vmbus | Move those four with it; `vm` re-exports |
| `vmbus::hypercall` (with `status`; host crate) | `hypercall.rs:8-10`, `status.rs:9` hv constants | `-vmbus` gains a dependency on `-hv` (which has none); keep it out of the guest graph |
| `-boot` (multiboot) | `multiboot_entry.rs:15-18`; `multiboot_boot.rs:30` sys, `:31` virtio blk, `:499` `chipset_host::IOAPIC_BASE`, `:441` `impl RegisterWriter for Partition`, `:678-690` sys memory | `-mem`, `-blk`; pass IOAPIC base in; `-boot` returns its own `EntryState`; `entry32`, `RegisterWriter`, `Prepared::apply` stay |
| switch handle into netswitch | `netport/src/lib.rs` `SwitchHandle`, `SwitchPort`, `HostPort` (`:353`) | Move them; netswitch gains `Arc`/`Mutex` but no threads |

Not moved to crates (modules of the monitor): `chipset_host`, `virtio_pci`, `legacy_nic_bus`, `empty_pci`, `port_bus` and
stubs (they exist to join one VM's devices; `bus.rs:3-6`, `chipset_host.rs:68-70`), `msr_policy`, `framebuffer`, and the
instruction emulation (`string_io.rs:34` needs the `Hypervisor` trait).

### Protocol, host and guest crates

| Protocol (shared) | Host | Guest (new) |
|---|---|---|
| `-netvsc-protocol`: NVSP, RNDIS, class GUID, data framing | `-netvsp`: what `-netvsc` holds now | `-netvsc` |
| `-storvsc-protocol`: `vstor_packet`, SCSI class GUID | `-storvsp` | `-storvsc` |
| `-vmbus-protocol`: `message`, `synic`, `ring`, packet descriptor, version list | `-vmbus` (name kept): `Host`, `probe`, `probe_spec`, `hypercall` | `-vmbus-guest` |

**vmbus, recommended: three crates, as above.** A `guest` module or feature inside `-vmbus` would be less churn, but the
guest graph would compile the host state machine and, after `hypercall` moves in, `-hv`. Microsoft's pair is
`vmbus.sys` (guest) and `vmbusr.sys` (host); naming the host `-vmbusr` and the guest `-vmbus` follows that but silently
changes what `-vmbus` means, so the plan does not (open decision).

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
forbids. `-hv` is not `no_std` (`hv/src/ic/timesync.rs:23` uses `Instant`, `SystemTime`), if a real guest needs its constants.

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
// VMBus devices: the existing ProbeResponder (on_packet, on_packet_with_memory, on_poll), plus
pub trait VmbusPlugin {
    fn offers(&mut self, wake: Waker) -> Vec<ProbeSpec>;     // ProbeSpec carries the factory
}
```

`vm/` holds `Vec<Box<dyn Device>>` in the order above (order is behaviour) and `Option<Box<dyn InterruptController>>`.
A small `assemble` module, the only one naming device types, builds them from `VmConfig`.

**What does not fit, and the handling:**
- `serve_port` writes into `PortBus`'s UART (COM1 merge, `chipset_host.rs:713-762`): replaced by `Cx::console`. Port
  `0x43` is also forwarded to the bus (`:768-777`): the assembly keeps that special case.
- NIC interrupt line into the PIC: `Cx::lines`.
- PCI devices need guest memory on MMIO but not on configuration ports; `Cx` always carries it.
- IC channels are not `ProbeResponder`s (they own both rings, deadlines, an engine): `-ic` stays a named monitor service.
- MSRs and hypercalls have one handler each and no device claims them: no trait method. Microsoft's chipset has
  `IMsrEmulation`; add one only when a device needs it.
- SynIC posting and signalling (`vm/channels.rs`) stay in the monitor.
- Host input handles stay typed; a generic command channel buys nothing.
- `RunReport` is a typed struct built literally by tests: each device keeps a typed report and `assemble` copies it in.
  So `monitor.rs` still names report types; only behaviour is generic.
- Dynamic dispatch on port exits is what D4 tells us to measure first.

## 5. Graph after (normal dependencies, new names)

```text
(none)      mem*  hv  pci  chipset  netswitch  whv  initrd  machine  netvsc-protocol*  storvsc-protocol*
blk         -> mem            [file: whv]
boot        -> mem
vmbus-protocol* -> mem
vmbus-guest*    -> vmbus-protocol
netvsc*         -> netvsc-protocol, vmbus-guest, vmbus-protocol
storvsc*        -> storvsc-protocol, vmbus-guest, vmbus-protocol
vmbus       -> vmbus-protocol, hv
netvsp      -> netvsc-protocol, vmbus, vmbus-protocol
storvsp     -> storvsc-protocol, vmbus, vmbus-protocol, blk
ic          -> vmbus-protocol, hv
vmui        -> vmbus, vmbus-protocol
virtio      -> mem, blk, pci
nic-legacy  -> mem, pci
netport     -> netswitch      [virtio; netvsp]
netpeer     -> netswitch
vsock       -> virtio, vmbus-protocol
monitor     -> whv, mem, blk, boot, hv, vmbus, vmbus-protocol, ic, pci, virtio, chipset, machine, initrd (dev)
               [netvsp] [storvsp] [vmui] [nic-legacy]
hypervkit   -> monitor, initrd, whv   [netport, netpeer]
protocol -> machine; broker (with supervisor) -> protocol
```

`*` = `no_std`. No protocol or guest crate has a normal or dev edge to a host crate; round-trip tests therefore live in the
host crates, which dev-depend on the guest ones.

## 6. Features

**Rule: types always, behaviour gated.** `VmConfig` and `RunReport` are identical in every build (the goldens render
every field). Each optional host crate keeps its config and stats types unconditional; its responder is behind its own
default feature (`responder`). Guest code needs no feature: it is in other crates, which the monitor never depends on. A build lacking a feature refuses the setting at boot with a named error; flags still parse.

| Monitor feature (default on) | Gates | CLI effect |
|---|---|---|
| `storvsp` | `hypervkit-storvsp/responder`, and the disk | `--windows-disk` refused |
| `netvsp` | `hypervkit-netvsp/responder` | `--netvsc-trailing-pad` refused |
| `vmui` | display wiring and responders | none (no flag) |
| `legacy-nic` | `nic-legacy`, `legacy_nic_bus` | NIC option refused |
| CLI `test-net` | `netport`, `netpeer`, `netsim` | `--net-switch`, `--net-peer`, `--net-dhcp` refused |

Gate matrix: workspace with defaults (the four gates); then clippy and test **per package** (workspace runs unify
features) for monitor `--no-default-features`, monitor with each of the four alone, CLI `--no-default-features`, CLI with
`test-net` alone; `cargo +1.85 check` for all-on and all-off; `netport` with each of its features;
each protocol and guest crate built alone. Add `-Features` to
`scripts/gate.ps1` and the matrix to `.github/workflows/ci.yml`.

## 7. Steps

Every step is one commit and must pass, on a `git archive` copy with a fresh target directory and a quiet tree: fmt,
clippy, test, doc, `cargo +1.85 check`. Invariants for all: **guest-visible bytes unchanged; `linux_golden*`,
`resolved_config`, profile-text and capabilities goldens unedited**; test count not lower; no `#[ignore]` test run.
Public API changes are expected, so test `use` lines may change and nothing else in them. "LC" is
`mon/../tests/layer_check.rs`. No `pub use` shims unless an outside consumer appears.

| # | Step | Proves beyond the common list | LC rows |
|---|---|---|---|
| 1 | sys to whv | `git diff -M` shows renames; `unsafe` still only there | `CRATES`, `L0_DEV_UPWARD`, pure-profile ban list |
| 2 | guestlink to vsock | same | `CRATES` |
| 3 | `-mem`, `no_std` | one trait; bounds tests (out of range, wrap) fail first when broken | +crate (Core) |
| 4 | split out `-vmbus-protocol` (constants, packet descriptor) | host tests unedited; builds `no_std` | +crate |
| 5 | netvsc to `-netvsp` and `-netvsc-protocol` (types `NetVsp*`; type 7/9 bodies to `-vmbus-protocol`) | INQUIRY/NVSP golden tests unchanged | `CRATES`, `MODULE_ALLOW` |
| 6 | `-initrd` with CLI | cpio bytes of each built-in pinned before the move, equal after | +crate; -`initrd*` modules |
| 7 | `-blk` and `file` | `disk_open_hardening`, `input_policy` unchanged; error texts equal | +crate; -(`storvsc`,virtio) |
| 8 | storvsc module to `-storvsp` and `-storvsc-protocol` | `fuzz2_disk`, storvsc tests move; `-p` build alone | +crates; -`storvsc`; +(`vm`,crate), dated |
| 9 | `-vmui` | builds alone; queue caps tests | +crate; -`synthdev`; `MODULE_ALLOW` row becomes the crate |
| 10 | `-ic` | `ic_conformance` moves unedited | +crate; -`services`; row replaced |
| 11 | `vmbus::hypercall` | `survivors5_hypercall`, `survivors6_status` | -`hypercall` and its row |
| 12 | multiboot layout into `-boot`; `-boot` CLI | `multiboot_boot/tests` split, same count; entry registers equal | row `multiboot_entry` stays or goes |
| 13 | switch handle into netswitch | netpeer builds without virtio (`cargo tree`) | none; netpeer edge changes |
| 14 | supervisor into broker | `no_os.rs` covers both | -supervisor |
| 15 | **measure exit cost** on the recording `Hypervisor`; dated doc; owner sets the margin | the baseline exists | none |
| 16 | `Device` trait; adapters for stubs, PCI, legacy NIC (exit loop) | `exits/dispatch_tests` record identical call order; cost within margin | new module `assemble` |
| 17 | `InterruptController`, chipset behind it | `ide_irq`, `extint/tests` unedited | -(`vm`,`chipset_host`) |
| 18 | `VmbusPlugin` for storage, net, display | report text byte-identical on the fake run | -`vm` to device-crate rows |
| 19 | LC test: `vm/` names no device type outside `assemble` | fails when one is added | allow-list shrinks |
| 20-24 | one feature per commit (`storvsp`, `netvsp`, `vmui`, `legacy-nic`, `test-net`) | the matrix of section 6; a refusal test per absent feature | none |
| 25 | docs: `layout.md`, `AGENTS.md` (no heading deleted), architecture note | stale-path grep | none |
| 26 | `-vmbus-guest`: connection state | round trip with `vmbus::Host`: contact, offers, rescind, unload | +crate; rule: no guest-to-host edge |
| 27 | `-vmbus-guest`: GPADL, open, rings, page allocator, close | round trip with `Host` and a probe, packets both ways | none |
| 28 | `-netvsc`: NVSP, buffers, RNDIS, frames | unit tests; builds alone, `no_std` | +crate |
| 29 | round-trip test in `-netvsp` | handshake to a frame each way; fails when either side is broken | dev edge only |
| 30 | `-storvsc`: init, INQUIRY, capacity, reads | unit tests; builds alone, `no_std` | +crate |
| 31 | round-trip test in `-storvsp` | init to a disk read; a write is refused | dev edge only |

Steps 26 to 31 add the guest side; they need only steps 4, 5 and 8 and may run earlier. Each ends by updating the crate map.

LC cannot see `super::` escapes or aliases (its own header), so step 19 is a text check, not proof. `MODULE_ALLOW` "only
shrinks": steps 8 to 11 replace rows with new ones, each with a dated reason.

### Later phase: GNU/Hurd guest interfaces

Possibly, after step 31. A Hurd driver would have to live inside the Hurd (gnumach or its userland drivers, likely C). So
what these Rust crates can give it directly is the wire-format reference and a test peer (the host side), unless Rust can
be built into it, which is unexamined. Nothing in steps 1 to 31 depends on it.

## 8. Risks

- Partition behaviour is not covered by any gate here. Steps 16 to 18 can pass every test and still differ on real WHP;
  one owner-approved run after step 18 is advisable.
- Device order and the "claimed but returns `None`" MMIO rule are easy to lose; pin them before step 16.
- Feature-off builds rot unless CI runs the matrix; the matrix multiplies gate time (unmeasured).
- Test files naming old paths are large (`vm/monitor_tests.rs` 5012 lines, `linux_golden.rs` 2134); concurrent agents will
  conflict. Do renames in one quiet window.
- Old names remain all over `docs/`; records keep them, with one path map added.
- More crates, more public API to keep; publishing needs versions for every path dependency.
- `-blk/file` pulls `-whv` into storage users who want files; whether `-whv` builds off Windows is unknown.
- `hypervkit-netvsc` changes meaning from host to guest: older documents and branches that name it will mislead.
- A round trip between our two sides can agree on the same wrong layout (section 3).

## 9. Open decisions for the owner

1. Accept the corrections of section 1 (no netpeer fold; MSR stays; `-ic` separate)?
2. vmbus: `-vmbus` (host) plus `-vmbus-guest` (plan), or follow Microsoft with `-vmbusr` (host) and `-vmbus` (guest)?
3. Features: default all on (plan), or synthetic devices off by default? Is `test-net` default?
4. "Types always, behaviour gated" (plan), or gate the fields and accept different `RunReport` shapes?
5. Margin for the exit-cost measurement, and may one partition run follow step 18?
6. Which CLI tools: initrd and boot (plan)?
7. Are GNU/Hurd guest interfaces wanted, and if so, is building Rust into gnumach or its drivers to be examined?

## 10. Not read

Comments were stripped from the monitor sources read. Not read, or only searched: most of `devices.rs`, `fb.rs`,
`follow*.rs`, `legacy_pci.rs`, `pci_host.rs` types, `services.rs`, `storvsc*.rs`, `synthdev/*.rs`, `initrd*.rs` bodies,
`machine*.rs`, `vm/run_report.rs`, `seam.rs`, `string_io.rs`, `mmio_*.rs`, `multiboot_boot.rs`, `guest_dump.rs`,
`stop_state.rs`, `offers.rs`; the inside of every other crate beyond manifests, `use` lines and type names (for the host and
guest split, parts of `-vmbus` and `-netvsc` were read, `storvsc.rs` only at its head); the test files
other than `layer_check.rs` and the fakes named in section 3; `docs/control/`. No symbol was looked up in Ghidra; nothing was downloaded. Every dependency
claim is from text search, so a `super::` or macro path may be missed, and nothing was compiled.

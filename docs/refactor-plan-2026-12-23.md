# Refactoring plan: crates, one device interface, features, names (2026-12-23)

**Proposal. Nothing here is decided or built.** Read at HEAD `17b6f65`; nothing was compiled or run. Paths are under `crates/`; `mon/` is `hypervkit-monitor/src/`. The
vmbus, netvsc and guestlink facts were read at `4af16ff` and, for features and the crate split, at `6f38e60`. The owner's direction: an independently useful part is a
crate that builds alone (perhaps with a CLI), otherwise a module; optional parts are Cargo features; the current structure is no reason not to move. **Owner,
2026-12-23:** names are Microsoft's where there is a real counterpart, the plain word otherwise, and a clear name is left alone. **Owner rework, 2026-12-23 (replaces the
three-crate split):** one crate per facility; its wire formats are an always-built module `proto`; `host` and `guest` are Cargo features.

It would supersede D2 of `docs/architecture-layering-2026-12-20.md` ("modules first, no new crate") and the module moves of its M5. It keeps D4: **no exit-loop change
before the cost of an exit is measured and recorded.**

## Sides

**Owner, 2026-12-23:** this one codebase will hold the host, the guest and the client sides. The worker is what is being built now. Sides were checked at `63840f7`. `D:`
is `docs/hypervkit-design.md`; "§n" is this plan.

- **Protocol:** bytes and identifiers that two sides must agree on. No I/O, no side.
- **Host:** the worker and what serves it: device models, VMBus host, hypervisor access, supervisor, broker.
- **Guest:** code that runs inside a VM, of two kinds. *Agents* are userland programs for Linux and Windows using the guest OS's own drivers (D:504-545; the Windows one
  cannot be tried yet, D:532). *Drivers* are our own device drivers, possibly for the Hurd; §3 plans their Rust form and §7 says what limits a real one.
- **Client:** three unrelated things.
  1. *Console viewer* of a VM run by Microsoft's stack: RDP to `vmms` on TCP 2179. The preconnection PDU (MS-RDPEPS §2.2.1.1) and RDP (MS-RDPBCGR) are published; the port
     and the TLS and CredSSP sequence are what rdpkit observed (`docs/windows-guest-services-plan.md:73-76`). rdpkit holds that code; no crate is planned here.
  2. *VM management:* our library and CLI over our control protocol (D:136-148), with a console and then a display viewer (D:568); separately, Windows' own APIs (WMI,
     HCS) for Hyper-V VMs, which the design leaves out (D:601).
  3. *Offline reading* of saved state and dumps. Microsoft offers an API and no published saved-state format.

| Facility | protocol | host | guest | client |
|---|---|---|---|---|
| VMBus | `vmbus::proto` | `vmbus` feature `host`, `-monitor` | `vmbus` feature `guest` (planned) | none |
| Network | `netvsc::proto` | `netvsc` feature `host`, `-netport`, `-netpeer`, `-netswitch` | `netvsc` feature `guest` (planned) | NIC ops planned (D:85) |
| Storage | `storvsc::proto` | `storvsc` feature `host` | `storvsc` feature `guest` (planned) | none |
| Integration services | `ic::proto` | `ic` feature `host` | OS drivers; a KVP daemon initrd (`mon/initrd.rs:449`) | guest info planned (D:79) |
| Video, keyboard, mouse | `vmui::proto` | `vmui` feature `host` | none | thumbnail, input, viewer planned (D:77-78, D:568) |
| Console stream | `-protocol` (`frame.rs:29-41`) | `-monitor`, `-supervisor` | none | `-client` planned (D:568) |
| Agent channel (vsock, hvsock) | planned `agent-protocol` (D:523) | `-guestlink`, `-virtio` | agents planned (D:510, D:532) | `guest_*` planned (D:470-471) |
| Control plane | `-protocol` | `-broker`, `-supervisor`; `-worker` planned (layering:271) | none | `-client`, CLI planned (D:136-148) |
| virtio, PCI, chipset, legacy | none | `-virtio`, `-pci`, `-chipset`, `-nic-legacy` | `-testkit` (test driver only) | none |
| Enhanced session | none (RDP is published) | RDV offer only (`mon/vm/offers.rs:63`) | the OS | none (rdpkit) |
| Dynamic memory, vPCI, VMBus pipes | none | none | none | none |
| Saved state, dumps | none | `-monitor` `guest_dump` (our dumps only) | none | none |

No published specification was found for the VMBus, NVSP, `vstor`, integration-service or synthetic video channels, so a `proto` module holds what was read from images or
observed, with its confidence. It is not a specification.

### Roles and the layer check

A role belongs to a crate, or, in a facility crate, to a feature of it: **proto, host, guest, client**, or **common** (a library that belongs to no side).

| Role | Crates and features (present and planned) | May depend on |
|---|---|---|
| proto | the featureless build of `vmbus`, `netvsc`, `storvsc`, `ic`, `vmui`; `agent-protocol`, `protocol`, `hv` | proto, common |
| common | `mem`, `blk`, `machine`, `netswitch`, `initrd`, `term`, `winsys` | common, proto |
| host | feature `host` of those five; `whv`, `monitor`, `virtio`, `pci`, `chipset`, `nic-legacy`, `boot`, `netport`, `netpeer`, `guestlink`, `supervisor`, `broker`, `worker`, the `hypervkit` binary | host, proto, common |
| guest | feature `guest` of `vmbus`, `netvsc`, `storvsc`; `agent-linux`, `agent-windows` | guest, proto, common |
| client | `client` | client, proto, common |

**Checked by `mon/../tests/layer_check.rs`, in two parts** (roles are not layers: the layer table stays, per crate).

1. **Dependencies per feature.** A `FEATURES` table: (crate, `base` or a feature) to the workspace dependencies it may name, each with the features it switches on. The
   actual table comes from the manifests through `cargo metadata`, which the test already runs: `base` is the non-optional dependencies, a feature is its `dep:x`, `x/f`
   and `x?/f` entries. An extra or missing entry fails, as does a crate or feature without a row, or an edge the role column forbids: `netvsc/guest` may switch on
   `vmbus/guest`, never `vmbus/host`. Dev edges are listed for proto, guest and client. The test's small JSON reader must first learn booleans (today `optional` and
   `uses_default_features` both read as `Other`).
2. **Module rule**, a text check like today's: in a facility crate, `proto` and `types` name neither `crate::host` nor `crate::guest`, and `host` and `guest` never name
   each other. `proto`, `types` and `guest` name no `std::`; `proto` has no `cfg(feature)`; `lib.rs` gates `mod host` and `mod guest` and re-exports nothing from them.

**The text check cannot see** `super::` paths, renamed re-exports, macro output, or coupling through a type in `proto` or `types` that only one side can use. Neither
check sees code that builds only because another package switched a feature on, or a `std` pulled in by a dependency: the per-package and bare-target builds of section 6
are for those. `testkit` stays test support. `viewer` is outside the workspace and unchecked.

## 1. Where the proposed target was wrong

| Proposed | What the code says | This plan |
|---|---|---|
| Fold netport into netpeer | netpeer uses only `HostPort` and `PortId` (`hypervkit-netpeer/src/lib.rs:17`). netport is the virtio/netvsc adapter, also used by the CLI (`hypervkit/src/netsim.rs:15`) and two tests. Folding gives the pure peer the NIC models | Opposite cut: the shared switch handle and ports move down into netswitch; netpeer drops netport; netport stays an adapter |
| MSR logic into `-hv` | The table is OSVW_ID_LENGTH, NB_CFG, HWCR (AMD registers, not Hyper-V) and uses `hypervkit_sys::{MsrAccess, ..}` (`mon/msr.rs:18`) | Stays in the monitor |
| Integration services into `-hv` | `services.rs` needs VMBus rings (`mon/services.rs:21`); `-hv` has no dependency and `-sys` dev-depends on it | Codec from `hv::ic` to `ic::proto`; engine and channel host to `ic::host` |
| Hypercall decoder into `-hv` | It drives the VMBus `Host` (`mon/hypercall.rs:11-13,221-251`) | `vmbus::host::hypercall`, using the constants crate |
| Multiboot code into `-boot` | Only part is partition-free in the needed sense: `multiboot_entry::entry32` returns `hypervkit_sys::Entry32` (`mon/multiboot_entry.rs:15-18`); `multiboot_boot.rs` also writes registers, maps memory and opens files | Layout, loading, SMP planning and GDT placement go to `-boot`; register conversion stays; file opening goes to `-blk` |
| storvsc is self-contained enough | Needs `BlockBackend` from `-virtio` (`mon/storvsc/disk.rs:63`); the file backend and path policy sit in `vm/config.rs` | New `hypervkit-blk` first |
| synthdev is a device crate as it is | The responders are; the wiring that makes them devices is in `vm/synthdev_wiring.rs` | Move wiring with them |
| vm/ needs one plug-in interface | VMBus devices already have one: `vmbus::probe::ProbeResponder`. The missing one is for port/MMIO devices | Two interfaces, section 4 |

Supported as proposed: `hypervkit-initrd`, `-storvsc`, `-synthdev` (as `-vmui`). Supervisor becomes a module of broker: only the broker uses it
(`hypervkit-broker/src/broker.rs:17`) and the design runs them as one service process (`docs/hypervkit-design.md` 3.1).

## 2. Names (do these first, one commit each)

**The rule.** Plain words; Microsoft's name where there is a real counterpart; no cosmetic renames.

- A facility has one crate, named after the facility, with `proto`, `types` (configuration and counters), `host` and `guest` modules. No `-protocol` or `-guest` crate and
  no `-netvsp` or `-storvsp` crate.
- VSP names stay on host types (`NetVsp*`, `StorVsp*`).
- Programs and libraries keep the names already decided (layering:271): `-worker` (host), `-client` (client), `-agent-linux`, `-agent-windows` (guest), `-winsys` (Win32).
  The design's `hvkit-frame` (D:523-531) becomes `-agent-protocol`; the CLI stays inside `hypervkit`.

Evidence for Microsoft names is PDB public symbols, searched as strings in the cache of `docs/ghidra-symbols-2026-12-20.md`. **VSC is the guest driver, VSP the host
provider.** The owner names the network and storage facilities `netvsc` and `storvsc`; today's netvsc crate and storvsc module answer the guest, so they are the host
side.

### Microsoft-aligned

| Crate | Holds | Why this name | Confidence |
|---|---|---|---|
| `-vmbus` (unchanged) | formats, host, guest | `vmbus.sys`: Microsoft's name for the facility | high |
| `-netvsc` (name kept) | formats, host (today's crate; `Netvsc*` types become `NetVsp*`), guest | `netvsc.sys` symbols `Nvsc*`; the guest's Linux driver calls its peer NetVSP (`docs/netvsc-from-kernel-image.md:224`). No host binary symbol: `vmswitch.sys` has no PDB in the cache | high (guest), medium-high (`NetVsp`) |
| `-storvsc` (from the module) | formats, host (`StorvscResponder`, `StorvscStats` become `StorVsp*`), guest | `storvsc.sys`: `VscStartIO`, `VscSrbCompletion`; `storvsp.sys`: `StorVspSendClientMediaNotification`, `VspAdapterHandleInquiry` | high |
| `-ic` | formats, host | `vmiccore`: `ICHeartbeatParent`, `ICShutdownParent`, `ICTransportVMBus` | high for "ic" |
| `-vmui` (from `synthdev`) | formats, host; type names unchanged | `VmUiDevices.dll`: `VideoDevice`, `SynthKeyboardDevice`, `SynthMouseDevice` | high for the family |
| `chipset` (unchanged) | host | `vmchipset.dll` | high |

Plain words elsewhere (`guestlink`, `agent-protocol`, `protocol`, `virtio`): no Microsoft counterpart was identified, or the present name is clear. The `Vsc*` type
renames are part of the split, not cosmetic: a `Netvsc*` type in a `host` module would name the wrong end. **Stay "vsc"** too: every mention of the guest's `netvsc.sys`,
`storvsc.sys`, `hv_netvsc`, `hv_storvsc`, and the tests `tests/netvsc_linux.rs`, `tests/storvsc_linux.rs`.

### Readability (no Microsoft evidence used)

| Current | Proposed | Why |
|---|---|---|
| `hypervkit-sys` | `hypervkit-whv` | It wraps the `WHv*` API of the Windows Hypervisor Platform (owner, 2026-12-23); "sys" does not say which system |
| (new) | `hypervkit-initrd`, `-mem`, `-blk` | Plain words |
| `hypervkit-supervisor` | module `broker::supervisor` | Section 1 |

`hypervkit-guestlink` keeps its name. It is the host relay; `-vsock` is a neutral name that would repeat the `netvsc` trap, and the one thing agents need from it, the
frame codec, moves to `-agent-protocol`.

Every other crate (`hv`, `machine` with its JSON reader inside, `protocol`, `netport`, `testkit`) and every monitor module and type name keeps its name, except the types
that leave for `netvsc` and `storvsc` above.

**Must not change:** class and instance GUID bytes, `WINDOWS_DISK_ID` (`hvworker-wdisk-0`, `mon/vm/config.rs:241`), INQUIRY vendor/product/revision, initrd marker
strings, report lines ("windows netvsc:"), CLI flags (`--netvsc-trailing-pad`), and `VmConfig` field and profile-text member names (`windows_netvsc`, `netvsc_*`: they are
in the goldens). Constants holding such values may be renamed.

## 3. Moves and what blocks each

| Target | Blocking uses found | Cut first |
|---|---|---|
| `-initrd` (`initrd`, `_net`, `_tty`) | `initrd.rs:155` `crate::pci_host::NET_MAC`. `_net:12` and `_tty:10` use only `initrd` | Literal MAC in the new crate; a monitor test asserts it equals `NET_MAC` |
| `-mem` (new, no deps) | Four guest-memory traits: `virtio/src/memory.rs:5`, `boot/src/elf.rs:98`, `nic-legacy/src/lib.rs:22`, `vmbus/src/ring.rs:12`; plus `StringMemory` and `storvsc.rs:219` `GuestWrite` | One trait; adapters `Mem`, `VirtioMem`, `LegacyMem`, `SysMemory`, `GuestStringMemory` collapse. Needed by section 4 |
| `-blk` (`BlockBackend`, memory backend; feature `file`) | `vm/config.rs:283-564`: path policy, `open_judged` (uses `hypervkit_sys::final_path_of_file`, `:494`), `ReadOnlyFile`; `vm/multiboot_boot.rs:738-922`: capped reads, `link_points_to_network` (`:831`), `ide_factory_from_file` | Move trait out of `virtio::blk` (re-export); file code to `-blk::file`, error text identical |
| `-storvsc` | `storvsc.rs:117`, `disk.rs:64` vmbus (fine); `storvsc.rs:121` `crate::vm::{ProbeResponderFactory, ProbeSpec}` (only re-exports of `vmbus::probe_spec`); `disk.rs:63` virtio | Wire formats to `proto` first; then import from vmbus and `-blk` into `host`. `DiskReporting` (`vm/config.rs:568-607`) goes to `types` |
| `-vmui` | `synthdev.rs:27`, `hid.rs:46`, `video.rs:44`: vmbus only. Video and HID layouts exist only as host builders inside the responders. Wiring: `vm/synthdev_wiring.rs:14` `offers::guid`, `:15` `DisplayReport`, `:16,140-202` `Request`/`WakeReason` | Layouts to `proto` first; `guid` to `vmbus::proto`; `DisplayReport` to `types`; input wakes through an `Arc<dyn Fn()>` |
| `-ic` | Host code sits in the constants crate: `hv/src/ic/engine.rs:91,471` (`HostPolicy`, `IcEngine`), `kvp.rs:382` (`KvpStore`), `timesync.rs:120` (`SystemClock`, `std::time` at `:23`). `services.rs:15` uses `vm`; `:16-21` hv and `Ring`, `PageMemory` | Codec and the `ClockSource` trait to `proto`, those three to `host` (one step: they use the codec); later `services.rs` and the four `vm` items to `host`; `vm` re-exports |
| `vmbus::host::hypercall` (with `status`) | `hypercall.rs:8-10`, `status.rs:9` hv constants | feature `host` adds `-hv` (which has no dependency); `guest` does not |
| `-boot` (multiboot) | `multiboot_entry.rs:15-18`; `multiboot_boot.rs:30` sys, `:31` virtio blk, `:499` `chipset_host::IOAPIC_BASE`, `:441` `impl RegisterWriter for Partition`, `:678-690` sys memory | `-mem`, `-blk`; pass IOAPIC base in; `-boot` returns its own `EntryState`; `entry32`, `RegisterWriter`, `Prepared::apply` stay |
| class GUIDs | In the monitor: `services.rs:26-45`, `storvsc.rs:125`, `vm/synthdev_wiring.rs:29-43`, `vm/offers.rs:63` (RDV) and the helper `guid` (`:12`). `netvsc/src/lib.rs:150` already sits in its crate | Each to its crate's `proto`; `guid` and the RDV class to `vmbus::proto`. A test pins the bytes |
| `-agent-protocol` | `guestlink/src/frame.rs` uses only `std`, but `guestlink` depends on `-virtio` and `-vmbus` (`Cargo.toml:10-12`) | Move the file (D:529-531). `CloseCause` carries a virtio `CloseReason` (`channel.rs:3`) and stays host |
| `-winsys`, `-term` | A client would link WHP and the monitor for console handling: raw mode is in `sys/src/console_mode.rs` (exported `sys/src/lib.rs:280`; `sys` links `WinHvPlatform`), the output filter in `mon/follow/terminal.rs:73`, the escape filter in the CLI binary (`hypervkit/src/serial_attach.rs:34`) | Raw mode to `-winsys` (WHP-free, holds its `unsafe`; D:150 already plans a second such crate); both filters to `-term` (no `unsafe`). Before `console_attach` is built |
| switch handle into netswitch | `netport/src/lib.rs` `SwitchHandle`, `SwitchPort`, `HostPort` (`:353`) | Move them; netswitch gains `Arc`/`Mutex` but no threads |

Not moved to crates (modules of the monitor): `chipset_host`, `virtio_pci`, `legacy_nic_bus`, `empty_pci`, `port_bus` and stubs (they exist to join one VM's devices;
`bus.rs:3-6`, `chipset_host.rs:68-70`), `msr_policy`, `framebuffer`, and the instruction emulation (`string_io.rs:34` needs the `Hypervisor` trait).

### When a shared part gets its own crate

A shared part is a module of its facility's crate unless one of these forces a crate: **(a)** a consumer needs the formats without either half; **(b)** the halves differ
in `no_std`/`std` or `unsafe` policy (lints are per crate); **(c)** Cargo must enforce the dependency direction; **(d)** separate publishing or versioning. A build with
no feature already gives `proto` alone, so (a) forces a crate only where no facility crate can supply that build. A `std` host half beside a `no_std` guest half does not
force one either: `#![no_std]` with `extern crate std` under `host` expresses it. A different lint table does.

| Case | Meets | Own crate? |
|---|---|---|
| `agent-protocol` | (a): agents need the frames, not the relay, which brings virtio and vmbus (`hypervkit-guestlink/Cargo.toml:10-12`). (b), expected: agents need `unsafe` or a binding crate (section 8), which the workspace lint forbids in `guestlink` | **yes** |
| `protocol` (control) | (a): `supervisor` and `broker` use it (their `Cargo.toml`; `broker/src/broker.rs:10-11`), and the planned client needs it without them | **yes**, as today |
| `hv` | (a): no halves; TLFS facts used by the monitor, the vmbus host's hypercall decoder and `sys` tests (`hypervkit-sys/Cargo.toml:21`) | **yes**, as today |
| `vmbus` | (a) literally: `guestlink` uses only formats (`hypervkit-guestlink/src/hvsock_wire.rs:34-37`), which the featureless build serves. (b) `std` only: host uses `std` (`host.rs:3`, `probe.rs:37`), guest planned `no_std` | no |
| `netvsc` | (b) `std` only: `Arc<Mutex>` in the host (`hypervkit-netvsc/src/link.rs:2`, `responder.rs:1`, `sink.rs:3`). `netport` needs the host half (`netport/src/lib.rs:31`) | no |
| `storvsc` | (b) `std` only (`mon/storvsc.rs:115`); no guest code yet | no |
| `ic` | none: no guest half planned; `sys` tests use the codec (`hypervkit-sys/tests/linux.rs:16`), served featureless | no |
| `vmui` | none: no guest half planned | no |
| `virtio`, `pci`, `chipset`, `nic-legacy`, network plumbing | none: host only; no shared part to take out (`testkit` is a test driver, already apart) | no change |
| `mem` | (a): every memory user needs the trait and it is no facility's | **yes** (section 3 table) |

No case meets (d): every workspace manifest has `publish = false`. None is given to (c): direction inside a crate is left to the text check; if that proves too weak, (c)
is the letter for splitting. A real guest driver's C ABI needs `unsafe`: a wrapper crate, by (b).
Reference only: another session read in OpenVMM's `Cargo.toml` files that it splits more (`netvsp_protocol` apart; `vmbus_core` under `vmbus_server`, `vmbus_client`).

### Protocol, host and guest crates

| Crate | `proto` (always) | feature `host` | feature `guest` |
|---|---|---|---|
| `-netvsc` | NVSP, RNDIS, class GUID, data framing | what `-netvsc` holds now, less the formats | NVSP driver (new) |
| `-storvsc` | `vstor_packet`, SCSI class GUID | the storage responder and disk | driver (new) |
| `-vmbus` | `message`, `synic`, `ring`, packet descriptor, version list, `guid` | `Host`, `probe`, `probe_spec`, `hypercall` | connection state (new) |
| `-ic` | negotiation, header, each service's messages, class GUIDs | engine, KVP store, channel host | none planned (OS drivers) |
| `-vmui` | video, keyboard, HID messages, class GUIDs | responders | none planned |

`-agent-protocol` (the agent frames) sits between `-guestlink` and the agents. Formats for balloon, vPCI, VMBus pipes and hvsocket, and the preconnection PDU, come later,
if a second side of each is taken on. **None** for saved state and dumps, WMI and HCS, virtual SMB and 9P (external protocols), or serial. **Nothing empty:** a crate,
module or feature is created by the step that gives it content.

The fake guest is for driving a host side through the whole exchange without a VM, as `testkit` does for virtio. It is pure and free of I/O: messages in, messages out,
and reads and writes of guest memory through the memory trait. **Limit:** a fake guest written from the same notes as the host cannot show that either matches real
Windows or Linux.

**What vmbus has and lacks for a guest** (`-vmbus` at `4af16ff` holds only the host state machine, `lib.rs:1-4`):

- **Present, usable from either end:** encoding guest messages and parsing host ones (`message.rs:286,498,650,702,731,831`); ring write, read and split, SynIC slot
  (`ring.rs:82,203,303`; `synic.rs`; used by the test fake, `tests/common/mod.rs:56,70`).
- **In host code, move to `proto`:** version list, `GPADL_FAILED`, `OPEN_REFUSED` (`host.rs:13,33,37`); `Packet::from_bytes` (`probe.rs:148`; the host's write type is
  `Reply`, `:184`); the transfer-page (type 7) and GPA-direct (type 9) bodies, which exist only in netvsc (`responder.rs:521,777-801`; layouts unconfirmed,
  `probe.rs:12-13`) and need both encode and parse.
- **Missing:** connection state (version walk, offers, GPADL handles, open, close, teardown, unload, rescind, release; only `Host` exists, `host.rs:228,579`); a page
  allocator; interrupt mask and pending-send size in `ring.rs` (a fake does not need them, a real driver would).
- **Starting material:** test-only fakes (`tests/common/mod.rs:16`, `tests/guest_conformance.rs:81`, netvsc `src/tests.rs:215`).

**`no_std`** for the facility crates without `host`, and for `-mem`: cheap as far as read, not compiled. `#![no_std]` with `alloc`, and `extern crate std` only under
`host`; `std::fmt` and `std::error` become `core` (`core::error::Error` is within MSRV 1.85); `SparseMemory` uses `HashMap` (`ring.rs:8,22`), so it takes `BTreeMap`. What
still stands in the way of Hurd: every API returns `Vec`, so an allocator and a panic handler are needed; a freestanding target; and a C ABI, which needs `unsafe` that
the workspace forbids. `-hv` is not `no_std` today (`hv/src/ic/timesync.rs:23`); it can be once `ic` leaves.

### CLI tools

Worth it: `-initrd` (list built-ins, write one to a cpio file, print its expected console markers; usable with any VMM) and `-boot` (inspect a bzImage or Multiboot
header, planned memory map, SMP tables; no partition). Later: `-machine` (print or check a profile's text form, once the form is accepted). Not worth it: `-vsock` (no
carrier outside a running monitor), `-netswitch`/`-netpeer` (in-process only by design), and `netvsc`, `storvsc`, `vmui`, `ic` (they need a guest channel; a packet-trace
replayer only if captures exist).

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
// VMBus devices: the existing vmbus::host::probe::ProbeResponder (on_packet, on_packet_with_memory, on_poll), plus
pub trait VmbusPlugin {
    fn offers(&mut self, wake: Waker) -> Vec<ProbeSpec>;     // ProbeSpec carries the factory
}
```

`vm/` holds `Vec<Box<dyn Device>>` in the order above (order is behaviour) and `Option<Box<dyn InterruptController>>`. A small `assemble` module, the only one naming
device types, builds them from `VmConfig`. VMBus plug-ins come from the `host` module of `netvsc`, `storvsc` and `vmui`, each switched on by a monitor feature;
`VmbusPlugin` lives in `vmbus::host`.

**What does not fit, and the handling:**
- `serve_port` writes into `PortBus`'s UART (COM1 merge, `chipset_host.rs:713-762`): replaced by `Cx::console`. Port `0x43` is also forwarded to the bus (`:768-777`): the
  assembly keeps that special case.
- NIC interrupt line into the PIC: `Cx::lines`.
- PCI devices need guest memory on MMIO but not on configuration ports; `Cx` always carries it.
- IC channels are not `ProbeResponder`s (they own both rings, deadlines, an engine): `ic::host` stays a named monitor service.
- Reserve, do not build: one sentence in the trait documentation for save and restore with a state version (`arch.snapshot.reserve`, `ROADMAP.md:193`), and one saying
  where a device emits output a client sees (the console tap now; display and input are reserved channels, `protocol/src/frame.rs:37-39`).
- MSRs and hypercalls have one handler each and no device claims them: no trait method. Microsoft's chipset has `IMsrEmulation`; add one only when a device needs it.
- SynIC posting and signalling (`vm/channels.rs`) stay in the monitor.
- Host input handles stay typed; a generic command channel buys nothing.
- `RunReport` is a typed struct built literally by tests: each device keeps a typed report and `assemble` copies it in. So `monitor.rs` still names report types; only
  behaviour is generic.
- Dynamic dispatch on port exits is what D4 tells us to measure first.

## 5. Graph after (normal dependencies, new names)

```text
(none)      mem*  hv  pci  chipset  netswitch  whv  initrd  machine  agent-protocol  term  winsys
vmbus*      -> mem                 [host: hv]        [guest: none]
netvsc*     -> vmbus               [host: vmbus/host]   [guest: vmbus/guest]
storvsc*    -> vmbus               [host: vmbus/host, blk]   [guest: vmbus/guest]
ic*         -> vmbus               [host: none]
vmui*       -> vmbus               [host: vmbus/host]
blk         -> mem                 [file: whv]
boot        -> mem
virtio      -> mem, blk, pci
nic-legacy  -> mem, pci
netport     -> netswitch           [virtio: virtio]  [netvsc: netvsc/host]
netpeer     -> netswitch
guestlink   -> virtio, vmbus
monitor     -> whv, mem, blk, boot, hv, vmbus/host, ic/host, netvsc, storvsc, vmui, pci, virtio, chipset, machine,
               term, initrd (dev)   (netvsc, storvsc, vmui: /host by monitor feature)   [nic-legacy]
hypervkit   -> monitor, initrd, whv, winsys, term   [netport, netpeer]
protocol -> machine; broker (with supervisor) -> protocol
later: client -> protocol, term, winsys; worker -> monitor, protocol; agent-* -> agent-protocol
```

`*` = `no_std` without `host`. `[feature: adds]`; `x/f` is dependency `x` with its feature `f`; unmarked entries are used with no feature. Role rules are under Sides.
Round-trip tests are integration tests of the facility crate with `required-features = ["host", "guest"]`; they need no dev edge.

`blk/file` needs `whv` today (`final_path_of_file`), and `blk` is common: that call moves to `winsys`, or `blk` becomes host. Decide at step 15.

## 6. Features

**Facility crates: `default = []`.** A featureless build is the formats; every consumer names its side in its own `Cargo.toml`, where the role check reads it; and a guest
consumer cannot pull in the host by forgetting `default-features = false`. The cost: `cargo test -p` with no flags covers only `proto` and skips tests that declare
`required-features`, so the gates below are explicit. **Programs default to everything:** monitor, CLI, `netport` (`virtio`, `netvsc`), so a plain build behaves as today.
`blk` has `file`, off by default.

**Types always, behaviour gated.** `VmConfig` and `RunReport` are identical in every build (the goldens render every field), so each facility crate keeps its `types`
unconditional. A build lacking a monitor feature refuses the setting at boot with a named error; flags still parse. Features are additive: none removes anything, and no
two exclude each other.

| Monitor feature (default on) | Gates | CLI effect |
|---|---|---|
| `storvsc` | `hypervkit-storvsc/host`, and the disk | `--windows-disk` refused |
| `netvsc` | `hypervkit-netvsc/host` | `--netvsc-trailing-pad` refused |
| `vmui` | `hypervkit-vmui/host`, display wiring | none (no flag) |
| `legacy-nic` | `nic-legacy`, `legacy_nic_bus` | NIC option refused |
| CLI `test-net` | `netport`, `netpeer`, `netsim` | `--net-switch`, `--net-peer`, `--net-dhcp` refused |

**Gate matrix.** Cargo unifies features over a workspace build, so a green workspace says nothing about one side alone.

- Workspace: the four gates with `--all-features` (test and doc included, so planned guest code is built).
- Per package and cell, always `-p <pkg> --no-default-features [--features ..]`: `clippy --all-targets -- -D warnings`, `test`, and `cargo +1.85 check --all-targets`.

| Package | Cells |
|---|---|
| `vmbus`, `netvsc`, `storvsc` | neither; `host`; `guest` (from step 31, 33, 35); `host,guest` |
| `ic`, `vmui` | neither; `host` |
| `blk` | neither; `file` |
| `netport` | neither; `virtio`; `netvsc`; both |
| `monitor` | default; none; `netvsc`, `storvsc`, `vmui`, `legacy-nic` each alone |
| `hypervkit` | default; none; `test-net` |

- **`no_std` proof:** `cargo check -p <pkg> --lib --no-default-features --target x86_64-unknown-none`, with no feature and with `guest` alone, for the facility crates;
  also `mem` and `agent-protocol` if the latter is made `no_std`. `--lib` keeps dev-dependencies from switching features on; a bare target fails where the host target
  would silently link `std`. `x86_64-unknown-none` is installed on this host (`rustup target list --installed`, 2026-12-23).

Add `-Features` to `scripts/gate.ps1` and the matrix to `.github/workflows/ci.yml`.

## 7. Steps

Every step is one commit and must pass, on a `git archive` copy with a fresh target directory and a quiet tree: fmt, clippy, test, doc, `cargo +1.85 check`, and from step
4 the matrix of section 6 for the cells that exist. Invariants for all: **guest-visible bytes unchanged; `linux_golden*`, `resolved_config`, profile-text and capabilities
goldens unedited**; test count not lower (counted with all features); no `#[ignore]` test run. Public API changes are expected, so test `use` lines may change and nothing
else in them. "LC" is `mon/../tests/layer_check.rs`. No `pub use` shims unless an outside consumer appears.

| # | Step | Proves beyond the common list | LC rows |
|---|---|---|---|
| 1 | roles and the feature table in LC (today's crates) | a deliberate guest-to-host edge and an unlisted crate or feature each fail | `ROLES`, `FEATURES` |
| 2 | sys to whv | `git diff -M` shows renames; `unsafe` still only there | `CRATES`, `L0_DEV_UPWARD`, pure-profile ban list |
| 3 | `-mem`, `no_std` | one trait; bounds tests (out of range, wrap) fail first when broken | +crate (Core) |
| 4 | vmbus: `proto` module (ring, packet descriptor, `guid`, RDV class), feature `host`, `no_std` | host tests move, unedited; featureless build on the bare target; a broken module rule fails | module rule; feature rows |
| 5 | netvsc: `proto`, `types`, `host`; types `NetVsp*`; type 7/9 bodies to `vmbus::proto` | INQUIRY/NVSP golden tests unchanged | `MODULE_ALLOW`, feature rows |
| 6 | new `-storvsc`: `proto` out of the monitor's `storvsc` module | SCSI reply bytes equal | +crate |
| 7 | new `-ic`: `hv::ic` codec to `proto`; engine, store, clock to `host` | `ic_conformance` moves unedited; `-hv` has no `ic` | +crate; `L0_DEV_UPWARD` |
| 8 | new `-vmui`: `proto` out of `synthdev` | video and HID message bytes pinned before, equal after | +crate |
| 9 | `-agent-protocol` from `guestlink/src/frame.rs` | frame tests move unedited | +crate |
| 10 | `-initrd` with CLI | cpio bytes of each built-in pinned before the move, equal after | +crate; -`initrd*` modules |
| 11 | `-blk` and `file` | `disk_open_hardening`, `input_policy` unchanged; error texts equal | +crate; -(`storvsc`,virtio) |
| 12 | storage responder and disk to `storvsc::host` | `fuzz2_disk`, storvsc tests move; matrix cells pass | -`storvsc` module; +(`vm`,crate), dated |
| 13 | channel host `services.rs` to `ic::host` | its tests move; matrix cells pass | -`services`; row replaced |
| 14 | responders to `vmui::host` | queue caps tests; matrix cells pass | -`synthdev`; `MODULE_ALLOW` row becomes the crate |
| 15 | `-winsys` (raw mode) and `-term` (filters) | filter and raw-mode tests move; neither names `whv` | +crates; `unsafe` rule names two crates |
| 16 | `vmbus::host::hypercall` | `survivors5_hypercall`, `survivors6_status` | -`hypercall` and its row |
| 17 | multiboot layout into `-boot`; `-boot` CLI | `multiboot_boot/tests` split, same count; entry registers equal | row `multiboot_entry` stays or goes |
| 18 | switch handle into netswitch | netpeer builds without virtio (`cargo tree`) | netpeer edge changes |
| 19 | supervisor into broker | `no_os.rs` covers both | -supervisor |
| 20 | **measure exit cost** on the recording `Hypervisor`; dated doc; owner sets the margin | the baseline exists | none |
| 21 | `Device` trait; adapters for stubs, PCI, legacy NIC (exit loop) | `exits/dispatch_tests` record identical call order; cost within margin | new module `assemble` |
| 22 | `InterruptController`, chipset behind it | `ide_irq`, `extint/tests` unedited | -(`vm`,`chipset_host`) |
| 23 | `VmbusPlugin` for storage, net, display | report text byte-identical on the fake run | -`vm` to device-crate rows |
| 24 | LC test: `vm/` names no device type outside `assemble` | fails when one is added | allow-list shrinks |
| 25-29 | one monitor or CLI feature per commit (`storvsc`, `netvsc`, `vmui`, `legacy-nic`, `test-net`) | the matrix; a refusal test per absent feature | feature rows |
| 30 | docs: `layout.md`, `AGENTS.md` (commands gain the matrix; no heading deleted), architecture note | stale-path grep | none |
| 31 | `vmbus::guest`: connection state | round trip with `vmbus::host::Host`: contact, offers, rescind, unload | feature `guest` row |
| 32 | `vmbus::guest`: GPADL, open, rings, page allocator, close | round trip with `Host` and a probe, packets both ways | none |
| 33 | `netvsc::guest`: NVSP, buffers, RNDIS, frames | unit tests; guest-only build on the bare target | feature `guest` row |
| 34 | netvsc round-trip test | handshake to a frame each way; fails when either side is broken | none |
| 35 | `storvsc::guest`: init, INQUIRY, capacity, reads | unit tests; guest-only build on the bare target | feature `guest` row |
| 36 | storvsc round-trip test | init to a disk read; a write is refused | none |

Steps 4 to 9 split the formats out before later steps reshape the host code around them. Steps 31 to 36 are the guest drivers; they need steps 4 to 6 (the disk round trip
also 12) and may run earlier. Each ends by updating the crate map. `-client`, `-worker` and the agents are not steps here: each appears with its design stage (D:470-473),
with content. Step 15 is due before the client's `console_attach`.

LC cannot see `super::` escapes or aliases (its own header), so step 24 is a text check, not proof. `MODULE_ALLOW` "only shrinks": steps 6 to 16 replace rows with new
ones, each with a dated reason.

### Later phase: GNU/Hurd guest interfaces

Possibly, after step 36. A Hurd driver would have to live inside the Hurd (gnumach or its userland drivers, likely C). So what these Rust crates can give it directly is
the wire-format reference and a test peer (the host side), unless Rust can be built into it, which is unexamined. Nothing in steps 1 to 36 depends on it. Agents are the
other kind of guest code (Sides) and do not wait for this.

## 8. Risks

- Partition behaviour is not covered by any gate here. Steps 21 to 23 can pass every test and still differ on real WHP; one owner-approved run after step 23 is advisable.
- Device order and the "claimed but returns `None`" MMIO rule are easy to lose; pin them before step 21.
- Feature-off and one-sided builds rot unless CI runs the matrix; it multiplies gate time (unmeasured). With `default = []`, a developer's plain `cargo test -p` on a
  facility crate skips both sides.
- Test files naming old paths are large (`vm/monitor_tests.rs` 5012 lines, `linux_golden.rs` 2134); concurrent agents will conflict. Do renames in one quiet window.
- Old names remain all over `docs/`; records keep them, with one path map added. Older `hypervkit-netvsc` mentions mean the host side.
- `-blk/file` pulls `-whv` into storage users who want files; whether `-whv` builds off Windows is unknown.
- A round trip between our two sides can agree on the same wrong layout (section 3).
- Agents need `unsafe` or a binding crate and a Linux target; the workspace forbids the first and gates on Windows only.

## 9. Open decisions for the owner

1. Accept the corrections of section 1 (no netpeer fold; MSR stays; `ic` a crate apart from `hv`)?
2. Section 3 reads (a) and (b) narrowly: `guestlink` needs vmbus formats alone, and three host halves are `std` beside a `no_std` guest, yet none of this splits a crate.
   Accept?
3. Programs default to all features on (plan), or synthetic devices or `test-net` off by default?
4. "Types always, behaviour gated" (plan), or gate the fields and accept different `RunReport` shapes?
5. Margin for the exit-cost measurement, and may one partition run follow step 23?
6. Which CLI tools: initrd and boot (plan)?
7. Does "guest" mean agents, our own drivers (Hurd, test guests), or both? If drivers for the Hurd, is building Rust into gnumach or its drivers to be examined?
8. Which clients: the control-protocol library and CLI only, or also a console viewer for Microsoft-run VMs (rdpkit), Windows' own management APIs (reverses D:601) and
   offline saved-state or dump reading?
9. Are snapshots and save/restore in scope? The design says never for now (D:91); `machinekit` proposes a per-device trait.
10. A management-only CLI would carry `-monitor` and `whv` inside `hypervkit`: a feature of that binary, or a binary of its own?
11. Agents: workspace members with a Linux target and one `unsafe` module each, or a separate workspace like `viewer`?

## 10. Not read

Comments were stripped from the monitor sources read. Most monitor module bodies, `vm/run_report.rs`, the inside of the other crates beyond manifests, `use` lines and
type names, `docs/control/` and most test files were not read or only searched; of `-vmbus` and `-netvsc` parts were read, of `storvsc.rs` its head. No symbol was looked
up in Ghidra; nothing was downloaded. Every dependency claim is from text search, so a `super::` or macro path may be missed, and nothing was compiled; the Cargo
behaviour that sections 3 and 6 rely on was not tried.

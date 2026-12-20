# hvworker

hvworker: a user-mode virtual machine monitor on the Windows Hypervisor Platform (WHP), written in Rust.

Status (2026-12-19): a research prototype, not a usable product. On the development host, with the owner's word in chat, it has
booted the host's WSL2 Linux kernel (read in place, never copied) in a WHP partition on one and on two virtual processors, shown it
the Hyper-V synthetic interface (SynIC, hypercall page) and a VMBus, and had an unmodified Linux `hv_utils` answer a heartbeat, a
time-sync and a shutdown exchange: the shutdown integration component negotiated version 3.2, the guest logged a graceful shutdown,
wrote the ACPI sleep control register at port 0x608 and printed `reboot: Power down`, and the run ended as `Ending::GuestPoweredOff`
(seen in two runs). A KVP channel is offered and opens, but the guest's `hv_kvp` does not read the negotiation until a userspace daemon registers
(`docs/kvp-investigation.md`, traced by disassembling the kernel image). Experiments E1 and E2 of that note ran on 2026-12-19 and
confirmed it: a small daemon in the initramfs registered through `/dev/vmbus/hv_kvp`, the guest then printed
`hv_utils: KVP IC version 4.0` and negotiated, forwarded the host's enumerate request to the daemon and, when the daemon left it
unanswered, failed it itself with status `0x80004005`. No real daemon has answered an enumerate, get or set, so no KVP data has
crossed. A PCI host bridge, a virtio-pci transport and a virtio console are attached to the
guest: it enumerated the device (`1af4:1043` at `00:03.0`), set `DRIVER_OK` and exchanged bytes with the host over `hvc0` through
MSI-X delivered with `WHvRequestInterrupt` (2026-12-19, 8 interrupts, none dropped). Two processors boot and exchange the
integration components (`Max logical packages: 1` after topology CPUID overrides), and the monitor loop is event-driven (one wake-up
in a 60 s run). Virtio network and balloon devices are attached by written tests whose runs `ROADMAP.md` does not itemise (three
devices on the bus draw a `genirq: Flags mismatch irq 4` line, see `docs/irq-clash-notes.md`); d3ca399 fixed the virtio-net review findings (the echo backend and its queues are capped, each service call has a work budget, features are frozen at FEATURES_OK, a used-ring failure asks for a device reset, refusals are counted), with `MAX_FRAME` (65 589 bytes) left as an owner decision; block and vsock device models exist
and are unit-tested only, as is a loopback relay for vsock connections (`hvworker-guestlink`) and a VMBus probe channel that
records what a guest writes to a channel of any class (`hvworker-vmbus`; attached to the monitor as `VmConfig::probe` since 430acb6,
with `RunReport::probe_log`, and reachable from the program as `--probe` since 7567e11). On 2026-12-19 a real guest was observed
through it: offered the SCSI and the network class GUIDs, the unmodified Linux `hv_storvsc` and `hv_netvsc` each opened the channel
and sent one packet (`docs/vmbus-observed.md`). The wire layouts of those two drivers were then read from the WSL2 kernel image
(`docs/storvsc-from-kernel-image.md`, `docs/netvsc-from-kernel-image.md`) and two responders were built on the probe
(library-only: the program's `--probe` has no responder option). Since f45322f a responder may read and write guest memory through
a bounded `ProbeMemory` (64 KiB per operation, 64 operations per call; f3c4f8d added a per-poll budget of 16 MiB and 1024
operations, counters by reason in `RunReport::probe_stats`, ring fences, reply back-pressure and a refusal of RAM that would overlap
the device windows, `VmError::RamOverlapsMmio`). **Storage:** the guest completes the storvsc init handshake and registers
`scsi host0`; with the absent-target answers (stage 2, an option of the responder) it scanned all 16 targets (port 0, path 0 to 7,
target 0 and 1), sending an INQUIRY and a REPORT LUNS to each, 32 commands, every one answered, and printed no device line (two
runs, 2026-12-19): no disk, no LUN, and that every target was found absent is inferred from the missing device line. With the stage 1
default the first INQUIRY goes unanswered. **Network:** the guest's NVSP init, buffer setups and its whole probe-time RNDIS sequence (nine
requests) are answered and accepted; in a run that opens the interface the guest sent a tenth request and then 52 data packets, each completed (2026-12-19).
That was an interface the guest could open and send on, not a NIC. Since then the netvsc responder was reviewed and fixed (2aa7bf6: the receive buffer is validated and scoped to its channel, section ownership is tracked, error paths complete the packet, a re-init resets the session; one review finding, a distinct `INIT_COMPLETE` failure status, was not done) and given a bounded frame path (8bc8fa4, library only): in one run of the ignored test (2026-12-19) the guest's frames reached a bounded sink (52 frames in the recorded run, none malformed) and two frames injected by the host were published and completed by the guest with status 1. **Still no NIC is claimed:** the guest's console shows no net device (no `eth0`, registration or link line), the test's init cannot say what the guest did with an injected frame, and nothing connects this netvsc path to a switch, a peer or a host network (the switched network a guest has used is the virtio-net one, below). `hvworker-netswitch` (8ae3e52) is a pure, bounded learning Ethernet switch (8 ports, a 256-entry MAC table); its table-overflow rule (evict) differs from the plan's (stop learning), flagged for the owner. Since then, first as libraries with in-memory tests only: `hvworker-netport` (c99d288) attaches the virtio-net and the netvsc models to the switch, `hvworker-netpeer` (707c32a) is an ARP, ICMP echo and DHCP peer that is one more switch port, f2b2cd4 fixed the review findings of the switch and the ports (a MAC move hold-down, a per-port table quota, a cap on group-addressed frames, delivery races, stale port ids), and 66a3610 lets `PciHost` take an external net backend (`PciHost::with_extras`) with a test of two hosts on one switch in one thread. f76a9bf then wired the virtio-net side into the monitor and the program: `--net-switch` puts the virtio network device on the switch (it adds the device itself and is refused together with `--net`, which is still the echo backend), `--net-peer <ipv4>` attaches the peer and `--net-dhcp <first>:<size>|off` sets its pool; the netvsc port (`NetvscPort`) is not wired into any run, only `SwitchBackend` is. With `--initrd builtin-net-probe` (48c7c0e, `hvworker_vm::initrd_net`, a static `/init` that sends raw frames) a real guest (the host's WSL2 kernel, `--net-switch --net-peer 10.0.2.2`, 1 vCPU, 256 MiB) sent an ARP request, a DHCP DISCOVER and an ICMP echo request through its virtio-net device and got an ARP reply, a DHCP OFFER and an echo reply from the peer through the switch (`docs/ethernet-nic-plan.md` section 16, 2026-12-19: one run of the program and three of the ignored test `crates/hvworker/tests/real_net_probe.rs`, the first two of which failed on a too strict frame-total assertion; those runs were made by another agent and not repeated for this file). **Not shown:** the DHCP REQUEST and ACK, the guest's own IP stack configuring an address, a guest other than the WSL2 kernel, a socket, tap or bridge to the host (the peer is in-process only), or a run longer than a few seconds. Whether two partitions may run in one process (needed for a two-guest run) is an open owner question. A design note, `docs/vmbus-storage-plan.md`, holds
the stages; `docs/windows-vmbus-needs.md` (b770633) records what a Windows guest would need and how little of it is sourced here. The review fixes of 29c1d00 bound the
monitor's outbox, VMBus log, integration-component ring reads and serial buffer, count what they drop in `RunReport`, and make
the VMBus host answer an OPEN of an unoffered relid or without a usable ring GPADL with `OPEN_REFUSED`. The chipset models (`hvworker-chipset`: I/O APIC, HPET,
RTC, 8259 PIC) are unit-tested, and an opt-in `VmConfig::chipset` attaches the I/O APIC, HPET and RTC to the monitor: the Linux
kernel then logs the I/O APIC and registers the RTC, and the irq 4 clash does not appear, but the HPET cannot be discovered (no
ACPI table layout in any source available here) and no interrupt delivery through the I/O APIC has been seen in a guest. Guest-controlled parsers have seeded hardening tests, which found and fixed several
arithmetic and size-bound bugs. There is no disk a guest can use (the virtio block model and the two VMBus responders stop short of one) and no host network (the virtio-net model reaches only the in-process switch and peer, with no socket, tap or bridge), no shell in the guest, no Windows guest (a plan only:
`docs/windows-guest-plan.md`). **Display (2026-12-19, `docs/graphics-plan.md`):** a boot-time linear framebuffer is built (721d691): `--framebuffer WxH` reserves the top of guest RAM (64 to 1920 by 64 to 1200, 32 bits per pixel, at most 16 MiB), describes it to the kernel through `screen_info` and an e820 reserved entry, and `--fb-snapshot <path.ppm>` and `--fb-every-secs N` write what the guest drew as a PPM (at most 8 files per run). The plan's section for that milestone records one guest run in which the unmodified WSL2 kernel bound `efifb` (`fb0: EFI VGA frame buffer device`) and drew its log, 56,764 non-black pixels in the snapshot, and a run with periodic snapshots; those runs were made by another agent, are not repeated here and their files are outside the repository. `scripts\view-snapshot.ps1` and `scripts\ppm2png.py` (5608b6e) convert a snapshot to PNG. There is no window, no stream and no input: the snapshot file is the only output. A virtio-gpu 2D device model exists (`hvworker-virtio::gpu`, 6efbc38) with unit and driver tests; `PciHost` carries it (66a3610) and f76a9bf wired it into the monitor and the program as `--gpu WxH` (64x64 to 1920x1200; `--fb-snapshot` then takes the GPU scanout once the guest has flushed it, else the boot framebuffer). In one run (WSL2 kernel, 25 s, `docs/graphics-plan.md` "CLI wiring of the virtio-gpu", made by another agent, not repeated here) the guest enumerated it (`[1af4:1050]` at `00:03.0`) and the generic `virtio-pci` code enabled the function; the installed kernel has no virtio-gpu driver, so nothing was drawn, no scanout was seen and no snapshot taken. `docs/boot-log-notes.md` (721d691) records what the first watched boots showed and what was changed for each guest-visible fault: an explicit MSR table (`crates/hvworker-vm/src/msr.rs`: three registers answered, every other MSR access faults with a `#GP` and is counted in the report), an empty PCI bus answered on ports 0xCF8 to 0xCFF when no PCI device is configured, and the concise end-of-run report (`--verbose` prints the long one). Its guest-side results (no `unchecked MSR access error` line, `PCI: Using configuration type 1`) come from logs outside the repository, not re-read for this file, and the meaning of the AMD registers is unconfirmed against an AMD document. da67142 made everything the program prints after a run from the guest's serial and console bytes pass the same filter as `--follow`. Two design notes of 2026-12-19 remain plans: `docs/ethernet-nic-plan.md` (backends, NIC models, milestones; sections 10 to 16 record the built switch wiring, the peer, the review fixes, the PciHost wiring, the monitor and command-line wiring, the peer review fixes and the first real exchange) and `docs/control-plane-design.md` (how hyperward could drive hvworker: a worker per VM behind a control pipe is recommended; nothing built or decided). `ROADMAP.md` holds every claim with the test that backs it. The `hvworker` program (`info`, `help`,
`run`, with flags for the console, net, balloon, shutdown, KVP, a built-in KVP daemon initramfs, VMBus probe channels and an `hvc0`
console preset, and since 712c29f `--follow` and `--timestamps`, a live console that shows only printable ASCII, since 721d691 `--verbose`, `--framebuffer`, `--fb-snapshot` and `--fb-every-secs`, since f76a9bf `--gpu`, `--net-switch`, `--net-peer` and `--net-dhcp`, and since 48c7c0e `--initrd builtin-net-probe`) parses its arguments under test; `crates/hvworker/tests/device_combinations.rs` parses every subset of nine device switches with the real parser (no partition).
`scripts\demo-boot.ps1` (712c29f) runs the binary on a guest: in a demo series on 2026-12-19, reported by the coordinating agent and read in the two newest of its git-ignored local logs, the WSL2 kernel 6.6.87.2 with the built-in sleeper initramfs powered off after about 35 s of guest time (serial only, no video, no disk, no network); no `run` from the binary is recorded with a console, a disk or a network. The workspace builds and its non-ignored tests passed on 2026-12-19 at
1687349 (1197 passed, 0 failed, 37 ignored, 13 crates, run from a `git archive HEAD` copy; 1109 and 36 at 66a3610, 931 at 712c29f; counts in `docs/layout.md`). The ignored real-guest tests that backed the storage and network
results above were run on 2026-12-19 by the coordinating agent and passed (the logs are kept outside the repository); nothing was run for this file. **Open owner questions** (nothing in this file decides them): the MSR unknown-read policy (an MSR read the platform used to answer silently now faults unless the table has it), two partitions in one process, the control-plane questions O1 to O10, the ten questions of the graphics plan's section 9, the `MAX_FRAME` cap of the virtio-net model, the path policy for `--fb-snapshot` (an existing file is replaced, a directory refused) and the viewer (a window or a stream; none exists). `docs/quickstart.md` walks a new clone through the build and the gates. Every crate is
`publish = false`.

Nothing in this repository starts a partition unless an ignored test is run on purpose (`PLAN.md` D3). Other people's VMs run on the
development host.

## Crates

See `docs/layout.md` for the map. In short: `hvworker-sys` is the only crate with `unsafe` (WHP bindings), `hvworker-vm` runs a guest,
and the rest are pure models with unit tests (`hvworker-hv`, `hvworker-vmbus`, `hvworker-boot`, `hvworker-pci`, `hvworker-virtio`,
`hvworker-chipset`, `hvworker-guestlink`, `hvworker-netswitch`) and two small crates that wire the switch to the device models (`hvworker-netport`, `hvworker-netpeer`); `hvworker` is the command-line program.

## Use

    cargo add hvworker    # after the first publish; the name is not yet reserved
    cargo run

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.

## Scripts

`scripts\gate.ps1` runs the four gates; `scripts\run-guest-tests.ps1` runs the ignored partition tests one at a time, only on purpose; `scripts\demo-boot.ps1 -IUnderstand` boots the WSL2 kernel once and shows the boot live; `scripts\view-snapshot.ps1 in.ppm out.png` converts a framebuffer snapshot (starts nothing). See `scripts/README.md`.

# Plan: a Linux guest on hvworker (P3 to P5)

Written 2026-12-17. Nothing here has been run. No download is needed: see the first section.

## The kernel is already on this host

`C:\Program Files\WSL\tools\` holds `kernel` (15,876,096 bytes), `initrd.img` (2,782,208 bytes), `init` and `modules.vhd`
(measured 2026-12-17, read-only). It is the kernel and initramfs the WSL2 utility VM boots. Its header (read at offsets
0x202 to 0x264 of the file) says: magic `HdrS`, boot protocol 0x20f, `setup_sects` 31, `loadflags` 0x01, `xloadflags` 0x3b,
`pref_address` 0x1000000, `init_size` 0x3bdb000, `handover_offset` 0xf1378b. The banner is inside the compressed payload,
so the kernel version and whether `CONFIG_HYPERV` and `hv_vmbus` are built in are **not yet known**; the first step finds out.

Rules for using it: read it, never write it, never copy it into any repository (AGENTS.md: no binaries in the tree), and load
it from its own path at run time. It is a Microsoft-built kernel for a Hyper-V guest, which is why VMBus support is likely.

Alternative if it lacks what we need: a guest image from a distribution. That is a download and needs the owner's yes with
source, filename and size. This plan does not ask for it.

## Step 1 result (2026-12-17, read-only, in memory)

The protected-mode payload (header fields `payload_offset` 0x2cc, `payload_length` 0xf079f0) is gzip. Decompressed in
memory (62,006,104 bytes, nothing written to disk) it reports `Linux version 6.6.87.2-microsoft-standard-WSL2` and carries
an embedded configuration (`IKCFG_ST`). Built in (`=y`): `CONFIG_HYPERV`, `HYPERV_UTILS`, `HYPERV_TIMER`, `HYPERV_BALLOON`,
`HYPERV_NET`, `HYPERV_STORAGE`, `HYPERV_KEYBOARD`, `HYPERV_VSOCKETS`, `PCI_HYPERV`, `HYPERV_IOMMU`, `HYPERVISOR_GUEST`,
`PARAVIRT`, `X86_X2APIC`, `RELOCATABLE`, `SERIAL_8250`, `SERIAL_8250_CONSOLE`, `BLK_DEV_INITRD`; and for the virtio
fallback `VIRTIO_MMIO`, `VIRTIO_PCI`, `VIRTIO_CONSOLE`, `VIRTIO_NET`, `VIRTIO_FS`, `VIRTIO_BALLOON`. A module only
(`=m`): `VIRTIO_BLK`, `VIRTIO_VSOCKETS`, `UIO_HV_GENERIC`. `CONFIG_PHYSICAL_START` is 0x1000000. `CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES` is
not set, so a virtio-mmio device needs a device tree or ACPI entry, not a command-line `virtio_mmio.device=`.

So the unknown "does this kernel have `hv_vmbus`" is answered yes: the VMBus bus driver is part of `CONFIG_HYPERV`, and the
utilities (`hv_utils`: heartbeat, KVP, shutdown, time sync) are built in. The VMBus driver is built into this kernel
because `CONFIG_HYPERV=y` is set. The same configuration has `CONFIG_ACPI=y`, `CONFIG_OF` not set and `CONFIG_X86_MPPARSE` not
set, so **the guest finds its processors and the VMBus device only through ACPI tables**: step 2 must also build an RSDP, a
MADT (local APIC entries), a FADT and a DSDT that declares the VMBus device (the 2012 requirements paper names the ACPI
device; the exact `_HID` and resources are to be read from it, S10, not from memory). This adds work to step 2, which is
now the largest step. `CONFIG_EFI=y` is set as well, but a direct 64-bit boot-protocol entry does not need EFI.

## Step 2 progress (2026-12-17)

`crates/hvworker-boot` now holds the bzImage setup-header reader and the ACPI table builder (RSDP, XSDT, FADT, MADT, DSDT with
the VMBus device), with 9 unit tests. The ACPI layouts were read from ACPI 6.6 through the `uefi` tools; the header offsets
and the "VMBus" id string come from the host kernel image. **Left in step 2:** the `boot_params` (zero page) writer with
the e820 map, the command line and the initramfs fields, the GDT, identity page tables and the 64-bit entry. These offsets
are in the Linux boot protocol document, which is not in the local sources, and the plan does not take them from memory:
fetching it (kernel.org documentation, a download) needs the owner's yes with source, filename and size, or it can be read
from the kernel image's own header fields only as far as step 1 did.

## Step 2 result (2026-12-17)

With the kernel.org boot protocol files fetched (`docs/sources.md` S12), `hvworker-boot::boot::plan` lays out the whole guest
memory image and the entry state; 16 tests check it against those files. Still not run in a partition. The loader fields
it writes: `type_of_loader` 0xFF, `ramdisk_image`, `ramdisk_size`, `cmd_line_ptr`, `acpi_rsdp_addr`, `e820_entries` and the
table. The next step is the runner: copy the segments into `GuestMemory`, set the registers (CR0, CR3, CR4, EFER, CS, DS, ES,
SS, GDTR, RSI, RIP; the WHP register numbers are still to be read from `WinHvPlatformDefs.h`), add a 16550 on port 0x3F8, run
with a wall-clock limit and read what the kernel prints.

## First boot result (2026-12-17)

Steps 3 to 5 are done in part by `crates/hvworker-sys/tests/linux.rs` (ignored test, 60 s limit): the planned memory image is
copied into a 256 MiB `GuestMemory`, the 64-bit entry state is set, port I/O exits feed a 16550 on 0x3F8 and a small 8254
channel 2 plus CMOS, and hypercall exits are answered with success. Log: 232 lines of kernel output in the scratch folder
(not in the repository). What it showed:

- The kernel accepts our tables and our DSDT (ACPI interpreter enabled, AML loaded).
- Hyper-V is detected through the CPUID leaves and MSRs the partition properties give it.
- Timing needs help: with no PIT tick source and no frequency MSRs the kernel hangs in TSC calibration, then in the delay
  loop; `tsc_early_khz=3000000 lpj=12000000` gets past both. A real answer is to offer the frequency MSRs (misc bit 8) if the
  hypervisor can, or to emulate a timer.
- Harmless AMD MSR errors (`0xc0010140`, `0xc001001f`) come from the host CPU being AMD.
- No PCI (expected): `PCI: Fatal: No config space access function found`.
- **VMBus:** the guest's first message is HvPostMessage with connection id 4 carrying INITIATE_CONTACT for version 5.3. We
  answered the hypercall but sent no VERSION_RESPONSE through the SynIC slot, so the guest waits. That reply, the offers
  and the GPADL handling are the next work (step 6).

## VMBus handshake result (2026-12-17)

The test now keeps a queue of host channel messages and posts them to SINT 2 after each guest HvPostMessage. The guest
accepted the sequence version response, one heartbeat offer, all-offers-delivered, GPADL created and open result (see
`ROADMAP.md` row `guest.linux`). Observations: a post made while the guest still holds the previous message in the slot
fails with an HRESULT and succeeded when retried after the next hypercall, so a real runner needs a retry on the guest's
message-slot-free signal (end of message) rather than on hypercalls; the guest reads the offer's relid, dedicated-interrupt
bit and connection id from the layout in `docs/vmbus-observed.md`. The WSL initrd's `init` kills the kernel, so the next
step needs an initrd of our own with a minimal init (a written file, not downloaded).

## IC exchange result (2026-12-18)

Guest ring layout seen: the GPADL held 8 pages, the OPEN's downstream offset was 4, so the first four pages are the guest's send
ring (header plus three data pages) and the last four its receive ring, as `docs/vmbus-observed.md` says. The host wrote
inband packets (type 6, data offset 2, 8-byte trailer holding the old write index) and the guest read them. Waking the guest:
posting a SynIC message raised the interrupt but the guest saw no data, because the event-flag page is the hypervisor's;
`WHvSignalVirtualProcessorSynicEvent(vp, sint 2, flag = relid)` sets the bit and interrupts in one call. The negotiation
carried frame versions 1.0 and 3.0 and message version 3.0; the guest answered and then answered a heartbeat. The guest's own
signals to the host were not needed because the host polls.

## Correction: the pipe header (2026-12-18)

IC messages on a ring carry an 8-byte pipe header before the 0x14-byte IC header: u32 flags (1) and u32 message size. The first
exchange left it out and the guest answered anyway, but from shifted offsets, which made the recorded reply look odd (frame 1.3,
flags 3). With the header the heartbeat reply is flags 5 and sequence number plus one, which the ignored test asserts. The test now
uses the `hvworker-vmbus` and `hvworker-hv::ic` crates instead of its own copies.

## Crates added 2026-12-19

`hvworker-vm` holds the device models (16550, PIT, CMOS stub), the port bus, the hypercall decoder, the IC service state machines
and a `Vm` runner extracted from the `hvworker-sys` Linux test; 41 unit tests need no partition, and its ignored test repeated the
prototype's assertions on 2026-12-19 (heartbeat reply 2, time-sync status 0, four HvSignalEvent, 60 s, one partition). It accepts
one processor only. `hvworker-virtio` is a pure virtio-mmio v2 register window, split-virtqueue code and an entropy device with
a test driver (47 tests); it is not wired to a guest, and how an x86 guest finds MMIO devices is still open (`src.virtio`).

## Later the same day (2026-12-19)

This section supersedes the two sentences above where they differ; the text above is kept as written. `hvworker-vm` now accepts 1 to 8
processors (its two-processor ignored test has no recorded run; the prototype in `hvworker-sys` did boot two, see `docs/smp-plan.md`,
result section). `hvworker-pci` models a PCI bus, `hvworker-virtio` gained a console device and the virtio-pci transport, and
`hvworker-boot` can declare a PCI host bridge; `hvworker-sys` binds `WHvRequestInterrupt` and decodes memory-access exits. None of that
has yet run against a guest: the ignored test `hvworker-vm/tests/linux.rs::pci_console_binds_and_carries_data` has no recorded run.
`ROADMAP.md` rows `sys.smp`, `boot.pci`, `dev.virtio`, `dev.virtio.attach` and `vm.runner` carry the status.

## Later still (2026-12-19)

This section supersedes the paragraph above where they differ; that text is kept as written. All from run logs and `git log` of the day.

- **PCI console attached and run.** `pci_console_binds_and_carries_data` passed: the guest enumerated `0000:00:03.0 [1af4:1043]`,
  assigned its BAR, the console reached `DRIVER_OK`, bytes crossed both ways over `hvc0`, 8 MSI-X interrupts were delivered and none
  dropped (`dev.virtio.attach`, `boot.pci`, `sys.interrupt`). A used-ring `avail_event` bug found on the way was fixed (eb28aaf).
- **Two processors through `hvworker-vm`.** `two_processors_boot_and_exchange_ic` passed with `Brought up 1 node, 2 CPUs` and, after the
  topology CPUID overrides (683cc20), `Max logical packages: 1` (`sys.smp`, `smp.apicid`; `docs/smp-plan.md`, `docs/apic-id-notes.md`
  section 10).
- **Event-driven loop.** A 60 s run now makes one wake-up instead of about 1200 ticks; two named polls remain (`vm.eventloop`).
- **More device models.** `hvworker-virtio` has balloon, net, block and vsock models (unit and driver tests only for block and vsock;
  net and balloon are attached to a guest by written tests, see `vm.config`). The `hvworker` program exists (`cli.hvworker`).
- **KVP and shutdown** (step 7): codecs and a `KvpStore` are written in `hvworker-hv::ic` with unconfirmed layouts and are not offered
  to a guest (`ic.kvp-shutdown`).

## Steps, each with what proves it

1. **Read the kernel's configuration.** The version string and `CONFIG_HYPERV*` come from the compressed payload
   (`scripts/extract-ikconfig` style: decompress the payload in memory, search for `IKCFG_ST` and the banner) or, if that
   is absent, from `modules.vhd`. Proof: a recorded version and the symbols `hv_vmbus`, `hv_utils` as built in or module.
2. **Boot protocol loader (pure Rust, `hvworker-hv` or a new `hvworker-boot` crate, no unsafe).** Parse the setup header,
   place the protected-mode kernel at `pref_address`, build `boot_params` (command line, initrd address and size,
   a memory map with RAM and the SynIC pages as reserved), a GDT, identity page tables and 64-bit entry at the
   64-bit entry point (offset 0x200 into the protected-mode image). Proof: unit tests on the header parse and the
   boot-params bytes against the documented layout (read from the Linux boot protocol document in the local copies, S10).
3. **Serial console.** Emulate a 16550 at port 0x3F8 through I/O exits (WHP delivers port I/O as exit reason 2, already
   proven). Proof: the kernel prints its banner on the host console with `console=ttyS0`.
4. **Hyper-V interface for the guest.** Set the partition properties proven in `ROADMAP.md` `feas.synic`: xApic emulation,
   synthetic feature mask 0x1f3 (add bits only after testing), hypercall and unknown-SynIC-connection exits (`0x420`).
   Proof: the guest log shows `Hypervisor detected: Microsoft Hyper-V`.
5. **Handle the exits.** `HvPostMessage` (0x5C) and `HvSignalEvent` (0x5D) as hypercall exits, MSR exits as needed, and
   `WHvPostVirtualProcessorSynicMessage` for host to guest messages. Proof: the guest sends `INITIATE_CONTACT` (channel
   message type 14 in `docs/vmbus-observed.md`) and the host sees it.
6. **VMBus handshake and one offer.** Reply with the version response, send one channel offer (class GUID of the
   heartbeat service), let the guest open the channel through GPADL messages. Proof: `hv_utils` logs the heartbeat
   channel as opened and the host reads a heartbeat message from the ring.
7. **Integration components.** Use `src/HyperWard.Guest/Ic/` in the hyperward worktree (codec, 19 tests) as the reference
   for the IC header and the KVP and shutdown payloads. Proof: a KVP exchange and a shutdown request against the
   real `hv_utils`.

## What is unknown and may stop the plan

- ~~Whether this kernel has `hv_vmbus` at all~~: answered yes in step 1 (see above); how it finds VMBus (ACPI) is open.
- Event signalling: whether the guest uses monitor pages, `HvSignalEvent` with the connection id from the offer, or
  both (`docs/vmbus-observed.md`, Unknown). Step 5 shows it.
- Whether the guest needs a host timer source (synthetic timers, time reference counter) to boot: the feature mask may
  need `AccessPartitionReferenceCounter` and the timer bits; bit 4 and the timers were accepted in the tests, the
  reference counter and TSC page were not tried.
- Running a partition beside the existing VMs (`feas.coexist`): no evidence of a conflict in 20+ short runs, but a guest
  that runs for minutes with real memory has not been tried.

## Host safety for the first boot

One partition, one virtual processor, at most 256 MiB of guest memory taken with `VirtualAlloc` and freed on drop, a
wall-clock limit on every run (the `run_bounded` helper already cancels), no network, no disk, no elevation. The
processes of the existing VMs are compared before and after, as in every run so far. No existing VM, service
or setting is touched.

## What needs the owner

- The go-ahead to boot this kernel in a partition (step 3 onward). Reading the kernel file (step 1, 2) needs none.
- A yes with source, filename and size if a distribution image is wanted instead.

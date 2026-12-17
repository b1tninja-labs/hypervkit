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

- Whether this kernel has `hv_vmbus` at all (step 1).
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
processes of the existing VMs are compared before and after, as in every run so far. No existing VM, service, TPM
or setting is touched.

## What needs the owner

- The go-ahead to boot this kernel in a partition (step 3 onward). Reading the kernel file (step 1, 2) needs none.
- A yes with source, filename and size if a distribution image is wanted instead.

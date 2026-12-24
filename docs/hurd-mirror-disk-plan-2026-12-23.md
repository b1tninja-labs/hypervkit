# Plan: what the Hurd guest needs after `netcfg` (a mirror, a disk) (2026-12-23)

A plan only: no code, no run, nothing downloaded. It follows `docs/targets/legacy.md` 16.67 and does not replace
`docs/hurd-plan.md`; row names are that plan's. A statement not read from the tree or a named source is **unconfirmed**.

## Where the guest is

A one-processor run with `--multiboot-smp-tables` and `--legacy-nic ne2000` gets a DHCP lease and reaches "Choose a mirror of the
Debian archive" (16.67). To go further the installer needs packages to fetch and a disk to install onto. Neither exists: the peer
answers ARP, ICMP echo and DHCP only (`hypervkit-netpeer`), and the IDE disk is opened read-only.

## The point of the exercise

The ladder's headline is a `login:` prompt (R8, `hurd.boot.login`), not a finished installation. A preinstalled disk image reaches
it with no mirror and no installer. Debian publishes one for Hurd (`debian-hurd.img.tar.xz`, named in the search results for the
[Debian GNU/Hurd CD page](https://www.debian.org/ports/hurd/hurd-cd.en.html) and
[news page](https://www.debian.org/ports/hurd/hurd-news); the pages themselves were not read, and the size is **unconfirmed**).

## Options

| | What | New code | What it needs from the owner | Main risk |
|---|---|---|---|---|
| **A (recommended)** | Boot a preinstalled image on the IDE model: read-only first (R7, policy P1), then writes kept in RAM (R8, policy P2) | a bounded copy-on-write `BlockBackend` in `hypervkit-blk`, and a flag to select it | a copy of an image, outside `D:\hurd`; approval for runs | the image's own boot setup (kernel, root name, disk driver) may differ from the three files used so far |
| B | Finish the installer from media that carries packages | an ATAPI CD drive or a second disk the installer accepts; persistent writes (P3) | media download; a decision to allow writing a file | most device work; `hurd-plan.md` forbids P3 without its own decision |
| C | The peer serves the mirror: DNS, TCP and HTTP from a local directory | a TCP and HTTP server in `hypervkit-netpeer`, all guest-fed input | the package files (a large download); B's disk as well | a large hostile-input surface in code that is now small |
| D | Give the guest a route to the real network | a user-mode NAT on the host | a change to the "no external network" rule | not recommended |

C and D do not remove the need for a disk, so both cost more than B.

## Steps for option A

1. **Overlay backend (no run, no decision needed beyond saying yes to the code).** A wrapper over any `BlockBackend`: reads come
   from the file unless the sector was written; writes go to a map in memory; `read_only` is false; a write past the cap fails, and
   the ATA model already turns a refused write into `ERR` and `ABRT`. The cap is the host's choice (`hurd-plan.md` 6.2 proposes
   64 MiB) with a saturating counter in the run report for refused writes. The file is still opened read-only and never written.
   Tests: read-through, overwrite, the cap, a multi-sector write that crosses the cap, and one that fails first.
2. **Flag.** A choice between read-only (default) and RAM writes on `--ide-disk`. The name is an owner question (Q11); the plan
   proposed `--ide-write ro|ram`. The default stays byte-identical and the resolved-configuration goldens are regenerated.
3. **R7 run, read-only.** `--multiboot-kernel`, the two server modules with `root=` naming the image's partition, `--legacy-irq`,
   `--multiboot-smp-tables`, `--ide-disk`, and `--ide-compat legacy` if the old probe commands appear. Pass: `ext2fs` reads the
   root. gnumach's IDE driver and `ext2fs` have already read a generated disk on a real partition (16.13), so the unknown is the image.
4. **R8 run, RAM writes.** Pass: `login:` on the serial console.

## Owner decisions

1. Option A, or another.
2. The image: download Debian's preinstalled one (the file name, source and size would be put to you first), or supply a copy you
   already have. D: had about 17 to 32 GB free during the 2026-12-23 runs; an unpacked image of several GB fits, but not many of them.
3. The RAM overlay cap (proposed 64 MiB) and the flag name.
4. Each partition run, as before.

## Built (2026-12-23, later the same day)

The owner's word in chat: build options A to D, the guest is a VM and needs network cards, external network access does
not matter, and a LAN option is wanted. That replaces, for these opt-in flags, the "no external network" part of the run
envelope and the "not recommended" on option D above. Npcap bridging was started and dropped at the owner's word.

| Option | Flags |
|---|---|
| A | `--ide-disk <image> --ide-write ram` (at most 64 MiB of written sectors; the file is not written) |
| B | `--ide-cdrom <iso>`, `--ide-write file` (**modifies the image file**) |
| C | `--net-mirror <dir>`, `--net-mirror-name`, `--net-mirror-port`, with `--net-peer` |
| D | `--net-nat` with `--net-switch`; `--net-nat-allow-private` for the private LAN; `--net-nat-dns` |

The NAT refuses the host's loopback and own addresses, and private ranges unless allowed. No guest has used any of these,
the ATAPI behaviour is from memory, and no image or ISO has been downloaded. Each partition run still needs the owner's word.

## The image (2026-12-24)

`debian-hurd-i386-20260314.img` (4,194,304,000 bytes, the `.tar.xz` checked against Debian's `SHA512SUMS`), in
`C:\hurd-images`, outside the tree. Read from it, without a run: partition 1 is swap, partition 2 is ext2 (the root,
`hd0s2`). Its GRUB entry boots five modules (`pci-arbiter.static`, `acpi.static`, `rumpdisk.static`,
`ext2fs.static`, `ld.so.1 /hurd/exec`) with `root=part:2:device:hd0`. `rumpdisk` probably needs a PCI disk controller,
which the IDE model is not (**unconfirmed**). The kernel has the in-kernel IDE driver's messages, so the first run tries
the two-module form of `targets/legacy.md` 16.11 with `root=device:hd0s2`, the kernel, `ext2fs.static` and `exec.static`
copied out of the image into `C:\hurd-images\boot`, and `--ide-write ram`.

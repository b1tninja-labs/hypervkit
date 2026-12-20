# Plan: a display and input for the guest (frame buffer, virtio-gpu, Hyper-V synthetic video)

Written 2026-12-19. A research note. Nothing here was run: no partition, no VM, no Hyper-V script, no build, no test, no
download, and no file other than this one was written or committed. The kernel image of section 5 was read read-only into
memory by a script in the session scratchpad (outside the repository); nothing from it was written to disk, and it was never run
or modified. Question answered: what is needed for the guest to see a display and for the host to show it? (This paragraph describes the session that wrote sections 0 to 10. The later sections record built parts and guest runs by other agents, each with its own account of what ran; where a later section contradicts a sentence of the earlier ones, the later one is newer. Status at 1687349, 2026-12-19: the boot framebuffer and the virtio-gpu model are built and reachable from the program as `--framebuffer` and `--gpu`; a guest has drawn on the boot framebuffer and has enumerated the virtio-gpu function but not driven it.)

## 0. How to read the claims

| Tag | Meaning |
|---|---|
| `[src: ref]` | read on 2026-12-19 through the `primarysource` tools; the ref is the one the tool printed |
| `[repo: path]` | read in this repository on 2026-12-19 (working tree, other agents' uncommitted edits present) |
| `[img]` | read from the bytes of the WSL kernel image, section 5 (read only, in memory) |
| `[boot-h]` | read in `bootparam.h` of kernel.org tag `v6.6`, the copy in the session scratchpad that `docs/sources.md` row S12 records (a fetched file, not the catalogue) |
| **unconfirmed** | author's general knowledge or inference; no source read in this session. Collected in section 8 |

Tools of this session: `virtio_*`, `uefi_*`, `tianocore_*`, `openspecs_*`, `msdocs_*` exist and were used. **`linuxhv` and
`linuxdoc` do not exist in this session's tool list** (the `ps-hvsources` branch that serves them is not merged here, per
`docs/sources.md` S12), so nothing about Linux driver internals (`screen_info` layout, `hyperv_fb`, `hyperv_drm`, `efifb`
matching rules) is catalogue-backed; each such statement is **unconfirmed**. Figures marked "chosen, not observed" are the
host's choice, in the sense of `AGENTS.md`; none was measured.

## 1. What exists today

- No video device, no keyboard controller and no pointer device is modelled `[repo: docs/control-plane-design.md §2]`. The port
  bus answers all ones for anything but the 16550, the PIT stub and the CMOS stub `[repo: docs/windows-guest-plan.md §1]`, so
  there is no i8042 and no VGA register file.
- The boot plan writes the zero page (`boot_params`) from a zeroed page: it copies the setup header bytes 0x1f1 to 0x202 and the
  byte at 0x201 from the image, then sets `type_of_loader` (0x210), `ramdisk_image` (0x218), `ramdisk_size` (0x21c),
  `cmd_line_ptr` (0x228), `acpi_rsdp_addr` (0x070), `e820_entries` (0x1e8) and the e820 table (0x2d0)
  `[repo: crates/hvworker-boot/src/boot.rs:266-292]`. The `screen_info` block at offset 0x000 of the zero page `[boot-h:
  "struct screen_info screen_info; /* 0x000 */"]` is therefore all zero today, which is the "no video" state (**unconfirmed**
  that a zero `orig_video_isVGA` makes the kernel register no firmware framebuffer: the Linux source was not read).
- The e820 map has five entries: RAM 0x1000..0x9F000, reserved 0xA0000..ACPI_BASE (0xE0000), ACPI, reserved to 1 MiB, and one RAM
  block from 1 MiB to `ram` `[repo: boot.rs:277-286]`. The boot plan accepts `ram` up to 4 GiB; the monitor refuses RAM past
  `ram_limit` = 0xC000_0000 with a PCI device and 0xFEC0_0000 without (`VmError::RamOverlapsMmio`) `[repo: AGENTS.md]`. PCI
  32-bit windows start at `MEM32_BASE` 0xC000_0000 (256 MiB long) and 64-bit at `MEM64_BASE` 0x40_0000_0000
  `[repo: crates/hvworker-vm/src/pci_host.rs:40-46]`.
- Guest RAM is one block the monitor maps; a device model sees it through `GuestMemory::read/write(gpa, buf)` that return
  `false` when any part is not backed, and every access in `hvworker-virtio` goes through `read_checked`/`write_checked`, which
  refuse a range that wraps the address space `[repo: crates/hvworker-virtio/src/memory.rs]`.
- The virtio transport exists: virtio-mmio v2 and a PCI transport (`VirtioPciDevice<D>`) over a `VirtioDevice` trait
  (`device_id`, `device_features`, `queue_max`, `config`, `pci_class`, `config_write`, `reset`, `service(queue, q, mem) -> Served`
  with `notify`, `needs_reset`, `more_work`) `[repo: crates/hvworker-virtio/src/device.rs]`. Devices today: rng, console, block,
  net, vsock, balloon `[repo: lib.rs]`. A PCI slot table in `pci_host.rs` seats console, net and balloon (`CONSOLE_SLOT` is the
  first device slot, 3; since 66a3610 a GPU takes the slot after them, see "PciHost wiring of the virtio-gpu model").
- The control-plane design reserves "later: `display` (framebuffer) and `input` channels as further named streams, announced in
  `hello.channels`" and states nothing exists for them `[repo: docs/control-plane-design.md §9.1, §2]`. It is a design only; the
  control protocol is not implemented.
- Guest kernel in use is the WSL2 one (6.6.87.2); its relevant configuration is section 5.

## 2. Options for the display

### 2.1 Option A: a boot-time linear framebuffer through `screen_info`, in a host-reserved RAM region

What it is. The host reserves a block of guest-physical memory, tells the kernel about it in the zero page, and the kernel's
firmware-framebuffer driver (efifb or vesafb) draws into it. The host's viewer reads the same bytes. No device, no queue, no
interrupt, no driver other than what the kernel already has.

What the host must do (all **unconfirmed** as to exact Linux behaviour; the source was not read):

1. Fill `screen_info` at zero-page offset 0x000 (64 bytes `[boot-h: next field `apm_bios_info` is at 0x040]`). The field layout
   is from general knowledge: `orig_video_isVGA` (the type tag: a value naming "EFI" selects efifb, one naming "VESA linear"
   selects vesafb), `lfb_width`, `lfb_height`, `lfb_depth`, `lfb_base`, `lfb_size`, `lfb_linelength` and the red/green/blue
   size and position bytes, plus an extended high-address word for a base above 4 GiB. **Unconfirmed**; read `screen_info.h`
   of v6.6 before writing the offsets, and test them with the byte-for-byte method `boot.rs` already uses for the setup header.
2. Choose a place for the framebuffer. Two candidates: (i) carve the top of RAM: end the main e820 RAM entry early and add a
   reserved entry for the framebuffer, so the framebuffer is ordinary mapped guest RAM that the monitor can read directly from the
   host side; (ii) put it in the gap between the top of RAM and 0xC000_0000 (when `ram` is under 3 GiB) as an e820 reserved
   range backed by an extra mapping. (i) needs no new mapping and keeps one memory block. With 256 MiB (the approved envelope) both
   fit. **Unconfirmed**: that the kernel accepts a framebuffer that lies in e820 reserved memory and whether it needs the range to
   be absent from RAM (it remaps it itself in the drivers' normal path, from general knowledge).
3. Add a command-line argument if the driver needs one (for instance a console on the virtual terminal). The command line is built
   by the caller (`--cmdline`, `--cmdline-append`); a `console=tty0` style addition is **unconfirmed** as to need.

What the guest sees. A dumb framebuffer: it cannot change resolution, there is no scanout, no flush, no cursor and no vblank.
The guest just writes pixels. This is the same model UEFI's GOP gives an OS after boot (section 2.5).

What it costs in the host: the viewer polls guest RAM and has no notification that the guest wrote anything. A fixed refresh
(chosen, section 6) and a compare against the last copy are the only way to tell what changed.

Fit with the installed kernel: `CONFIG_FB_EFI=y`, `CONFIG_FB_VESA=y`, `CONFIG_SYSFB=y`, `CONFIG_FRAMEBUFFER_CONSOLE=y`,
`CONFIG_FB=y` `[img]`, so this option needs no new kernel (section 5). `CONFIG_FB_SIMPLE` and `CONFIG_DRM_SIMPLEDRM` are not set
`[img]`, so a device-tree-style "simple-framebuffer" description is not usable with this kernel (and an x86 zero page has no
device tree anyway; **unconfirmed**).

### 2.2 Option B: virtio-gpu in 2D mode on the existing virtio transport

Device ID 16; two virtqueues, 0 = controlq and 1 = cursorq `[src: virtio:virtio-1.4§5.7.1, §5.7.2]`. Feature bits: VIRGL (0), EDID (1),
RESOURCE_UUID (2), RESOURCE_BLOB (3), CONTEXT_INIT (4), BLOB_ALIGNMENT (5) `[src: virtio:virtio-1.4§5.7.3]`; a 2D-only device offers
none of the 3D ones, and EDID is optional. Configuration space: `events_read`, `events_clear`, `num_scanouts` (1 to 16),
`num_capsets`, `blob_alignment` `[src: virtio:virtio-1.4§5.7.4]`; `VIRTIO_GPU_EVENT_DISPLAY` tells the driver the display
configuration changed, so the host can request a resize `[src: virtio:virtio-1.4§5.7.4.2]`.

The 2D command set the device must serve `[src: virtio:virtio-1.4§5.7.6.8, §5.7.6.7]` (all carry the fixed 24-byte
`virtio_gpu_ctrl_hdr`: `type`, `flags`, `fence_id`, `ctx_id`, `ring_idx`):

| Command | Why | Fields the host must validate (all guest-chosen) |
|---|---|---|
| `GET_DISPLAY_INFO` | driver learns scanout size and enabled flag | none; the host chooses the answer |
| `GET_EDID` (if EDID negotiated) | optional | `scanout` |
| `RESOURCE_CREATE_2D` | host resource | `resource_id`, `format` (one of eight listed), `width`, `height` |
| `RESOURCE_UNREF` | free | `resource_id` |
| `RESOURCE_ATTACH_BACKING` | list of guest pages (scatter) | `nr_entries`, each `addr`/`length` |
| `RESOURCE_DETACH_BACKING` | free the list | `resource_id` |
| `SET_SCANOUT` | link a resource rectangle to a scanout; `resource_id` 0 disables | `scanout_id`, rectangle inside the resource |
| `TRANSFER_TO_HOST_2D` | copy a rectangle from backing to the host resource | rectangle, `offset`, `resource_id` |
| `RESOURCE_FLUSH` | show the rectangle | rectangle, `resource_id` |
| cursor: `UPDATE_CURSOR`, `MOVE_CURSOR` on cursorq | pointer shape (a 64x64 resource) and position `[src: virtio:virtio-1.4§5.7.6.6]` | resource and position |

The usual flow: create a resource, attach backing pages, set the scanout `[src: virtio:virtio-1.4§5.7.6.1]`; then draw,
`TRANSFER_TO_HOST_2D`, `RESOURCE_FLUSH` `[src: virtio:virtio-1.4§5.7.6.2]`. Scatter lists are supported, so the framebuffer is not
contiguous in guest memory `[src: §5.7.6.1]`; "in the unaccelerated 2D mode there is no support for DMA transfers from resources,
just to them" `[src: §5.7.6]`, which is what makes the host side a one-way copy. A request may set `VIRTIO_GPU_FLAG_FENCE`; the
device then MUST copy the fence and answer only after processing `[src: §5.7.6.7]`. Responses are `RESP_OK_NODATA` (0x1100),
`OK_DISPLAY_INFO`, and the six error codes starting at 0x1200 `[src: §5.7.6.7]`. Blob and 3D commands are out of scope and the
device simply does not offer their feature bits.

PCI class: DISPLAY_VGA if VGA compatibility is present, otherwise a plain display class `[src: virtio:virtio-1.4§5.7.7]`; the
trait's default `pci_class()` is `(0xff, 0, 0)`, so a `GpuDevice` overrides it. The exact class codes are in §5.7.7; the PCI Local
Bus Specification is not in the catalogue (**unconfirmed**: base class 0x03).

Fit with the existing crate: `VirtioDevice::service(queue, q, mem)` serves a queue by chains; `hvworker-virtio` has the chain
walker and budgeting (`Served::more_work`) used by block and vsock `[repo: device.rs]`. A GPU device would be a new module of that
crate beside `net.rs` and `console.rs`, with a host-side `DisplaySink` trait (analogous to `NetBackend`) receiving "scanout size
changed" and "rectangle updated, here are the bytes".

Fit with the installed kernel: `CONFIG_DRM_VIRTIO_GPU` is **not set** and `CONFIG_VIRTIO_INPUT` is **not set** `[img]`. The
transport drivers (`CONFIG_VIRTIO_PCI=y`, `CONFIG_VIRTIO_MMIO=y`) are present `[img]`, but the device drivers are not, so this
option needs a different guest kernel or a module the initramfs carries (the WSL `modules.vhd` was not opened). That is an owner
question (section 7).

### 2.3 Option C: Hyper-V synthetic video over VMBus (`hyperv_fb`)

Linux ships `hyperv_fb` (a framebuffer driver) and `hyperv_drm` (a DRM driver) that talk to the host over a VMBus channel, with
the frame buffer in a memory region the host maps (in Hyper-V, the synthetic video device's MMIO window). **No Microsoft
specification for this protocol is in the catalogue and none exists under `[MS-*]` as far as a search could tell**: an
`openspecs_search` for "Hyper-V synthetic video VMBus framebuffer" returned only RDP, HVRS and HRL pages, and an
`msdocs_search` for "synthetic video device VMBus hyperv_fb" returned nothing about it. Every statement about message layout,
version negotiation, the vmbus class GUID, the dirty-rectangle message and the pointer-shape message is therefore **unconfirmed**
and would have to be derived from the Linux driver source, which this project has done for `storvsc` and `netvsc` from the kernel
image (`docs/storvsc-from-kernel-image.md`, `docs/netvsc-from-kernel-image.md`) and has not done for video. A fetch of the Linux
source (`drivers/video/fbdev/hyperv_fb.c`, `drivers/gpu/drm/hyperv/`) needs the owner's word (`AGENTS.md`: nothing downloaded
without it).

Fit with the installed kernel: `CONFIG_FB_HYPERV=m` and `CONFIG_DRM_HYPERV` not set `[img]`; the framebuffer driver is a module
(`CONFIG_HYPERV` and `hv_vmbus` are built in, 53 `hv_vmbus` strings `[img]`), so a guest with no modules in the initramfs does not
get it. This is the same situation as `CONFIG_UIO_HV_GENERIC=m` in `docs/kvp-investigation.md §1.1`. The module string `hyperv_fb`
itself is absent from the image (0 hits), which is what a module predicts.

Advantages (unconfirmed): this is the display the stock Windows guest is documented to use under Hyper-V (see section 2.5); a
Windows guest on the VMBus path (`docs/windows-vmbus-needs.md`) would use it. Costs: a second, unspecified protocol; the VMBus
side of hvworker is stage-1 probes today (storvsc and netvsc answer only the init handshake) `[repo: AGENTS.md]`.

### 2.4 Input

| Device | Spec available | Guest kernel support in the image | Cost |
|---|---|---|---|
| virtio-input (ID 18; queues 0 eventq, 1 statusq; no feature bits; config select/subsel with `ID_NAME`, `ID_DEVIDS`, `PROP_BITS`, `EV_BITS`, `ABS_INFO`; event is `{le16 type, le16 code, le32 value}` in evdev codes, little endian) `[src: virtio:virtio-1.4§5.8.1 to §5.8.6]` | yes, `virtio_search`/`virtio_read` | `CONFIG_VIRTIO_INPUT` **not set** `[img]` | a device in `hvworker-virtio`; the device MAY drop events when the eventq has no buffers but SHOULD NOT split a sequence (`§5.8.6.2`). One instance is one device, so a keyboard and a pointer are two devices (`§5.8`); an absolute pointer needs `ABS_INFO` |
| Legacy PS/2 (i8042 controller, ports 0x60/0x64, IRQs 1 and 12) | **no spec in the catalogue**: a search of `openspecs` for "PS/2 keyboard controller i8042 scancode" returned RDP scancode pages only. Behaviour would come from general knowledge: **unconfirmed** | `CONFIG_SERIO_I8042=y`, `CONFIG_KEYBOARD_ATKBD=y` `[img]`; `CONFIG_MOUSE_PS2=m` and `CONFIG_INPUT_EVDEV=m` `[img]` | a port-bus device with its own interrupts and an ACPI description; a mouse is a module here, a keyboard is built in. ISA-style IRQs need the I/O APIC from the opt-in chipset (`hvworker-chipset`) |
| Hyper-V synthetic keyboard and mouse over VMBus | no Microsoft spec in the catalogue (same searches as 2.3); protocol only from Linux source: **unconfirmed** | `CONFIG_HYPERV_KEYBOARD=y` (the string `hyperv_keyboard` occurs once) `[img]`; `CONFIG_HID_HYPERV_MOUSE=m` `[img]` | a VMBus channel pair with a protocol not read |
| USB HID | the USB tools exist (`usb_*`) but no host controller is modelled | not inspected | out of scope: a USB host controller is a project of its own |

### 2.5 What a Windows guest needs (all **unconfirmed** unless a ref is shown)

- Firmware framebuffer: a UEFI firmware exposes the Graphics Output Protocol. GOP provides `QueryMode`, `SetMode`, `Blt` and a
  `Mode` pointer; "the linear address of the hardware frame buffer is also exposed so software can write directly to the video
  hardware" `[src: uefi:uefi-2.11§12.9.2]`. The mode information carries `HorizontalResolution`, `VerticalResolution`,
  `PixelFormat` and `PixelsPerScanLine`, and the span between rows is `PixelsPerScanLine` times the pixel size, not the
  horizontal resolution `[src: uefi:uefi-2.11§12.9.2]`. The pixel formats are two 32-bit orders, a bit mask, or `PixelBltOnly`
  (no linear framebuffer) `[src: uefi:uefi-2.11§12.9.2]`. For an hvworker host this means a viewer must honour a stride that is
  not the width, and must treat `PixelBltOnly` as "nothing to read".
- Producer of GOP: the EDK2 documentation in the catalogue discusses GOP driver design (`tianocore:driver-guide/23_graphics_driver_design_guidelines/...`)
  and OVMF runtime configuration through `fw_cfg` `[src: tianocore:edk2/ovmfpkg/runtime_config§1]`. Which video driver an OVMF
  build uses for its GOP on a machine that has no emulated VGA or virtio-gpu (the stock QEMU-shaped OVMF uses a driver for a
  specific emulated card, from general knowledge) is **unconfirmed**; the catalogue has no `OvmfPkg` page that says
  (`docs/windows-guest-plan.md §2`). A UEFI image in hvworker therefore needs either a platform build that supplies a GOP over a
  framebuffer hvworker defines (Option A's region would serve), or an emulated card it recognises.
- Windows drivers: that the Windows installer or boot path displays through the firmware framebuffer until a driver loads, and
  that Windows ships a Hyper-V synthetic video driver and a virtio-gpu driver only from an outside package, are both
  **unconfirmed**. No source for a Windows display driver was read.

## 3. Host display side

| Choice | What | Notes |
|---|---|---|
| H1: a small Win32 window in the worker | `hvworker` (or a sibling `hvworker-view` binary) opens a window and blits the guest region | needs `unsafe` FFI, which only `hvworker-sys` may contain (`unsafe_code = "forbid"` in the workspace lint table; `hvworker-sys` is the one exception) `[repo: Cargo.toml, crates/hvworker-sys/Cargo.toml]`; so the window code is a new FFI crate or an addition to `-sys`, an owner decision. Couples display to the worker process and to a desktop session; no remote viewing |
| H2: a framebuffer and input channel on the control pipe | the worker offers `display` and `input` streams (`docs/control-plane-design.md §9.1`), a client draws | the viewer lives in the client (hyperward GUI, a CLI viewer); the worker stays headless and has no `unsafe`; the guest-controlled data crosses the pipe, so every dimension and length is revalidated on the client side too. The pipe ACL and caller identity design of `§5.2` apply |

Both can share one in-process producer: a `DisplaySink` (a bounded "latest frame plus damage list" holder) filled by the device
model and drained either by a window or by the control-plane stream. H2 keeps to the control-plane note's layering (the GUI is
a broker client only). The stream message shapes below are a sketch, not a decision:

- `display.mode {width, height, stride_bytes, format}`, sent when the accepted mode changes;
- `display.update {x, y, w, h}` followed by exactly `w*h*bytes_per_pixel` bytes (or a row run), so the receiver can compare the
  declared sizes with the mode before reading a byte;
- `input.key {code, down}` and `input.pointer {dx, dy, buttons}` or absolute `{x, y, buttons}` from client to worker, rate limited.

Input needs the guest to have a device that consumes it (section 2.4), so the input channel has no meaning in Option A alone.

## 4. How the options compare

| | A: boot `screen_info` framebuffer | B: virtio-gpu 2D | C: Hyper-V synthetic video |
|---|---|---|---|
| New guest-visible device | none | yes (PCI or MMIO virtio) | yes (VMBus channel) |
| Kernel needed | the installed one (`FB_EFI=y`, `FB_VESA=y`) `[img]` | one with `DRM_VIRTIO_GPU` (not set here) `[img]` | `FB_HYPERV` module (m here) `[img]` |
| Spec in catalogue | the UEFI GOP shape only `[src]`; `screen_info` not catalogue-backed | yes, full 2D set `[src]` | none |
| Resize by host | no | yes (`GET_DISPLAY_INFO`, config event) `[src]` | per Linux driver, unconfirmed |
| Damage information | none (host polls) | yes (transfer and flush rectangles) `[src]` | yes, a dirty-rectangle message (unconfirmed) |
| Hardware cursor | no | yes, cursorq `[src]` | unconfirmed |
| Host code | e820 and `screen_info` in `hvworker-boot`; a poller | a device module + the sink | a VMBus responder with an unread protocol |
| Windows fit | firmware GOP (needs a GOP producer) | needs an outside driver (unconfirmed) | the native Hyper-V path (unconfirmed) |

## 5. The WSL kernel image, read-only (method of `docs/kvp-investigation.md §1`)

Image: `C:\Program Files\WSL\tools\kernel`, 15,876,096 bytes, SHA-256 beginning `7fe3edb5b5dd2435` (the same image as the KVP
note). A script in `D:\temp\claude\s\783438191693\scratchpad\gfxscan.py` read the file read-only into memory, expanded the gzip
stream at file offset 17100 in memory (62,006,104 bytes), found the embedded configuration at `IKCFG_ST` (virtual-file offset
23,240,480 in the expanded buffer), expanded it in memory too and searched it and the buffer for the names below. Nothing was
written to disk from the image, the image was never run or changed, and nothing from it is in the repository. The script itself
is in the scratchpad, outside the repository.

| Item | Embedded configuration (`IKCFG`) | Other evidence in the buffer (string count) |
|---|---|---|
| efifb | `CONFIG_FB_EFI=y` | string `efifb`: 32 |
| vesafb | `CONFIG_FB_VESA=y` | string `vesafb`: 22 |
| sysfb (the firmware-framebuffer registrar) | `CONFIG_SYSFB=y` | string `sysfb`: 5; `screen_info`: 8; `orig_video_isVGA`: 1 |
| simplefb / simple-framebuffer | `# CONFIG_FB_SIMPLE is not set`, `# CONFIG_SYSFB_SIMPLEFB is not set` | `simplefb`: 1; `simple-framebuffer`: 0 |
| simpledrm | `# CONFIG_DRM_SIMPLEDRM is not set` | `simpledrm`: 0 |
| virtio-gpu | `# CONFIG_DRM_VIRTIO_GPU is not set` | `virtio_gpu`: 0, `virtio-gpu`: 0 |
| virtio-input | `# CONFIG_VIRTIO_INPUT is not set` | `virtio_input`: 0, `virtio-input`: 0 |
| hyperv_fb | `CONFIG_FB_HYPERV=m` (a module; the initramfs has no modules, so not loadable there) | `hyperv_fb`: 0 (as a module predicts) |
| hyperv_drm | `# CONFIG_DRM_HYPERV is not set` | `hyperv_drm`, `hyperv-drm`: 0 |
| fbcon | `CONFIG_FRAMEBUFFER_CONSOLE=y`, `CONFIG_FB=y`, `CONFIG_FB_CORE=y`, `CONFIG_VT=y`, `CONFIG_VT_CONSOLE=y`, `CONFIG_DRM=y`, `CONFIG_DRM_FBDEV_EMULATION=y`, `CONFIG_VGA_CONSOLE=y`, `CONFIG_DUMMY_CONSOLE=y` | `fbcon`: 68, `vgacon`: 23 |
| virtio transports | `CONFIG_VIRTIO_PCI=y`, `CONFIG_VIRTIO_MMIO=y`, `CONFIG_VIRTIO_PCI_LEGACY=y`, `# CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES is not set` | |
| input, legacy | `CONFIG_SERIO_I8042=y`, `CONFIG_KEYBOARD_ATKBD=y`, `CONFIG_MOUSE_PS2=m`, `CONFIG_INPUT_KEYBOARD=y`, `CONFIG_INPUT_EVDEV=m`, `CONFIG_INPUT_MOUSEDEV=m` | `i8042`: 241, `atkbd`: 51 |
| input, Hyper-V | `CONFIG_HYPERV_KEYBOARD=y`, `CONFIG_HID_HYPERV_MOUSE=m` | `hyperv_keyboard`: 1; `hid_hyperv`, `hyperv_mouse`: 0 |
| other | `CONFIG_FB_VESA=y` but `vga16fb`: 0; `CONFIG_VIDEO_NOMODESET=y`, `CONFIG_VIDEO_CMDLINE=y` | `synthvid`: 0 |

Reading it (inferred): a kernel with a firmware framebuffer driver and the virtual-terminal console is already in hand for
Option A; Options B and C need a module or a different kernel; PS/2 keyboard support is built in but the PS/2 mouse driver and
evdev are modules.  Whether
the built-in console really binds the framebuffer without `CONFIG_FRAMEBUFFER_CONSOLE_DEFERRED_TAKEOVER` (which is not set
`[img]`) is **unconfirmed**. `CONFIG_FB_HYPERV=m` and the module's presence in `modules.vhd` were not checked (the file was not
opened).

## 6. A staged plan, with done-criteria and caps

Every cap below is **chosen, not observed**: the host's choice, as the `AGENTS.md` caps are. Each gets a `RunReport` counter
(rule: "do not drop anything silently") and a test that fails first (rule: "a test that cannot fail is not a test").

| Cap (chosen, not observed) | Value | Counter (new) |
|---|---|---|
| Maximum width and height | 1920 x 1200 | `display_refused_mode` |
| Default mode | 1024 x 768, 32 bits per pixel | none |
| Framebuffer bytes (stride x height) | at most 16 MiB (1920 x 1200 x 4 = 9,216,000 fits) | `display_refused_mode` |
| Bytes per pixel | 4 only (format `B8G8R8X8` or `B8G8R8A8` family); other formats refused | `display_refused_format` |
| Stride | at least width x 4, at most 8 x width x 4, and stride x height within the 16 MiB cap | `display_refused_mode` |
| Host refresh / update rate | at most 30 frames per second to a viewer (Option A: the poll period; B: coalesced flushes) | `display_frames_coalesced` |
| Damage rectangles per call | at most 64 rectangles per transfer-and-flush batch; extra ones merge into their union | `display_damage_merged` |
| GPU resources alive | at most 8 | `gpu_refused_resource` |
| Backing entries per `ATTACH_BACKING` | at most 4096 (one per 4 KiB page of 16 MiB) | `gpu_refused_backing` |
| GPU commands served per `service` call | 64, the rest left with `more_work` | `gpu_commands_deferred` |
| Input events held for the guest | 256 per device, oldest dropped | `input_events_dropped` |
| Input events accepted from a client | 1000 per second | `input_events_refused` |
| Scanouts | 1 | `gpu_refused_scanout` |

Stages, each with a measurable done-criterion (a stage begins only when the one before is done, and none starts a partition without
the owner's word in chat in that session):

| # | Stage | Done when (measurable) |
|---|---|---|
| 0 | Read `screen_info.h` and the efifb and vesafb match rules of v6.6 (fetch needs the owner), record them in `docs/sources.md` | a table of `screen_info` offsets with the source line; the four gates pass |
| 1 | Pure model `hvworker-display`: mode validation, stride and size arithmetic with the caps above, a `DisplaySink` holding the latest frame and a bounded damage list, no I/O and no `unsafe` | unit tests: every cap refused at value+1 and accepted at the cap; a width x height x 4 that overflows `u32` and `u64` is refused; stride smaller than width x 4 refused; one test broken once and seen failing; the four gates pass |
| 2 | Boot plan: reserve the framebuffer in e820 and write `screen_info` for Option A | a `boot` unit test that reads back the exact bytes of `screen_info` and the new e820 entry, the RAM entry shortened by exactly the reserved length, and `RamOverlapsMmio`-style refusal if the region would cross `ram_limit`; the four gates pass |
| 3 | Guest run (owner present): the installed kernel draws a console to the region | with the owner's word: one partition, at most 2 vCPUs, 256 MiB, 60 s; after the run, the region holds at least one non-zero pixel row and the monitor's counters show no refusal; recorded in `docs/vmbus-observed.md`-style evidence |
| 4 | Host viewer, one of H1 or H2 (owner decides) reading the sink | a test drives the sink with a scripted frame and the viewer or stream reproduces it byte for byte; a hostile mode (zero, 2^32, over the cap) never reaches an allocation; a 30 fps ceiling shown by a counted run |
| 5 | virtio-gpu 2D device (Option B) in `hvworker-virtio` | tests for each command of section 2.2 against `VecMemory`: good request, short request, wrong `nr_entries`, a backing entry outside memory, a rectangle outside its resource, an unknown `resource_id`, a rectangle that overflows, a fence echoed back; the device sets needs-reset on a malformed chain; the four gates pass |
| 6 | Input: virtio-input keyboard first, then a pointer | tests for the config select/subsel table and for event sequences kept whole under drop; a guest run needs a kernel with `VIRTIO_INPUT` (owner) |
| 7 | Control-plane `display` and `input` streams | the stream round-trip tests of the control-protocol crate (`control-plane-design.md §10`, stage 1) extended with the messages of section 3; oversize messages refused |
| 8 | Windows path (GOP producer, VMBus video): blocked on `docs/windows-guest-plan.md` stages and on a protocol source | not scheduled |

## 7. Security envelope

The guest controls: every pixel; every dimension, stride, format and rectangle it names; every `resource_id`; the number and
length of backing entries and the guest addresses they point to; command timing and rate; the contents of the cursor resource;
and, in Option A, simply whatever it writes into the region at any time (there is no "commit"). The host does not trust any of it.

Rules, each testable:

1. **The viewer never uses a size the guest chose without the cap.** Mode (width, height, stride, bytes per pixel) comes from a
   host-owned `DisplayMode` that was validated against section 6; the guest's `RESOURCE_CREATE_2D` width and height are checked
   against the same caps before an allocation, with checked 64-bit arithmetic (a 4-byte pixel times a 32-bit width times a 32-bit
   height overflows 32 bits).
2. **Every length is checked before use.** A command chain is length-checked against its header (the request size the command
   needs), `nr_entries` against the cap and against the bytes the chain really holds, each backing `addr + length` through
   `read_checked`/`write_checked` (which refuses a wrapping range) `[repo: memory.rs]`, and `TRANSFER_TO_HOST_2D` rectangle plus
   `offset` against the backing and the resource. A rectangle outside the resource is refused with an error response, not clipped
   silently.
3. **Reads from guest RAM are copies.** The viewer copies the region out in one bounded pass (or per damaged row) and never keeps a
   reference into guest memory while the guest can change it; a torn frame is harmless but a changing length is not, so the length
   comes from the host mode, never re-read from guest memory.
4. **No allocation sized by the guest beyond the cap**, and the host-side resource memory is bounded by the sum of live resources
   (8 resources of at most 16 MiB is 128 MiB: the total needs its own chosen cap, section 9 Q6).
5. **Work is bounded per call**: 64 commands, 64 damage rectangles, one scanout; the rest is deferred with `more_work`, as
   existing devices do `[repo: device.rs]`.
6. **A broken guest cannot stop the host**: a malformed chain sets DEVICE_NEEDS_RESET (`[src: virtio:virtio-1.4§2.1.2]` via
   `Served::needs_reset`); a refused mode is counted and the previous mode stays.
7. **Pixels are untrusted data on the client too.** If the frame crosses the control pipe (H2), the client reads the declared
   length, checks it against the last `display.mode`, and refuses a mismatch; it also bounds its own surface to the same caps.
   The screen content itself is guest output and can show anything, including text meant to look like a host prompt; a viewer
   frame is marked as guest output.
8. **Input from a client is rate limited and validated** (key codes in a known range, pointer coordinates clamped to the mode)
   before it becomes guest events; input is a privileged action: in the control plane it maps to the same tier as console input
   (`guest-exec`-like, `docs/control-plane-design.md §5.4`).
9. **The control-pipe ACL applies to display and input as it does to the console** (`control-plane-design.md §5.2`); a framebuffer is
   a screen capture of the guest, which can contain secrets the guest handles.
10. **No unsafe outside `hvworker-sys`**: a Win32 window (H1) needs an owner decision on where its FFI lives.

## 8. Unconfirmed list

1. The `screen_info` field layout (offsets 0x00 to 0x3f), the `orig_video_isVGA` values that select efifb and vesafb, and the
   extended base field: from general knowledge; the zero-page offset 0x000 for `screen_info` is the only part read `[boot-h]`.
2. That the kernel accepts a framebuffer in e820 reserved memory, and whether it must be absent from the RAM entries.
3. That the firmware-framebuffer console needs `console=tty0` or any other command-line argument.
4. That a zero `orig_video_isVGA` registers no framebuffer.
5. That the built-in console binds the framebuffer without a deferred-takeover option (not set in the image).
6. The whole Hyper-V synthetic video protocol (class GUID, versions, messages, dirty rectangle, pointer shape) and the Hyper-V
   synthetic keyboard and mouse protocols: no spec in the catalogue, no Linux source read.
7. That `[MS-*]` has no page for the synthetic video device (only a single search was made for it).
8. The behaviour of the PS/2 controller (i8042 registers, IRQ 1 and 12): no spec in the catalogue.
9. The PCI class code for a virtio-gpu function (§5.7.7 names DISPLAY_VGA or a plain display class; the numeric class codes and
   the PCI Local Bus Specification were not read).
10. Which video driver an OVMF build uses for its GOP when no emulated VGA or virtio-gpu is present; whether a Windows installer
    uses the firmware framebuffer until a driver loads; whether Windows has an inbox driver for a Hyper-V synthetic video device or
    needs an outside one for virtio-gpu.
11. That `modules.vhd` in the WSL tools carries `hyperv_fb`, or any display module, and its loadability by the initramfs.
12. That `CONFIG_INPUT_EVDEV=m` is not needed for the console keyboard through the built-in AT keyboard driver.
13. The `UPDATE_CURSOR` and `MOVE_CURSOR` structure layouts (the section was not read; only that they travel on the cursorq).
14. Every number in section 6 is "chosen, not observed"; the 30 fps and 1000 events per second figures have no measurement
    behind them, and a guest has never drawn on a framebuffer in this project.
15. That a host-side poll of guest RAM at 30 Hz of up to 16 MiB is affordable (no measurement).

## 9. Owner questions (nothing decided here)

1. Which first: Option A (framebuffer in RAM, no guest device, works with the installed kernel), Option B (virtio-gpu, resize and
   damage, needs a new kernel or modules), or Option C (VMBus video, needs protocol source)?
2. May the Linux source files for `screen_info`, `hyperv_fb` and `hyperv_drm` of tag `v6.6` be fetched (as S12 was) so the
   unconfirmed items 1 to 6 of section 8 can be settled? May the `ps-hvsources` `linuxdoc` import be merged into this session's
   catalogue?
3. Which guest kernel may be used for Options B and C: a different bzImage with `DRM_VIRTIO_GPU` and `VIRTIO_INPUT`, or modules in
   an initramfs (the `modules.vhd` of the WSL tools was not opened)?
4. Where does the viewer live: H1 (a Win32 window in or beside the worker, which needs a home for `unsafe`) or H2 (the control
   pipe streams `display` and `input`, the viewer in the hyperward GUI)?
5. Input: virtio-input, PS/2 (needs the I/O APIC from the chipset and an ACPI description), or the Hyper-V synthetic keyboard
   (the installed kernel has it built in)?
6. The chosen caps of section 6, including a total cap on host resource memory (maximum resolution, framebuffer bytes, rate,
   rectangles per call, resources, input rates).
7. Where in the guest address space should the framebuffer live: the top of RAM (one block) or the gap below 0xC000_0000?
8. Does a Windows guest's display wait for firmware (stage 8), and which GOP producer is acceptable (a platform built for
   hvworker, or an emulated card)?
9. A display of the guest in the control-plane tier model: is a screen capture a `read`-tier capability or a separate tier
   (`docs/control-plane-design.md §5.4`; hyperward's GUI design reserves a `console` tier)?
10. Is an approved test envelope for a framebuffer run the existing one (one partition, 2 vCPUs, 256 MiB, 60 s, no disk, no
    network), and is 16 MiB of reserved framebuffer inside 256 MiB acceptable?

## 10. What was read, and how

- `AGENTS.md`, `docs/kvp-investigation.md` (method), `docs/control-plane-design.md`, `docs/windows-guest-plan.md`,
  `docs/sources.md` (S12): read in the working tree.
- `crates/hvworker-boot/src/boot.rs` and `setup.rs`, `crates/hvworker-virtio/src/{lib,device,memory}.rs`,
  `crates/hvworker-vm/src/pci_host.rs` (constants only): read in the working tree.
- `virtio_search`/`virtio_read`: `virtio:virtio-1.4§5.7` (device ID, queues, features, configuration, requirements),
  `§5.7.6.1`, `§5.7.6.7`, `§5.7.6.8`, `§5.8`, `§5.8.6`. `§5.7.6.6`/`§5.7.7` appear through search or the §5.7 read; the cursor
  command structures and the VGA-compatibility text were not read in full.
- `uefi_search`/`uefi_read`: `uefi:uefi-2.11§12.9.2` (GOP). `tianocore_search`: the OVMF runtime-configuration and graphics-driver
  guideline hits only, not read in full.
- `openspecs_search` and `msdocs_search` for synthetic video, VMBus video and PS/2: no relevant page returned.
- The kernel image: section 5, the scratchpad script, memory only.

## Milestone 1 result: the boot-time linear framebuffer (2026-12-19)

Built: `hvworker_boot::boot::FbConfig` and `plan_with_framebuffer` (the zero page's `screen_info` and the e820 reservation),
`hvworker_vm::fb` (`FbFrame`, PPM writer, snapshot path rules), `VmConfig::framebuffer`, `Vm::framebuffer()`, and
`--framebuffer WxH`, `--fb-snapshot <path.ppm>`, `--fb-every-secs N` on the command line. Stages 1 and 2 of section 6 are
only partly this: there is no `hvworker-display` crate, and the caps live in `hvworker-boot` (`FB_MAX_WIDTH` 1920, `FB_MAX_HEIGHT`
1200, `FB_MIN_DIMENSION` 64, 32 bits per pixel, stride = width x 4, at most 16 MiB, refused one past each). The counters of
section 6 (`display_refused_mode` and the rest) do not exist: a refused size is a usage error or `BootError::OutOfMemory`
before a partition is made, so nothing is counted at run time.

### What section 8 items 1 to 5 turned out to be

Read read-only in memory from the WSL kernel image by scripts in the session scratchpad (`btfdump.py`, `elf.py`, `dis2.py`,
`fbx.py`, `fbx2.py`: the method of `docs/kvp-investigation.md` section 1; nothing written to disk from the image, never run).

| Item | Result | How confirmed |
|---|---|---|
| 1. `screen_info` layout (64 bytes at zero page 0x000) | `orig_video_isVGA` 0x0f, `lfb_width` 0x12, `lfb_height` 0x14, `lfb_depth` 0x16 (u16 each), `lfb_base` 0x18, `lfb_size` 0x1c (u32), `lfb_linelength` 0x24 (u16), `red_size/pos` 0x26/0x27, `green` 0x28/0x29, `blue` 0x2a/0x2b, `rsvd` 0x2c/0x2d, `pages` 0x32, `capabilities` 0x36, `ext_lfb_base` 0x3a (u32); struct size 64 | `[img]` the kernel's own BTF: `struct screen_info`, size 64, every member offset above |
| 1. which value selects efifb | `orig_video_isVGA` = 0x70 (`VIDEO_TYPE_EFI`) | `[img]` disassembly of `sysfb_init` (`cmp al, 0x70` then the string `efi-framebuffer`; `al - 0x21 <= 2` indexes a name table, for the 0x21 to 0x23 types) and of `efifb_probe` (`cmp byte [screen_info+0xf], 0x70`, else `-ENODEV`) |
| `efifb_probe` other conditions | a nonzero `lfb_width`; `lfb_depth` 0 becomes 32; a nonzero `lfb_linelength`; a nonzero `lfb_base` (or `capabilities` bit 1 and an `ext_lfb_base`), else "invalid framebuffer address"; a colour-field default is applied when the red size is 0 | `[img]` disassembly (the field reads and the message references), not a full reading of the function |
| 2. e820 | a framebuffer in an e820 **reserved** entry, with the RAM entry ending where it starts, binds | observed, run 1 below |
| 3. command line | `console=tty0` (before `console=ttyS0`) is sufficient for the kernel log to be drawn on the framebuffer; whether it is necessary is unconfirmed | observed with it; a run without it was **not** made |
| 4. zero `orig_video_isVGA` registers no framebuffer | not tested; `sysfb_init` creates a device named `platform-framebuffer` for a type outside 0x21 to 0x23 and 0x70, and the drivers that would match that name (simplefb, simpledrm) are not built (`FB_SIMPLE`, `DRM_SIMPLEDRM` not set, section 5), inferred | `[img]` for the name; no run |
| 5. no deferred-takeover option needed | fbcon took the framebuffer at boot without one | observed |

The remaining values written: `lfb_depth` 32, `lfb_size` = stride x height in bytes (efifb reads it in bytes: the 3072k "total"
line below), `pages` 1, red 8 bits at 16, green 8 at 8, blue 8 at 0, the unused 8 bits at 24 (the `Truecolor: size=8:8:8:8,
shift=24:16:8:0` line), `capabilities` 0 and `ext_lfb_base` 0 (the 64-bit base is not used: RAM is below 4 GiB).
`lfb_size` in 64 KiB units is the VESA convention for vesafb (`0x23`); vesafb was **not** tried because efifb bound.

### Placement

The framebuffer is the top `reserved()` bytes of RAM (1024 x 768 x 4 = 3 MiB, at 0x0FD0_0000 of 256 MiB): the e820 RAM entry
from 1 MiB ends where it starts and a `RESERVED` entry covers it, so it is ordinary mapped guest RAM and the host reads it from
the one memory block (`Vm::framebuffer` copies exactly stride x height bytes from there; the guest cannot change the mode, so
the length is never a guest value). The plan refuses (`OutOfMemory`) a reservation that leaves under 1 MiB of RAM or that the
kernel and initramfs would cross. Placement in the gap below 0xC000_0000 (owner question 7) was not tried.

### Runs

Envelope kept: one partition at a time, 1 vCPU, 256 MiB, no disk, no network, at most 60 s (45, 40 s timeouts).

| Run | Result |
|---|---|
| 1 | `WHvSetupPartition failed: 0xc0350006` from the working tree's release build, **with and without** `--framebuffer`: another agent's uncommitted MSR action list (`crate::msr`, `EXITS` bit 1) was in the tree; not this milestone's code. The runs below used a copy of the tree outside the repository with `set_msr_action_list` removed and `EXITS` reverted to bits 5 and 10 |
| 2 | with only the list removed, the guest exited at 4.7 s on an MSR (`0xc0011029`) the other agent's handler has no row for ("msr access outside the table"); the console had printed `Console: colour dummy device 80x25` and no `efifb` line yet. Not a framebuffer result |
| 3 | `--framebuffer 1024x768 --fb-snapshot ...\boot2.ppm`, the preset command line with `console=tty0 console=ttyS0`: the guest printed `efifb: probing for efifb`, `efifb: framebuffer at 0xfd00000, using 3072k, total 3072k`, `efifb: mode is 1024x768x32, linelength=4096, pages=1`, `efifb: scrolling: redraw`, `efifb: Truecolor: size=8:8:8:8, shift=24:16:8:0`, `Console: switching to colour frame buffer device 128x48` and `fb0: EFI VGA frame buffer device`; powered off at 33 s after a shutdown request. The snapshot has **56,764 non-black pixels** of 786,432 (rows 2 to 767, 577 lit rows); a PNG made from it shows the kernel's log from `efifb: scrolling: redraw` to `reboot: Power down` in white on black (48 rows of 128 columns: the kernel's text, the one thing this milestone sets out to show) |
| 4 | `--fb-every-secs 8` with `--shutdown-after 20`: the run is made in slices of 8 s (`Vm::run` called again; the guest carried on, so `run` can be resumed), three numbered files and the final one, 55,352, 55,336, 55,352 and 56,645 non-black pixels, each 2,359,312 bytes (15 + 786,432 x 3); guest powered off at 20 s |

That is the done-criterion of stage 3: measurable pixels from guest text, from a console that says the framebuffer device
registered. Run 3's picture is in the session scratchpad only (`fb\boot2.ppm`, `fb\boot2.png`), not in the repository.

Caveats: the end-of-run report's elapsed time is the last slice's when `--fb-every-secs` is used (the monitor's counters are
cumulative). A frame copied while the guest draws can be torn. The viewer (stage 4), input, resize and Windows are not done.
Nothing here is a display for a person yet: there is no window and no stream; the snapshot file is the only output.

### Still unconfirmed after this milestone

- Whether the console works without `console=tty0` (not run).
- That a zero `orig_video_isVGA` registers no framebuffer (the `platform-framebuffer` name only, section above).
- vesafb with type 0x23 and `lfb_size` in 64 KiB units, and the base above 4 GiB (`capabilities` bit 1): not tried.
- The e820 type `RAM` for the region (the guest would then own and might hand the pages to the allocator): not tried.
- That a second `Vm::run` after a deadline is safe in general: it worked for three resumptions in run 4 and nothing else was
  checked.

## Milestone 2 device model: virtio-gpu 2D (2026-12-19)

Built: `hvworker_virtio::gpu::GpuDevice` (`crates/hvworker-virtio/src/gpu.rs`), a host-side device model only, with unit
tests in the module and a test driver, `crates/hvworker-virtio/tests/gpu_driver.rs` (34 tests when written, 37 listed at 1687349; the PCI harness of
`net_driver.rs` copied and adapted, nothing shared then, and shared through `tests/common/mod.rs` since 287d584). When it was written it was **not** wired into `PciHost`, the slot table, `VmConfig` or the
command line (66a3610 added the `PciHost` wiring and f76a9bf the monitor and `--gpu`: the two sections below), and no guest has ever driven it: the installed kernel has no virtio-gpu driver (`CONFIG_DRM_VIRTIO_GPU` is not
set, section 5), so there is no real-guest check. No partition was started.

What the specification gave `[src: virtio:virtio-1.4§5.7.1 to §5.7.7]` (the tools answered in this session): device ID 16;
controlq 0 and cursorq 1; six feature bits, none offered here (so no VIRGL, EDID, UUID, BLOB, CONTEXT_INIT or
BLOB_ALIGNMENT, and the capset, EDID, UUID, blob and 3D commands answer `ERR_UNSPEC` and are counted); the configuration space
`events_read`, `events_clear` (write-to-clear), `num_scanouts` (1), `num_capsets` (0), 16 bytes (`blob_alignment` is only valid
with its feature); the 24-byte control header (`type`, `flags`, `fence_id`, `ctx_id`, `ring_idx`); the eight formats of
`enum virtio_gpu_formats`; the commands and structures of `§5.7.6.8` and the cursor structure of `§5.7.6.10`; and the fence rule
of `§5.7.6.7` (set the flag, copy `fence_id`, answer after processing; processing here is synchronous).

### Caps (chosen, not observed)

| Cap | Value | Counter in `GpuStats` |
|---|---|---|
| Width x height of a resource | 1920 x 1200 (a zero is refused) | `bad_size` |
| Bytes of one resource | 16 MiB (checked in 64 bits) | `bad_size` |
| Bytes of all live resources | 16 MiB (a scanout frame, a sub-rectangle of one resource, comes on top: 32 MiB worst case) | `over_memory_cap` |
| Live resources | 8 | `too_many_resources` |
| Backing entries per attach | 4096 (request at most 65,568 bytes) | `bad_entry_count`, `oversize_requests` |
| Commands per `service` call | 64 | `calls_command_limited` |
| Pixel bytes copied per call | 16 MiB (the command that crosses it finishes: at most 16 MiB + one 9.2 MB transfer) | `calls_byte_limited` |
| Damage rectangles held | 64, the rest merged into the last | `damage_merged` |
| Buffers in one chain | 64 | `chain_too_long` |
| Scanouts | 1 | `bad_scanout_id` |

Every other refusal has its own counter (`bad_resource_id`, `resource_exists`, `bad_format`, `bad_backing_entry`,
`already_attached`, `no_backing`, `bad_rect`, `transfer_out_of_backing`, `backing_fault`, `short_requests`, `unsupported`,
`no_response_buffer`, `response_too_small`, `request_unreadable`, `queue_errors`); the counters survive a device reset.

### API

`GpuDevice::new(queue_size_max, width, height) -> Result<_, GpuError>` (the preferred mode `GET_DISPLAY_INFO` reports; 64 to the
caps), `set_display_size` (raises `VIRTIO_GPU_EVENT_DISPLAY`; the caller then calls `VirtioPciDevice::config_changed`),
`scanout_frame() -> Option<(w, h, Vec<u8>)>` (a BGRA copy, dimensions from the host-validated scanout rectangle, black until the
first flush), `scanout_info`, `take_damage`, `frame_serial`, `stats`, `resource_count`, `total_bytes`, `has_resource`, `events_read`.
It implements `VirtioDevice` (PCI class base 0x03, sub class 0x80, **unconfirmed**; PCI device ID 0x1050 follows from device ID
16). A later viewer or `fb.rs` can write a PPM from `scanout_frame`.

### Security properties, each with a test

Resource id 0 and unknown ids refused; sizes, byte products and rectangle sums done in 64 bits or by checked arithmetic;
nothing allocated before the caps pass (no allocation by `nr_entries` or by a claimed size); each backing entry must be
non-empty, must not wrap, and its first and last byte must be guest memory (a hole in the middle is found when a transfer reads
it, counted as `backing_fault`); rectangles outside the resource refused, never clipped; transfer `offset` plus rows checked
against the backing total; double attach refused; use after unref refused; unref of a displayed resource disables the scanout;
a request chain is read from its readable buffers and the response written to its writable ones, in any split; a response
always goes out when a writable buffer exists (an error header when the full response does not fit, nothing when even that does
not); a chain with no writable buffer, an unreadable request or a faulty queue sets `needs_reset`; a reset frees everything.
The fixed-seed random streams (3 seeds x 20,000 commands) check the invariants after every command, including that the device
never wrote guest memory outside the ring and the response buffers. One mutation was made and reverted (the flush rectangle
check removed): `transfer_flush_and_detach_refuse_every_bad_value` failed.

### Unconfirmed (the specification text read does not say)

1. Whether a format name is component order in memory (assumed, matching `DRM_FORMAT_XRGB8888` = `B8G8R8X8` on a little-endian
   host) or a word order; only the guess decides the BGRA swizzle of the formats other than 1 and 2.
2. What `offset` of `TRANSFER_TO_HOST_2D` is relative to: assumed the backing offset of the rectangle's first pixel, rows
   `width * 4` bytes apart (the Linux driver and QEMU convention, from general knowledge); the text says only "a destination
   offset into the resource".
3. Which error a malformed request, a double attach, a transfer without backing, a second detach or an unref of a displayed
   resource gets: the codes here are the author's choice (the text lists the codes but no assignment).
4. That `GET_CAPSET_INFO` with `num_capsets` 0 and cursor commands on the wrong queue should be `ERR_UNSPEC`.
5. The numeric PCI class (base 0x03, sub class 0x80).
6. Everything about a real driver: the model has met only its own test driver.

## PciHost wiring of the virtio-gpu model (2026-12-19)

`hvworker_vm::pci_host::PciHost` can carry the 2D GPU of "Milestone 2 device model" as a library API. It was not reachable from the command line or from `VmConfig` when this section was written (it is since f76a9bf, see "CLI wiring of the virtio-gpu" below), and nothing in this section ran in a guest.

* **API.** `PciExtras { gpu: Option<GpuConfig { width, height }>, net_mac }` and `PciHost::with_extras(&PciDevices, &PciExtras, Option<BoxedNetBackend>)`. `PciDevices` is unchanged on purpose: `VmConfig::pci_devices` builds it with a struct literal, so a new field there breaks `vm.rs`, which another change owns. `PciHost::with_devices` is `with_extras` with defaults.
* **Slot and identity.** The GPU takes the slot after the last of console, net and balloon (slot 3 when it is alone), in a BAR of the same size as every other device (`0x8000`, `layout::BAR_SIZE`) with a config-change vector and one per queue (3). PCI ids are vendor `0x1AF4`, device `0x1040 + 16 = 0x1050`, from the model's `device_id()` and the transport's rule; class `0x03_80_00` is the model's unconfirmed choice (graphics-plan section 8, item 5).
* **Counters.** `device_reports()` names the device `"gpu"` and lists 22 counters: the model's `GpuStats` refusal and limit counters (`short_requests`, `oversize_requests`, `chain_too_long`, `no_response_buffer`, `request_unreadable`, `queue_errors`, `backing_fault`, `unsupported`, `calls_command_limited`, `calls_byte_limited`, ...), `resources`, `resource_bytes`, `frame_serial`, `resets`, and the transport's `resets_requested`.
* **Frame.** `PciHost::gpu_scanout_frame() -> Option<(u32, u32, Vec<u8>)>` returns a copy of the model's scanout frame (`GpuDevice::scanout_frame`): width and height are the host-validated scanout rectangle, the BGRA bytes are guest output. `None` without a GPU or a scanout.
* **Memory.** The BAR is placed by the guest in the 64-bit window (`MEM64_BASE`, 256 GiB); the host allocates no address. RAM stays below `MEM32_BASE` whenever a PCI device exists. **The caller must count a GPU as a PCI device when it sizes RAM:** `ram_limit` uses `PciDevices::any()`, which is false for a GPU-only host; `vm.rs` has to use `PciDevices::any() || PciExtras::any()` or a GPU-only guest could be given RAM up to `0xFEC0_0000`, over the `0xC000_0000` window (done by f76a9bf; test `ram_limit_counts_the_extras_as_pci_devices`).
* **Tests** (`pci_host::tests`): enumeration and class, slot order with all four devices, refusal of sizes the model refuses, configuration space, a `GET_DISPLAY_INFO` round trip through `PciHost::pump`, a create/attach/set-scanout/transfer/flush sequence read back through `gpu_scanout_frame`, malformed requests counted, an unreadable chain, a device reset, a notify before DRIVER_OK, BAR slices. Not tested: MSI-X delivery for the GPU, and any real driver.

## CLI wiring of the virtio-gpu (2026-12-19)

- `--gpu WxH` (64x64 to 1920x1200) fills `VmConfig::extras.gpu`; `ram_limit` counts `PciExtras::any()`, so a GPU-only guest is kept
  below 3072 MiB at parse time and at boot (test: `ram_limit_counts_the_extras_as_pci_devices`).
- Snapshot precedence (`Vm::snapshot_frame`): the GPU scanout frame when the guest has flushed it since the device's last reset
  (`PciHost::gpu_flushed_frame`: flushes counted after the flush count recorded at the last reset, because a reset clears the scanout
  and not the counters), else the boot framebuffer, else none. Tests: `a_snapshot_is_the_flushed_gpu_frame_else_the_boot_framebuffer_else_nothing`,
  `a_reset_after_a_flush_makes_the_black_new_scanout_not_a_flushed_frame`.
- The short report lists only the non-zero GPU counters.
- Real guest (WSL kernel, 25 s): `pci 0000:00:00.0: [1b36:0008] type 00 class 0x060000`, `pci 0000:00:03.0: [1af4:1050] type 00 class
  0x038000`, `reg 0x10: [mem 0x00000000-0x00007fff 64bit]`, `BAR 0: assigned [mem 0x4000000000-0x4000007fff 64bit]`, `virtio-pci
  0000:00:03.0: enabling device (0000 -> 0002)`; report `pci device gpu slot 3: status 0x1 driver_ok_seen false ... [("resets", 1)]`.
  The kernel has no virtio-gpu driver (no gpu or drm line other than `ACPI: bus type drm_connector registered`), so nothing was
  drawn and no snapshot was taken; no claim about scanout on a guest.

## GPU review fixes (2026-12-19)

A hostile-guest review of `hvworker-virtio` (HEAD 66a3610) found the points below. Caps are **chosen**.

* **Host work is all counted against the per-call byte budget (MED).** `MAX_COPY_BYTES_PER_CALL` (16 MiB) counted only the rows of a
  transfer that finished. A chain of 64 maximal commands could therefore make the host zero-fill or convert about 590 MB in one
  `service` call. Now counted: the zero-fill of `RESOURCE_CREATE_2D` and of the scanout frame in `SET_SCANOUT`, every row
  `RESOURCE_FLUSH` converts, and every transfer row, charged before it is read so the row that faults (and the rows before it) counts
  (`backing_fault`). When the budget is spent the call stops with `more_work` set and `calls_byte_limited` counts it, as for transfers.
  The command that crosses the line still finishes, so a call does at most 16 MiB plus one command (at most 1920 x 1200 x 4 bytes).
  Tests (`tests/gpu_driver.rs`): `sixty_four_maximal_creates_are_stopped_by_the_byte_budget` (3 served), `..._set_scanouts_...` (2),
  `..._flushes_...` (2), each checking the pump serves the rest; `src/gpu.rs`: `a_transfer_that_faults_late_still_counts_the_rows_it_read_against_the_call_budget`.
* **The scanout frame is opaque (LOW).** `convert_row` writes alpha 0xff for every format; an A format's guest alpha is not carried to
  the viewer, which may composite the frame. Pinned assertions changed for this: `tests/gpu_driver.rs::every_listed_format_is_accepted_and_displayed_as_bgra`
  (alpha of the four A formats 40/10/40/10 became 0xff), `a_scanout_that_shows_a_part_of_the_resource_gets_a_frame_of_that_size`
  (`[16, 8, 24, 0]` and `[19, 9, 28, 0]` became alpha 0xff, message "alpha comes from the guest" replaced) and, in `src/gpu.rs`,
  `every_format_swizzles_to_bgra` (same four values). The colour channels in all three are unchanged. Reason: forcing was chosen over
  documenting, because the guest controls that byte and nothing in the host uses it.
* **Store-load fences in the queue (LOW-MED).** `Queue::push_used` stored the used index and `avail_event` and then loaded `used_event`
  (or the available flags) with only a release fence before the index; a release fence does not order a store before a later load. A
  full `SeqCst` fence now sits after the `avail_event` store and before the `used_event` load (EVENT_IDX) and between the used-index
  store and the flags load (otherwise); it also covers the available-index load of the next `pop`, which is the re-read after the
  `avail_event` store. Specification: `virtio:virtio-1.4§2.7.13` and `§2.7.13.3.1` state the barrier rule for the driver; the device
  side (Linux `virtio_mb`, QEMU `smp_mb`) is **unconfirmed**, the sources are not in the catalogue. The reordering itself cannot be
  provoked by a unit test (it needs another core on a weakly ordered CPU; x86 hides it), so `the_store_load_fence_sits_between_the_used_side_stores_and_the_driver_side_loads`
  pins the access order (store, `seqcst`, load) in the trace and fails if the fence is removed; whether it is sufficient on ARM is not tested.


## GPU review fixes, second pass (2026-12-19)

**Correction to the section "GPU review fixes".** (1) Its bullet "Host work is all counted against the per-call byte budget" overstated
what is counted. Counted: transfer rows, flush rows, zero-fills and, since this pass, the request copy (`req.len()`, charged when the
request is read) and each attached backing entry. Not counted: the descriptor-chain walk of `Queue::pop` (bounded by `MAX_CHAIN_BUFFERS`),
the response encoding and a command's constant bookkeeping. (2) Its fence bullet cites `virtio:virtio-1.4§2.7.13.3.1` for the barrier
the driver performs before reading the flags or `avail_event`. That section is "Updating idx" (a barrier before the idx update). The rule
is `virtio:virtio-1.4§2.7.13.4.1` "Driver Requirements: Notifying The Device" (read with `virtio_read`: the driver MUST perform a suitable
memory barrier before reading flags or avail_event, to avoid missing a notification), with `§2.7.13` step 6 for the same barrier in the
procedure. The doc comment of `queue.rs::full` cites those two.

* **Transfer cost (LOW).** A row was charged its pixel bytes only, so 1200 rows of one pixel (4 bytes) cost 4.8 KB for 1200 guest-memory
  reads, and a backing cut into one-byte entries made each read walk several entries for nothing. A row is now charged
  `max(row bytes, MIN_PIECE_CHARGE x pieces read)` (256 bytes a piece, a row that faults included). Tests in `src/gpu.rs`:
  `one_pixel_wide_transfers_cost_a_minimum_per_row_and_the_budget_stops_them` (64 chained 1 x 1200 transfers: 55 run, was 64) and
  `a_backing_cut_into_one_byte_entries_costs_per_entry_walked` (4096 one-byte entries, 1 x 1024: 16 run, was 64; the review's 1 x 1200
  does not fit a 4096-byte backing, so the resource is 1 x 1024). No pinned assertion changed: a row of 7680 bytes over one entry still
  costs 7680.
* **Request copy and attach (LOW).** `complete` charges the length of the request it copied out of guest memory, and `attach` charges
  `MIN_PIECE_CHARGE` for each entry (two guest reads each). Test: `the_copy_of_the_request_and_the_attached_entries_are_charged` (a
  header-only command costs 24; a 4096-entry attach costs 65,568 + 4096 x 256; chained attach and detach stop on the budget before 64).
* **`set_no_notify` fence (LOW).** `Queue::set_no_notify` stored the used-ring flags with no barrier before the caller's next load of the
  available index. It now ends with the same full fence as `push_used` (also when the store faults). Test:
  `set_no_notify_fences_after_the_flags_store` (trace: store, `seqcst`). As before, the store-load reordering itself cannot be provoked
  on x86; the test pins the access order.


## Optional window viewer (2026-12-19)

The owner approved a window viewer that may use `unsafe`, kept out of the default build: `crates/hvworker-viewer` (H1 for the snapshot file only, not for the live sink). It is excluded from the workspace (root `Cargo.toml` `exclude`, its own `[workspace]` and `Cargo.lock`), has no third-party dependency and shows a P6 PPM from `--fb-snapshot`, optionally re-reading it with `--watch`. How to build and run it, what it accepts and its exit codes are in `crates/hvworker-viewer/README.md`. It does not answer question 4 for a live view of a running partition.

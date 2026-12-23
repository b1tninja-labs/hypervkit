# Profile text form, version 1

**Status: a proposal awaiting the owner's review.** It is not stable, no command-line flag reads or writes it and no run path uses it.
Code: `crates/hypervkit-machine/src/text.rs` (`print`, `parse`); tests and golden texts: `crates/hypervkit-machine/tests/`.
This is step P4 (M3b) of `architecture-layering-2026-12-20.md`.

A text is one JSON object that describes a machine profile and nothing else. Kernels, disks, CPUs, RAM and timeouts are run inputs
and have no member.

## Two kinds of text

A **full** text has every member. This is what the printer writes (two-space indented, one member per line; the reader takes any
JSON white space, so a one-line text is equally good).

An **override** text has `base`, the name of a built-in (`linux`, `multiboot-pc`, `windows-hyperv`, `windows-pc`), the version
member and only what differs.

## Override syntax

- A named member replaces the base's value. A member not named keeps it.
- Where the base's value is an object (`platform`, `interface`, `ic_engine_config`, `host_policy`, `devices`, `extras`, `limits`),
  an object in the override is applied to it member by member.
- An array (`disabled_services`) replaces the whole list.
- `null` sets an optional member to nothing. `"interface": null` removes the Hyper-V interface.
- Where the base's value is `null` (`gpu`, `framebuffer`), an object must be complete (`width` and `height`).
- An `interface` object over a base that has none (`multiboot-pc`, `windows-pc`) is applied to the `linux` interface.
- `name` comes from the base and cannot be given. An edited profile keeps its base's name.

## Refusals

Refused, each with a path such as `interface.kvp` where there is one: a member the form does not have, at any level; a repeated
member; a missing member in a full text; a wrong JSON type; an unknown spelling; a number that is not an integer in the member's
range; a framebuffer outside 64x64 to 1920x1200; a version other than 1 (checked before the other members); bytes after the object;
text that is not UTF-8.

Limits of one text: 8192 bytes, nesting 4, 128 values, 16 members per object, 16 items per array, 32 bytes per string and per member
name. A `disabled_services` list of more than 16 entries can be held by the Rust type and printed, but not read back; no built-in or
flag makes one.

**Not checked:** rules between members, and ranges the Rust types do not carry (the GPU size, `netvsc_trailing_pad`, `max_events`,
`max_pending_kvp`, the periods). Those belong to the validator (M2). A reader must not take an accepted text for a runnable machine.

## Members

| Member | Value |
|---|---|
| `hypervkit_profile` | `1`, the version |
| `base` | override texts only: a built-in's name |
| `name` | full texts only: `linux`, `multiboot-pc`, `windows-hyperv`, `windows-pc` |
| `boot` | `linux-direct`, `multiboot-direct`, `firmware` |
| `platform` | `chipset`, `legacy_irq`, `legacy_pc`, `multiboot_smp_tables` (booleans) |
| `interface` | `null`, or the object below |
| `interface.dialect` | `linux`, `windows` |
| `interface.offer_profile`, `.hypercall_profile` | `linux-observed`, `windows-shaped` |
| `interface.offer_rdv`, `.shutdown`, `.kvp`, `.kvp_probe`, `.ic_engine`, `.windows_frequency_msrs`, `.windows_reference_tsc` | boolean |
| `interface.disabled_services` | array of `heartbeat`, `time-sync`, `shutdown`, `kvp` |
| `interface.tsc_hz` | `null` or an integer |
| `interface.ic_engine_config.profile` | `linux-observed`, `windows-shaped` (see below) |
| `interface.ic_engine_config.` `heartbeat_interval_ms`, `heartbeat_miss_limit`, `timesync_interval_ms`, `kvp_harvest_interval_ms`, `kvp_reply_timeout_ms`, `shutdown_timeout_ms`, `max_events`, `max_pending_kvp` | integers |
| `interface.ic_engine_config.allow_clock_step` | boolean |
| `interface.ic_engine_config.host_policy` | booleans `heartbeat_backoff`, `timesync_first_sample_syncs`, `timesync_below4_samples`, `kvp_push`, `kvp_op_timeouts`, `shutdown_host_shape`, `strict_receive`, `txn_from_one`, `immediate_negotiation` |
| `devices.console`, `.net`, `.balloon`, `.windows_netvsc`, `.windows_display` | boolean |
| `devices.balloon_target_pages` | `null` or an integer |
| `devices.framebuffer`, `devices.extras.gpu` | `null` or `{"width": W, "height": H}` |
| `devices.extras.net_mac` | `null` or six lower-case hex pairs, `"02:00:00:00:00:01"` |
| `devices.ide_compat` | `strict`, `legacy` |
| `devices.netvsc_trailing_pad` | integer |
| `devices.netvsc_initial_link` | `null`, `true`, `false` |
| `limits.unknown_msr` | `fault`, `read-zero-write-ignore` |

`interface.ic_engine_config.profile` is ignored by the monitor. It is kept so that a profile round-trips bit for bit; whether it
stays in the form is **undecided** (D11).

## The `linux` built-in, printed in full

```json
{
  "hypervkit_profile": 1,
  "name": "linux",
  "boot": "linux-direct",
  "platform": {
    "chipset": false,
    "legacy_irq": false,
    "legacy_pc": false,
    "multiboot_smp_tables": false
  },
  "interface": {
    "dialect": "linux",
    "offer_profile": "linux-observed",
    "offer_rdv": false,
    "disabled_services": [],
    "hypercall_profile": "linux-observed",
    "shutdown": false,
    "kvp": false,
    "kvp_probe": false,
    "ic_engine": false,
    "ic_engine_config": {
      "profile": "windows-shaped",
      "heartbeat_interval_ms": 2000,
      "heartbeat_miss_limit": 5,
      "timesync_interval_ms": 30000,
      "allow_clock_step": false,
      "kvp_harvest_interval_ms": 60000,
      "kvp_reply_timeout_ms": 5000,
      "shutdown_timeout_ms": 60000,
      "max_events": 256,
      "max_pending_kvp": 16,
      "host_policy": {
        "heartbeat_backoff": false,
        "timesync_first_sample_syncs": false,
        "timesync_below4_samples": false,
        "kvp_push": false,
        "kvp_op_timeouts": false,
        "shutdown_host_shape": false,
        "strict_receive": false,
        "txn_from_one": false,
        "immediate_negotiation": false
      }
    },
    "windows_frequency_msrs": false,
    "windows_reference_tsc": false,
    "tsc_hz": null
  },
  "devices": {
    "console": false,
    "net": false,
    "balloon": false,
    "balloon_target_pages": null,
    "framebuffer": null,
    "extras": {
      "gpu": null,
      "net_mac": null
    },
    "ide_compat": "strict",
    "windows_netvsc": false,
    "netvsc_trailing_pad": 0,
    "netvsc_initial_link": null,
    "windows_display": false
  },
  "limits": {
    "unknown_msr": "fault"
  }
}
```

## A base with overrides

The `multiboot-pc` built-in with a legacy IDE compatibility set, a framebuffer and a KVP interface. The interface starts from the
`linux` one, because `multiboot-pc` has none.

```json
{
  "hypervkit_profile": 1,
  "base": "multiboot-pc",
  "interface": {
    "kvp": true
  },
  "devices": {
    "framebuffer": {
      "width": 800,
      "height": 600
    },
    "ide_compat": "legacy"
  }
}
```

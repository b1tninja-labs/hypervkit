//! The machine profile as pure data: what a run turns on, apart from what a person hands to one run.
//!
//! Migration step M1 of `docs/architecture-layering-2026-12-20.md` (decisions D1 to D5, sections 3 to 7). **Nothing in the
//! monitor or the command line calls this module yet**: it holds the data, the four built-ins of D5 and the conversions to and
//! from [`VmConfig`](crate::assemble::VmConfig). There is no validator (M2) and no
//! `--machine` flag (M3); the text form (`text`, step P4) is a proposal that nothing here reads or prints.
//!
//! A [`MachineProfile`] has one slot each for boot, platform, devices and limits, and a separate one for the Hyper-V-facing
//! side (D1): `Some(`[`HyperV`]`)` or `None`. What the profile does **not** hold is [`RunInputs`]: the files and images of one
//! run, bytes queued for the guest, host-side hooks and the run's own timing. RAM, processor count and wall time are not held
//! either: they are not fields of `VmConfig` (D7, amended: the VM definition is the profile plus the run inputs).
//!
//! The data, the built-ins and the spec types they are written in are the crate `hypervkit-machine`, re-exported here, which has no
//! dependencies (D11, steps P1 and P2); this module maps the spec types to the types of the crates that write the bytes ([`ToWire`], [`ToSpec`])
//! and holds the conversions ([`ProfileConversion`]).
//!
//! The module is layer L3: no I/O, no WHP, no clock read and no `unsafe` (`tests/layer_check.rs` checks it).

mod convert;
#[cfg(test)]
mod tests;

pub use convert::{ConversionError, ProfileConversion, RunInputs};
pub use hypervkit_machine::*;

use crate::assemble::{AtaCompat, GuestDialect};
use crate::fb::FbConfig;
use crate::msr::UnknownMsrPolicy;
use crate::pci_host::{GpuConfig, PciExtras};
use crate::vm::OfferProfile;
use hypervkit_ic::IcKind;
use hypervkit_ic::engine::{EngineConfig, HostPolicy};
use hypervkit_ic::proto::IcProfile;
use hypervkit_vmbus::hypercall::HypercallProfile;

/// A spec type of the profile as the type of the crate that writes the bytes.
pub trait ToWire {
    /// The wire type.
    type Wire;
    /// The same value in the wire type.
    fn wire(self) -> Self::Wire;
}

/// A wire type as the spec type of the profile.
pub trait ToSpec {
    /// The spec type.
    type Spec;
    /// The same value in the spec type.
    fn spec(self) -> Self::Spec;
}

impl ToWire for Dialect {
    type Wire = GuestDialect;

    fn wire(self) -> GuestDialect {
        match self {
            Self::Linux => GuestDialect::Linux,
            Self::Windows => GuestDialect::Windows,
        }
    }
}

impl ToSpec for GuestDialect {
    type Spec = Dialect;

    fn spec(self) -> Dialect {
        match self {
            Self::Linux => Dialect::Linux,
            Self::Windows => Dialect::Windows,
        }
    }
}

impl ToWire for OfferSet {
    type Wire = OfferProfile;

    fn wire(self) -> OfferProfile {
        match self {
            Self::LinuxObserved => OfferProfile::LinuxObserved,
            Self::WindowsShaped => OfferProfile::WindowsShaped,
        }
    }
}

impl ToSpec for OfferProfile {
    type Spec = OfferSet;

    fn spec(self) -> OfferSet {
        match self {
            Self::LinuxObserved => OfferSet::LinuxObserved,
            Self::WindowsShaped => OfferSet::WindowsShaped,
        }
    }
}

impl ToWire for HypercallSet {
    type Wire = HypercallProfile;

    fn wire(self) -> HypercallProfile {
        match self {
            Self::LinuxObserved => HypercallProfile::LinuxObserved,
            Self::WindowsShaped => HypercallProfile::WindowsShaped,
        }
    }
}

impl ToSpec for HypercallProfile {
    type Spec = HypercallSet;

    fn spec(self) -> HypercallSet {
        match self {
            Self::LinuxObserved => HypercallSet::LinuxObserved,
            Self::WindowsShaped => HypercallSet::WindowsShaped,
        }
    }
}

impl ToWire for Service {
    type Wire = IcKind;

    fn wire(self) -> IcKind {
        match self {
            Self::Heartbeat => IcKind::Heartbeat,
            Self::TimeSync => IcKind::TimeSync,
            Self::Shutdown => IcKind::Shutdown,
            Self::Kvp => IcKind::Kvp,
        }
    }
}

impl ToSpec for IcKind {
    type Spec = Service;

    fn spec(self) -> Service {
        match self {
            Self::Heartbeat => Service::Heartbeat,
            Self::TimeSync => Service::TimeSync,
            Self::Shutdown => Service::Shutdown,
            Self::Kvp => Service::Kvp,
        }
    }
}

impl ToWire for PacketShape {
    type Wire = IcProfile;

    fn wire(self) -> IcProfile {
        match self {
            Self::LinuxObserved => IcProfile::LinuxObserved,
            Self::WindowsShaped => IcProfile::WindowsShaped,
        }
    }
}

impl ToSpec for IcProfile {
    type Spec = PacketShape;

    fn spec(self) -> PacketShape {
        match self {
            Self::LinuxObserved => PacketShape::LinuxObserved,
            Self::WindowsShaped => PacketShape::WindowsShaped,
        }
    }
}

impl ToWire for IdeCompat {
    type Wire = AtaCompat;

    fn wire(self) -> AtaCompat {
        match self {
            Self::Strict => AtaCompat::Strict,
            Self::Legacy => AtaCompat::Legacy,
        }
    }
}

impl ToSpec for AtaCompat {
    type Spec = IdeCompat;

    fn spec(self) -> IdeCompat {
        match self {
            Self::Strict => IdeCompat::Strict,
            Self::Legacy => IdeCompat::Legacy,
        }
    }
}

impl ToWire for UnknownMsr {
    type Wire = UnknownMsrPolicy;

    fn wire(self) -> UnknownMsrPolicy {
        match self {
            Self::Fault => UnknownMsrPolicy::Fault,
            Self::ReadZeroWriteIgnore => UnknownMsrPolicy::ReadZeroWriteIgnore,
        }
    }
}

impl ToSpec for UnknownMsrPolicy {
    type Spec = UnknownMsr;

    fn spec(self) -> UnknownMsr {
        match self {
            Self::Fault => UnknownMsr::Fault,
            Self::ReadZeroWriteIgnore => UnknownMsr::ReadZeroWriteIgnore,
        }
    }
}

impl ToWire for HostSwitches {
    type Wire = HostPolicy;

    fn wire(self) -> HostPolicy {
        let Self {
            heartbeat_backoff,
            timesync_first_sample_syncs,
            timesync_below4_samples,
            kvp_push,
            kvp_op_timeouts,
            shutdown_host_shape,
            strict_receive,
            txn_from_one,
            immediate_negotiation,
        } = self;
        HostPolicy {
            heartbeat_backoff,
            timesync_first_sample_syncs,
            timesync_below4_samples,
            kvp_push,
            kvp_op_timeouts,
            shutdown_host_shape,
            strict_receive,
            txn_from_one,
            immediate_negotiation,
        }
    }
}

impl ToSpec for HostPolicy {
    type Spec = HostSwitches;

    fn spec(self) -> HostSwitches {
        let Self {
            heartbeat_backoff,
            timesync_first_sample_syncs,
            timesync_below4_samples,
            kvp_push,
            kvp_op_timeouts,
            shutdown_host_shape,
            strict_receive,
            txn_from_one,
            immediate_negotiation,
        } = self;
        HostSwitches {
            heartbeat_backoff,
            timesync_first_sample_syncs,
            timesync_below4_samples,
            kvp_push,
            kvp_op_timeouts,
            shutdown_host_shape,
            strict_receive,
            txn_from_one,
            immediate_negotiation,
        }
    }
}

impl ToWire for Engine {
    type Wire = EngineConfig;

    fn wire(self) -> EngineConfig {
        let Self {
            profile,
            heartbeat_interval_ms,
            heartbeat_miss_limit,
            timesync_interval_ms,
            allow_clock_step,
            kvp_harvest_interval_ms,
            kvp_reply_timeout_ms,
            shutdown_timeout_ms,
            max_events,
            max_pending_kvp,
            host_policy,
        } = self;
        EngineConfig {
            profile: profile.wire(),
            heartbeat_interval_ms,
            heartbeat_miss_limit,
            timesync_interval_ms,
            allow_clock_step,
            kvp_harvest_interval_ms,
            kvp_reply_timeout_ms,
            shutdown_timeout_ms,
            max_events,
            max_pending_kvp,
            host_policy: host_policy.wire(),
        }
    }
}

impl ToSpec for EngineConfig {
    type Spec = Engine;

    fn spec(self) -> Engine {
        let Self {
            profile,
            heartbeat_interval_ms,
            heartbeat_miss_limit,
            timesync_interval_ms,
            allow_clock_step,
            kvp_harvest_interval_ms,
            kvp_reply_timeout_ms,
            shutdown_timeout_ms,
            max_events,
            max_pending_kvp,
            host_policy,
        } = self;
        Engine {
            profile: profile.spec(),
            heartbeat_interval_ms,
            heartbeat_miss_limit,
            timesync_interval_ms,
            allow_clock_step,
            kvp_harvest_interval_ms,
            kvp_reply_timeout_ms,
            shutdown_timeout_ms,
            max_events,
            max_pending_kvp,
            host_policy: host_policy.spec(),
        }
    }
}

impl ToWire for Gpu {
    type Wire = GpuConfig;

    fn wire(self) -> GpuConfig {
        let Self { width, height } = self;
        GpuConfig { width, height }
    }
}

impl ToSpec for GpuConfig {
    type Spec = Gpu;

    fn spec(self) -> Gpu {
        let Self { width, height } = self;
        Gpu { width, height }
    }
}

impl ToWire for Extras {
    type Wire = PciExtras;

    fn wire(self) -> PciExtras {
        let Self { gpu, net_mac } = self;
        PciExtras {
            gpu: gpu.map(ToWire::wire),
            net_mac,
        }
    }
}

impl ToSpec for PciExtras {
    type Spec = Extras;

    fn spec(self) -> Extras {
        let Self { gpu, net_mac } = self;
        Extras {
            gpu: gpu.map(ToSpec::spec),
            net_mac,
        }
    }
}

impl ToWire for Framebuffer {
    type Wire = FbConfig;

    fn wire(self) -> FbConfig {
        FbConfig::new(self.width(), self.height()).expect("the two types have the same bounds")
    }
}

impl ToSpec for FbConfig {
    type Spec = Framebuffer;

    fn spec(self) -> Framebuffer {
        Framebuffer::new(self.width(), self.height()).expect("the two types have the same bounds")
    }
}

//! The text form of a [`MachineProfile`], version 1 (step P4 = M3b of `docs/architecture-layering-2026-12-20.md`).
//! **A proposal awaiting the owner's review** (`docs/profile-text-form-v1.md`): not stable, and no flag or run path reads it.
//!
//! The text is one JSON object, read by [`crate::json`] within [`BOUNDS`]. It comes in two kinds. A **full** text holds
//! every member. An **override** text has `base`, the name of a built-in, and only the members that differ from it.
//! Unknown members are refused at every level. What is checked here is the shape: member names, types, spelled values and
//! the ranges the Rust types carry. Rules between fields are not (they are the validator's, M2).
//!
//! The text describes a profile only. Kernels, disks, CPUs, RAM and timeouts are run inputs and have no member.

use std::fmt::{self, Write as _};

use crate::json::{self, Bounds, JsonError, Value};
use crate::{
    Boot, Devices, Dialect, Engine, Extras, Framebuffer, Gpu, HostSwitches, HyperV, HypercallSet,
    IdeCompat, Limits, MachineProfile, OfferSet, PacketShape, Platform, ProfileName, Service,
    UnknownMsr,
};

/// The version this module prints and reads.
pub const VERSION: u64 = 1;

/// The member that carries [`VERSION`].
const VERSION_MEMBER: &str = "hypervkit_profile";

/// The limits of one text. A full text of a built-in is under 2 KiB.
pub const BOUNDS: Bounds = Bounds {
    line: 8 * 1024,
    depth: 4,
    values: 128,
    members: 16,
    items: 16,
    string: 32,
    key: 32,
};

/// Why a text was refused. A path is the member names from the top, joined by dots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TextError {
    /// Not a JSON text within [`BOUNDS`].
    Json(JsonError),
    /// The version member names a version other than [`VERSION`].
    Version,
    /// A member that must be there is not.
    Missing(String),
    /// A member the form does not have.
    Unknown(String),
    /// A value of the wrong JSON type.
    Type(String),
    /// A string that is none of the member's spellings.
    Spelling(String),
    /// A number outside the member's range.
    Range(String),
}

impl fmt::Display for TextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(e) => write!(f, "{e}"),
            Self::Version => write!(f, "not version {VERSION} of the profile text form"),
            Self::Missing(p) => write!(f, "member {p:?} is missing"),
            Self::Unknown(p) => write!(f, "unknown member {p:?}"),
            Self::Type(p) => write!(f, "member {p:?} has the wrong type"),
            Self::Spelling(p) => write!(f, "member {p:?} has an unknown value"),
            Self::Range(p) => write!(f, "member {p:?} is out of range"),
        }
    }
}

impl std::error::Error for TextError {}

// ---- Spellings ----

const NAMES: &[(&str, ProfileName)] = &[
    ("linux", ProfileName::Linux),
    ("multiboot-pc", ProfileName::MultibootPc),
    ("windows-hyperv", ProfileName::WindowsHyperV),
    ("windows-pc", ProfileName::WindowsPc),
];
const BOOTS: &[(&str, Boot)] = &[
    ("linux-direct", Boot::LinuxDirect),
    ("multiboot-direct", Boot::MultibootDirect),
    ("firmware", Boot::Firmware),
];
const DIALECTS: &[(&str, Dialect)] = &[("linux", Dialect::Linux), ("windows", Dialect::Windows)];
const OFFER_SETS: &[(&str, OfferSet)] = &[
    ("linux-observed", OfferSet::LinuxObserved),
    ("windows-shaped", OfferSet::WindowsShaped),
];
const HYPERCALL_SETS: &[(&str, HypercallSet)] = &[
    ("linux-observed", HypercallSet::LinuxObserved),
    ("windows-shaped", HypercallSet::WindowsShaped),
];
const SERVICES: &[(&str, Service)] = &[
    ("heartbeat", Service::Heartbeat),
    ("time-sync", Service::TimeSync),
    ("shutdown", Service::Shutdown),
    ("kvp", Service::Kvp),
];
const SHAPES: &[(&str, PacketShape)] = &[
    ("linux-observed", PacketShape::LinuxObserved),
    ("windows-shaped", PacketShape::WindowsShaped),
];
const IDE_COMPATS: &[(&str, IdeCompat)] =
    &[("strict", IdeCompat::Strict), ("legacy", IdeCompat::Legacy)];
const UNKNOWN_MSRS: &[(&str, UnknownMsr)] = &[
    ("fault", UnknownMsr::Fault),
    ("read-zero-write-ignore", UnknownMsr::ReadZeroWriteIgnore),
];

// ---- Printing ----

/// The full text of `profile`: every member, two-space indented, ending in a newline.
///
/// [`parse`] of it gives `profile` back, unless the profile holds more than [`BOUNDS`] admits (more than 16
/// `disabled_services`; no built-in or flag makes such a list).
#[must_use]
pub fn print(profile: &MachineProfile) -> String {
    let mut out = String::new();
    write_value(&mut out, &encode(profile), 0);
    out.push('\n');
    out
}

/// Objects take a line per member; everything else is written on the member's line.
fn write_value(out: &mut String, value: &Value, indent: usize) {
    let Value::Object(members) = value else {
        out.push_str(&value.to_text());
        return;
    };
    out.push('{');
    for (i, (key, member)) in members.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        // Writing to a String does not fail.
        let _ = write!(out, "\n{:1$}", "", indent + 2);
        out.push_str(&Value::str(key.as_str()).to_text());
        out.push_str(": ");
        write_value(out, member, indent + 2);
    }
    let _ = write!(out, "\n{:indent$}}}", "");
}

fn spell<T: PartialEq + Copy>(table: &[(&str, T)], value: T) -> Value {
    let (text, _) = table
        .iter()
        .find(|(_, v)| *v == value)
        .expect("every variant has a spelling");
    Value::str(*text)
}

fn number(n: usize) -> Value {
    Value::uint(u64::try_from(n).expect("usize is at most 64 bits"))
}

fn optional<T>(value: Option<T>, encode: impl FnOnce(T) -> Value) -> Value {
    value.map_or(Value::Null, encode)
}

// Every struct is taken apart with no `..`, so a new field does not compile until it has a member.
fn encode(profile: &MachineProfile) -> Value {
    let MachineProfile {
        name,
        boot,
        platform,
        interface,
        devices,
        limits,
    } = profile;
    let Limits { unknown_msr } = *limits;
    Value::object(vec![
        (VERSION_MEMBER, Value::uint(VERSION)),
        ("name", spell(NAMES, *name)),
        ("boot", spell(BOOTS, *boot)),
        ("platform", encode_platform(*platform)),
        ("interface", optional(interface.as_ref(), encode_interface)),
        ("devices", encode_devices(devices)),
        (
            "limits",
            Value::object(vec![("unknown_msr", spell(UNKNOWN_MSRS, unknown_msr))]),
        ),
    ])
}

fn encode_platform(platform: Platform) -> Value {
    let Platform {
        chipset,
        legacy_irq,
        legacy_pc,
        multiboot_smp_tables,
    } = platform;
    Value::object(vec![
        ("chipset", Value::Bool(chipset)),
        ("legacy_irq", Value::Bool(legacy_irq)),
        ("legacy_pc", Value::Bool(legacy_pc)),
        ("multiboot_smp_tables", Value::Bool(multiboot_smp_tables)),
    ])
}

fn encode_interface(interface: &HyperV) -> Value {
    let HyperV {
        dialect,
        offer_profile,
        offer_rdv,
        disabled_services,
        hypercall_profile,
        shutdown,
        kvp,
        kvp_probe,
        ic_engine,
        ic_engine_config,
        windows_frequency_msrs,
        windows_reference_tsc,
        tsc_hz,
    } = interface;
    let disabled = disabled_services
        .iter()
        .map(|s| spell(SERVICES, *s))
        .collect();
    Value::object(vec![
        ("dialect", spell(DIALECTS, *dialect)),
        ("offer_profile", spell(OFFER_SETS, *offer_profile)),
        ("offer_rdv", Value::Bool(*offer_rdv)),
        ("disabled_services", Value::Array(disabled)),
        (
            "hypercall_profile",
            spell(HYPERCALL_SETS, *hypercall_profile),
        ),
        ("shutdown", Value::Bool(*shutdown)),
        ("kvp", Value::Bool(*kvp)),
        ("kvp_probe", Value::Bool(*kvp_probe)),
        ("ic_engine", Value::Bool(*ic_engine)),
        ("ic_engine_config", encode_engine(*ic_engine_config)),
        (
            "windows_frequency_msrs",
            Value::Bool(*windows_frequency_msrs),
        ),
        ("windows_reference_tsc", Value::Bool(*windows_reference_tsc)),
        ("tsc_hz", optional(*tsc_hz, Value::uint)),
    ])
}

fn encode_engine(engine: Engine) -> Value {
    let Engine {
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
    } = engine;
    let HostSwitches {
        heartbeat_backoff,
        timesync_first_sample_syncs,
        timesync_below4_samples,
        kvp_push,
        kvp_op_timeouts,
        shutdown_host_shape,
        strict_receive,
        txn_from_one,
        immediate_negotiation,
    } = host_policy;
    let host = Value::object(vec![
        ("heartbeat_backoff", Value::Bool(heartbeat_backoff)),
        (
            "timesync_first_sample_syncs",
            Value::Bool(timesync_first_sample_syncs),
        ),
        (
            "timesync_below4_samples",
            Value::Bool(timesync_below4_samples),
        ),
        ("kvp_push", Value::Bool(kvp_push)),
        ("kvp_op_timeouts", Value::Bool(kvp_op_timeouts)),
        ("shutdown_host_shape", Value::Bool(shutdown_host_shape)),
        ("strict_receive", Value::Bool(strict_receive)),
        ("txn_from_one", Value::Bool(txn_from_one)),
        ("immediate_negotiation", Value::Bool(immediate_negotiation)),
    ]);
    Value::object(vec![
        ("profile", spell(SHAPES, profile)),
        ("heartbeat_interval_ms", Value::uint(heartbeat_interval_ms)),
        (
            "heartbeat_miss_limit",
            Value::uint(heartbeat_miss_limit.into()),
        ),
        ("timesync_interval_ms", Value::uint(timesync_interval_ms)),
        ("allow_clock_step", Value::Bool(allow_clock_step)),
        (
            "kvp_harvest_interval_ms",
            Value::uint(kvp_harvest_interval_ms),
        ),
        ("kvp_reply_timeout_ms", Value::uint(kvp_reply_timeout_ms)),
        ("shutdown_timeout_ms", Value::uint(shutdown_timeout_ms)),
        ("max_events", number(max_events)),
        ("max_pending_kvp", number(max_pending_kvp)),
        ("host_policy", host),
    ])
}

fn encode_size(width: u32, height: u32) -> Value {
    Value::object(vec![
        ("width", Value::uint(width.into())),
        ("height", Value::uint(height.into())),
    ])
}

fn encode_mac(mac: [u8; 6]) -> Value {
    Value::str(mac.map(|byte| format!("{byte:02x}")).join(":"))
}

fn encode_devices(devices: &Devices) -> Value {
    let Devices {
        console,
        net,
        balloon,
        balloon_target_pages,
        framebuffer,
        extras,
        ide_compat,
        windows_netvsc,
        netvsc_trailing_pad,
        netvsc_initial_link,
        windows_display,
    } = devices;
    let Extras { gpu, net_mac } = *extras;
    Value::object(vec![
        ("console", Value::Bool(*console)),
        ("net", Value::Bool(*net)),
        ("balloon", Value::Bool(*balloon)),
        (
            "balloon_target_pages",
            optional(*balloon_target_pages, |n| Value::uint(n.into())),
        ),
        (
            "framebuffer",
            optional(*framebuffer, |f| encode_size(f.width(), f.height())),
        ),
        (
            "extras",
            Value::object(vec![
                ("gpu", optional(gpu, |g| encode_size(g.width, g.height))),
                ("net_mac", optional(net_mac, encode_mac)),
            ]),
        ),
        ("ide_compat", spell(IDE_COMPATS, *ide_compat)),
        ("windows_netvsc", Value::Bool(*windows_netvsc)),
        ("netvsc_trailing_pad", number(*netvsc_trailing_pad)),
        (
            "netvsc_initial_link",
            optional(*netvsc_initial_link, Value::Bool),
        ),
        ("windows_display", Value::Bool(*windows_display)),
    ])
}

// ---- Reading ----

/// The profile a text describes, full or `base` plus overrides.
///
/// An override replaces the value of each member it names. Where the member is an object in the base, the override's
/// object is applied to it member by member; an array or `null` replaces the whole value. An `interface` object over a
/// base whose interface is `null` is applied to [`HyperV::linux`]. `name` comes from the base and cannot be given.
///
/// # Errors
/// A [`TextError`] naming the first rule the text breaks.
pub fn parse(text: &[u8]) -> Result<MachineProfile, TextError> {
    let document = json::parse_with(text, &BOUNDS).map_err(TextError::Json)?;
    let Value::Object(mut members) = document else {
        return Err(TextError::Type(String::new()));
    };
    // The version first: a later version is refused as such, not for its new members.
    match members.iter().find(|(k, _)| k == VERSION_MEMBER) {
        None => return Err(TextError::Missing(VERSION_MEMBER.to_owned())),
        Some((_, Value::Int(n))) if *n == i128::from(VERSION) => {}
        Some((_, Value::Int(_))) => return Err(TextError::Version),
        Some(_) => return Err(TextError::Type(VERSION_MEMBER.to_owned())),
    }
    let Some(at) = members.iter().position(|(k, _)| k == "base") else {
        return decode(&Value::Object(members));
    };
    let (_, base) = members.remove(at);
    let mut base = MachineProfile::built_in(named(&base, "base", NAMES)?);
    // `name` is in the encoded base and is not the override's to give.
    if members.iter().any(|(k, _)| k == "name") {
        return Err(TextError::Unknown("name".to_owned()));
    }
    members.retain(|(k, _)| k != VERSION_MEMBER);
    let overrides_interface = members
        .iter()
        .any(|(k, v)| k == "interface" && matches!(v, Value::Object(_)));
    if overrides_interface {
        base.interface.get_or_insert_with(HyperV::linux);
    }
    let mut full = encode(&base);
    merge(&mut full, members, "")?;
    decode(&full)
}

fn join(path: &str, key: &str) -> String {
    if path.is_empty() {
        key.to_owned()
    } else {
        format!("{path}.{key}")
    }
}

/// Applies `over` to the object `target`. A name the target lacks is unknown.
fn merge(target: &mut Value, over: Vec<(String, Value)>, path: &str) -> Result<(), TextError> {
    let Value::Object(members) = target else {
        return Err(TextError::Type(path.to_owned()));
    };
    for (key, value) in over {
        let at = join(path, &key);
        let Some((_, slot)) = members.iter_mut().find(|(k, _)| *k == key) else {
            return Err(TextError::Unknown(at));
        };
        match value {
            Value::Object(inner) if matches!(slot, Value::Object(_)) => merge(slot, inner, &at)?,
            other => *slot = other,
        }
    }
    Ok(())
}

/// An object whose member names have been checked: all of `names` and no other.
struct Fields<'a> {
    path: String,
    members: &'a [(String, Value)],
}

impl<'a> Fields<'a> {
    fn new(value: &'a Value, path: &str, names: &[&str]) -> Result<Self, TextError> {
        let Value::Object(members) = value else {
            return Err(TextError::Type(path.to_owned()));
        };
        if let Some((key, _)) = members.iter().find(|(k, _)| !names.contains(&k.as_str())) {
            return Err(TextError::Unknown(join(path, key)));
        }
        if let Some(name) = names.iter().find(|n| value.get(n).is_none()) {
            return Err(TextError::Missing(join(path, name)));
        }
        Ok(Self {
            path: path.to_owned(),
            members,
        })
    }

    /// The value and path of a member named to [`Fields::new`].
    fn get(&self, name: &str) -> (&'a Value, String) {
        let (_, value) = self
            .members
            .iter()
            .find(|(k, _)| k == name)
            .expect("the name was checked");
        (value, join(&self.path, name))
    }

    fn object(&self, name: &str, names: &[&str]) -> Result<Fields<'a>, TextError> {
        let (value, path) = self.get(name);
        Fields::new(value, &path, names)
    }

    fn bool(&self, name: &str) -> Result<bool, TextError> {
        let (value, path) = self.get(name);
        boolean(value, &path)
    }

    fn uint<T: TryFrom<i128>>(&self, name: &str) -> Result<T, TextError> {
        let (value, path) = self.get(name);
        integer(value, &path)
    }

    fn named<T: Copy>(&self, name: &str, table: &[(&str, T)]) -> Result<T, TextError> {
        let (value, path) = self.get(name);
        named(value, &path, table)
    }

    /// `None` for `null`, else what `read` makes of the value.
    fn optional<T>(
        &self,
        name: &str,
        read: impl FnOnce(&Value, &str) -> Result<T, TextError>,
    ) -> Result<Option<T>, TextError> {
        let (value, path) = self.get(name);
        match value {
            Value::Null => Ok(None),
            other => read(other, &path).map(Some),
        }
    }
}

fn boolean(value: &Value, path: &str) -> Result<bool, TextError> {
    match value {
        Value::Bool(b) => Ok(*b),
        _ => Err(TextError::Type(path.to_owned())),
    }
}

fn integer<T: TryFrom<i128>>(value: &Value, path: &str) -> Result<T, TextError> {
    match value {
        Value::Int(n) => T::try_from(*n).map_err(|_| TextError::Range(path.to_owned())),
        _ => Err(TextError::Type(path.to_owned())),
    }
}

fn named<T: Copy>(value: &Value, path: &str, table: &[(&str, T)]) -> Result<T, TextError> {
    let Value::Str(text) = value else {
        return Err(TextError::Type(path.to_owned()));
    };
    table
        .iter()
        .find(|(name, _)| name == text)
        .map(|(_, v)| *v)
        .ok_or_else(|| TextError::Spelling(path.to_owned()))
}

fn size(value: &Value, path: &str) -> Result<(u32, u32), TextError> {
    let f = Fields::new(value, path, &["width", "height"])?;
    Ok((f.uint("width")?, f.uint("height")?))
}

fn framebuffer(value: &Value, path: &str) -> Result<Framebuffer, TextError> {
    let (width, height) = size(value, path)?;
    Framebuffer::new(width, height).ok_or_else(|| TextError::Range(path.to_owned()))
}

fn gpu(value: &Value, path: &str) -> Result<Gpu, TextError> {
    let (width, height) = size(value, path)?;
    Ok(Gpu { width, height })
}

/// Six pairs of lower-case hex digits joined by colons, the one spelling [`print`] writes.
fn mac(value: &Value, path: &str) -> Result<[u8; 6], TextError> {
    let Value::Str(text) = value else {
        return Err(TextError::Type(path.to_owned()));
    };
    let bad = || TextError::Spelling(path.to_owned());
    let mut out = [0; 6];
    let mut pairs = text.split(':');
    for byte in &mut out {
        let pair = pairs.next().ok_or_else(bad)?;
        let lower_hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
        if pair.len() != 2 || !pair.bytes().all(lower_hex) {
            return Err(bad());
        }
        *byte = u8::from_str_radix(pair, 16).map_err(|_| bad())?;
    }
    match pairs.next() {
        None => Ok(out),
        Some(_) => Err(bad()),
    }
}

fn decode(document: &Value) -> Result<MachineProfile, TextError> {
    let top = Fields::new(
        document,
        "",
        &[
            VERSION_MEMBER,
            "name",
            "boot",
            "platform",
            "interface",
            "devices",
            "limits",
        ],
    )?;
    let platform = top.object(
        "platform",
        &["chipset", "legacy_irq", "legacy_pc", "multiboot_smp_tables"],
    )?;
    let limits = top.object("limits", &["unknown_msr"])?;
    Ok(MachineProfile {
        name: top.named("name", NAMES)?,
        boot: top.named("boot", BOOTS)?,
        platform: Platform {
            chipset: platform.bool("chipset")?,
            legacy_irq: platform.bool("legacy_irq")?,
            legacy_pc: platform.bool("legacy_pc")?,
            multiboot_smp_tables: platform.bool("multiboot_smp_tables")?,
        },
        interface: top.optional("interface", decode_interface)?,
        devices: decode_devices(&top)?,
        limits: Limits {
            unknown_msr: limits.named("unknown_msr", UNKNOWN_MSRS)?,
        },
    })
}

fn decode_interface(value: &Value, path: &str) -> Result<HyperV, TextError> {
    let f = Fields::new(
        value,
        path,
        &[
            "dialect",
            "offer_profile",
            "offer_rdv",
            "disabled_services",
            "hypercall_profile",
            "shutdown",
            "kvp",
            "kvp_probe",
            "ic_engine",
            "ic_engine_config",
            "windows_frequency_msrs",
            "windows_reference_tsc",
            "tsc_hz",
        ],
    )?;
    let (list, list_path) = f.get("disabled_services");
    let Value::Array(items) = list else {
        return Err(TextError::Type(list_path));
    };
    let disabled_services = items
        .iter()
        .map(|item| named(item, &list_path, SERVICES))
        .collect::<Result<_, _>>()?;
    let (engine, engine_path) = f.get("ic_engine_config");
    Ok(HyperV {
        dialect: f.named("dialect", DIALECTS)?,
        offer_profile: f.named("offer_profile", OFFER_SETS)?,
        offer_rdv: f.bool("offer_rdv")?,
        disabled_services,
        hypercall_profile: f.named("hypercall_profile", HYPERCALL_SETS)?,
        shutdown: f.bool("shutdown")?,
        kvp: f.bool("kvp")?,
        kvp_probe: f.bool("kvp_probe")?,
        ic_engine: f.bool("ic_engine")?,
        ic_engine_config: decode_engine(engine, &engine_path)?,
        windows_frequency_msrs: f.bool("windows_frequency_msrs")?,
        windows_reference_tsc: f.bool("windows_reference_tsc")?,
        tsc_hz: f.optional("tsc_hz", integer)?,
    })
}

fn decode_engine(value: &Value, path: &str) -> Result<Engine, TextError> {
    let f = Fields::new(
        value,
        path,
        &[
            "profile",
            "heartbeat_interval_ms",
            "heartbeat_miss_limit",
            "timesync_interval_ms",
            "allow_clock_step",
            "kvp_harvest_interval_ms",
            "kvp_reply_timeout_ms",
            "shutdown_timeout_ms",
            "max_events",
            "max_pending_kvp",
            "host_policy",
        ],
    )?;
    let host = f.object(
        "host_policy",
        &[
            "heartbeat_backoff",
            "timesync_first_sample_syncs",
            "timesync_below4_samples",
            "kvp_push",
            "kvp_op_timeouts",
            "shutdown_host_shape",
            "strict_receive",
            "txn_from_one",
            "immediate_negotiation",
        ],
    )?;
    Ok(Engine {
        profile: f.named("profile", SHAPES)?,
        heartbeat_interval_ms: f.uint("heartbeat_interval_ms")?,
        heartbeat_miss_limit: f.uint("heartbeat_miss_limit")?,
        timesync_interval_ms: f.uint("timesync_interval_ms")?,
        allow_clock_step: f.bool("allow_clock_step")?,
        kvp_harvest_interval_ms: f.uint("kvp_harvest_interval_ms")?,
        kvp_reply_timeout_ms: f.uint("kvp_reply_timeout_ms")?,
        shutdown_timeout_ms: f.uint("shutdown_timeout_ms")?,
        max_events: f.uint("max_events")?,
        max_pending_kvp: f.uint("max_pending_kvp")?,
        host_policy: HostSwitches {
            heartbeat_backoff: host.bool("heartbeat_backoff")?,
            timesync_first_sample_syncs: host.bool("timesync_first_sample_syncs")?,
            timesync_below4_samples: host.bool("timesync_below4_samples")?,
            kvp_push: host.bool("kvp_push")?,
            kvp_op_timeouts: host.bool("kvp_op_timeouts")?,
            shutdown_host_shape: host.bool("shutdown_host_shape")?,
            strict_receive: host.bool("strict_receive")?,
            txn_from_one: host.bool("txn_from_one")?,
            immediate_negotiation: host.bool("immediate_negotiation")?,
        },
    })
}

fn decode_devices(top: &Fields<'_>) -> Result<Devices, TextError> {
    let f = top.object(
        "devices",
        &[
            "console",
            "net",
            "balloon",
            "balloon_target_pages",
            "framebuffer",
            "extras",
            "ide_compat",
            "windows_netvsc",
            "netvsc_trailing_pad",
            "netvsc_initial_link",
            "windows_display",
        ],
    )?;
    let extras = f.object("extras", &["gpu", "net_mac"])?;
    Ok(Devices {
        console: f.bool("console")?,
        net: f.bool("net")?,
        balloon: f.bool("balloon")?,
        balloon_target_pages: f.optional("balloon_target_pages", integer)?,
        framebuffer: f.optional("framebuffer", framebuffer)?,
        extras: Extras {
            gpu: extras.optional("gpu", gpu)?,
            net_mac: extras.optional("net_mac", mac)?,
        },
        ide_compat: f.named("ide_compat", IDE_COMPATS)?,
        windows_netvsc: f.bool("windows_netvsc")?,
        netvsc_trailing_pad: f.uint("netvsc_trailing_pad")?,
        netvsc_initial_link: f.optional("netvsc_initial_link", boolean)?,
        windows_display: f.bool("windows_display")?,
    })
}

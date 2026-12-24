//! The layer check of `docs/architecture-layering-2026-12-20.md`, section 4 (migration step M1): the layer table is data here,
//! the edges that break a rule today are in dated allow-lists that only shrink, and a new crate or module with no layer fails.
//!
//! Roles (`docs/refactor-plan-2026-12-23.md`, "Roles and the layer check") are a second table beside the layers: every crate
//! says which side it is on, and an edge must be right in both tables.
//!
//! Two checks. **Crate edges**: the normal and build dependencies `cargo metadata --no-deps` reports. **Module edges inside
//! `hypervkit-monitor`**: a text check of the production code for `crate::<module>` and `hypervkit_<crate>` paths (not only `use`
//! lines), with comments, `#[cfg(test)]` and `#[cfg(doc)]` items and test files left out. A module's submodules take its
//! layer. What a text check cannot see: a path through `super::` that leaves the top-level module, a re-export under another
//! name, and a macro. An entry says that an edge exists, not how often it is used.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Layer {
    /// L0: WHP, guest memory, the monitor, buses, the report, backends.
    Core,
    /// L1: the machine the guest believes it is on.
    Platform,
    /// L2, the Hyper-V family.
    HyperV,
    /// L2, the virtio family (the ATA model lives there until M5).
    Virtio,
    /// L2 adapters: may depend on two L2 families; only adapters and L3 and above depend on them.
    Adapter,
    /// L3: the machine profile.
    Profile,
    /// L4: the command line.
    FrontEnd,
    /// L5: the control plane (protocol, supervisor, client). It names L3 and L0 only, and L0 to L3 never name it (rule 1).
    Control,
    /// Test drivers: nothing may depend on them outside tests.
    TestSupport,
}

impl Layer {
    /// Downward only, and L1, the L2 families and each other are siblings with no edge between them (rules 1 and 2): they meet
    /// at L0. An adapter may name L2 families; L3 and above may name everything below.
    fn may_depend_on(self, to: Self) -> bool {
        match self {
            Self::Core => to == Self::Core,
            Self::Platform | Self::HyperV | Self::Virtio => to == Self::Core || to == self,
            Self::Adapter => matches!(to, Self::Core | Self::HyperV | Self::Virtio | Self::Adapter),
            Self::Profile => !matches!(to, Self::FrontEnd | Self::Control | Self::TestSupport),
            Self::FrontEnd => to != Self::TestSupport,
            Self::Control => matches!(to, Self::Core | Self::Profile | Self::Control),
            // The test drivers sit on the crates they drive.
            Self::TestSupport => true,
        }
    }
}

/// Which side a crate is on. Roles are not layers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    /// Bytes and identifiers two sides agree on: no I/O, no side.
    Protocol,
    /// A library that belongs to no side.
    Common,
    /// The worker and what serves it.
    Host,
    /// Code that runs inside a VM.
    Guest,
    /// Code that talks to a worker or reads what one left.
    Client,
    /// Test drivers: only a dev-dependency may name them.
    TestSupport,
}

impl Role {
    fn may_depend_on(self, to: Self) -> bool {
        match self {
            Self::Protocol | Self::Common => matches!(to, Self::Protocol | Self::Common),
            Self::Host => matches!(to, Self::Host | Self::Protocol | Self::Common),
            Self::Guest => matches!(to, Self::Guest | Self::Protocol | Self::Common),
            Self::Client => matches!(to, Self::Client | Self::Protocol | Self::Common),
            Self::TestSupport => true,
        }
    }

    /// Whether dev-dependencies are judged too. A host crate may dev-depend on a guest one for a round trip.
    fn judges_dev_edges(self) -> bool {
        matches!(self, Self::Protocol | Self::Guest | Self::Client)
    }
}

/// Every crate of the workspace, the assembly included.
const ROLES: &[(&str, Role)] = &[
    ("hypervkit-hv", Role::Protocol),
    ("hypervkit-protocol", Role::Protocol),
    ("hypervkit-vmbus-protocol", Role::Protocol),
    ("hypervkit-machine", Role::Common),
    ("hypervkit-initrd", Role::Common),
    ("hypervkit-mem", Role::Common),
    ("hypervkit-netswitch", Role::Common),
    ("hypervkit-term", Role::Common),
    ("hypervkit-winsys", Role::Common),
    ("hypervkit-blk", Role::Host),
    ("hypervkit-boot", Role::Host),
    ("hypervkit-broker", Role::Host),
    ("hypervkit-chipset", Role::Host),
    ("hypervkit-guestlink", Role::Host),
    ("hypervkit-monitor", Role::Host),
    ("hypervkit-netpeer", Role::Host),
    ("hypervkit-netnat", Role::Host),
    ("hypervkit-netport", Role::Host),
    ("hypervkit-netvsp", Role::Host),
    ("hypervkit-netvsc", Role::Guest),
    ("hypervkit-storvsc", Role::Guest),
    ("hypervkit-netvsc-protocol", Role::Protocol),
    ("hypervkit-nic-legacy", Role::Host),
    ("hypervkit-ic", Role::Host),
    ("hypervkit-agent-protocol", Role::Protocol),
    ("hypervkit-storvsc-protocol", Role::Protocol),
    ("hypervkit-storvsp", Role::Host),
    ("hypervkit-pci", Role::Host),
    ("hypervkit-whv", Role::Host),
    ("hypervkit-virtio", Role::Host),
    ("hypervkit-vmui", Role::Host),
    ("hypervkit-vmbus", Role::Host),
    ("hypervkit-vmbus-guest", Role::Guest),
    ("hypervkit", Role::Host),
    ("hypervkit-testkit", Role::TestSupport),
];

/// The edges, of (from, to, is it a dev-dependency), that the role table forbids.
fn role_breaks<'a>(
    edges: impl IntoIterator<Item = (&'a str, &'a str, bool)>,
    role: impl Fn(&str) -> Role,
) -> BTreeSet<(&'a str, &'a str)> {
    edges
        .into_iter()
        .filter(|&(from, to, dev)| {
            let (from, to) = (role(from), role(to));
            let judged = !dev || (from.judges_dev_edges() && to != Role::TestSupport);
            judged && !from.may_depend_on(to)
        })
        .map(|(from, to, _)| (from, to))
        .collect()
}

fn crate_role(name: &str) -> Role {
    ROLES
        .iter()
        .find(|(n, _)| *n == name)
        .unwrap_or_else(|| panic!("crate {name} has no role: add it to ROLES"))
        .1
}

/// Every crate of the workspace. `hypervkit-monitor` is split by module (below) and is not here.
const CRATES: &[(&str, Layer)] = &[
    ("hypervkit-whv", Layer::Core),
    ("hypervkit-initrd", Layer::Core),
    ("hypervkit-mem", Layer::Core),
    ("hypervkit-blk", Layer::Core),
    ("hypervkit-netswitch", Layer::Core),
    ("hypervkit-term", Layer::Core),
    ("hypervkit-winsys", Layer::Core),
    ("hypervkit-machine", Layer::Profile),
    ("hypervkit-boot", Layer::Platform),
    ("hypervkit-chipset", Layer::Platform),
    ("hypervkit-pci", Layer::Platform),
    ("hypervkit-nic-legacy", Layer::Platform),
    ("hypervkit-ic", Layer::HyperV),
    ("hypervkit-agent-protocol", Layer::Core),
    ("hypervkit-storvsc-protocol", Layer::HyperV),
    ("hypervkit-storvsp", Layer::HyperV),
    ("hypervkit-hv", Layer::HyperV),
    ("hypervkit-vmbus", Layer::HyperV),
    ("hypervkit-vmbus-protocol", Layer::HyperV),
    ("hypervkit-vmbus-guest", Layer::HyperV),
    ("hypervkit-netvsp", Layer::HyperV),
    ("hypervkit-netvsc", Layer::HyperV),
    ("hypervkit-storvsc", Layer::HyperV),
    ("hypervkit-netvsc-protocol", Layer::HyperV),
    ("hypervkit-guestlink", Layer::HyperV),
    ("hypervkit-vmui", Layer::HyperV),
    ("hypervkit-virtio", Layer::Virtio),
    ("hypervkit-netport", Layer::Adapter),
    ("hypervkit-netpeer", Layer::Adapter),
    ("hypervkit-netnat", Layer::Adapter),
    ("hypervkit", Layer::FrontEnd),
    ("hypervkit-protocol", Layer::Control),
    ("hypervkit-broker", Layer::Control),
    ("hypervkit-testkit", Layer::TestSupport),
];

/// The assembly crate: its modules have layers of their own, so the crate as a whole may depend on L0 to L2.
const ASSEMBLY: &str = "hypervkit-monitor";

/// Every top-level module of `hypervkit-monitor`.
const MODULES: &[(&str, Layer)] = &[
    ("bus", Layer::Core),
    ("clock", Layer::Core),
    ("device", Layer::Core),
    ("follow", Layer::Core),
    ("memory", Layer::Core),
    ("msr", Layer::Core),
    ("vm", Layer::Core),
    ("chipset_host", Layer::Platform),
    ("devices", Layer::Platform),
    ("empty_pci", Layer::Platform),
    ("fb", Layer::Platform),
    ("legacy_pci", Layer::Platform),
    ("multiboot_entry", Layer::Platform),
    ("pci_host", Layer::Platform),
    ("assemble", Layer::Profile),
    ("machine", Layer::Profile),
];

/// Normal dependency edges that break a rule today: from, to, the date listed, why. It only shrinks.
const CRATE_ALLOW: &[(&str, &str, &str, &str)] = &[
    (
        "hypervkit-guestlink",
        "hypervkit-virtio",
        "2026-12-21",
        "the hvsock link carries virtio-vsock as well as VMBus",
    ),
    (
        "hypervkit-virtio",
        "hypervkit-pci",
        "2026-12-21",
        "the virtio-pci transport is in the device crate",
    ),
];

/// Upward dev-dependencies of L0 (section 4, "open check"; rule 9 allows them in tests). `hypervkit-whv` has no normal edge to
/// any of them: `-boot` is compared with its register constants (`src/regs/tests.rs`) and drives `tests/linux.rs`, `-hv` gives
/// CPUID overrides to `tests/apic.rs`, `-ic` codecs to `tests/linux.rs`, `-vmbus` the host and ring of `tests/linux.rs`.
const L0_DEV_UPWARD: &[(&str, &str)] = &[
    ("hypervkit-whv", "hypervkit-boot"),
    ("hypervkit-whv", "hypervkit-hv"),
    ("hypervkit-whv", "hypervkit-ic"),
    ("hypervkit-whv", "hypervkit-vmbus"),
    ("hypervkit-whv", "hypervkit-vmbus-protocol"),
];

/// Module edges of `hypervkit-monitor` that break a rule, listed 2026-12-21. What a configuration builds is in `assemble`; the edges left
/// from the monitor (`vm`) are the devices it still holds by type, until the seams of M4 and the moves of M5. It only shrinks; a new entry needs its own dated line.
const MODULE_ALLOW: &[(&str, &str)] = &[
    ("bus", "devices"),
    ("bus", "empty_pci"),
    // 2026-12-21: the port bus answers the legacy PCI bus beside the empty one (docs/targets/legacy.md 16.33).
    ("bus", "legacy_pci"),
    ("chipset_host", "hypervkit-virtio"),
    ("pci_host", "hypervkit-virtio"),
    ("vm", "hypervkit-boot"),
    ("vm", "hypervkit-vmbus"),
    // 2026-12-23: the VMBus wire formats left `-vmbus` for a crate of their own (refactor step 4).
    ("vm", "hypervkit-vmbus-protocol"),
    // 2026-12-21: the monitor reaches the legacy card through memory and interrupt paths (docs/targets/legacy.md 16.34).
    ("vm", "legacy_pci"),
    ("vm", "pci_host"),
    // 2026-12-23: the integration components left the monitor for a crate of their own (refactor step 6).
    ("vm", "hypervkit-ic"),
];

/// The files of `hypervkit-monitor` that may name a `GuestDialect` variant, listed 2026-12-21: the preset table and the modules the
/// dialect selects.
const DIALECT_FILES: &[&str] = &["assemble/config.rs", "assemble/setup.rs", "machine.rs"];

// ---------------------------------------------------------------------------------------------------------------------
// Crate edges.
// ---------------------------------------------------------------------------------------------------------------------

/// The little of JSON that `cargo metadata` needs.
#[derive(Debug)]
enum Json {
    Null,
    Str(String),
    List(Vec<Json>),
    Map(BTreeMap<String, Json>),
    Other,
}

impl Json {
    fn get(&self, key: &str) -> &Self {
        match self {
            Self::Map(map) => map.get(key).unwrap_or_else(|| panic!("no key {key}")),
            other => panic!("{key} of {other:?}"),
        }
    }

    fn list(&self) -> &[Self] {
        match self {
            Self::List(items) => items,
            other => panic!("not a list: {other:?}"),
        }
    }

    fn str(&self) -> &str {
        match self {
            Self::Str(s) => s,
            other => panic!("not a string: {other:?}"),
        }
    }

    fn parse(text: &[u8], at: &mut usize) -> Self {
        let skip = |at: &mut usize| {
            while text[*at].is_ascii_whitespace() || text[*at] == b',' || text[*at] == b':' {
                *at += 1;
            }
        };
        skip(at);
        match text[*at] {
            b'{' => {
                *at += 1;
                let mut map = BTreeMap::new();
                loop {
                    skip(at);
                    if text[*at] == b'}' {
                        *at += 1;
                        return Self::Map(map);
                    }
                    let key = Self::parse(text, at).str().to_owned();
                    map.insert(key, Self::parse(text, at));
                }
            }
            b'[' => {
                *at += 1;
                let mut items = Vec::new();
                loop {
                    skip(at);
                    if text[*at] == b']' {
                        *at += 1;
                        return Self::List(items);
                    }
                    items.push(Self::parse(text, at));
                }
            }
            b'"' => {
                *at += 1;
                let mut bytes = Vec::new();
                while text[*at] != b'"' {
                    // Names and kinds hold no escapes; in other strings the escaped byte is kept as it is.
                    if text[*at] == b'\\' {
                        *at += 1;
                    }
                    bytes.push(text[*at]);
                    *at += 1;
                }
                *at += 1;
                Self::Str(String::from_utf8_lossy(&bytes).into_owned())
            }
            _ => {
                let start = *at;
                while !matches!(text[*at], b',' | b'}' | b']') {
                    *at += 1;
                }
                if &text[start..*at] == b"null" {
                    Self::Null
                } else {
                    Self::Other
                }
            }
        }
    }
}

/// The workspace's own dependency edges: (from, to, is it a dev-dependency).
fn workspace_edges() -> (BTreeSet<String>, BTreeSet<(String, String, bool)>) {
    let out = Command::new(env!("CARGO"))
        .args([
            "metadata",
            "--no-deps",
            "--offline",
            "--format-version",
            "1",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("cargo metadata runs");
    assert!(
        out.status.success(),
        "cargo metadata: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json = Json::parse(&out.stdout, &mut 0);
    let packages = json.get("packages").list();
    let names: BTreeSet<String> = packages
        .iter()
        .map(|p| p.get("name").str().to_owned())
        .collect();
    let mut edges = BTreeSet::new();
    for package in packages {
        let from = package.get("name").str();
        for dependency in package.get("dependencies").list() {
            let to = dependency.get("name").str();
            if names.contains(to) {
                let dev = match dependency.get("kind") {
                    Json::Null => false,
                    kind => kind.str() == "dev",
                };
                edges.insert((from.to_owned(), to.to_owned(), dev));
            }
        }
    }
    (names, edges)
}

fn crate_layer(name: &str) -> Layer {
    CRATES
        .iter()
        .find(|(n, _)| *n == name)
        .unwrap_or_else(|| panic!("crate {name} has no layer: add it to CRATES"))
        .1
}

#[test]
fn every_crate_has_a_layer_and_no_new_normal_edge_breaks_a_rule() {
    let (names, edges) = workspace_edges();
    let listed: BTreeSet<String> = CRATES
        .iter()
        .map(|(n, _)| (*n).to_owned())
        .chain([ASSEMBLY.to_owned()])
        .collect();
    assert_eq!(names, listed, "the crates and the layer table differ");

    let mut broken = BTreeSet::new();
    for (from, to, dev) in &edges {
        if *dev {
            continue;
        }
        let allowed = if to == ASSEMBLY {
            // The assembly holds L3: only the front end and the control plane may depend on it.
            matches!(crate_layer(from), Layer::FrontEnd | Layer::Control)
        } else if from == ASSEMBLY {
            Layer::Profile.may_depend_on(crate_layer(to)) && crate_layer(to) != Layer::Adapter
        } else {
            crate_layer(from).may_depend_on(crate_layer(to))
        };
        if !allowed {
            broken.insert((from.as_str(), to.as_str()));
        }
    }
    let allow: BTreeSet<(&str, &str)> = CRATE_ALLOW.iter().map(|(f, t, ..)| (*f, *t)).collect();
    assert_eq!(
        broken, allow,
        "left: the edges that break a rule; right: CRATE_ALLOW (an entry that no longer breaks one must go)"
    );
    assert!(
        CRATE_ALLOW
            .iter()
            .all(|(_, _, date, why)| date.len() == 10 && !why.is_empty()),
        "every allowed edge has a date and a reason"
    );
}

#[test]
fn every_crate_has_a_role_and_no_edge_crosses_sides() {
    let (names, edges) = workspace_edges();
    let listed: BTreeSet<String> = ROLES.iter().map(|(n, _)| (*n).to_owned()).collect();
    assert_eq!(names, listed, "the crates and the role table differ");
    let broken = role_breaks(
        edges
            .iter()
            .map(|(f, t, dev)| (f.as_str(), t.as_str(), *dev)),
        crate_role,
    );
    assert!(broken.is_empty(), "edges the roles forbid: {broken:?}");
}

#[test]
fn the_role_rules_refuse_an_edge_to_the_other_side() {
    let role = |name: &str| match name {
        "host" => Role::Host,
        "guest" => Role::Guest,
        "client" => Role::Client,
        "protocol" => Role::Protocol,
        "common" => Role::Common,
        _ => Role::TestSupport,
    };
    for (from, to, dev) in [
        ("guest", "host", false),
        ("guest", "host", true),
        ("client", "host", false),
        ("client", "guest", true),
        ("host", "guest", false),
        ("protocol", "host", true),
        ("protocol", "guest", false),
        ("common", "host", false),
        ("host", "testsupport", false),
    ] {
        assert_eq!(
            role_breaks([(from, to, dev)], role).len(),
            1,
            "{from} -> {to}, dev {dev}"
        );
    }
    for (from, to, dev) in [
        ("guest", "protocol", false),
        ("guest", "testsupport", true),
        ("host", "common", false),
        ("host", "guest", true),
        ("common", "host", true),
        ("testsupport", "host", false),
    ] {
        assert!(
            role_breaks([(from, to, dev)], role).is_empty(),
            "{from} -> {to}, dev {dev}"
        );
    }
}

#[test]
fn the_upward_dev_edges_of_the_core_are_the_listed_ones() {
    let (_, edges) = workspace_edges();
    let upward: BTreeSet<(&str, &str)> = edges
        .iter()
        .filter(|(from, to, dev)| {
            *dev && to != ASSEMBLY
                && from != ASSEMBLY
                && crate_layer(from) == Layer::Core
                && crate_layer(to) != Layer::Core
        })
        .map(|(from, to, _)| (from.as_str(), to.as_str()))
        .collect();
    assert_eq!(upward, L0_DEV_UPWARD.iter().copied().collect());
    assert!(
        !edges
            .iter()
            .any(|(from, _, dev)| from == "hypervkit-whv" && !dev),
        "hypervkit-whv has a normal dependency on a workspace crate"
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// Module edges inside hypervkit-monitor.
// ---------------------------------------------------------------------------------------------------------------------

fn source_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn is_test_file(relative: &str) -> bool {
    let name = relative.rsplit('/').next().unwrap_or(relative);
    name == "tests.rs"
        || name
            .strip_suffix(".rs")
            .is_some_and(|n| n.ends_with("_tests"))
        || relative.split('/').any(|p| p == "tests")
}

/// The code of a file without comments and without the items under `#[cfg(test)]` or `#[cfg(doc)]`. An item ends at its `;`
/// or at the `}` on its own line at the attribute's indentation, which `rustfmt` guarantees.
fn production_code(text: &str) -> String {
    let mut out = String::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("#[cfg(test)]") || trimmed.starts_with("#[cfg(doc)]") {
            let indent = &line[..line.len() - trimmed.len()];
            let close = format!("{indent}}}");
            let mut braced = false;
            for item in lines.by_ref() {
                braced |= item.trim_end().ends_with('{');
                if braced && item.trim_end() == close {
                    break;
                }
                if !braced && item.trim_end().ends_with(';') {
                    break;
                }
            }
            continue;
        }
        out.push_str(line.split("//").next().unwrap_or_default());
        out.push('\n');
    }
    out
}

/// Every production file of `hypervkit-monitor` but `lib.rs`, as (path under `src` with `/`, its production code).
fn production_files() -> Vec<(String, String)> {
    let root = source_dir();
    let mut pending = vec![root.clone()];
    let mut files = Vec::new();
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).expect("read a source directory") {
            let path = entry.expect("a directory entry").path();
            if path.is_dir() {
                pending.push(path);
                continue;
            }
            let relative = path
                .strip_prefix(&root)
                .expect("under src")
                .to_string_lossy()
                .replace('\\', "/");
            let is_rust = path.extension().is_some_and(|e| e == "rs");
            if is_rust && relative != "lib.rs" && !is_test_file(&relative) {
                let text = std::fs::read_to_string(&path).expect("read a source file");
                files.push((relative, production_code(&text)));
            }
        }
    }
    files.sort();
    files
}

fn module_of(relative: &str) -> &str {
    let first = relative.split('/').next().unwrap_or(relative);
    first.strip_suffix(".rs").unwrap_or(first)
}

fn identifier(text: &str) -> &str {
    let end = text
        .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .unwrap_or(text.len());
    &text[..end]
}

/// The names `lib.rs` re-exports at the root, each with the module or crate it comes from.
fn re_exports() -> BTreeMap<String, String> {
    let lib = std::fs::read_to_string(source_dir().join("lib.rs")).expect("read lib.rs");
    let mut out = BTreeMap::new();
    for statement in production_code(&lib).split(';') {
        let Some((_, path)) = statement.split_once("pub use ") else {
            continue;
        };
        if let Some((from, alias)) = path.split_once(" as ") {
            out.insert(alias.trim().to_owned(), from.trim().to_owned());
        } else if let Some((from, names)) = path.split_once("::") {
            for name in names.trim_matches(['{', '}', ' ', '\n']).split(',') {
                if !name.trim().is_empty() {
                    out.insert(name.trim().to_owned(), from.trim().to_owned());
                }
            }
        }
    }
    out
}

fn module_layer(name: &str) -> Option<Layer> {
    MODULES.iter().find(|(n, _)| *n == name).map(|(_, l)| *l)
}

/// What `code` names outside its own module: `hypervkit-monitor` modules and workspace crates, with their layers.
fn targets(code: &str, exports: &BTreeMap<String, String>) -> Vec<(String, Layer)> {
    let mut found = Vec::new();
    for (at, _) in code.match_indices("crate::") {
        // `$crate::` and `pub(crate)` are not this; `hypervkit_x::crate::` does not exist.
        let rest = &code[at + "crate::".len()..];
        assert!(
            !rest.starts_with('{'),
            "`use crate::{{..}}` hides the module from this check: write one `use` per module"
        );
        let mut name = identifier(rest).to_owned();
        if module_layer(&name).is_none() {
            name.clone_from(
                exports
                    .get(&name)
                    .unwrap_or_else(|| panic!("`crate::{name}` is no module in MODULES")),
            );
        }
        if let Some(layer) = module_layer(&name) {
            found.push((name, layer));
        } else {
            let krate = name.replace('_', "-");
            let layer = crate_layer(&krate);
            found.push((krate, layer));
        }
    }
    for (at, _) in code.match_indices("hypervkit_") {
        let name = identifier(&code[at..]).replace('_', "-");
        let layer = crate_layer(&name);
        found.push((name, layer));
    }
    found
}

#[test]
fn every_module_has_a_layer_and_no_new_module_edge_breaks_a_rule() {
    let files = production_files();
    let exports = re_exports();
    let present: BTreeSet<&str> = files.iter().map(|(f, _)| module_of(f)).collect();
    let listed: BTreeSet<&str> = MODULES.iter().map(|(n, _)| *n).collect();
    assert_eq!(present, listed, "the modules and the layer table differ");

    let mut broken = BTreeSet::new();
    for (file, code) in &files {
        let from = module_of(file);
        let from_layer = module_layer(from).expect("listed");
        for (to, to_layer) in targets(code, &exports) {
            if to != from && !from_layer.may_depend_on(to_layer) {
                broken.insert((from.to_owned(), to));
            }
        }
    }
    let allow: BTreeSet<(String, String)> = MODULE_ALLOW
        .iter()
        .map(|(f, t)| ((*f).to_owned(), (*t).to_owned()))
        .collect();
    let new: Vec<_> = broken.difference(&allow).collect();
    let gone: Vec<_> = allow.difference(&broken).collect();
    assert!(
        new.is_empty() && gone.is_empty(),
        "new edges that break a rule: {new:?}; allowed edges that are gone and must be removed: {gone:?}"
    );
}

#[test]
fn a_guest_dialect_variant_is_named_only_where_listed() {
    let found: BTreeSet<String> = production_files()
        .into_iter()
        .filter(|(_, code)| code.contains("GuestDialect::"))
        .map(|(file, _)| file)
        .collect();
    let allowed: BTreeSet<String> = DIALECT_FILES.iter().map(|f| (*f).to_owned()).collect();
    assert_eq!(found, allowed);
}

#[test]
fn the_machine_profile_is_pure() {
    let banned = [
        "hypervkit_whv",
        "std::fs",
        "std::io",
        "std::net",
        "std::env",
        "std::process",
        "Instant",
        "SystemTime",
        "unsafe",
    ];
    let mut seen = 0;
    for (file, code) in production_files() {
        if module_of(&file) == "machine" {
            seen += 1;
            for word in banned {
                assert!(!code.contains(word), "{file} names {word}");
            }
        }
    }
    assert!(seen >= 2, "the machine module was not found");
}

/// The paths in a file of a `proto` module that leave the module. `file` is its name: in `mod.rs`, `super` is already
/// outside.
fn leaves_proto(file: &str, code: &str) -> Vec<String> {
    let mut found: Vec<String> = code
        .match_indices("crate::")
        .map(|(at, _)| identifier(&code[at + "crate::".len()..]))
        .filter(|name| *name != "proto")
        .map(|name| format!("crate::{name}"))
        .collect();
    let up = if file == "mod.rs" {
        "super::"
    } else {
        "super::super::"
    };
    found.extend(code.match_indices(up).map(|_| up.to_owned()));
    found
}

/// `proto` holds what a guest would share with the host, so it names no other module of its crate (a text check; `-vmui`
/// joins it when it exists).
#[test]
fn proto_names_no_other_module_of_its_crate() {
    assert_eq!(
        leaves_proto("kvp.rs", "use crate::store::KvpStore;"),
        ["crate::store"]
    );
    assert_eq!(leaves_proto("mod.rs", "use super::engine;"), ["super::"]);
    assert_eq!(
        leaves_proto("kvp.rs", "use super::IcError;\nuse crate::proto::kvp;"),
        Vec::<String>::new()
    );

    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut seen = 0;
    let dirs = ["hypervkit-ic/src/proto", "hypervkit-vmui/src/proto"];
    for entry in dirs
        .iter()
        .flat_map(|d| std::fs::read_dir(crates.join(d)).expect("read a proto module"))
    {
        let path = entry.expect("a directory entry").path();
        let file = path.file_name().expect("a file name").to_string_lossy();
        if file == "tests.rs" {
            continue;
        }
        let code = production_code(&std::fs::read_to_string(&path).expect("read a source file"));
        let found = leaves_proto(&file, &code);
        assert!(found.is_empty(), "proto/{file} names {found:?}");
        seen += 1;
    }
    assert!(seen > 1, "no files read");
}

#[test]
fn test_items_and_comments_are_left_out_of_the_text_check() {
    let text = "use crate::a; // crate::b\n#[cfg(test)]\nmod t {\n    use crate::c;\n}\n#[cfg(doc)]\nuse crate::d;\nfn f() {\n    #[cfg(test)]\n    {\n        crate::e();\n    }\n    crate::g();\n}\n";
    let code = production_code(text);
    for (name, kept) in [("a", true), ("b", false), ("c", false), ("d", false)] {
        assert_eq!(code.contains(&format!("crate::{name}")), kept, "{name}");
    }
    assert!(!code.contains("crate::e") && code.contains("crate::g"));
}

/// Every crate takes the workspace's lints, which forbid `unsafe`, except the two that call the system.
#[test]
fn only_whv_and_winsys_may_hold_unsafe() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut own_lints = BTreeSet::new();
    for (name, _) in ROLES {
        let manifest = std::fs::read_to_string(crates.join(name).join("Cargo.toml"))
            .unwrap_or_else(|e| panic!("{name}: {e}"))
            .replace('\r', "");
        if !manifest.contains("[lints]\nworkspace = true\n") {
            own_lints.insert(*name);
        }
    }
    assert_eq!(
        own_lints,
        BTreeSet::from(["hypervkit-whv", "hypervkit-winsys"])
    );
}

/// The traits a device implements. A type with one of them is a device type.
const DEVICE_TRAITS: &[&str] = &[
    "Device",
    "InterruptController",
    "VmbusPlugin",
    "ProbeResponder",
    "VirtioDevice",
];

/// The device types `vm/` still names. It only shrinks: a row whose name is gone from `vm/` fails the check.
const VM_DEVICE_ALLOW: &[&str] = &[
    // 2026-12-23 (step 23): the monitor keeps the legacy card and the PCI host as typed fields, which the report, the
    // host inputs and the tests read by type (step 20 as built).
    "LegacyPci",
    "PciHost",
];

/// The types that implement one of [`DEVICE_TRAITS`] in `code`.
fn device_types(code: &str) -> Vec<String> {
    let mut found = Vec::new();
    for line in code.lines() {
        let Some(rest) = line.trim_start().strip_prefix("impl") else {
            continue;
        };
        let Some((implemented, target)) = rest.split_once(" for ") else {
            continue;
        };
        // `<B: Backend> path::Trait<..>`: the trait's own name is the last path segment before its arguments.
        let implemented = match implemented.strip_prefix('<') {
            Some(generic) => generic.split_once("> ").map_or("", |(_, after)| after),
            None => implemented.trim_start(),
        };
        let path = implemented.split('<').next().unwrap_or(implemented);
        let name = path.rsplit("::").next().unwrap_or(path);
        if DEVICE_TRAITS.contains(&name) {
            found.push(identifier(target.trim_start()).to_owned());
        }
    }
    found
}

/// Every device type of the workspace, from the production source of every crate.
fn workspace_device_types() -> BTreeSet<String> {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/");
    let mut pending: Vec<PathBuf> = std::fs::read_dir(crates)
        .expect("read crates/")
        .map(|e| e.expect("a directory entry").path().join("src"))
        .filter(|p| p.is_dir())
        .collect();
    let mut found = BTreeSet::new();
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).expect("read a source directory") {
            let path = entry.expect("a directory entry").path();
            let relative = path.to_string_lossy().replace('\\', "/");
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") && !is_test_file(&relative) {
                let text = std::fs::read_to_string(&path).expect("read a source file");
                found.extend(device_types(&production_code(&text)));
            }
        }
    }
    found
}

/// The names of `types` that `code` mentions.
fn named_in<'a>(code: &str, types: &'a BTreeSet<String>) -> BTreeSet<&'a str> {
    let words: BTreeSet<&str> = code
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .collect();
    types
        .iter()
        .map(String::as_str)
        .filter(|name| words.contains(name))
        .collect()
}

/// Refactor step 23: the worker's loop knows devices by their traits. A text check: an alias or a re-export under another
/// name gets past it.
#[test]
fn vm_names_no_device_type() {
    let types = workspace_device_types();
    for known in [
        "ChipsetHost",
        "PciHost",
        "LegacyPci",
        "StorVsp",
        "BlkDevice",
    ] {
        assert!(types.contains(known), "{known} was not found: {types:?}");
    }
    let mut named = BTreeSet::new();
    for (file, code) in production_files() {
        if module_of(&file) == "vm" {
            named.extend(named_in(&code, &types).into_iter().map(str::to_owned));
        }
    }
    let allowed: BTreeSet<String> = VM_DEVICE_ALLOW.iter().map(|&n| n.to_owned()).collect();
    let new: Vec<_> = named.difference(&allowed).collect();
    let gone: Vec<_> = allowed.difference(&named).collect();
    assert!(
        new.is_empty() && gone.is_empty(),
        "device types named by vm/: {new:?}; allowed names that are gone and must be removed: {gone:?}"
    );
}

#[test]
fn the_device_type_scan_finds_implementors_and_whole_words_only() {
    let code = "impl Device for A {}\nimpl<B: NetBackend> VirtioDevice for NetDevice<B> {}\n\
                impl crate::probe::ProbeResponder for C {}\nimpl Clone for D {}\n";
    assert_eq!(device_types(code), ["A", "NetDevice", "C"]);
    let types: BTreeSet<String> = ["PciHost".to_owned()].into();
    assert_eq!(named_in("let h: PciHost;", &types).len(), 1);
    assert!(named_in("let h: PciHostConfig; pci_host();", &types).is_empty());
}

/// The guest link's loopback listeners admit any process on the host (finding F2, `docs/security-review-2026-12-20.md`), so no
/// crate may ship with it: dev-dependencies are allowed, the TCP relay being for tests (Q7 in `docs/control/plan.md`). Remove
/// this when the listeners have access control.
#[test]
fn no_crate_ships_the_unguarded_guest_link_relay() {
    let (names, edges) = workspace_edges();
    assert!(names.contains("hypervkit-guestlink"));
    let users: Vec<&str> = edges
        .iter()
        .filter(|(_, to, dev)| !*dev && to == "hypervkit-guestlink")
        .map(|(from, _, _)| from.as_str())
        .collect();
    assert!(
        users.is_empty(),
        "F2 is open and these depend on the relay: {users:?}"
    );
}

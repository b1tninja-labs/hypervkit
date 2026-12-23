//! The text form of a profile (version 1): the golden texts of the built-ins, round trips, override texts, hostile inputs, the
//! one-byte-edit property and a seeded fuzz. No third-party dependencies: a xorshift generator with fixed seeds.

use std::collections::BTreeSet;

use hypervkit_machine::json::{self, Bounds, JsonError};
use hypervkit_machine::text::{BOUNDS, TextError, parse, print};
use hypervkit_machine::{
    Framebuffer, Gpu, HyperV, IdeCompat, MachineProfile, ProfileName, Service, UnknownMsr,
};

const GOLDENS: [(ProfileName, &str); 4] = [
    (
        ProfileName::Linux,
        include_str!("golden/profile_text_v1/linux.json"),
    ),
    (
        ProfileName::MultibootPc,
        include_str!("golden/profile_text_v1/multiboot-pc.json"),
    ),
    (
        ProfileName::WindowsHyperV,
        include_str!("golden/profile_text_v1/windows-hyperv.json"),
    ),
    (
        ProfileName::WindowsPc,
        include_str!("golden/profile_text_v1/windows-pc.json"),
    ),
];

/// A profile with every optional member set.
fn rich() -> MachineProfile {
    let mut p = MachineProfile::windows_hyperv();
    let hv = p.interface.as_mut().expect("an interface");
    hv.disabled_services = vec![Service::Kvp, Service::TimeSync];
    hv.tsc_hz = Some(u64::MAX);
    hv.ic_engine_config.max_events = 7;
    p.devices.balloon_target_pages = Some(u32::MAX);
    p.devices.framebuffer = Framebuffer::new(800, 600);
    p.devices.extras.gpu = Some(Gpu {
        width: 1024,
        height: 768,
    });
    p.devices.extras.net_mac = Some([0x02, 0, 0x5e, 0xab, 0xcd, 0xef]);
    p.devices.ide_compat = IdeCompat::Legacy;
    p.devices.netvsc_initial_link = Some(false);
    p.limits.unknown_msr = UnknownMsr::ReadZeroWriteIgnore;
    p
}

fn refused(text: &str) -> TextError {
    match parse(text.as_bytes()) {
        Ok(p) => panic!("accepted: {text}\n{p:?}"),
        Err(e) => e,
    }
}

fn accepted(text: &str) -> MachineProfile {
    parse(text.as_bytes()).unwrap_or_else(|e| panic!("{e}: {text}"))
}

/// An override of `base` with `members` (each with its leading comma).
fn over(base: &str, members: &str) -> String {
    format!(r#"{{"hypervkit_profile":1,"base":"{base}"{members}}}"#)
}

#[test]
fn the_built_ins_print_their_golden_texts_and_read_back() {
    for (name, golden) in GOLDENS {
        let golden = golden.replace("\r\n", "\n");
        let profile = MachineProfile::built_in(name);
        assert_eq!(print(&profile), golden, "{}", name.as_str());
        assert_eq!(accepted(&golden), profile, "{}", name.as_str());
        assert_eq!(
            accepted(&over(name.as_str(), "")),
            profile,
            "an override of nothing is the base"
        );
    }
}

#[test]
fn every_optional_member_round_trips() {
    let p = rich();
    let text = print(&p);
    assert!(text.contains(r#""net_mac": "02:00:5e:ab:cd:ef""#), "{text}");
    assert!(
        text.contains(r#""disabled_services": ["kvp","time-sync"]"#),
        "{text}"
    );
    assert_eq!(accepted(&text), p);
}

#[test]
fn an_override_changes_only_what_it_names() {
    let mut expected = MachineProfile::linux();
    expected.devices.console = true;
    expected.devices.framebuffer = Framebuffer::new(640, 480);
    let hv = expected.interface.as_mut().expect("an interface");
    hv.ic_engine = true;
    hv.ic_engine_config.host_policy.kvp_push = true;
    let text = over(
        "linux",
        r#","devices":{"console":true,"framebuffer":{"width":640,"height":480}},
            "interface":{"ic_engine":true,"ic_engine_config":{"host_policy":{"kvp_push":true}}}"#,
    );
    assert_eq!(accepted(&text), expected);
}

#[test]
fn an_override_of_an_absent_interface_starts_from_the_linux_one() {
    let mut expected = MachineProfile::multiboot_pc();
    expected.interface = Some(HyperV {
        kvp: true,
        ..HyperV::linux()
    });
    let text = over("multiboot-pc", r#","interface":{"kvp":true}"#);
    assert_eq!(accepted(&text), expected);
    // Named in any order, and `null` removes an interface.
    let none = accepted(&over("linux", r#","interface":null"#));
    assert_eq!(none.interface, None);
    let same = accepted(&over("windows-pc", r#","interface":null"#));
    assert_eq!(same, MachineProfile::windows_pc());
}

#[test]
fn unknown_members_are_refused_at_every_level() {
    for (base, members, path) in [
        ("linux", r#","extra":1"#, "extra"),
        ("linux", r#","name":"linux""#, "name"),
        ("linux", r#","platform":{"x":1}"#, "platform.x"),
        ("linux", r#","interface":{"x":1}"#, "interface.x"),
        ("multiboot-pc", r#","interface":{"x":1}"#, "interface.x"),
        (
            "linux",
            r#","interface":{"ic_engine_config":{"x":1}}"#,
            "interface.ic_engine_config.x",
        ),
        (
            "linux",
            r#","interface":{"ic_engine_config":{"host_policy":{"x":1}}}"#,
            "interface.ic_engine_config.host_policy.x",
        ),
        ("linux", r#","devices":{"x":1}"#, "devices.x"),
        (
            "linux",
            r#","devices":{"extras":{"x":1}}"#,
            "devices.extras.x",
        ),
        (
            "linux",
            r#","devices":{"extras":{"gpu":{"width":64,"height":64,"x":1}}}"#,
            "devices.extras.gpu.x",
        ),
        ("linux", r#","limits":{"x":1}"#, "limits.x"),
    ] {
        assert_eq!(
            refused(&over(base, members)),
            TextError::Unknown(path.to_owned()),
            "{members}"
        );
    }
    let full = print(&MachineProfile::linux()).replacen('{', r#"{"x":1,"#, 1);
    assert_eq!(refused(&full), TextError::Unknown("x".to_owned()));
}

#[test]
fn a_full_text_must_hold_every_member() {
    let text = print(&rich());
    let lines: Vec<&str> = text.lines().collect();
    let mut removed = 0;
    for (i, line) in lines.iter().enumerate() {
        // The lines that are one whole member.
        if line.ends_with('{') || line.trim_start().starts_with('}') {
            continue;
        }
        let mut kept = lines.clone();
        kept.remove(i);
        // Removing an object's last member leaves a comma before the brace.
        if !line.ends_with(',') {
            kept[i - 1] = kept[i - 1].trim_end_matches(',');
        }
        let error = refused(&kept.join("\n"));
        assert!(matches!(error, TextError::Missing(_)), "{line}: {error}");
        removed += 1;
    }
    assert!(removed > 45, "{removed}");
}

#[test]
fn duplicate_members_are_refused() {
    let duplicate = TextError::Json(JsonError::DuplicateKey);
    for text in [
        r#"{"hypervkit_profile":1,"hypervkit_profile":1,"base":"linux"}"#.to_owned(),
        over("linux", r#","base":"linux""#),
        over("linux", r#","devices":{"net":true,"net":false}"#),
        over("linux", r#","devices":{"net":true,"\u006eet":false}"#),
    ] {
        assert_eq!(refused(&text), duplicate, "{text}");
    }
}

#[test]
fn wrong_types_are_refused() {
    for (members, path) in [
        (r#","boot":1"#, "boot"),
        (r#","platform":true"#, "platform"),
        (r#","platform":null"#, "platform"),
        (r#","platform":[]"#, "platform"),
        (r#","interface":5"#, "interface"),
        (r#","interface":{"kvp":1}"#, "interface.kvp"),
        (r#","interface":{"kvp":"true"}"#, "interface.kvp"),
        (r#","interface":{"kvp":null}"#, "interface.kvp"),
        (
            r#","interface":{"disabled_services":"kvp"}"#,
            "interface.disabled_services",
        ),
        (
            r#","interface":{"disabled_services":[1]}"#,
            "interface.disabled_services",
        ),
        (r#","interface":{"tsc_hz":"1"}"#, "interface.tsc_hz"),
        (
            r#","devices":{"framebuffer":[640,480]}"#,
            "devices.framebuffer",
        ),
        (
            r#","devices":{"extras":{"net_mac":[0,0,0,0,0,0]}}"#,
            "devices.extras.net_mac",
        ),
        (
            r#","devices":{"netvsc_trailing_pad":false}"#,
            "devices.netvsc_trailing_pad",
        ),
    ] {
        assert_eq!(
            refused(&over("linux", members)),
            TextError::Type(path.to_owned()),
            "{members}"
        );
    }
    assert_eq!(
        refused(r#"{"hypervkit_profile":1,"base":7}"#),
        TextError::Type("base".to_owned())
    );
    for text in ["1", "[]", "null", r#""linux""#] {
        assert_eq!(refused(text), TextError::Type(String::new()), "{text}");
    }
}

#[test]
fn unknown_spellings_are_refused() {
    for members in [
        r#","boot":"Firmware""#,
        r#","limits":{"unknown_msr":"ignore"}"#,
        r#","interface":{"disabled_services":["vss"]}"#,
        r#","devices":{"extras":{"net_mac":"02:00:5E:ab:cd:ef"}}"#,
        r#","devices":{"extras":{"net_mac":"02:00:5e:ab:cd"}}"#,
        r#","devices":{"extras":{"net_mac":"02:00:5e:ab:cd:ef:00"}}"#,
        r#","devices":{"extras":{"net_mac":"+2:00:5e:ab:cd:ef"}}"#,
        r#","devices":{"extras":{"net_mac":"2:00:5e:ab:cd:ef"}}"#,
    ] {
        let error = refused(&over("linux", members));
        assert!(
            matches!(error, TextError::Spelling(_)),
            "{members}: {error}"
        );
    }
    assert_eq!(
        refused(r#"{"hypervkit_profile":1,"base":"hurd-i386"}"#),
        TextError::Spelling("base".to_owned())
    );
}

#[test]
fn the_version_is_checked_before_the_members() {
    assert_eq!(
        refused(r#"{"base":"linux"}"#),
        TextError::Missing("hypervkit_profile".to_owned())
    );
    for version in ["0", "2", "-1", "18446744073709551615"] {
        let text = format!(r#"{{"new_member":1,"hypervkit_profile":{version}}}"#);
        assert_eq!(refused(&text), TextError::Version, "{version}");
    }
    assert_eq!(
        refused(r#"{"hypervkit_profile":"1","base":"linux"}"#),
        TextError::Type("hypervkit_profile".to_owned())
    );
}

#[test]
fn huge_and_out_of_range_numbers_are_refused() {
    let number = TextError::Json(JsonError::Number);
    let long = "9".repeat(4000);
    for n in [
        "18446744073709551616",
        "-9223372036854775809",
        "1e999",
        "1.5",
        &long,
    ] {
        let text = over("linux", &format!(r#","interface":{{"tsc_hz":{n}}}"#));
        assert_eq!(refused(&text), number, "{n}");
    }
    for members in [
        r#","interface":{"tsc_hz":-1}"#,
        r#","interface":{"ic_engine_config":{"heartbeat_miss_limit":4294967296}}"#,
        r#","devices":{"balloon_target_pages":4294967296}"#,
        r#","devices":{"netvsc_trailing_pad":-1}"#,
        r#","devices":{"framebuffer":{"width":63,"height":600}}"#,
        r#","devices":{"framebuffer":{"width":1921,"height":600}}"#,
        r#","devices":{"extras":{"gpu":{"width":4294967296,"height":1}}}"#,
    ] {
        let error = refused(&over("linux", members));
        assert!(matches!(error, TextError::Range(_)), "{members}: {error}");
    }
}

#[test]
fn each_bound_is_enforced() {
    // The stated limits, in numbers: the cases below are built from the constant, so a changed one is caught here.
    assert_eq!(
        BOUNDS,
        Bounds {
            line: 8192,
            depth: 4,
            values: 128,
            members: 16,
            items: 16,
            string: 32,
            key: 32,
        }
    );

    let json = |text: &str| match refused(text) {
        TextError::Json(e) => e,
        other => panic!("{text}: {other}"),
    };

    let text = print(&MachineProfile::linux());
    let at = format!("{text}{}", " ".repeat(BOUNDS.line - text.len()));
    assert_eq!(accepted(&at), MachineProfile::linux());
    assert_eq!(json(&format!("{at} ")), JsonError::TooLong);

    // One past the deepest member of the form.
    let deep = r#","devices":{"extras":{"gpu":{"width":{}}}}"#;
    assert_eq!(json(&over("linux", deep)), JsonError::TooDeep);
    assert_eq!(json(&"[".repeat(BOUNDS.line)), JsonError::TooDeep);

    let row = format!("[{}]", vec!["1"; BOUNDS.items].join(","));
    let many = format!("[{}]", vec![row; 8].join(","));
    assert_eq!(json(&many), JsonError::TooManyValues);

    let members: Vec<String> = (0..=BOUNDS.members)
        .map(|i| format!(r#""m{i}":1"#))
        .collect();
    let members = format!("{{{}}}", members.join(","));
    assert_eq!(json(&members), JsonError::TooManyMembers);

    let list = |n: usize| {
        let items = vec![r#""kvp""#; n].join(",");
        over(
            "linux",
            &format!(r#","interface":{{"disabled_services":[{items}]}}"#),
        )
    };
    accepted(&list(BOUNDS.items));
    assert_eq!(json(&list(BOUNDS.items + 1)), JsonError::TooManyItems);

    let long = "a".repeat(BOUNDS.string + 1);
    let string = format!(r#"{{"hypervkit_profile":1,"base":"{long}"}}"#);
    assert_eq!(json(&string), JsonError::StringTooLong);
    let long = "a".repeat(BOUNDS.key + 1);
    assert_eq!(
        json(&format!(r#"{{"{long}":1}}"#)),
        JsonError::StringTooLong
    );
}

#[test]
fn a_long_list_still_fits_the_bounds_of_a_full_text() {
    let mut p = rich();
    let hv = p.interface.as_mut().expect("an interface");
    hv.disabled_services = vec![Service::Heartbeat; BOUNDS.items];
    assert_eq!(accepted(&print(&p)), p);
}

#[test]
fn invalid_utf8_is_refused() {
    let text = print(&MachineProfile::linux()).into_bytes();
    for bad in [&[0xFF][..], &[0x80], &[0xC0, 0x80], &[0xED, 0xA0, 0x80]] {
        for at in [0, text.len() / 2, text.len()] {
            let mut t = text.clone();
            t.splice(at..at, bad.iter().copied());
            assert_eq!(parse(&t), Err(TextError::Json(JsonError::NotUtf8)));
        }
    }
    // A lone surrogate written as an escape.
    assert_eq!(
        refused(r#"{"hypervkit_profile":1,"base":"\ud800"}"#),
        TextError::Json(JsonError::Syntax)
    );
}

#[test]
fn every_truncation_and_any_trailing_byte_is_refused() {
    for p in [MachineProfile::linux(), rich()] {
        let text = print(&p);
        let whole = text.trim_end().len();
        for cut in 0..whole {
            assert!(parse(&text.as_bytes()[..cut]).is_err(), "cut at {cut}");
        }
        assert_eq!(accepted(&text[..whole]), p);
        assert_eq!(
            refused(&format!("{text}{{}}")),
            TextError::Json(JsonError::Trailing)
        );
    }
}

/// Every byte of a printed text replaced by every byte of an alphabet: the result is refused, or says the same JSON, or
/// differs from the profile in the one member written on the edited line.
#[test]
fn a_one_byte_edit_is_refused_or_changes_exactly_that_field() {
    let mut alphabet: Vec<u8> = (0x20..0x7F).collect();
    alphabet.extend([0, b'\t', b'\n', b'\r', 0x80, 0xFF]);
    for p in [
        MachineProfile::linux(),
        MachineProfile::multiboot_pc(),
        rich(),
    ] {
        let text = print(&p).into_bytes();
        let printed: Vec<String> = print(&p).lines().map(str::to_owned).collect();
        let value = json::parse_with(&text, &BOUNDS).expect("JSON");
        let (mut changed, mut line) = (BTreeSet::new(), 0);
        for at in 0..text.len() {
            for &byte in &alphabet {
                if byte == text[at] {
                    continue;
                }
                let mut edited = text.clone();
                edited[at] = byte;
                let Ok(q) = parse(&edited) else { continue };
                if json::parse_with(&edited, &BOUNDS).as_ref() == Ok(&value) {
                    assert_eq!(q, p, "byte {at} to {byte}: the same JSON");
                    continue;
                }
                assert_ne!(q, p, "byte {at} to {byte}: an edit was ignored");
                let now: Vec<String> = print(&q).lines().map(str::to_owned).collect();
                assert_eq!(now.len(), printed.len(), "byte {at} to {byte}");
                let differing: Vec<usize> =
                    (0..now.len()).filter(|&i| now[i] != printed[i]).collect();
                assert_eq!(differing, [line], "byte {at} to {byte}");
                changed.insert(line);
            }
            if text[at] == b'\n' {
                line += 1;
            }
        }
        // Every number but the version can be edited into another, so the property is not vacuous.
        for (i, l) in printed.iter().enumerate().skip(2) {
            let ends_in_digit = l
                .trim_end_matches(',')
                .ends_with(|c: char| c.is_ascii_digit());
            assert!(!ends_in_digit || changed.contains(&i), "{l}");
        }
        assert!(!changed.is_empty());
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % (n.max(1) as u64)).expect("below a usize")
    }
}

#[test]
fn fuzz_mutated_texts_never_panic_and_what_is_accepted_round_trips() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut seeds: Vec<Vec<u8>> = GOLDENS
        .iter()
        .map(|(name, _)| print(&MachineProfile::built_in(*name)).into_bytes())
        .collect();
    seeds.push(print(&rich()).into_bytes());
    seeds.push(
        over(
            "multiboot-pc",
            r#","interface":{"kvp":true,"disabled_services":["kvp"]},"devices":{"extras":{"gpu":null}}"#,
        )
        .into_bytes(),
    );
    let tokens: [&[u8]; 12] = [
        b"{",
        b"}",
        b"[",
        b"]",
        b",",
        b":",
        b"\"",
        b"null",
        b"true",
        b"-1",
        b"18446744073709551615",
        br#""base":"windows-pc","#,
    ];
    let mut ok = 0;
    for _ in 0..20_000 {
        let mut text = seeds[rng.below(seeds.len())].clone();
        for _ in 0..=rng.below(4) {
            let digit = b'0' + rng.next().to_le_bytes()[0] % 10;
            let at = rng.below(text.len() + 1);
            let end = (at + rng.below(40)).min(text.len());
            match rng.below(6) {
                0 if at < text.len() => text[at] = rng.next().to_le_bytes()[0],
                1 => drop(text.drain(at..end)),
                2 => {
                    let token = tokens[rng.below(tokens.len())];
                    drop(text.splice(at..at, token.iter().copied()));
                }
                3 => {
                    let other = &seeds[rng.below(seeds.len())];
                    let from = rng.below(other.len());
                    let to = (from + rng.below(80)).min(other.len());
                    drop(text.splice(at..end, other[from..to].iter().copied()));
                }
                4 => text.truncate(at),
                // A digit for the next digit, which keeps many texts valid.
                _ => {
                    if let Some(d) = text[at..].iter_mut().find(|b| b.is_ascii_digit()) {
                        *d = digit;
                    }
                }
            }
        }
        if let Ok(p) = parse(&text) {
            assert_eq!(parse(print(&p).as_bytes()), Ok(p));
            ok += 1;
        }
    }
    assert!(ok > 100, "{ok}");
}

/// The two examples of `docs/profile-text-form-v1.md` are what the code does.
#[test]
fn the_examples_of_the_document_are_read() {
    let doc = include_str!("../../../docs/profile-text-form-v1.md").replace("\r\n", "\n");
    let examples: Vec<&str> = doc
        .split("```json\n")
        .skip(1)
        .map(|rest| rest.split("```").next().expect("a closed block"))
        .collect();
    let [full, over] = examples[..] else {
        panic!("two examples, not {}", examples.len());
    };
    assert_eq!(full, print(&MachineProfile::linux()));
    let mut expected = MachineProfile::multiboot_pc();
    expected.interface = Some(HyperV {
        kvp: true,
        ..HyperV::linux()
    });
    expected.devices.framebuffer = Framebuffer::new(800, 600);
    expected.devices.ide_compat = IdeCompat::Legacy;
    assert_eq!(accepted(over), expected);
}

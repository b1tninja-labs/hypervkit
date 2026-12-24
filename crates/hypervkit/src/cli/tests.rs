use super::*;

#[test]
fn the_printed_streams_carry_no_escape_osc_or_other_terminal_control() {
    // An OSC 52 clipboard write, a CSI colour, a title set, a C1 CSI, a bell and DEL, in both streams.
    let osc52 = b"\x1b]52;c;aGVsbG8=\x07 ok\n";
    let csi = b"\x1b[31mred\x1b[0m \x9b2J \x7f\x00 end";
    let out = stream_output(Some(osc52), csi);
    for b in &out {
        assert!(
            matches!(b, b'\n' | b'\r' | b'\t' | 0x20..=0x7e),
            "byte {b:#x} reached the terminal: {out:?}"
        );
    }
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.starts_with(".]52;c;aGVsbG8=. ok\n--- serial ---\n"),
        "{text}"
    );
    assert!(text.contains(".[31mred.[0m"), "{text}");
    assert!(text.ends_with(" end\n"), "{text}");
}

#[test]
fn without_a_console_only_the_serial_stream_is_printed() {
    assert_eq!(
        stream_output(None, b"login: "),
        b"--- serial ---\nlogin: \n"
    );
}

fn run(args: &[&str]) -> Result<RunOptions, UsageError> {
    let mut all = vec!["run"];
    all.extend_from_slice(args);
    match parse(&all)? {
        Command::Run(o) => Ok(o),
        other => panic!("not a run: {other:?}"),
    }
}

fn err(args: &[&str]) -> String {
    run(args).expect_err("should be refused").0
}

#[test]
fn defaults() {
    let o = run(&["--kernel", "k"]).unwrap();
    assert_eq!(o.kernel, KernelSource::Path("k".into()));
    assert_eq!(o.initrd, InitrdSource::None);
    assert_eq!(o.cmdline, DEFAULT_CMDLINE);
    assert_eq!((o.cpus, o.mem_mib, o.timeout_secs), (1, 256, 60));
    assert!(!o.console && !o.stdin_console);
    assert_eq!(mem_bytes(&o), 256 << 20);
}

#[test]
fn everything_given() {
    let o = run(&[
        "--kernel",
        "wsl",
        "--initrd",
        "builtin-sleeper",
        "--cmdline",
        "a b",
        "--cpus",
        "8",
        "--mem-mib",
        "512",
        "--console",
        "--stdin-console",
        "--timeout-secs",
        "5",
    ])
    .unwrap();
    assert_eq!(o.kernel, KernelSource::Wsl);
    assert_eq!(o.initrd, InitrdSource::BuiltinSleeper);
    assert_eq!(o.cmdline, "a b");
    assert_eq!((o.cpus, o.mem_mib, o.timeout_secs), (8, 512, 5));
    assert!(o.console && o.stdin_console);
}

const SHUTDOWN: &str = "0e0b6031-5213-4934-818b-38d90ced39db";
const SHUTDOWN_BYTES: [u8; 16] = [
    0x31, 0x60, 0x0b, 0x0e, 0x13, 0x52, 0x34, 0x49, 0x81, 0x8b, 0x38, 0xd9, 0x0c, 0xed, 0x39, 0xdb,
];

#[test]
fn guid_is_mixed_endian() {
    assert_eq!(parse_guid(SHUTDOWN).unwrap(), SHUTDOWN_BYTES);
    assert_eq!(
        parse_guid(&SHUTDOWN.to_uppercase()).unwrap(),
        SHUTDOWN_BYTES
    );
    // The same layout the monitor's own constant uses.
    assert_eq!(
        parse_guid("a9a0f4e7-5a45-4d96-b827-8a841e8c03e6").unwrap(),
        [
            0xe7, 0xf4, 0xa0, 0xa9, 0x45, 0x5a, 0x96, 0x4d, 0xb8, 0x27, 0x8a, 0x84, 0x1e, 0x8c,
            0x03, 0xe6
        ]
    );
}

#[test]
fn guid_forms_are_strict() {
    for bad in [
        "",
        "{0e0b6031-5213-4934-818b-38d90ced39db}",
        "0e0b6031521349348-18b-38d90ced39db",
        "0e0b6031-5213-4934-818b-38d90ced39d",
        "0e0b6031-5213-4934-818b-38d90ced39dbb",
        "0e0b6031-5213-4934-818b38d90ced39db-",
        "0e0b6031-5213-4934-818b-38d90ced39dg",
        "0e0b603-15213-4934-818b-38d90ced39db",
        "0e0b6031-5213-4934-818b-38d90ced39d+",
        " 0e0b6031-5213-4934-818b-38d90ced39db",
    ] {
        assert!(parse_guid(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn probe_forms() {
    let o = run(&["--kernel", "k", "--probe", SHUTDOWN]).unwrap();
    assert_eq!(o.probes.len(), 1);
    assert_eq!(o.probes[0].class, SHUTDOWN_BYTES);
    assert_eq!(o.probes[0].instance, [0x50; 16]);
    assert_eq!(o.probes[0].name, "probe0");
    let inst = "11111111-2222-3333-4444-555555555555";
    let o = run(&[
        "--kernel",
        "k",
        "--probe",
        &format!("{SHUTDOWN},{inst}:sd"),
        "--probe",
        &format!("{SHUTDOWN}:other"),
    ])
    .unwrap();
    assert_eq!(o.probes[0].name, "sd");
    assert_eq!(o.probes[0].instance, parse_guid(inst).unwrap());
    assert_eq!(o.probes[1].instance, [0x51; 16]);
    assert_eq!(o.probes[1].name, "other");
    assert_eq!(run(&["--kernel", "k"]).unwrap().probes.len(), 0);
}

#[test]
fn probe_refusals() {
    let k = |p: &str| err(&["--kernel", "k", "--probe", p]);
    assert!(k("nonsense").contains("class"));
    assert!(k(&format!("{SHUTDOWN},bad")).contains("instance"));
    assert!(k(&format!("{SHUTDOWN}:")).contains("empty"));
    assert!(k(&format!("{SHUTDOWN}:a b")).contains("letters"));
    assert!(k(&format!("{SHUTDOWN}:{}", "n".repeat(33))).contains("longer"));
    assert!(err(&["--kernel", "k", "--probe"]).contains("needs a value"));
    // The same instance twice (the default instance of a second probe is another one).
    let dup = format!("{SHUTDOWN},11111111-2222-3333-4444-555555555555");
    assert!(err(&["--kernel", "k", "--probe", &dup, "--probe", &dup]).contains("same instance"));
    assert!(
        err(&[
            "--kernel",
            "k",
            "--probe",
            &format!("{SHUTDOWN}:x"),
            "--probe",
            &format!("{SHUTDOWN},11111111-2222-3333-4444-555555555555:x"),
        ])
        .contains("same name")
    );
    let mut args = vec!["--kernel", "k"];
    let values: Vec<String> = (0..5).map(|i| format!("{SHUTDOWN}:p{i}")).collect();
    for v in values.iter().take(4) {
        args.extend(["--probe", v]);
    }
    assert_eq!(run(&args).unwrap().probes.len(), 4);
    args.extend(["--probe", &values[4]]);
    assert!(err(&args).contains("more than 4"));
}

#[test]
fn kvp_daemon_initrd_rules() {
    let o = run(&["--kernel", "k", "--initrd", "builtin-kvp-daemon"]).unwrap();
    assert_eq!(o.initrd, InitrdSource::BuiltinKvpDaemon);
    assert!(o.kvp, "the daemon implies --kvp");
    assert_eq!(o.kvp_daemon_seconds, None);
    let o = run(&[
        "--kernel",
        "k",
        "--initrd",
        "builtin-kvp-daemon",
        "--kvp",
        "--kvp-daemon-seconds",
        "50",
    ])
    .unwrap();
    assert_eq!(o.kvp_daemon_seconds, Some(50));
    let with = |s: &str| {
        err(&[
            "--kernel",
            "k",
            "--initrd",
            "builtin-kvp-daemon",
            "--kvp-daemon-seconds",
            s,
        ])
    };
    assert!(with("0").contains("outside"));
    assert!(with("51").contains("outside"));
    assert!(with("x").contains("not a number"));
    assert!(
        err(&["--kernel", "k", "--kvp-daemon-seconds", "5"])
            .contains("needs --initrd builtin-kvp-daemon")
    );
    assert!(
        err(&[
            "--kernel",
            "k",
            "--initrd",
            "builtin-sleeper",
            "--kvp-daemon-seconds",
            "5"
        ])
        .contains("needs --initrd builtin-kvp-daemon")
    );
    assert!(
        err(&[
            "--kernel",
            "k",
            "--initrd",
            "builtin-kvp-daemon",
            "--kvp-daemon-seconds",
            "5",
            "--kvp-daemon-seconds",
            "6"
        ])
        .contains("twice")
    );
    assert!(check_initrd(&InitrdSource::BuiltinKvpDaemon, |_| false).is_ok());
}

#[test]
fn a_probe_cannot_take_the_instance_of_a_service_this_run_offers() {
    // A GUID of one repeated byte is that byte sixteen times in either endianness.
    let inst = |b: u8| {
        let h = format!("{b:02x}");
        format!(
            "{SHUTDOWN},{}-{}-{}-{}-{}",
            h.repeat(4),
            h.repeat(2),
            h.repeat(2),
            h.repeat(2),
            h.repeat(6)
        )
    };
    let base = ["--kernel", "k"];
    let with = |extra: &[&str], probe: &str| {
        let mut args = base.to_vec();
        args.extend_from_slice(extra);
        args.extend(["--probe", probe]);
        run(&args)
    };
    // Heartbeat (0x11) and time sync (0x22) are always offered.
    for b in [0x11u8, 0x22] {
        let e = with(&[], &inst(b)).unwrap_err().to_string();
        assert!(e.contains("instance GUID is the"), "{e}");
    }
    // Shutdown (0x33) and KVP (0x44) only when asked for.
    assert!(with(&[], &inst(0x33)).is_ok());
    assert!(with(&[], &inst(0x44)).is_ok());
    assert!(with(&["--shutdown"], &inst(0x33)).is_err());
    assert!(with(&["--shutdown-after", "5"], &inst(0x33)).is_err());
    assert!(with(&["--kvp"], &inst(0x44)).is_err());
    assert!(with(&["--initrd", "builtin-kvp-daemon"], &inst(0x44)).is_err());
    // The default instance of a probe is none of them.
    assert!(with(&["--shutdown", "--kvp"], SHUTDOWN).is_ok());
}

#[test]
fn the_kvp_daemon_must_finish_inside_the_timeout_with_room_to_boot() {
    let daemon = |secs: &str, timeout: &str| {
        run(&[
            "--kernel",
            "k",
            "--initrd",
            "builtin-kvp-daemon",
            "--kvp-daemon-seconds",
            secs,
            "--timeout-secs",
            timeout,
        ])
    };
    assert!(daemon("12", "22").is_ok());
    let e = daemon("12", "21").unwrap_err().to_string();
    assert!(e.contains("--timeout-secs 21"), "{e}");
    assert!(daemon("50", "30").is_err());
    assert!(daemon("50", "60").is_ok());
}

#[test]
fn help_lists_probe_and_daemon() {
    let h = help_text();
    for t in [
        "--probe <class-guid>",
        "--kvp-daemon-seconds",
        "builtin-kvp-daemon",
        "--follow",
        "--timestamps",
    ] {
        assert!(h.contains(t), "{t}");
    }
}

#[test]
fn follow_and_timestamps_parse_and_default_off() {
    let o = run(&["--kernel", "k"]).unwrap();
    assert!(!o.follow && !o.timestamps);
    let o = run(&["--kernel", "k", "--follow"]).unwrap();
    assert!(o.follow && !o.timestamps);
    let o = run(&["--timestamps", "--kernel", "k", "--follow"]).unwrap();
    assert!(o.follow && o.timestamps);
    let o = run(&["--kernel", "k", "--follow", "--console", "--timestamps"]).unwrap();
    assert!(o.follow && o.timestamps && o.console);
}

#[test]
fn verbose_parses_defaults_off_and_does_not_repeat() {
    assert!(!run(&["--kernel", "k"]).unwrap().verbose);
    assert!(run(&["--verbose", "--kernel", "k"]).unwrap().verbose);
    assert!(
        run(&["--kernel", "k", "--follow", "--verbose"])
            .unwrap()
            .verbose
    );
    assert!(err(&["--kernel", "k", "--verbose", "--verbose"]).contains("twice"));
    assert!(help_text().contains("--verbose"));
}

#[test]
fn timestamps_need_follow_and_neither_repeats() {
    assert!(err(&["--kernel", "k", "--timestamps"]).contains("--timestamps needs --follow"));
    assert!(err(&["--kernel", "k", "--follow", "--follow"]).contains("twice"));
    assert!(err(&["--kernel", "k", "--follow", "--timestamps", "--timestamps"]).contains("twice"));
    // A value is not taken by the switch: the next word is still a flag.
    assert!(err(&["--kernel", "k", "--follow", "x"]).contains("unknown option"));
}

#[test]
fn initrd_forms() {
    let o = run(&["--kernel", "k", "--initrd", "x.cpio"]).unwrap();
    assert_eq!(o.initrd, InitrdSource::Path("x.cpio".into()));
    let o = run(&[
        "--kernel",
        "k",
        "--initrd",
        "builtin-hvc-writer",
        "--console",
    ])
    .unwrap();
    assert_eq!(o.initrd, InitrdSource::BuiltinHvcWriter);
}

#[test]
fn kernel_is_never_implicit() {
    assert!(err(&[]).contains("--kernel is required"));
    assert!(err(&["--cpus", "2"]).contains("--kernel is required"));
}

#[test]
fn cpus_range() {
    for bad in ["0", "9", "-1", "x", ""] {
        assert!(
            err(&["--kernel", "k", "--cpus", bad]).contains("--cpus"),
            "{bad}"
        );
    }
    for good in ["1", "8"] {
        assert!(run(&["--kernel", "k", "--cpus", good]).is_ok());
    }
}

#[test]
fn mem_and_timeout_range() {
    assert!(err(&["--kernel", "k", "--mem-mib", "63"]).contains("outside"));
    assert!(err(&["--kernel", "k", "--mem-mib", "16385"]).contains("outside"));
    assert!(run(&["--kernel", "k", "--mem-mib", "64"]).is_ok());
    assert!(err(&["--kernel", "k", "--timeout-secs", "0"]).contains("outside"));
    assert!(err(&["--kernel", "k", "--timeout-secs", "86401"]).contains("outside"));
}

#[test]
fn dependent_and_repeated_flags() {
    assert!(err(&["--kernel", "k", "--stdin-console"]).contains("needs --console"));
    assert!(err(&["--kernel", "k", "--initrd", "builtin-hvc-writer"]).contains("--console"));
    assert!(err(&["--kernel", "a", "--kernel", "b"]).contains("twice"));
    assert!(err(&["--kernel", "k", "--console", "--console"]).contains("twice"));
    assert!(err(&["--kernel"]).contains("needs a value"));
    assert!(err(&["--kernel", "k", "--bogus"]).contains("unknown option"));
    assert!(err(&["--kernel", "k", "--help"]).contains("only argument"));
}

#[test]
fn device_flags_default_off() {
    let o = run(&["--kernel", "k"]).unwrap();
    assert!(!o.net && !o.balloon && !o.shutdown && !o.kvp);
    assert_eq!(
        (
            o.balloon_target_pages,
            o.shutdown_after_secs,
            o.console_of_record
        ),
        (None, None, None)
    );
}

#[test]
fn device_flags_given() {
    let o = run(&[
        "--kernel",
        "k",
        "--net",
        "--balloon",
        "--balloon-target-pages",
        "1000",
        "--shutdown",
        "--kvp",
    ])
    .unwrap();
    assert!(o.net && o.balloon && o.shutdown && o.kvp);
    assert_eq!(o.balloon_target_pages, Some(1000));
    assert_eq!(o.shutdown_after_secs, None);
    assert!(err(&["--kernel", "k", "--net", "--net"]).contains("twice"));
    assert!(err(&["--kernel", "k", "--kvp", "--kvp"]).contains("twice"));
}

#[test]
fn balloon_target_rules() {
    assert!(err(&["--kernel", "k", "--balloon-target-pages", "5"]).contains("needs --balloon"));
    let b = ["--kernel", "k", "--balloon", "--balloon-target-pages"];
    let with = |v: &'static str| {
        let mut a = b.to_vec();
        a.push(v);
        run(&a)
    };
    for bad in ["0", "x", "-1", "", "65537", "4294967296"] {
        assert!(with(bad).is_err(), "{bad}");
    }
    // 256 MiB is 65536 pages.
    assert_eq!(with("65536").unwrap().balloon_target_pages, Some(65536));
    assert_eq!(with("1").unwrap().balloon_target_pages, Some(1));
    assert!(
        err(&["--kernel", "k", "--balloon", "--balloon-target-pages"]).contains("needs a value")
    );
    assert!(
        run(&[
            "--kernel",
            "k",
            "--balloon",
            "--mem-mib",
            "512",
            "--balloon-target-pages",
            "131072"
        ])
        .is_ok()
    );
}

#[test]
fn shutdown_after_implies_shutdown_and_is_bounded() {
    let o = run(&["--kernel", "k", "--shutdown-after", "10"]).unwrap();
    assert!(o.shutdown);
    assert_eq!(o.shutdown_after_secs, Some(10));
    let o = run(&["--kernel", "k", "--shutdown", "--shutdown-after", "59"]).unwrap();
    assert!(o.shutdown);
    for bad in ["0", "60", "x", "-1", ""] {
        assert!(
            err(&["--kernel", "k", "--shutdown-after", bad]).contains("--shutdown-after"),
            "{bad}"
        );
    }
    assert!(err(&["--kernel", "k", "--shutdown-after"]).contains("needs a value"));
    assert!(
        err(&[
            "--kernel",
            "k",
            "--shutdown-after",
            "1",
            "--shutdown-after",
            "2"
        ])
        .contains("twice")
    );
    assert!(
        err(&[
            "--kernel",
            "k",
            "--timeout-secs",
            "1",
            "--shutdown-after",
            "1"
        ])
        .contains("at least 2")
    );
    assert!(
        run(&[
            "--kernel",
            "k",
            "--timeout-secs",
            "2",
            "--shutdown-after",
            "1"
        ])
        .is_ok()
    );
}

#[test]
fn cmdline_append_extends_the_default() {
    let o = run(&["--kernel", "k", "--cmdline-append", "quiet"]).unwrap();
    assert_eq!(o.cmdline, format!("{DEFAULT_CMDLINE} quiet"));
    assert!(err(&["--kernel", "k", "--cmdline-append", "  "]).contains("empty"));
    assert!(err(&["--kernel", "k", "--cmdline-append"]).contains("needs a value"));
    assert!(
        err(&[
            "--kernel",
            "k",
            "--cmdline-append",
            "a",
            "--cmdline-append",
            "b"
        ])
        .contains("twice")
    );
    let e = err(&["--kernel", "k", "--cmdline", "x", "--cmdline-append", "y"]);
    assert!(e.contains("--cmdline replaces"));
    assert!(err(&["--kernel", "k", "--cmdline", ""]).contains("empty"));
    // --cmdline alone still replaces.
    assert_eq!(
        run(&["--kernel", "k", "--cmdline", "x"]).unwrap().cmdline,
        "x"
    );
}

#[test]
fn console_of_record_hvc0_only_leaves_the_serial_port_out() {
    let args = [
        "--kernel",
        "k",
        "--console",
        "--console-of-record",
        "hvc0-only",
    ];
    let o = run(&args).unwrap();
    assert_eq!(o.console_of_record, Some(ConsoleOfRecord::Hvc0Only));
    assert_eq!(o.cmdline, CMDLINE_HVC0_ONLY);
    for gone in ["ttyS0", "earlycon", "keep_bootcon"] {
        assert!(!o.cmdline.contains(gone), "{gone}");
    }
    assert!(o.cmdline.contains("console=hvc0 8250.nr_uarts=0"));
    assert!(
        err(&["--kernel", "k", "--console-of-record", "hvc0-only"]).contains("needs --console")
    );
    let mut with_stdin = args.to_vec();
    with_stdin.push("--serial-stdin");
    assert!(err(&with_stdin).contains("removes"));
}

#[test]
fn hvc0_replay_has_the_command_line_of_hvc0_only_and_changes_only_a_built_in_initrd() {
    let replay = run(&[
        "--kernel",
        "k",
        "--console",
        "--console-of-record",
        "hvc0-replay",
    ])
    .unwrap();
    assert_eq!(replay.console_of_record, Some(ConsoleOfRecord::Hvc0Replay));
    assert_eq!(replay.cmdline, CMDLINE_HVC0_ONLY);
    assert!(
        err(&["--kernel", "k", "--console-of-record", "hvc0-replay"]).contains("needs --console")
    );
    let plain = hypervkit_initrd::net::net_probe_initrd();
    let built_in = InitrdSource::BuiltinNetProbe;
    let own = InitrdSource::Path(PathBuf::from("own.cpio"));
    for preset in [
        None,
        Some(ConsoleOfRecord::Hvc0),
        Some(ConsoleOfRecord::Hvc0Only),
    ] {
        for source in [&built_in, &own, &InitrdSource::None] {
            assert_eq!(
                preset_initrd(preset, source, plain.clone()),
                (plain.clone(), None)
            );
        }
    }
    let preset = Some(ConsoleOfRecord::Hvc0Replay);
    let (changed, note) = preset_initrd(preset, &built_in, plain.clone());
    assert_eq!(note, None);
    assert_eq!(
        Some(changed),
        hypervkit_initrd::replay::with_log_replay(&plain)
    );
    for source in [&own, &InitrdSource::None] {
        assert_eq!(
            preset_initrd(preset, source, plain.clone()),
            (plain.clone(), Some(REPLAY_NOTE))
        );
    }
}

#[test]
fn console_of_record_preset() {
    let o = run(&["--kernel", "k", "--console", "--console-of-record", "hvc0"]).unwrap();
    assert_eq!(o.console_of_record, Some(ConsoleOfRecord::Hvc0));
    assert_eq!(o.cmdline, CMDLINE_HVC0_RECORD);
    assert!(o.cmdline.contains("console=hvc0") && o.cmdline.contains("8250.nr_uarts=0"));
    let o = run(&[
        "--kernel",
        "k",
        "--console",
        "--console-of-record",
        "hvc0",
        "--cmdline-append",
        "quiet",
    ])
    .unwrap();
    assert_eq!(o.cmdline, format!("{CMDLINE_HVC0_RECORD} quiet"));
    assert!(err(&["--kernel", "k", "--console-of-record", "hvc0"]).contains("needs --console"));
    assert!(
        err(&["--kernel", "k", "--console", "--console-of-record", "ttyS0"])
            .contains("not a preset")
    );
    assert!(
        err(&[
            "--kernel",
            "k",
            "--console",
            "--console-of-record",
            "console=hvc0 x"
        ])
        .contains("not a preset")
    );
    assert!(err(&["--kernel", "k", "--console", "--console-of-record"]).contains("needs a value"));
    assert!(
        err(&[
            "--kernel",
            "k",
            "--console",
            "--console-of-record",
            "hvc0",
            "--cmdline",
            "x"
        ])
        .contains("--cmdline replaces")
    );
}

#[test]
fn subcommands() {
    assert_eq!(
        parse::<&str>(&[]).unwrap_err().0,
        "no subcommand; try --help"
    );
    assert_eq!(parse(&["--help"]), Ok(Command::Help));
    assert_eq!(parse(&["info"]), Ok(Command::Info));
    assert!(parse(&["info", "x"]).is_err());
    assert!(parse(&["boot"]).is_err());
}

#[test]
fn kernel_resolution() {
    let none = |_: &Path| false;
    let all = |_: &Path| true;
    let p = KernelSource::Path("k".into());
    assert_eq!(resolve_kernel(&p, all), Ok(PathBuf::from("k")));
    assert!(
        resolve_kernel(&p, none)
            .unwrap_err()
            .0
            .contains("does not exist")
    );
    assert_eq!(
        resolve_kernel(&KernelSource::Wsl, all),
        Ok(PathBuf::from(WSL_KERNEL_CANDIDATES[0]))
    );
    assert!(resolve_kernel(&KernelSource::Wsl, none).is_err());
}

#[test]
fn initrd_check() {
    let none = |_: &Path| false;
    assert!(check_initrd(&InitrdSource::Path("x".into()), none).is_err());
    assert!(check_initrd(&InitrdSource::Path("x".into()), |_| true).is_ok());
    assert!(check_initrd(&InitrdSource::BuiltinSleeper, none).is_ok());
    assert!(check_initrd(&InitrdSource::None, none).is_ok());
}

#[test]
fn help_mentions_exit_codes() {
    let h = help_text();
    assert!(h.contains("EXIT CODES") && h.contains("--stdin-console"));
    for flag in [
        "--net",
        "--balloon ",
        "--balloon-target-pages",
        "--shutdown ",
        "--shutdown-after",
        "--kvp",
        "--cmdline-append",
        "--console-of-record hvc0",
    ] {
        assert!(h.contains(flag), "{flag}");
    }
}

#[test]
fn exit_code_of_an_ending() {
    use hypervkit_monitor::Ending;
    assert_eq!(exit_code(&Ending::GuestPoweredOff), EXIT_OK);
    assert_eq!(exit_code(&Ending::GuestReset), EXIT_OK);
    assert_eq!(exit_code(&Ending::HostStopped), EXIT_OK);
    assert_eq!(exit_code(&Ending::Deadline), EXIT_OK);
    assert_eq!(exit_code(&Ending::Halt { rip: 1 }), EXIT_OK);
    assert_eq!(exit_code(&Ending::Failed("x".into())), EXIT_UNHANDLED);
    assert_eq!(exit_code(&Ending::Unhandled("x".into())), EXIT_UNHANDLED);
}

#[test]
fn framebuffer_flags_parse_and_default_to_off() {
    let o = run(&["--kernel", "k"]).unwrap();
    assert_eq!(
        (o.framebuffer, o.fb_snapshot, o.fb_every_secs),
        (None, None, None)
    );
    assert_eq!(
        o.cmdline, DEFAULT_CMDLINE,
        "no framebuffer, no console=tty0"
    );
    let o = run(&[
        "--kernel",
        "k",
        "--framebuffer",
        "1024x768",
        "--fb-snapshot",
        "out/boot.ppm",
        "--fb-every-secs",
        "10",
    ])
    .unwrap();
    let fb = o.framebuffer.unwrap();
    assert_eq!((fb.width(), fb.height(), fb.stride()), (1024, 768, 4096));
    assert_eq!(o.fb_snapshot, Some(PathBuf::from("out/boot.ppm")));
    assert_eq!(o.fb_every_secs, Some(10));
    assert!(run(&["--kernel", "k", "--framebuffer", "1920X1200"]).is_ok());
}

#[test]
fn framebuffer_sizes_are_bounded_and_strict() {
    assert!(parse_framebuffer("1920x1200").is_ok());
    assert!(parse_framebuffer("64x64").is_ok());
    for bad in [
        "1921x1200",
        "1920x1201",
        "63x768",
        "1024x63",
        "0x0",
        "1024",
        "x768",
        "1024x",
        "1024x768x2",
        "-1x768",
        "+1024x768",
        " 1024x768",
        "1024 x768",
        "99999x99999",
        "100000x100000",
        "99999999999999999999x1",
        "",
        "1e3x768",
        "0x400",
    ] {
        assert!(parse_framebuffer(bad).is_err(), "{bad:?} should be refused");
    }
    assert!(err(&["--kernel", "k", "--framebuffer", "1921x1200"]).contains("outside"));
}

#[test]
fn framebuffer_flags_need_their_prerequisites_and_are_not_repeated() {
    assert!(err(&["--kernel", "k", "--fb-snapshot", "a.ppm"]).contains("needs --framebuffer"));
    assert!(
        err(&[
            "--kernel",
            "k",
            "--framebuffer",
            "640x480",
            "--fb-every-secs",
            "5"
        ])
        .contains("needs --fb-snapshot")
    );
    assert!(
        err(&[
            "--kernel",
            "k",
            "--framebuffer",
            "640x480",
            "--fb-snapshot",
            ""
        ])
        .contains("empty")
    );
    assert!(
        err(&[
            "--kernel",
            "k",
            "--framebuffer",
            "640x480",
            "--framebuffer",
            "640x480"
        ])
        .contains("twice")
    );
    assert!(err(&["--kernel", "k", "--framebuffer"]).contains("needs a value"));
}

#[test]
fn periodic_snapshots_are_at_most_seven() {
    let base = [
        "--kernel",
        "k",
        "--framebuffer",
        "640x480",
        "--fb-snapshot",
        "a.ppm",
    ];
    let with = |every: &str, timeout: &str| {
        let mut args = base.to_vec();
        args.extend(["--fb-every-secs", every, "--timeout-secs", timeout]);
        run(&args)
    };
    assert!(with("10", "60").is_ok(), "6 periodic files");
    assert!(with("9", "63").is_ok(), "7 periodic files");
    assert!(
        with("9", "72").unwrap_err().0.contains("at most 7"),
        "8 periodic files"
    );
    assert!(with("60", "60").is_ok());
    assert!(with("61", "60").unwrap_err().0.contains("outside"));
    assert!(with("0", "60").unwrap_err().0.contains("outside"));
    assert!(with("1", "60").unwrap_err().0.contains("60 periodic"));
}

#[test]
fn the_framebuffer_console_goes_in_front_of_the_serial_one() {
    let o = run(&["--kernel", "k", "--framebuffer", "1024x768"]).unwrap();
    assert!(
        o.cmdline.contains("console=tty0 console=ttyS0"),
        "{}",
        o.cmdline
    );
    assert_eq!(o.cmdline.matches("console=").count(), 2);
    // The serial console stays last, so it is the console of record.
    assert!(o.cmdline.rfind("console=ttyS0") > o.cmdline.rfind("console=tty0"));
    let o = run(&[
        "--kernel",
        "k",
        "--framebuffer",
        "1024x768",
        "--console",
        "--console-of-record",
        "hvc0",
    ])
    .unwrap();
    assert!(
        o.cmdline
            .contains("console=tty0 console=ttyS0 console=hvc0"),
        "{}",
        o.cmdline
    );
    let o = run(&[
        "--kernel",
        "k",
        "--framebuffer",
        "1024x768",
        "--cmdline-append",
        "quiet",
    ])
    .unwrap();
    assert!(o.cmdline.ends_with(" quiet") && o.cmdline.contains("console=tty0 console=ttyS0"));
    // An explicit --cmdline is the caller's, untouched.
    let o = run(&[
        "--kernel",
        "k",
        "--framebuffer",
        "1024x768",
        "--cmdline",
        "console=ttyS0",
    ])
    .unwrap();
    assert_eq!(o.cmdline, "console=ttyS0");
    assert_eq!(
        with_framebuffer_console("a console=tty0 b"),
        "a console=tty0 b"
    );
    assert_eq!(with_framebuffer_console("a b"), "a b console=tty0");
    assert_eq!(with_framebuffer_console(""), "console=tty0");
    assert_eq!(
        with_framebuffer_console("console=ttyS0"),
        "console=tty0 console=ttyS0"
    );
    assert_eq!(
        with_framebuffer_console("x console=ttyS0 y"),
        "x console=tty0 console=ttyS0 y"
    );
}

#[test]
fn gpu_and_net_switch_flags_parse_and_default_to_off() {
    let o = run(&["--kernel", "k"]).unwrap();
    assert_eq!((o.gpu, o.net_switch, o.net_peer), (None, false, None));
    let o = run(&["--kernel", "k", "--gpu", "1024x768", "--net-switch"]).unwrap();
    assert_eq!(
        o.gpu,
        Some(GpuConfig {
            width: 1024,
            height: 768
        })
    );
    assert!(o.net_switch && !o.net, "--net-switch is its own device");
    assert!(run(&["--kernel", "k", "--gpu", "64X64"]).is_ok());
    assert!(run(&["--kernel", "k", "--gpu", "1920x1200"]).is_ok());
}

#[test]
fn gpu_sizes_are_bounded_and_strict() {
    for bad in [
        "",
        "x",
        "1024",
        "1024x",
        "x768",
        "0x0",
        "63x64",
        "64x63",
        "1921x1200",
        "1920x1201",
        "-1x64",
        "+64x64",
        " 64x64",
        "64x64 ",
        "64x64x64",
        "0x40x0",
        "99999x99999",
        "100000x64",
        "4294967296x64",
        "1e3x64",
        "64,64",
        "０64x64",
    ] {
        assert!(parse_gpu(bad).is_err(), "{bad:?} should be refused");
    }
    let e = err(&["--kernel", "k", "--gpu", "1921x1200"]);
    assert!(e.contains("outside 64x64 to 1920x1200"), "{e}");
    assert!(err(&["--kernel", "k", "--gpu"]).contains("needs a value"));
    assert!(err(&["--kernel", "k", "--gpu", "64x64", "--gpu", "64x64"]).contains("twice"));
}

#[test]
fn net_switch_peer_and_dhcp_need_each_other_and_are_strict() {
    let o = run(&["--kernel", "k", "--net-switch", "--net-peer", "10.0.2.2"]).unwrap();
    assert_eq!(
        o.net_peer,
        Some(PeerOption {
            ip: [10, 0, 2, 2],
            dhcp: Some((15, 4))
        })
    );
    let o = run(&[
        "--kernel",
        "k",
        "--net-switch",
        "--net-peer",
        "10.0.2.2",
        "--net-dhcp",
        "30:2",
    ])
    .unwrap();
    assert_eq!(o.net_peer.unwrap().dhcp, Some((30, 2)));
    let o = run(&[
        "--kernel",
        "k",
        "--net-switch",
        "--net-peer",
        "10.0.2.2",
        "--net-dhcp",
        "off",
    ])
    .unwrap();
    assert_eq!(o.net_peer.unwrap().dhcp, None);
    assert!(err(&["--kernel", "k", "--net-peer", "10.0.2.2"]).contains("needs --net-switch"));
    assert!(
        err(&["--kernel", "k", "--net-switch", "--net-dhcp", "15:4"]).contains("needs --net-peer")
    );
    assert!(
        err(&["--kernel", "k", "--net", "--net-switch"]).contains("alternatives"),
        "the echo peer and the switch are two backends of one device"
    );
    for bad in [
        "",
        "10.0.2",
        "10.0.2.2.2",
        "10.0.2.256",
        "10.0.2.-1",
        "10.0.2.+1",
        "10..2.2",
        "10.0.2.0",
        "10.0.2.255",
        "0.0.2.2",
        "224.0.0.1",
        "255.255.255.255",
        "a.b.c.d",
        "010.0.2.0002",
        "10.0.2.2 ",
        "1000.0.2.2",
    ] {
        let e = err(&["--kernel", "k", "--net-switch", "--net-peer", bad]);
        assert!(e.contains("--net-peer"), "{bad:?}: {e}");
    }
    for bad in [
        "", "15", "15:", ":4", "0:4", "15:0", "15:17", "250:10", "255:1", "a:b", "15:4:1", "-1:4",
    ] {
        let e = err(&[
            "--kernel",
            "k",
            "--net-switch",
            "--net-peer",
            "10.0.2.2",
            "--net-dhcp",
            bad,
        ]);
        assert!(e.contains("--net-dhcp"), "{bad:?}: {e}");
    }
    // The peer may not sit inside the pool it serves.
    let e = err(&["--kernel", "k", "--net-switch", "--net-peer", "10.0.2.16"]);
    assert!(e.contains("inside the DHCP pool"), "{e}");
    assert!(
        run(&[
            "--kernel",
            "k",
            "--net-switch",
            "--net-peer",
            "10.0.2.16",
            "--net-dhcp",
            "off",
        ])
        .is_ok()
    );
}

#[test]
fn memory_is_kept_below_the_pci_window_for_every_pci_device_including_a_gpu() {
    // 3072 MiB is the limit with a PCI device, the plain limit is higher.
    assert!(run(&["--kernel", "k", "--mem-mib", "4000"]).is_ok());
    for device in [
        &["--gpu", "64x64"][..],
        &["--net-switch"],
        &["--net"],
        &["--console"],
        &["--balloon"],
    ] {
        let mut args = vec!["--kernel", "k", "--mem-mib", "3073"];
        args.extend_from_slice(device);
        let e = err(&args);
        assert!(e.contains("3072 MiB"), "{device:?}: {e}");
        args[3] = "3072";
        assert!(run(&args).is_ok(), "{device:?}");
    }
    let o = run(&["--kernel", "k", "--gpu", "64x64"]).unwrap();
    assert_eq!(ram_limit_mib(&o), 3072);
}

#[test]
fn a_snapshot_needs_a_framebuffer_or_a_gpu() {
    assert!(err(&["--kernel", "k", "--fb-snapshot", "a.ppm"]).contains("--framebuffer or --gpu"));
    let o = run(&["--kernel", "k", "--gpu", "64x64", "--fb-snapshot", "a.ppm"]).unwrap();
    assert_eq!(o.fb_snapshot, Some(PathBuf::from("a.ppm")));
    assert!(o.framebuffer.is_none());
}

#[test]
fn the_unknown_msr_policy_defaults_to_fault() {
    let o = run(&["--kernel", "k"]).unwrap();
    assert_eq!(o.unknown_msr, UnknownMsrPolicy::Fault);
}

#[test]
fn unknown_msr_accepts_both_policies_in_any_case_and_with_underscores() {
    for (value, want) in [
        ("fault", UnknownMsrPolicy::Fault),
        ("FAULT", UnknownMsrPolicy::Fault),
        (
            "read-zero-write-ignore",
            UnknownMsrPolicy::ReadZeroWriteIgnore,
        ),
        (
            "Read_Zero_Write_Ignore",
            UnknownMsrPolicy::ReadZeroWriteIgnore,
        ),
    ] {
        let o = run(&["--kernel", "k", "--unknown-msr", value]).unwrap();
        assert_eq!(o.unknown_msr, want, "{value}");
    }
}

#[test]
fn unknown_msr_refuses_other_values_and_names_the_accepted_ones() {
    for bad in [
        "",
        "ignore",
        "zero",
        "read-zero",
        "fault,read-zero-write-ignore",
    ] {
        let e = err(&["--kernel", "k", "--unknown-msr", bad]);
        assert!(e.starts_with("--unknown-msr:"), "{bad:?}: {e}");
        assert!(
            e.contains("fault") && e.contains("read-zero-write-ignore"),
            "{bad:?}: {e}"
        );
    }
}

#[test]
fn unknown_msr_given_twice_or_without_a_value_is_refused() {
    assert!(
        err(&[
            "--kernel",
            "k",
            "--unknown-msr",
            "fault",
            "--unknown-msr",
            "fault"
        ])
        .contains("--unknown-msr given twice")
    );
    assert!(err(&["--kernel", "k", "--unknown-msr"]).contains("--unknown-msr needs a value"));
}

#[test]
fn unknown_msr_changes_nothing_but_its_own_field() {
    let plain = run(&["--kernel", "k", "--console", "--net", "--gpu", "64x64"]).unwrap();
    let mut with = run(&[
        "--kernel",
        "k",
        "--console",
        "--net",
        "--gpu",
        "64x64",
        "--unknown-msr",
        "read-zero-write-ignore",
    ])
    .unwrap();
    assert_eq!(with.unknown_msr, UnknownMsrPolicy::ReadZeroWriteIgnore);
    with.unknown_msr = UnknownMsrPolicy::Fault;
    assert_eq!(with, plain);
    assert!(help_text().contains("--unknown-msr <fault|read-zero-write-ignore>"));
}

// ---- The Windows profile: `--guest-dialect`, `--ic-engine`, `--windows-disk`, `--netvsc-trailing-pad` ----

#[test]
fn the_windows_flags_default_to_off_and_the_default_config_is_the_old_one() {
    let o = run(&["--kernel", "k"]).unwrap();
    assert_eq!(o.guest_dialect, GuestDialect::Linux);
    assert!(!o.ic_engine);
    assert_eq!(
        (o.windows_disk.as_ref(), o.netvsc_trailing_pad),
        (None, None)
    );
    let c = device_config(&o);
    assert_eq!(c.dialect, GuestDialect::Linux);
    assert!(!c.ic_engine && !c.ic_engine_enabled() && !c.windows_netvsc);
    assert_eq!(c.netvsc_trailing_pad, 0);
    assert!(c.windows_disk.is_none() && c.netvsc_initial_link.is_none());
    // The clock is never set by a flag.
    assert!(c.guest_clock.is_none());
    assert_eq!(c.check_legacy(), Ok(()));
}

#[test]
fn the_windows_flags_parse_as_a_table() {
    type Check = fn(&RunOptions) -> bool;
    let table: &[(&[&str], Check)] = &[
        (&["--guest-dialect", "windows"], |o| {
            o.guest_dialect == GuestDialect::Windows
        }),
        (&["--guest-dialect", "Windows"], |o| {
            o.guest_dialect == GuestDialect::Windows
        }),
        (&["--guest-dialect", "linux"], |o| {
            o.guest_dialect == GuestDialect::Linux
        }),
        (&["--ic-engine"], |o| {
            o.ic_engine && o.guest_dialect == GuestDialect::Linux
        }),
        (
            &["--guest-dialect", "windows", "--windows-disk", "d.img"],
            |o| o.windows_disk.as_deref() == Some(Path::new("d.img")),
        ),
        (
            &["--guest-dialect", "windows", "--netvsc-trailing-pad", "0"],
            |o| o.netvsc_trailing_pad == Some(0),
        ),
        (
            &["--guest-dialect", "windows", "--netvsc-trailing-pad", "36"],
            |o| o.netvsc_trailing_pad == Some(36),
        ),
        (
            &[
                "--guest-dialect",
                "windows",
                "--netvsc-trailing-pad",
                "1728",
            ],
            |o| o.netvsc_trailing_pad == Some(MAX_NETVSC_TRAILING_PAD),
        ),
    ];
    for (args, check) in table {
        let mut all = vec!["--kernel", "k"];
        all.extend_from_slice(args);
        let o = run(&all).unwrap_or_else(|e| panic!("{args:?}: {e}"));
        assert!(check(&o), "{args:?}: {o:?}");
    }
}

#[test]
fn the_windows_flags_refuse_bad_values_and_combinations_as_a_table() {
    let table: &[(&[&str], &str)] = &[
        (
            &["--guest-dialect", "darwin"],
            "accepted values: windows, linux",
        ),
        (&["--guest-dialect"], "--guest-dialect needs a value"),
        (
            &["--guest-dialect", "windows", "--guest-dialect", "linux"],
            "--guest-dialect given twice",
        ),
        (&["--ic-engine", "--ic-engine"], "--ic-engine given twice"),
        (
            &["--windows-disk", "d.img"],
            "--windows-disk needs --guest-dialect windows",
        ),
        (
            &["--guest-dialect", "linux", "--windows-disk", "d.img"],
            "--windows-disk needs --guest-dialect windows",
        ),
        (
            &["--guest-dialect", "windows", "--windows-disk", ""],
            "--windows-disk is empty",
        ),
        (
            &[
                "--guest-dialect",
                "windows",
                "--windows-disk",
                "a",
                "--windows-disk",
                "b",
            ],
            "--windows-disk given twice",
        ),
        (
            &["--netvsc-trailing-pad", "8"],
            "--netvsc-trailing-pad needs --guest-dialect windows",
        ),
        (
            &[
                "--guest-dialect",
                "windows",
                "--netvsc-trailing-pad",
                "1729",
            ],
            "outside 0 to 1728",
        ),
        (
            &["--guest-dialect", "windows", "--netvsc-trailing-pad", "-1"],
            "is not a number",
        ),
        (
            &["--guest-dialect", "windows", "--netvsc-trailing-pad", "x"],
            "is not a number",
        ),
        // The owner has not decided W15: there is no flag for the clock.
        (&["--guest-clock"], "unknown option --guest-clock"),
        (
            &["--guest-dialect", "windows", "--guest-clock", "host"],
            "unknown option --guest-clock",
        ),
    ];
    for (args, want) in table {
        let mut all = vec!["--kernel", "k"];
        all.extend_from_slice(args);
        let e = err(&all);
        assert!(e.contains(want), "{args:?}: {e}");
    }
}

#[test]
fn the_windows_flags_reach_the_monitor_config() {
    let o = run(&[
        "--kernel",
        "k",
        "--guest-dialect",
        "windows",
        "--netvsc-trailing-pad",
        "36",
    ])
    .unwrap();
    let c = device_config(&o);
    assert_eq!(c.dialect, GuestDialect::Windows);
    assert!(c.ic_engine_enabled());
    assert!(c.windows_netvsc);
    assert_eq!(c.netvsc_trailing_pad, 36);
    assert_eq!(c.check_legacy(), Ok(()));
    // The engine alone does not turn the Windows channels on.
    let c = device_config(&run(&["--kernel", "k", "--ic-engine"]).unwrap());
    assert!(c.ic_engine && c.dialect == GuestDialect::Linux && !c.windows_netvsc);
    assert!(c.windows_disk.is_none());
}

#[test]
fn a_probe_may_not_take_the_instance_of_a_windows_channel_this_run_offers() {
    let guid = |bytes: [u8; 16]| {
        // The mixed-endian bytes back to the 8-4-4-4-12 text `--probe` takes.
        format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{}",
            bytes[3],
            bytes[2],
            bytes[1],
            bytes[0],
            bytes[5],
            bytes[4],
            bytes[7],
            bytes[6],
            bytes[8],
            bytes[9],
            bytes[10..].iter().fold(String::new(), |mut tail, b| {
                use std::fmt::Write as _;
                let _ = write!(tail, "{b:02x}");
                tail
            })
        )
    };
    let class = "ba6163d9-04a1-4d29-b605-72e2ffb1dc7f";
    for (flag, value, instance, name) in [
        (
            "--windows-disk",
            "d.img",
            WINDOWS_DISK_INSTANCE,
            "Windows disk",
        ),
        (
            "--netvsc-trailing-pad",
            "0",
            WINDOWS_NETVSC_INSTANCE,
            "Windows network",
        ),
    ] {
        let probe = format!("{class},{}", guid(instance));
        let args = [
            "--kernel",
            "k",
            "--guest-dialect",
            "windows",
            flag,
            value,
            "--probe",
            &probe,
        ];
        let e = err(&args);
        assert!(e.contains(name), "{e}");
        // Without the feature the same probe is fine.
        let args = [
            "--kernel",
            "k",
            "--guest-dialect",
            "windows",
            "--probe",
            &probe,
        ];
        assert!(run(&args).is_ok());
    }
}

#[test]
fn the_windows_flags_change_nothing_but_their_own_fields() {
    let plain = run(&["--kernel", "k", "--console", "--net"]).unwrap();
    let mut with = run(&[
        "--kernel",
        "k",
        "--console",
        "--net",
        "--guest-dialect",
        "windows",
        "--ic-engine",
        "--windows-disk",
        "d.img",
        "--netvsc-trailing-pad",
        "36",
    ])
    .unwrap();
    with.guest_dialect = GuestDialect::Linux;
    with.ic_engine = false;
    with.windows_disk = None;
    with.netvsc_trailing_pad = None;
    assert_eq!(with, plain);
}

#[test]
fn help_names_the_windows_flags_and_says_why_there_is_no_clock_flag() {
    let help = help_text();
    for needle in [
        "--guest-dialect <windows|linux>",
        "--ic-engine",
        "--windows-disk <path>",
        "--netvsc-trailing-pad <N>",
        "0 to 1728",
        "there is no --guest-clock",
    ] {
        assert!(help.contains(needle), "{needle}");
    }
    assert!(!help.contains("--guest-clock <"));
}

// ---------------------------------------------------------------------------------------------------------------------
// The Multiboot boot mode.
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn without_the_multiboot_flags_the_options_are_what_they_were() {
    let o = run(&["--kernel", "k"]).unwrap();
    assert_eq!(o.multiboot, None);
    assert!(!o.legacy_irq);
    assert_eq!(o.ide_disk, None);
    let c = device_config(&o);
    assert!(!c.chipset && !c.legacy_irq && c.ide.is_none() && c.multiboot.is_none());
}

#[test]
fn a_multiboot_run_parses_into_its_options() {
    let o = run(&[
        "--multiboot-kernel",
        "gnumach",
        "--multiboot-module",
        "ext2fs.static=/hurd/ext2fs.static --readonly=1",
        "--multiboot-module",
        "dir\\exec",
        "--multiboot-cmdline",
        "root=device:hd0s1 -s",
        "--legacy-irq",
        "--ide-disk",
        "disk.img",
        "--mem-mib",
        "128",
    ])
    .unwrap();
    assert_eq!(o.kernel, KernelSource::Multiboot);
    assert_eq!(o.initrd, InitrdSource::None);
    assert_eq!(o.cmdline, "");
    let mb = o.multiboot.as_ref().unwrap();
    assert_eq!(mb.kernel, PathBuf::from("gnumach"));
    assert_eq!(mb.cmdline, "root=device:hd0s1 -s");
    assert_eq!(
        mb.modules,
        vec![
            MultibootModule {
                path: "ext2fs.static".into(),
                // Split at the first '=': a '=' in the string is kept.
                string: "/hurd/ext2fs.static --readonly=1".into(),
            },
            MultibootModule {
                path: "dir\\exec".into(),
                string: if cfg!(windows) { "exec" } else { "dir\\exec" }.into(),
            },
        ]
    );
    assert!(o.legacy_irq);
    assert_eq!(o.ide_disk, Some(PathBuf::from("disk.img")));
    let c = device_config(&o);
    assert!(c.chipset && c.legacy_irq);
    assert_eq!(o.mem_mib, 128);
}

#[test]
fn a_bare_multiboot_kernel_is_a_complete_run() {
    let o = run(&["--multiboot-kernel", "k"]).unwrap();
    let mb = o.multiboot.unwrap();
    assert_eq!(mb.modules.len(), 0);
    assert_eq!(mb.cmdline, "");
}

#[test]
fn the_multiboot_flags_are_refused_in_these_combinations() {
    let table: &[(&[&str], &str)] = &[
        (
            &["--multiboot-module", "m"],
            "--multiboot-module needs --multiboot-kernel",
        ),
        (
            &["--multiboot-cmdline", "x"],
            "--multiboot-cmdline needs --multiboot-kernel",
        ),
        (&["--legacy-irq"], "--legacy-irq needs --multiboot-kernel"),
        (
            &["--ide-disk", "d"],
            "--ide-disk needs --multiboot-kernel and --legacy-irq",
        ),
        (
            &["--kernel", "k", "--legacy-irq"],
            "--legacy-irq needs --multiboot-kernel",
        ),
        (&["--multiboot-kernel", ""], "--multiboot-kernel is empty"),
        (
            &["--multiboot-kernel", "k", "--ide-disk", "d"],
            "--ide-disk needs --legacy-irq",
        ),
        (
            &["--multiboot-kernel", "k", "--legacy-irq", "--ide-disk", ""],
            "--ide-disk is empty",
        ),
        (
            &["--multiboot-kernel", "k", "--multiboot-cmdline", ""],
            "--multiboot-cmdline is empty",
        ),
        (
            &["--multiboot-kernel", "k", "--multiboot-module", ""],
            "#1: the path is empty",
        ),
        (
            &["--multiboot-kernel", "k", "--multiboot-module", "=s"],
            "#1: the path is empty",
        ),
        (
            &[
                "--multiboot-kernel",
                "k",
                "--multiboot-module",
                "a",
                "--multiboot-module",
                "b=",
            ],
            "#2: the string after '=' is empty",
        ),
        (
            &["--multiboot-kernel", "k", "--multiboot-kernel", "j"],
            "--multiboot-kernel given twice",
        ),
        (
            &[
                "--multiboot-kernel",
                "k",
                "--multiboot-cmdline",
                "a",
                "--multiboot-cmdline",
                "b",
            ],
            "--multiboot-cmdline given twice",
        ),
        (
            &["--multiboot-kernel", "k", "--legacy-irq", "--legacy-irq"],
            "--legacy-irq given twice",
        ),
        (&["--multiboot-kernel"], "--multiboot-kernel needs a value"),
        (
            &["--multiboot-kernel", "k", "--multiboot-module"],
            "--multiboot-module needs a value",
        ),
        (&["--multiboot-kernel", "k", "--mem-mib", "63"], "--mem-mib"),
    ];
    for (args, want) in table {
        let e = err(args);
        assert!(e.contains(want), "{args:?}: {e}");
    }
}

#[test]
fn every_linux_pci_vmbus_and_windows_flag_is_refused_with_a_multiboot_kernel() {
    let with_value: &[(&str, &str)] = &[
        ("--kernel", "k"),
        ("--initrd", "builtin-sleeper"),
        ("--cmdline", "x"),
        ("--cmdline-append", "x"),
        ("--console-of-record", "hvc0"),
        ("--balloon-target-pages", "1"),
        ("--gpu", "640x480"),
        ("--framebuffer", "640x480"),
        ("--fb-snapshot", "a.ppm"),
        ("--fb-every-secs", "1"),
        ("--shutdown-after", "1"),
        ("--kvp-daemon-seconds", "1"),
        ("--probe", "00000000-0000-0000-0000-000000000001"),
        ("--guest-dialect", "windows"),
        ("--windows-disk", "d"),
        ("--netvsc-trailing-pad", "1"),
        ("--net-peer", "10.0.0.1"),
        ("--net-dhcp", "off"),
    ];
    let bare: &[&str] = &[
        "--console",
        "--stdin-console",
        "--net",
        "--net-switch",
        "--balloon",
        "--shutdown",
        "--kvp",
        "--ic-engine",
        "--ic-host-shaped",
        "--windows-frequency-msrs",
        "--windows-reference-tsc",
    ];
    for (flag, value) in with_value {
        let e = err(&["--multiboot-kernel", "k", flag, value]);
        assert!(
            e.starts_with(&format!(
                "{flag} cannot be combined with --multiboot-kernel"
            )),
            "{flag}: {e}"
        );
    }
    for flag in bare {
        let e = err(&["--multiboot-kernel", "k", flag]);
        assert!(
            e.starts_with(&format!(
                "{flag} cannot be combined with --multiboot-kernel"
            )),
            "{flag}: {e}"
        );
    }
    // The refusal does not depend on the order.
    let e = err(&["--console", "--multiboot-kernel", "k"]);
    assert!(e.starts_with("--console cannot be combined"), "{e}");
    // Every refused flag is a flag the parser knows (the table cannot name a flag that does not exist).
    for flag in REFUSED_WITH_MULTIBOOT {
        let e = err(&[flag]);
        assert!(!e.contains("unknown option"), "{flag}: {e}");
    }
}

#[test]
fn modules_are_capped_at_sixteen_and_their_strings_and_the_command_line_are_capped() {
    let mut args = vec!["--multiboot-kernel", "k"];
    for _ in 0..MAX_BOOT_MODULES {
        args.extend(["--multiboot-module", "m"]);
    }
    assert_eq!(run(&args).unwrap().multiboot.unwrap().modules.len(), 16);
    args.extend(["--multiboot-module", "m"]);
    assert_eq!(err(&args), "--multiboot-module given more than 16 times");
    let long = "s".repeat(MAX_BOOT_MODULE_STRING + 1);
    let spec = format!("m={long}");
    assert!(
        err(&["--multiboot-kernel", "k", "--multiboot-module", &spec])
            .contains("#1: the string is longer")
    );
    let ok = format!("m={}", &long[1..]);
    assert!(run(&["--multiboot-kernel", "k", "--multiboot-module", &ok]).is_ok());
    let long_cmd = "c".repeat(MAX_BOOT_CMDLINE + 1);
    assert!(
        err(&["--multiboot-kernel", "k", "--multiboot-cmdline", &long_cmd])
            .contains("longer than 4095")
    );
    assert!(
        run(&[
            "--multiboot-kernel",
            "k",
            "--multiboot-cmdline",
            &long_cmd[1..]
        ])
        .is_ok()
    );
}

#[test]
fn a_module_without_a_string_takes_the_file_name_and_a_path_is_never_in_an_error() {
    let m = parse_multiboot_module("some/dir/exec", 0).unwrap();
    assert_eq!(m.string, "exec");
    assert_eq!(m.path, PathBuf::from("some/dir/exec"));
    // A path that ends in a separator has no file name to use.
    let e = parse_multiboot_module("some/dir/..", 2).unwrap_err().0;
    assert!(e.contains("#3") && !e.contains("some"), "{e}");
    let e = parse_multiboot_module("secret/dir/f=", 0).unwrap_err().0;
    assert!(!e.contains("secret"), "{e}");
}

#[test]
fn the_multiboot_run_has_no_linux_kernel_to_resolve() {
    assert!(resolve_kernel(&KernelSource::Multiboot, |_| true).is_err());
}

#[test]
fn the_help_text_describes_the_multiboot_flags() {
    let help = help_text();
    for flag in [
        "--multiboot-kernel <path>",
        "--multiboot-module <path>[=<string>]",
        "--multiboot-cmdline <text>",
        "--legacy-irq ",
        "--ide-disk <path>",
    ] {
        assert!(help.contains(&format!("    {flag}")), "{flag}");
    }
    assert!(help.contains("at most 16;"), "{help}");
    assert!(help.contains("unverified"));
}

// ---- windows_clock: begin (own block) ----

#[test]
fn the_windows_clock_flags_are_off_by_default_and_each_sets_only_its_own_field() {
    let o = run(&["--kernel", "k"]).unwrap();
    assert!(!o.windows_frequency_msrs && !o.windows_reference_tsc);
    let c = device_config(&o);
    assert!(!c.windows_frequency_msrs && !c.windows_reference_tsc);
    let table: &[(&[&str], bool, bool)] = &[
        (
            &["--guest-dialect", "windows", "--windows-frequency-msrs"],
            true,
            false,
        ),
        (
            &["--windows-reference-tsc", "--guest-dialect", "windows"],
            false,
            true,
        ),
        (
            &[
                "--guest-dialect",
                "windows",
                "--windows-frequency-msrs",
                "--windows-reference-tsc",
            ],
            true,
            true,
        ),
    ];
    for (args, frequency, tsc) in table {
        let mut all = vec!["--kernel", "k"];
        all.extend_from_slice(args);
        let o = run(&all).unwrap_or_else(|e| panic!("{args:?}: {e}"));
        let c = device_config(&o);
        assert_eq!(
            (c.windows_frequency_msrs, c.windows_reference_tsc),
            (*frequency, *tsc),
            "{args:?}"
        );
        assert!(c.check_windows().is_ok(), "{args:?}");
        assert!(
            c.guest_clock.is_none(),
            "no flag hands the guest the host's time (W15)"
        );
    }
}

#[test]
fn the_windows_clock_flags_are_refused_without_the_windows_dialect_and_when_repeated() {
    let table: &[(&[&str], &str)] = &[
        (
            &["--windows-frequency-msrs"],
            "--windows-frequency-msrs needs --guest-dialect windows",
        ),
        (
            &["--windows-reference-tsc"],
            "--windows-reference-tsc needs --guest-dialect windows",
        ),
        (
            &["--guest-dialect", "linux", "--windows-reference-tsc"],
            "--windows-reference-tsc needs --guest-dialect windows",
        ),
        (
            &[
                "--guest-dialect",
                "windows",
                "--windows-frequency-msrs",
                "--windows-frequency-msrs",
            ],
            "--windows-frequency-msrs given twice",
        ),
        (
            &[
                "--guest-dialect",
                "windows",
                "--windows-reference-tsc",
                "--windows-reference-tsc",
            ],
            "--windows-reference-tsc given twice",
        ),
    ];
    for (args, want) in table {
        let mut all = vec!["--kernel", "k"];
        all.extend_from_slice(args);
        let e = err(&all);
        assert!(e.contains(want), "{args:?}: {e}");
    }
}

#[test]
fn tsc_hz_reaches_the_config_only_with_the_frequency_flag_and_in_range() {
    let base = ["--kernel", "k", "--guest-dialect", "windows"];
    let with = |extra: &[&str]| {
        let mut all = base.to_vec();
        all.extend_from_slice(extra);
        run(&all)
    };
    assert_eq!(run(&["--kernel", "k"]).unwrap().tsc_hz, None);
    assert_eq!(with(&["--windows-frequency-msrs"]).unwrap().tsc_hz, None);
    let o = with(&["--windows-frequency-msrs", "--tsc-hz", "2995200000"]).unwrap();
    assert_eq!(o.tsc_hz, Some(2_995_200_000));
    let c = device_config(&o);
    assert_eq!(c.tsc_hz, Some(2_995_200_000));
    assert!(c.check_windows().is_ok());
    let table: &[(&[&str], &str)] = &[
        (
            &["--tsc-hz", "3000000000"],
            "--tsc-hz needs --windows-frequency-msrs",
        ),
        (
            &["--windows-reference-tsc", "--tsc-hz", "3000000000"],
            "--tsc-hz needs --windows-frequency-msrs",
        ),
        (
            &["--windows-frequency-msrs", "--tsc-hz", "0"],
            "--tsc-hz: 0 is outside 100000000 to 10000000000",
        ),
        (
            &["--windows-frequency-msrs", "--tsc-hz", "3000000"],
            "--tsc-hz: 3000000 is outside",
        ),
        (
            &["--windows-frequency-msrs", "--tsc-hz", "10000000001"],
            "--tsc-hz: 10000000001 is outside",
        ),
        (
            &["--windows-frequency-msrs", "--tsc-hz", "fast"],
            "--tsc-hz: \"fast\" is not a number",
        ),
        (
            &["--windows-frequency-msrs", "--tsc-hz"],
            "--tsc-hz needs a value",
        ),
        (
            &[
                "--windows-frequency-msrs",
                "--tsc-hz",
                "3000000000",
                "--tsc-hz",
                "3000000000",
            ],
            "--tsc-hz given twice",
        ),
    ];
    for (extra, want) in table {
        let mut all = base.to_vec();
        all.extend_from_slice(extra);
        let e = err(&all);
        assert!(e.contains(want), "{extra:?}: {e}");
    }
    // Without the Windows dialect the frequency flag is refused first, and --tsc-hz does not change that.
    let e = err(&[
        "--kernel",
        "k",
        "--windows-frequency-msrs",
        "--tsc-hz",
        "3000000000",
    ]);
    assert!(
        e.contains("--windows-frequency-msrs needs --guest-dialect windows"),
        "{e}"
    );
}
// ---- windows_clock: end ----

// ---- ide_compat: begin ----
const MB_IDE: &[&str] = &[
    "--multiboot-kernel",
    "k",
    "--legacy-irq",
    "--ide-disk",
    "d.img",
];

#[test]
fn ide_compat_is_strict_unless_legacy_is_given_and_reaches_the_config() {
    let o = run(MB_IDE).unwrap();
    assert_eq!(o.ide_compat, AtaCompat::Strict);
    assert_eq!(device_config(&o).ide_compat, AtaCompat::Strict);
    for (value, want) in [
        ("strict", AtaCompat::Strict),
        ("LEGACY", AtaCompat::Legacy),
        ("legacy", AtaCompat::Legacy),
    ] {
        let mut args = MB_IDE.to_vec();
        args.extend(["--ide-compat", value]);
        let o = run(&args).unwrap();
        assert_eq!(o.ide_compat, want, "{value}");
        assert_eq!(device_config(&o).ide_compat, want, "{value}");
    }
}

#[test]
fn ide_compat_is_refused_without_a_disk_with_a_bad_value_or_twice() {
    let mut bad = MB_IDE.to_vec();
    bad.extend(["--ide-compat", "lax"]);
    assert!(err(&bad).contains("--ide-compat: \"lax\" is not a level"));
    let mut empty = MB_IDE.to_vec();
    empty.extend(["--ide-compat", ""]);
    assert!(err(&empty).contains("is not a level"));
    let mut twice = MB_IDE.to_vec();
    twice.extend(["--ide-compat", "legacy", "--ide-compat", "strict"]);
    assert!(err(&twice).contains("--ide-compat given twice"));
    for args in [
        &["--ide-compat", "legacy"][..],
        &["--kernel", "k", "--ide-compat", "strict"][..],
        &["--multiboot-kernel", "k", "--ide-compat", "legacy"][..],
        &[
            "--multiboot-kernel",
            "k",
            "--legacy-irq",
            "--ide-compat",
            "legacy",
        ][..],
    ] {
        assert_eq!(err(args), "--ide-compat needs --ide-disk", "{args:?}");
    }
    assert!(err(&["--ide-compat"]).contains("--ide-compat needs a value"));
}

#[test]
fn the_help_text_describes_ide_compat() {
    let help = help_text();
    assert!(help.contains("    --ide-compat <strict|legacy>"), "{help}");
    assert!(help.contains("Needs --ide-disk"), "{help}");
}
// ---- ide_compat: end ----

#[test]
fn ide_write_is_read_only_unless_ram_is_given() {
    let base = ["--multiboot-kernel", "k", "--legacy-irq", "--ide-disk", "d"];
    let o = run(&base).unwrap();
    assert_eq!(o.ide_write, IdeWrite::ReadOnly);
    assert!(!format!("{o:?}").contains("ide_write"));
    for (value, want) in [("ro", IdeWrite::ReadOnly), ("RAM", IdeWrite::Ram)] {
        let mut args = base.to_vec();
        args.extend(["--ide-write", value]);
        assert_eq!(run(&args).unwrap().ide_write, want, "{value}");
    }
    let mut bad = base.to_vec();
    bad.extend(["--ide-write", "disk"]);
    assert!(err(&bad).contains("--ide-write: \"disk\" is not a policy"));
    let mut file = base.to_vec();
    file.extend(["--ide-write", "file"]);
    assert_eq!(run(&file).unwrap().ide_write, IdeWrite::File);
    assert_eq!(
        err(&["--kernel", "k", "--ide-write", "ram"]),
        "--ide-write needs --ide-disk"
    );
    assert!(help_text().contains("    --ide-write <ro|ram|file>"));
    assert!(help_text().contains("THIS MODIFIES THE HOST IMAGE"));
}

// ---- multiboot_smp_tables: begin ----
#[test]
fn multiboot_smp_tables_parses_with_a_multiboot_kernel_and_two_cpus_and_reaches_the_config() {
    let o = run(&[
        "--multiboot-kernel",
        "k",
        "--cpus",
        "2",
        "--multiboot-smp-tables",
    ])
    .unwrap();
    assert!(o.multiboot_smp_tables);
    assert!(device_config(&o).multiboot_smp_tables);
    let o = run(&[
        "--multiboot-kernel",
        "k",
        "--cpus",
        "8",
        "--multiboot-smp-tables",
    ])
    .unwrap();
    assert!(o.multiboot_smp_tables);
    // Off by default, with and without a multiboot kernel.
    for args in [
        &["--multiboot-kernel", "k", "--cpus", "2"][..],
        &["--kernel", "k"][..],
    ] {
        let o = run(args).unwrap();
        assert!(
            !o.multiboot_smp_tables && !device_config(&o).multiboot_smp_tables,
            "{args:?}"
        );
    }
}

#[test]
fn multiboot_smp_tables_is_allowed_with_one_cpu() {
    for cpus in [&[][..], &["--cpus", "1"][..]] {
        let mut args = vec!["--multiboot-kernel", "k", "--multiboot-smp-tables"];
        args.extend_from_slice(cpus);
        let o = run(&args).unwrap();
        assert_eq!(o.cpus, 1);
        assert!(device_config(&o).multiboot_smp_tables);
    }
}

#[test]
fn multiboot_smp_tables_is_refused_without_its_prerequisites() {
    let table: &[(&[&str], &str)] = &[
        (
            &["--multiboot-smp-tables"],
            "--multiboot-smp-tables needs --multiboot-kernel",
        ),
        (
            &["--kernel", "k", "--cpus", "2", "--multiboot-smp-tables"],
            "--multiboot-smp-tables needs --multiboot-kernel",
        ),
        (
            &[
                "--multiboot-kernel",
                "k",
                "--cpus",
                "2",
                "--multiboot-smp-tables",
                "--multiboot-smp-tables",
            ],
            "--multiboot-smp-tables given twice",
        ),
    ];
    for (args, want) in table {
        let e = err(args);
        assert!(e.contains(want), "{args:?}: {e}");
    }
}

#[test]
fn the_help_text_describes_multiboot_smp_tables() {
    let help = help_text();
    assert!(help.contains("    --multiboot-smp-tables "), "{help}");
    assert!(help.contains("even with one processor"), "{help}");
}
// ---- multiboot_smp_tables: end ----

// ---- ic_host_shaped: begin (own block) ----

#[test]
fn the_host_shaped_flag_is_off_by_default_and_changes_nothing_then() {
    let o = run(&["--kernel", "k", "--guest-dialect", "windows"]).unwrap();
    assert!(!o.ic_host_shaped);
    let c = device_config(&o);
    assert_eq!(
        c.ic_engine_config,
        VmConfig::default().ic_engine_config,
        "without the flag the Windows dialect keeps the default engine configuration"
    );
    assert!(!c.ic_engine_config.host_policy.heartbeat_backoff);
    assert!(!c.ic_engine_config.host_policy.immediate_negotiation);
}

#[test]
fn the_host_shaped_flag_selects_the_windows_host_engine_configuration() {
    let o = run(&[
        "--kernel",
        "k",
        "--ic-host-shaped",
        "--guest-dialect",
        "windows",
    ])
    .unwrap();
    assert!(o.ic_host_shaped);
    let c = device_config(&o);
    assert!(c.ic_engine_enabled(), "the Windows dialect runs the engine");
    let e = c.ic_engine_config;
    assert_eq!(e.heartbeat_interval_ms, 2_000);
    assert_eq!(e.heartbeat_miss_limit, 5);
    assert_eq!(e.timesync_interval_ms, 5_000);
    let p = e.host_policy;
    assert!(
        p.heartbeat_backoff
            && p.timesync_first_sample_syncs
            && p.timesync_below4_samples
            && p.kvp_push
            && p.kvp_op_timeouts
            && p.shutdown_host_shape
            && p.strict_receive
            && p.txn_from_one
            && p.immediate_negotiation
    );
    assert!(
        c.guest_clock.is_none(),
        "no flag hands the guest the host's time (W15)"
    );
    assert_eq!(c.check_legacy(), Ok(()));
}

#[test]
fn the_host_shaped_flag_is_refused_without_the_windows_dialect_and_when_repeated() {
    for args in [
        &["--ic-host-shaped"][..],
        &["--ic-host-shaped", "--ic-engine"],
        &["--guest-dialect", "linux", "--ic-host-shaped"],
    ] {
        let mut all = vec!["--kernel", "k"];
        all.extend_from_slice(args);
        let e = err(&all);
        assert!(
            e.contains("--ic-host-shaped needs --guest-dialect windows"),
            "{args:?}: {e}"
        );
    }
    let e = err(&[
        "--kernel",
        "k",
        "--guest-dialect",
        "windows",
        "--ic-host-shaped",
        "--ic-host-shaped",
    ]);
    assert!(e.contains("--ic-host-shaped given twice"), "{e}");
    assert!(help_text().contains("    --ic-host-shaped "));
}
// ---- ic_host_shaped: end ----

#[test]
fn serial_stdin_is_accepted_for_multiboot_with_legacy_irq_and_for_linux_and_implies_follow() {
    let o = run(&["--multiboot-kernel", "m", "--legacy-irq", "--serial-stdin"]).unwrap();
    assert!(o.serial_stdin && o.follow && !o.stdin_console);
    let o = run(&[
        "--multiboot-kernel",
        "m",
        "--legacy-irq",
        "--serial-stdin",
        "--timestamps",
    ])
    .unwrap();
    assert!(
        o.timestamps,
        "follow is implied, so timestamps are accepted"
    );
    let o = run(&["--multiboot-kernel", "m", "--legacy-irq"]).unwrap();
    assert!(!o.serial_stdin && !o.follow);
    let o = run(&["--kernel", "k", "--serial-stdin"]).unwrap();
    assert!(o.serial_stdin && o.follow && !o.legacy_irq);
    // Linux's monitor configuration is not touched: the receiving COM1 is asked for at boot.
    let c = device_config(&o);
    assert!(!c.chipset && !c.legacy_irq && c.com1_input.is_empty());
    let o = run(&[
        "--kernel",
        "k",
        "--serial-stdin",
        "--initrd",
        "builtin-serial-echo",
    ])
    .unwrap();
    assert_eq!(o.initrd, InitrdSource::BuiltinSerialEcho);
}

#[test]
fn serial_stdin_is_refused_where_nothing_would_receive_or_stdin_is_taken() {
    let message = err(&["--multiboot-kernel", "m", "--serial-stdin"]);
    assert!(message.contains("needs --legacy-irq"), "{message}");
    let message = err(&[
        "--kernel",
        "k",
        "--console",
        "--console-of-record",
        "hvc0",
        "--serial-stdin",
    ]);
    assert!(message.contains("removes"), "{message}");
    let message = err(&["--kernel", "k", "--initrd", "builtin-serial-echo"]);
    assert!(message.contains("needs --serial-stdin"), "{message}");
    let message = err(&[
        "--kernel",
        "k",
        "--console",
        "--stdin-console",
        "--serial-stdin",
    ]);
    assert!(message.contains("both read standard input"), "{message}");
    assert!(help_text().contains("--serial-stdin"));
}

#[test]
fn terminal_control_is_auto_by_default_and_needs_serial_stdin() {
    let base = ["--kernel", "k", "--serial-stdin"];
    let with = |extra: &[&str]| run(&[&base[..], extra].concat());
    let auto = with(&[]).unwrap();
    assert_eq!(auto.terminal_control, TerminalControl::Auto);
    assert!(terminal_control_applies(&auto, true));
    assert!(!terminal_control_applies(&auto, false));
    let stamped = with(&["--timestamps"]).unwrap();
    assert!(!terminal_control_applies(&stamped, true));
    let on = with(&["--terminal-control", "on"]).unwrap();
    assert!(terminal_control_applies(&on, false));
    let off = with(&["--terminal-control", "off"]).unwrap();
    assert!(!terminal_control_applies(&off, true));
    // Without serial input the output is filtered as ever, console or not.
    let follow = run(&["--kernel", "k", "--follow"]).unwrap();
    assert!(!terminal_control_applies(&follow, true));
    assert!(!format!("{auto:?}").contains("terminal_control"));
    assert!(format!("{off:?}").contains("terminal_control: Off"));
    assert!(
        err(&["--kernel", "k", "--follow", "--terminal-control", "on"])
            .contains("needs --serial-stdin")
    );
    assert!(
        err(&[
            "--kernel",
            "k",
            "--serial-stdin",
            "--timestamps",
            "--terminal-control",
            "on"
        ])
        .contains("--timestamps")
    );
    assert!(
        err(&[
            "--kernel",
            "k",
            "--serial-stdin",
            "--terminal-control",
            "raw"
        ])
        .contains("not auto, on or off")
    );
    assert!(help_text().contains("--terminal-control <auto|on|off>"));
}

// ---- legacy_nic: begin ----
const MB_NIC: &[&str] = &["--multiboot-kernel", "k", "--legacy-irq"];

fn with(base: &[&'static str], more: &[&'static str]) -> Vec<&'static str> {
    base.iter().chain(more).copied().collect()
}

#[test]
fn there_is_no_legacy_card_unless_asked_for() {
    let o = run(MB_NIC).unwrap();
    assert_eq!(o.legacy_nic, None);
    assert!(device_config(&o).legacy_nic.is_none());
    assert!(
        !format!("{o:?}").contains("legacy_nic"),
        "the transcript of a run without it is as before"
    );
}

#[test]
fn each_card_reaches_the_configuration_with_the_fixed_mac_and_no_virtio_device() {
    for (value, kind) in [
        ("ne2000", LegacyNicKind::Ne2000),
        ("e1000", LegacyNicKind::E1000),
    ] {
        let o = run(&with(MB_NIC, &["--legacy-nic", value, "--net-switch"])).unwrap();
        assert_eq!(o.legacy_nic, Some(kind));
        let c = device_config(&o);
        let nic = c.legacy_nic.unwrap();
        assert_eq!(
            (nic.kind, nic.mac),
            (kind, hypervkit_monitor::legacy_pci::CARD_MAC)
        );
        assert!(nic.link.is_none(), "main attaches the switch's link");
        assert!(
            !c.net,
            "--net-switch connects the card, not a virtio device"
        );
        assert_eq!(
            ram_limit_mib(&o),
            3072,
            "RAM stays below the register window"
        );
    }
    assert!(
        format!(
            "{:?}",
            run(&with(MB_NIC, &["--legacy-nic", "e1000"])).unwrap()
        )
        .contains("legacy_nic: Some(E1000)")
    );
}

#[test]
fn the_card_flag_is_refused_without_what_it_needs_and_with_a_bad_value() {
    let table: &[(&[&str], &str)] = &[
        (
            &["--legacy-nic", "e1000"],
            "--legacy-nic needs --multiboot-kernel and --legacy-irq",
        ),
        (
            &["--multiboot-kernel", "k", "--legacy-nic", "e1000"],
            "--legacy-nic needs --legacy-irq",
        ),
        (
            &[
                "--multiboot-kernel",
                "k",
                "--legacy-irq",
                "--legacy-nic",
                "rtl8139",
            ],
            "is not a card (accepted values: ne2000, e1000)",
        ),
        (
            &[
                "--multiboot-kernel",
                "k",
                "--legacy-irq",
                "--legacy-nic",
                "e1000",
                "--legacy-nic",
                "ne2000",
            ],
            "--legacy-nic given twice",
        ),
        (
            &["--multiboot-kernel", "k", "--legacy-irq", "--legacy-nic"],
            "--legacy-nic needs a value",
        ),
    ];
    for (args, want) in table {
        assert!(err(args).contains(want), "{args:?}: {}", err(args));
    }
}

#[test]
fn the_switch_flags_are_allowed_beside_a_multiboot_kernel_only_with_a_card() {
    // Without a card they are Linux/PCI options, refused as before.
    for flag in ["--net-switch", "--net"] {
        let e = err(&with(MB_NIC, &[flag]));
        assert!(
            e.contains(&format!(
                "{flag} cannot be combined with --multiboot-kernel"
            )),
            "{e}"
        );
    }
    // With one, the switch, a peer and DHCP are accepted; a virtio `--net` still is not.
    let o = run(&with(
        MB_NIC,
        &[
            "--legacy-nic",
            "ne2000",
            "--net-switch",
            "--net-peer",
            "10.0.2.2",
            "--net-dhcp",
            "20:4",
        ],
    ))
    .unwrap();
    assert!(o.net_switch && o.net_peer.is_some());
    let e = err(&with(MB_NIC, &["--legacy-nic", "ne2000", "--net"]));
    assert!(
        e.contains("--net cannot be combined with --multiboot-kernel"),
        "{e}"
    );
    // The peer still needs the switch.
    assert_eq!(
        err(&with(
            MB_NIC,
            &["--legacy-nic", "ne2000", "--net-peer", "10.0.2.2"]
        )),
        "--net-peer needs --net-switch"
    );
}

#[test]
fn the_help_text_describes_the_card_flag() {
    let help = help_text();
    assert!(help.contains("    --legacy-nic <ne2000|e1000>"), "{help}");
    assert!(help.contains("**Unverified**"));
}
// ---- legacy_nic: end ----

// ---- dump_guest: begin ----
#[test]
fn there_is_no_guest_dump_unless_asked_for() {
    let o = run(&["--kernel", "k"]).unwrap();
    assert_eq!(o.dump_guest, None);
    assert!(
        !format!("{o:?}").contains("dump_guest"),
        "the transcript of a run without it is as before"
    );
}

#[test]
fn the_dump_flag_takes_a_path_for_a_linux_or_a_multiboot_run_and_hides_it() {
    let o = run(&["--kernel", "k", "--dump-guest", "out/ram.bin"]).unwrap();
    assert_eq!(o.dump_guest, Some(PathBuf::from("out/ram.bin")));
    let shown = format!("{o:?}");
    assert!(shown.contains("dump_guest"), "{shown}");
    assert!(
        !shown.contains("ram.bin"),
        "the path is not printed: {shown}"
    );
    let o = run(&["--multiboot-kernel", "k", "--dump-guest", "ram.bin"]).unwrap();
    assert_eq!(o.dump_guest, Some(PathBuf::from("ram.bin")));
}

#[test]
fn the_dump_flag_refuses_an_empty_path_a_missing_value_and_a_second_use() {
    assert!(err(&["--kernel", "k", "--dump-guest", ""]).contains("--dump-guest is empty"));
    assert!(err(&["--kernel", "k", "--dump-guest"]).contains("--dump-guest needs a value"));
    assert!(
        err(&["--kernel", "k", "--dump-guest", "a", "--dump-guest", "b"]).contains("--dump-guest")
    );
}

#[test]
fn the_dump_flag_is_in_the_help() {
    assert!(help_text().contains("    --dump-guest <path>"));
}
// ---- dump_guest: end ----

#[test]
fn the_linux_disk_flag_needs_the_linux_dialect() {
    let o = run(&["--kernel", "k", "--linux-disk", "d.img"]).unwrap();
    assert_eq!(o.linux_disk.as_deref(), Some(Path::new("d.img")));
    assert!(!format!("{o:?}").contains("d.img"));
    assert!(device_config(&o).windows_disk.is_none());
    assert_eq!(run(&["--kernel", "k"]).unwrap().linux_disk, None);
    let windows = err(&[
        "--kernel",
        "k",
        "--guest-dialect",
        "windows",
        "--linux-disk",
        "d.img",
    ]);
    assert!(windows.contains("--linux-disk needs --guest-dialect linux"));
    assert!(err(&["--kernel", "k", "--linux-disk", ""]).contains("--linux-disk is empty"));
    let instance = "5e5e5e5e-5e5e-5e5e-5e5e-5e5e5e5e5e5e";
    let clash = format!("ba6163d9-04a1-4d29-b605-72e2ffb1dc7f,{instance}");
    let refused = err(&["--kernel", "k", "--linux-disk", "d.img", "--probe", &clash]);
    assert!(refused.contains("Linux disk"), "{refused}");
}

// ---- ide_cdrom, net_mirror, net_nat: begin ----
const LEGACY: [&str; 3] = ["--multiboot-kernel", "k", "--legacy-irq"];

#[test]
fn ide_cdrom_parses_with_or_without_a_disk_and_hides_its_path() {
    let o = run(&with(&LEGACY, &["--ide-cdrom", "secret.iso"])).unwrap();
    assert_eq!(o.ide_cdrom, Some(PathBuf::from("secret.iso")));
    assert_eq!(o.ide_disk, None);
    let shown = format!("{o:?}");
    assert!(
        shown.contains("ide_cdrom: <path>") && !shown.contains("secret"),
        "{shown}"
    );
    let both = with(&LEGACY, &["--ide-cdrom", "c", "--ide-disk", "d"]);
    assert!(run(&both).unwrap().ide_disk.is_some());
    let plain = format!("{:?}", run(&LEGACY).unwrap());
    for field in ["ide_cdrom", "net_mirror", "net_nat"] {
        assert!(!plain.contains(field), "{field}: {plain}");
    }
}

#[test]
fn ide_cdrom_usage_errors() {
    assert_eq!(
        err(&["--kernel", "k", "--ide-cdrom", "c"]),
        "--ide-cdrom needs --multiboot-kernel and --legacy-irq"
    );
    assert!(err(&["--multiboot-kernel", "k", "--ide-cdrom", "c"]).contains("needs --legacy-irq"));
    assert_eq!(
        err(&with(&LEGACY, &["--ide-cdrom", ""])),
        "--ide-cdrom is empty"
    );
    assert_eq!(
        err(&with(&LEGACY, &["--ide-cdrom", "c", "--ide-cdrom", "c"])),
        "--ide-cdrom given twice"
    );
    // The disk's own flags still need the disk.
    for flag in [["--ide-compat", "legacy"], ["--ide-write", "file"]] {
        let message = err(&with(&LEGACY, &["--ide-cdrom", "c", flag[0], flag[1]]));
        assert_eq!(message, format!("{} needs --ide-disk", flag[0]));
    }
}

const PEER: [&str; 5] = ["--kernel", "k", "--net-switch", "--net-peer", "10.0.2.2"];

#[test]
fn net_mirror_parses_with_names_and_a_port() {
    let o = run(&with(&PEER, &["--net-mirror", "secret-dir"])).unwrap();
    let m = o.net_mirror.clone().unwrap();
    assert_eq!((m.port, m.names.len()), (80, 0));
    assert!(!format!("{o:?}").contains("secret"));
    let o = run(&with(
        &PEER,
        &[
            "--net-mirror-name",
            "a.example",
            "--net-mirror",
            "d",
            "--net-mirror-name",
            "b.example",
            "--net-mirror-port",
            "8080",
        ],
    ))
    .unwrap();
    let m = o.net_mirror.unwrap();
    assert_eq!(m.names, ["a.example", "b.example"]);
    assert_eq!((m.port, m.dir), (8080, PathBuf::from("d")));
}

#[test]
fn net_mirror_usage_errors() {
    for flag in ["--net-mirror", "--net-mirror-name", "--net-mirror-port"] {
        let message = err(&["--kernel", "k", "--net-switch", flag, "1"]);
        assert_eq!(message, format!("{flag} needs --net-peer"));
    }
    for flag in ["--net-mirror-name", "--net-mirror-port"] {
        let message = err(&with(&PEER, &[flag, "1"]));
        assert_eq!(message, format!("{flag} needs --net-mirror"));
    }
    assert_eq!(
        err(&with(&PEER, &["--net-mirror", ""])),
        "--net-mirror is empty"
    );
    for port in ["0", "65536", "x"] {
        let mut args = with(&PEER, &["--net-mirror", "d", "--net-mirror-port"]);
        args.push(port);
        assert!(err(&args).starts_with("--net-mirror-port: "), "{port}");
    }
    let mut args = with(&PEER, &["--net-mirror", "d"]);
    for _ in 0..16 {
        args.extend(["--net-mirror-name", "a"]);
    }
    assert_eq!(run(&args).unwrap().net_mirror.unwrap().names.len(), 16);
    args.extend(["--net-mirror-name", "a"]);
    assert_eq!(err(&args), "--net-mirror-name given more than 16 times");
}

const SWITCH: [&str; 3] = ["--kernel", "k", "--net-switch"];

#[test]
fn net_nat_parses_with_its_policy_and_server() {
    let o = run(&with(&SWITCH, &["--net-nat"])).unwrap();
    let nat = o.net_nat.unwrap();
    assert_eq!((nat.allow_private, nat.dns), (false, None));
    for (value, want) in [
        ("192.0.2.1", "192.0.2.1:53"),
        ("192.0.2.1:5353", "192.0.2.1:5353"),
    ] {
        let o = run(&with(
            &SWITCH,
            &[
                "--net-nat",
                "--net-nat-allow-private",
                "--net-nat-dns",
                value,
            ],
        ))
        .unwrap();
        let nat = o.net_nat.unwrap();
        assert!(nat.allow_private);
        assert_eq!(nat.dns.map(|a| a.to_string()).as_deref(), Some(want));
    }
}

#[test]
fn net_nat_usage_errors() {
    assert_eq!(
        err(&["--kernel", "k", "--net-nat"]),
        "--net-nat needs --net-switch"
    );
    for flags in [
        &["--net-nat-allow-private"][..],
        &["--net-nat-dns", "192.0.2.1"],
    ] {
        let message = err(&with(&SWITCH, flags));
        assert_eq!(message, format!("{} needs --net-nat", flags[0]));
    }
    for flags in [["--net-peer", "10.0.2.2"], ["--net-dhcp", "off"]] {
        let message = err(&with(&SWITCH, &["--net-nat", flags[0], flags[1]]));
        assert!(
            message.starts_with(&format!("--net-nat cannot be combined with {}", flags[0])),
            "{message}"
        );
    }
    for value in [
        "",
        "host",
        "192.0.2.1:0",
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
        "::1",
    ] {
        let mut args = with(&SWITCH, &["--net-nat", "--net-nat-dns"]);
        args.push(value);
        assert!(err(&args).starts_with("--net-nat-dns: "), "{value}");
    }
    assert_eq!(
        err(&with(&SWITCH, &["--net-nat", "--net-nat"])),
        "--net-nat given twice"
    );
}

#[test]
fn net_nat_and_net_mirror_work_beside_a_multiboot_kernel_with_a_legacy_card() {
    let card = with(&LEGACY, &["--legacy-nic", "ne2000", "--net-switch"]);
    let o = run(&with(&card, &["--net-nat"])).unwrap();
    assert!(o.net_nat.is_some() && o.net_switch);
    let o = run(&with(
        &card,
        &["--net-peer", "10.0.2.2", "--net-mirror", "d"],
    ))
    .unwrap();
    assert!(o.net_mirror.is_some());
    // Without a card the switch is refused as before.
    let message = err(&with(&LEGACY, &["--net-switch", "--net-nat"]));
    assert!(
        message.contains("cannot be combined with --multiboot-kernel"),
        "{message}"
    );
}
// ---- ide_cdrom, net_mirror, net_nat: end ----

use super::*;

fn filtered(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    TerminalFilter::default().feed(bytes, &mut out);
    out
}

/// The same input cut in two at every place, and one byte at a time, gives what one write gives.
fn whole_and_split(bytes: &[u8]) -> Vec<u8> {
    let whole = filtered(bytes);
    for cut in 0..=bytes.len() {
        let mut filter = TerminalFilter::default();
        let mut out = Vec::new();
        filter.feed(&bytes[..cut], &mut out);
        filter.feed(&bytes[cut..], &mut out);
        assert_eq!(out, whole, "cut at {cut} of {bytes:?}");
    }
    let mut filter = TerminalFilter::default();
    let mut out = Vec::new();
    for &byte in bytes {
        filter.feed(&[byte], &mut out);
    }
    assert_eq!(out, whole, "byte by byte: {bytes:?}");
    whole
}

/// Panics unless `out` holds only text, the four line controls and complete sequences of the allowlist.
fn assert_safe(out: &[u8]) {
    let text = std::str::from_utf8(out).expect("the terminal is given UTF-8");
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\x1b' {
            assert!(
                matches!(c, '\x08' | '\t' | '\n' | '\r' | ' '..='~')
                    || (c > '\x7f' && printable(c)),
                "{c:?} in {text:?}"
            );
            continue;
        }
        match chars.next() {
            Some('7' | '8' | 'D' | 'E' | 'M') => {}
            Some('[') => {
                let mut body = String::new();
                let last = loop {
                    let c = chars.next().expect("a complete sequence");
                    if ('@'..='~').contains(&c) {
                        break c;
                    }
                    body.push(c);
                };
                let private = body.starts_with('?');
                let numbers = body.strip_prefix('?').unwrap_or(&body);
                assert!(
                    numbers.chars().all(|c| c.is_ascii_digit() || c == ';'),
                    "{text:?}"
                );
                if private {
                    assert!(matches!(last, 'h' | 'l'), "{text:?}");
                    assert!(
                        ["1", "7", "25", "47", "1047", "1049"].contains(&numbers),
                        "{text:?}"
                    );
                } else if matches!(last, 'h' | 'l') {
                    assert_eq!(numbers, "4", "{text:?}");
                } else {
                    assert!("ABCDEFGHfd`STJK@PXLMsurm".contains(last), "{text:?}");
                    if last == 'J' {
                        assert_ne!(numbers, "3", "{text:?}");
                    }
                }
            }
            other => panic!("ESC {other:?} in {text:?}"),
        }
    }
}

#[test]
fn line_editing_and_the_allowed_sequences_pass_unchanged() {
    for allowed in [
        &b"ls /tmpx\x08 \x08\r\n\ta"[..],
        b"\x1b[A\x1b[2B\x1b[10C\x1b[D\x1b[E\x1b[F\x1b[12G\x1b[5;7H\x1b[;H\x1b[3;4f\x1b[9d\x1b[4`",
        b"\x1b[J\x1b[0J\x1b[1J\x1b[2J\x1b[K\x1b[1K\x1b[2K",
        b"\x1b[3@\x1b[2P\x1b[4X\x1b[L\x1b[2M\x1b[S\x1b[2T\x1b[2;23r\x1b[r\x1b[s\x1b[u",
        b"\x1b[m\x1b[0m\x1b[1;31;44m\x1b[38;5;11m\x1b[48;2;10;11;12m\x1b[4h\x1b[4l",
        b"\x1b[?1h\x1b[?7l\x1b[?7h\x1b[?25l\x1b[?25h\x1b[?47h\x1b[?1047l\x1b[?1049h\x1b[?1049l",
        b"\x1b7\x1b8\x1bD\x1bE\x1bM",
        "Côte d'Ivoire ── \u{1F600}\n".as_bytes(),
    ] {
        assert_eq!(whole_and_split(allowed), allowed);
        assert_safe(allowed);
    }
}

#[test]
fn what_could_talk_back_or_change_the_host_is_dropped_whole() {
    for hostile in [
        // Clipboard (OSC 52) and title (OSC 0 and 2, ended by BEL or ST), and screen's title.
        &b"\x1b]52;c;ZXZpbA==\x07"[..],
        b"\x1b]0;owned\x07",
        b"\x1b]2;owned\x1b\\",
        b"\x1bkowned\x1b\\",
        // DCS (DECRQSS, tmux passthrough), APC, PM, SOS.
        b"\x1bP$qm\x1b\\",
        b"\x1bPtmux;\x07evil\x1b\\",
        b"\x1b_Gi=1;AAAA\x1b\\",
        b"\x1b^private\x1b\\",
        b"\x1bXstring\x1b\\",
        // Status and attribute requests and other reports: each would put bytes into the input.
        b"\x1b[5n",
        b"\x1b[6n",
        b"\x1b[?6n",
        b"\x1b[c",
        b"\x1b[0c",
        b"\x1b[>c",
        b"\x1b[=c",
        b"\x1b[>0q",
        b"\x1b[?25$p",
        b"\x1b[x",
        b"\x1b[?u",
        b"\x1b[14t",
        b"\x1b[21t",
        b"\x1b[8;50;200t",
        b"\x1bZ",
        b"\x05",
        // Character sets and fonts.
        b"\x1b(0",
        b"\x1b)0",
        b"\x1b%G",
        b"\x1b$)C",
        b"\x1bn",
        b"\x1b~",
        b"\x0e\x0f",
        b"\x1b[11m",
        b"\x1b[10m",
        // Reset, keypad, scrollback erase, 132 columns, mouse reporting, focus and paste modes, repeat, printer.
        b"\x1bc",
        b"\x1b[!p",
        b"\x1b=\x1b>",
        b"\x1b#8",
        b"\x1b[3J",
        b"\x1b[?3h",
        b"\x1b[?1000h",
        b"\x1b[?1003h",
        b"\x1b[?1004h",
        b"\x1b[?2004h",
        b"\x1b[?9001h",
        b"\x1b[20h",
        b"\x1b[999999b",
        b"\x1b[5i",
        b"\x1b[38:5:1m",
        b"\x00\x07\x0b\x0c\x7f",
    ] {
        assert_eq!(whole_and_split(hostile), b"", "{hostile:?}");
        let mut around = b"a".to_vec();
        around.extend_from_slice(hostile);
        around.push(b'b');
        assert_eq!(whole_and_split(&around), b"ab", "{hostile:?}");
    }
}

#[test]
fn a_sequence_is_rewritten_so_what_is_not_allowed_in_it_is_left_out() {
    assert_eq!(whole_and_split(b"\x1b[0;10;1m"), b"\x1b[0;1m");
    assert_eq!(whole_and_split(b"\x1b[11;31m"), b"\x1b[31m");
    assert_eq!(whole_and_split(b"\x1b[?1000;25;2004l"), b"\x1b[?25l");
    assert_eq!(whole_and_split(b"\x1b[007;0000002H"), b"\x1b[7;2H");
    assert_eq!(whole_and_split(b"\x1b[4294967297L"), b"\x1b[9999L");
    // A colour that is cut short ends the sequence there.
    assert_eq!(whole_and_split(b"\x1b[1;38;5m"), b"\x1b[1m");
}

#[test]
fn bytes_that_are_not_text_become_dots() {
    // Lone continuation and 8-bit C1 (a CSI in an 8-bit terminal), overlong, surrogate, truncated, C1 in UTF-8.
    assert_eq!(whole_and_split(b"\x9b6n"), b".6n");
    assert_eq!(whole_and_split(b"\x9d0;x\x9c"), b".0;x.");
    assert_eq!(whole_and_split(b"\xc0\xaf"), b"..");
    assert_eq!(whole_and_split(b"\xe0\x80\x9b"), b".");
    assert_eq!(whole_and_split(b"\xed\xa0\x80"), b".");
    assert_eq!(whole_and_split(b"\xc2\x9b6n"), b".6n");
    assert_eq!(whole_and_split(b"\xe2\x82A"), b".A");
    assert_eq!(whole_and_split(b"\xe2\x1b[31m"), b".\x1b[31m");
    assert_eq!(whole_and_split(b"\xf5\xff"), b"..");
    // Direction override and zero width.
    assert_eq!(whole_and_split("a\u{202e}b\u{200b}".as_bytes()), b"a.b.");
}

#[test]
fn controls_inside_a_sequence_act_cancel_or_restart_it() {
    assert_eq!(whole_and_split(b"\x1b[3\r1m"), b"\r\x1b[31m");
    assert_eq!(whole_and_split(b"\x1b[6\x18n"), b"n");
    assert_eq!(whole_and_split(b"\x1b]0;x\x1amore"), b"more");
    assert_eq!(whole_and_split(b"\x1b[6\x1b[31m"), b"\x1b[31m");
    // An ESC inside a string that is not its terminator starts a sequence, which is filtered like any other.
    assert_eq!(whole_and_split(b"\x1b]0;x\x1b[6nok"), b"ok");
    assert_eq!(whole_and_split(b"\x1b]0;x\x1b[31mok"), b"\x1b[31mok");
}

#[test]
fn an_unfinished_sequence_is_bounded_and_emits_nothing_it_holds() {
    for opener in [&b"\x1b"[..], b"\x1b[", b"\x1b[31", b"\x1b]0;", b"\x1bP"] {
        assert_eq!(filtered(opener), b"", "{opener:?}");
    }
    let mut osc = b"\x1b]".to_vec();
    osc.resize(osc.len() + usize::from(MAX_STRING) + 1, b'x');
    osc.extend_from_slice(b"back");
    assert_eq!(filtered(&osc), b"back");
    let mut csi = b"\x1b[".to_vec();
    csi.resize(csi.len() + 100_000, b'1');
    csi.extend_from_slice(b"\nz");
    let out = filtered(&csi);
    assert!(out.ends_with(b"\nz"));
    assert_safe(&out);
    // More parameters than are kept: the whole sequence is dropped.
    let mut many = b"\x1b[".to_vec();
    many.extend_from_slice("1;".repeat(MAX_PARAMS).as_bytes());
    many.extend_from_slice(b"mz");
    assert_eq!(whole_and_split(&many), b"z");
}

#[test]
fn random_hostile_input_never_gets_past_the_allowlist() {
    const PIECES: &[&[u8]] = &[
        b"\x1b", b"[", b"]", b"P", b"\\", b"?", b";", b"0", b"1", b"3", b"4", b"5", b"6", b"25",
        b"1049", b">", b"$", b"(", b" ", b"n", b"c", b"t", b"m", b"h", b"J", b"H", b"r", b"\x07",
        b"\x18", b"\x0e", b"\n", b"\x9b", b"\xc2", b"\xe2", b"\x80", b"\xf0",
    ];
    // xorshift64: the same inputs on every run.
    let mut seed = 0x9E37_79B9_7F4A_7C15_u64;
    let mut next = move |below: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        usize::try_from(seed % u64::try_from(below).unwrap()).unwrap()
    };
    for round in 0..3000 {
        let mut input = Vec::new();
        for _ in 0..next(60) {
            if round % 3 == 0 {
                input.push(u8::try_from(next(256)).unwrap());
            } else {
                input.extend_from_slice(PIECES[next(PIECES.len())]);
            }
        }
        let out = whole_and_split(&input);
        assert_safe(&out);
    }
}

#[test]
fn reset_undoes_only_what_the_guest_left_set() {
    let mut filter = TerminalFilter::default();
    let mut out = Vec::new();
    filter.feed(b"plain\x1b[31m\x1b[0m\x1b[?25l\x1b[?25h", &mut out);
    out.clear();
    filter.reset(&mut out);
    assert_eq!(out, b"");

    filter.feed(
        b"\x1b[31m\x1b[4h\x1b[?1h\x1b[?7l\x1b[?25l\x1b[2;9r\x1b[?",
        &mut out,
    );
    out.clear();
    filter.reset(&mut out);
    assert_eq!(
        out,
        b"\x1b[0m\x1b[4l\x1b[?1l\x1b[?7h\x1b[?25h\x1b7\x1b[r\x1b8\x1b[999;1H"
    );
    // The unfinished sequence is forgotten.
    out.clear();
    filter.feed(b"25h", &mut out);
    assert_eq!(out, b"25h");

    let mut alternate = TerminalFilter::default();
    alternate.feed(b"\x1b[?1049h\x1b[5;5H", &mut out);
    out.clear();
    alternate.reset(&mut out);
    assert_eq!(out, b"\x1b[?1049l");
}

/// ED and EL take one selective parameter (ECMA-48), and a terminal that applies every one of a list would let `3` erase the
/// scrollback from the second place.
#[test]
fn an_erase_with_more_than_one_parameter_is_dropped() {
    for hostile in [
        &b"\x1b[2;3J"[..],
        b"\x1b[0;3J",
        b"\x1b[;3J",
        b"\x1b[1;2;3J",
        b"\x1b[0;3K",
    ] {
        assert_eq!(whole_and_split(hostile), b"", "{hostile:?}");
    }
}

/// Restoring the cursor (and leaving the alternate screen of 1049) restores what was saved with it, so the colour the
/// guest had then is set again even after it was turned off.
#[test]
fn a_colour_brought_back_by_a_restore_is_still_undone() {
    for (save, restore) in [
        (&b"\x1b7"[..], &b"\x1b8"[..]),
        (b"\x1b[s", b"\x1b[u"),
        (b"\x1b[?1049h", b"\x1b[?1049l"),
    ] {
        let mut guest = b"\x1b[31m".to_vec();
        guest.extend_from_slice(save);
        guest.extend_from_slice(b"\x1b[0m");
        guest.extend_from_slice(restore);

        let mut filter = TerminalFilter::default();
        let mut out = Vec::new();
        filter.feed(&guest, &mut out);
        out.clear();
        filter.plain(&mut out);
        assert_eq!(out, b"\x1b[0m", "{restore:?}");

        let mut filter = TerminalFilter::default();
        filter.feed(&guest, &mut out);
        out.clear();
        filter.reset(&mut out);
        assert!(out.starts_with(b"\x1b[0m"), "{restore:?}: {out:?}");
    }

    // Left in the alternate screen: the reset's own 1049l restores the red cursor, so the colour is undone after it.
    let mut filter = TerminalFilter::default();
    let mut out = Vec::new();
    filter.feed(b"\x1b[31m\x1b[?1049h\x1b[0m", &mut out);
    out.clear();
    filter.reset(&mut out);
    assert_eq!(out, b"\x1b[?1049l\x1b[0m");
}

/// Some terminals save autowrap with the cursor too.
#[test]
fn wrap_turned_off_before_a_save_is_turned_on_again_after_a_restore() {
    let mut filter = TerminalFilter::default();
    let mut out = Vec::new();
    filter.feed(b"\x1b[?7l\x1b7\x1b[?7h\x1b8", &mut out);
    out.clear();
    filter.reset(&mut out);
    assert!(out.starts_with(b"\x1b[?7h"), "{out:?}");
}

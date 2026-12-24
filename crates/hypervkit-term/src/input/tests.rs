use super::*;

fn filtered(parts: &[&[u8]]) -> (Vec<u8>, bool) {
    let mut filter = EscapeFilter::default();
    let mut out = Vec::new();
    for part in parts {
        if filter.feed(part, &mut out) {
            return (out, true);
        }
    }
    filter.finish(&mut out);
    (out, false)
}

#[test]
fn ordinary_bytes_pass_unchanged_including_control_bytes_and_high_bytes() {
    let all: Vec<u8> = (0..=255u8).filter(|&b| b != ESCAPE).collect();
    assert_eq!(filtered(&[&all]), (all.clone(), false));
}

#[test]
fn escape_then_dot_quits_keeping_what_came_before_and_dropping_the_rest() {
    assert_eq!(filtered(&[b"ls\r\x1d.more"]), (b"ls\r".to_vec(), true));
}

#[test]
fn the_quit_sequence_is_seen_across_two_reads() {
    assert_eq!(filtered(&[b"a\x1d", b".b"]), (b"a".to_vec(), true));
}

#[test]
fn escape_twice_sends_one_escape_and_does_not_quit() {
    assert_eq!(filtered(&[b"\x1d\x1d."]), (vec![ESCAPE, b'.'], false));
}

#[test]
fn escape_before_anything_else_sends_both() {
    assert_eq!(filtered(&[b"\x1dq"]), (vec![ESCAPE, b'q'], false));
}

#[test]
fn a_lone_escape_at_the_end_is_sent() {
    assert_eq!(filtered(&[b"x\x1d"]), (vec![b'x', ESCAPE], false));
}

#[test]
fn a_dot_alone_is_just_a_dot() {
    assert_eq!(filtered(&[b"a.b"]), (b"a.b".to_vec(), false));
}

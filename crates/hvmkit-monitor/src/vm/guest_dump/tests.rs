use super::*;

fn seg(base: u64) -> RegisterValue {
    RegisterValue::segment(base, 0xffff_ffff, 0x08, 0xc09b)
}

/// 34 values in `RegisterName::ALL` order, each register's value its index so that a swap shows.
fn values() -> Vec<RegisterValue> {
    RegisterName::ALL
        .iter()
        .enumerate()
        .map(|(i, n)| {
            if is_segment(*n) {
                seg(0x1000 * i as u64)
            } else {
                RegisterValue::from_u64(0x100 + i as u64)
            }
        })
        .collect()
}

#[test]
fn every_register_of_every_processor_is_listed_once_in_order() {
    let text = registers_text(2, |_, _| Some(values()));
    assert_eq!(text.matches("processor ").count(), 2);
    for name in RegisterName::ALL {
        assert_eq!(text.matches(&format!("  {:<6} ", label(name))).count(), 2);
    }
    // rax is index 0, rip index 16: the value follows the name.
    assert!(text.contains("  rax    0x100\n"), "{text}");
    assert!(text.contains("  rip    0x110\n"), "{text}");
}

#[test]
fn a_segment_is_decoded_into_base_limit_selector_and_attributes() {
    let text = registers_text(1, |_, _| Some(values()));
    assert!(
        text.contains("  cs     base 0x13000 limit 0xffffffff selector 0x0008 attributes 0xc09b\n"),
        "{text}"
    );
}

#[test]
fn a_table_register_is_shown_raw_and_marked_unconfirmed() {
    let text = registers_text(1, |_, _| Some(values()));
    let line = text.lines().find(|l| l.contains("idtr")).unwrap();
    assert!(
        line.contains("raw ") && line.contains("unconfirmed"),
        "{line}"
    );
}

#[test]
fn a_processor_that_cannot_be_read_says_so_and_the_others_are_still_listed() {
    let text = registers_text(2, |vp, _| (vp == 1).then(values));
    assert!(text.starts_with("processor 0:\n  registers could not be read\n"));
    assert!(text.contains("processor 1:\n  rax "));
}

#[test]
fn a_short_register_answer_is_treated_as_unreadable() {
    let text = registers_text(1, |_, _| Some(values()[..5].to_vec()));
    assert!(text.contains("registers could not be read"));
}

fn ram(len: usize) -> Vec<u8> {
    (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect()
}

#[test]
fn ram_is_written_byte_for_byte_across_chunk_boundaries() {
    let data = ram(CHUNK * 2 + 4097);
    let mut out = Vec::new();
    let n = write_ram(
        data.len(),
        |at, len| data.get(at..at + len).map(<[u8]>::to_vec),
        &mut out,
    )
    .unwrap();
    assert_eq!(n, data.len() as u64);
    assert_eq!(out, data);
}

#[test]
fn a_piece_that_cannot_be_read_is_an_error_not_a_short_file() {
    let data = ram(CHUNK + 10);
    let mut out = Vec::new();
    let err = write_ram(
        data.len(),
        |at, len| (at == 0).then(|| data[..len].to_vec()),
        &mut out,
    )
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    assert!(err.to_string().contains("0x100000"), "{err}");
}

#[test]
fn zero_bytes_of_ram_writes_nothing() {
    let mut out = Vec::new();
    assert_eq!(write_ram(0, |_, _| None, &mut out).unwrap(), 0);
    assert!(out.is_empty());
}

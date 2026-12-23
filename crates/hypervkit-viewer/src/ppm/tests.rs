//! Tests for the PPM reader.

use super::*;

fn ppm(header: &str, payload: &[u8]) -> Vec<u8> {
    let mut v = header.as_bytes().to_vec();
    v.extend_from_slice(payload);
    v
}

#[test]
fn a_valid_2x2_converts_rgb_to_bgra() {
    let data = ppm("P6\n2 2\n255\n", &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
    let img = parse(&data).unwrap();
    assert_eq!((img.width, img.height), (2, 2));
    assert_eq!(
        img.bgra,
        [3, 2, 1, 0, 6, 5, 4, 0, 9, 8, 7, 0, 12, 11, 10, 0]
    );
}

#[test]
fn comments_and_odd_whitespace_in_the_header_are_skipped() {
    let data = ppm("P6 # one\n# two\n1\t1\r\n# three\n255\n", &[9, 8, 7]);
    let img = parse(&data).unwrap();
    assert_eq!(img.bgra, [7, 8, 9, 0]);
}

#[test]
fn a_truncated_payload_is_refused_with_the_counts() {
    let data = ppm("P6\n2 2\n255\n", &[0; 11]);
    assert_eq!(
        parse(&data),
        Err(PpmError::Truncated { have: 11, want: 12 })
    );
}

#[test]
fn trailing_bytes_are_refused() {
    let data = ppm("P6\n1 1\n255\n", &[0; 5]);
    assert_eq!(parse(&data), Err(PpmError::Trailing(2)));
}

#[test]
fn oversized_dimensions_are_refused_before_any_allocation() {
    for (w, h) in [(1921, 1), (1, 1201), (0, 5), (5, 0), (9_999_999, 9_999_999)] {
        let data = ppm(&format!("P6\n{w} {h}\n255\n"), &[]);
        assert_eq!(parse(&data), Err(PpmError::Dimensions(w, h)), "{w}x{h}");
    }
    // The cap itself is accepted when the payload is there.
    let data = ppm("P6\n1920 1200\n255\n", &vec![0; 1920 * 1200 * 3]);
    assert!(parse(&data).is_ok());
}

#[test]
fn the_wrong_magic_is_refused() {
    assert_eq!(parse(b""), Err(PpmError::NotP6));
    assert_eq!(parse(b"P"), Err(PpmError::NotP6));
    assert_eq!(parse(b"P3\n1 1\n255\n0 0 0"), Err(PpmError::NotP6));
}

#[test]
fn maxval_below_255_is_scaled_and_above_255_or_zero_refused() {
    let img = parse(&ppm("P6\n1 1\n15\n", &[0, 15, 5])).unwrap();
    assert_eq!(img.bgra, [85, 255, 0, 0]);
    // A sample above maxval is clamped.
    let img = parse(&ppm("P6\n1 1\n15\n", &[200, 200, 200])).unwrap();
    assert_eq!(img.bgra, [255, 255, 255, 0]);
    assert_eq!(
        parse(&ppm("P6\n1 1\n256\n", &[0; 6])),
        Err(PpmError::Maxval(256))
    );
    assert_eq!(
        parse(&ppm("P6\n1 1\n65535\n", &[0; 6])),
        Err(PpmError::Maxval(65535))
    );
    assert_eq!(
        parse(&ppm("P6\n1 1\n0\n", &[0; 3])),
        Err(PpmError::Maxval(0))
    );
}

#[test]
fn malformed_headers_are_errors_not_panics() {
    for bad in [
        &b"P6"[..],
        b"P6\n",
        b"P6\n1",
        b"P6\n1 1",
        b"P6\n1 1\n255",
        b"P6\n1 1\n255x",
        b"P6\n-1 1\n255\n",
        b"P6\n1 1 2 5\n",
        b"P6\n12345678 1\n255\n",
        b"P6\n# only a comment",
        b"P6\n1 1\n255\n#",
    ] {
        assert!(parse(bad).is_err(), "{:?}", String::from_utf8_lossy(bad));
    }
}

#[test]
fn a_header_longer_than_the_cap_is_refused() {
    let mut data = b"P6\n".to_vec();
    data.push(b'#');
    data.extend(std::iter::repeat_n(b'x', MAX_HEADER_BYTES));
    data.extend_from_slice(b"\n1 1\n255\n\0\0\0");
    assert!(matches!(parse(&data), Err(PpmError::Header(_))));
}

/// A small deterministic generator (xorshift64) so the fuzz is repeatable.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).unwrap()
    }
}

#[test]
fn random_headers_never_panic() {
    const ALPHABET: &[u8] = b"P6 \t\r\n#0123456789-xyz\x00\xff";
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for _ in 0..20_000 {
        let len = rng.below(300);
        let mut data = if rng.next() % 4 == 0 {
            Vec::new()
        } else {
            b"P6".to_vec()
        };
        for _ in 0..len {
            data.push(ALPHABET[rng.below(ALPHABET.len())]);
        }
        let _ = parse(&data);
    }
    // Structured: valid-looking header with random numbers, short payload.
    for _ in 0..20_000 {
        let h = format!(
            "P6\n{} {}\n{}\n",
            rng.next() % 4000,
            rng.next() % 3000,
            rng.next() % 400
        );
        let payload = vec![0u8; rng.below(64)];
        let _ = parse(&ppm(&h, &payload));
    }
}

#[test]
fn watch_detection_compares_length_and_mtime() {
    let t0 = SystemTime::UNIX_EPOCH;
    let t1 = t0 + std::time::Duration::from_secs(1);
    let a = Stamp {
        len: 10,
        mtime: Some(t0),
    };
    assert!(changed(None, &a));
    assert!(!changed(Some(&a), &a));
    assert!(changed(
        Some(&a),
        &Stamp {
            len: 11,
            mtime: Some(t0)
        }
    ));
    assert!(changed(
        Some(&a),
        &Stamp {
            len: 10,
            mtime: Some(t1)
        }
    ));
    assert!(changed(
        Some(&a),
        &Stamp {
            len: 10,
            mtime: None
        }
    ));
}

fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("hypervkit-viewer-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(name)
}

#[test]
fn read_file_reads_a_file_and_refuses_a_directory_and_a_missing_path() {
    let p = scratch("ok.ppm");
    std::fs::write(&p, ppm("P6\n1 1\n255\n", &[1, 2, 3])).unwrap();
    let (data, stamp) = read_file(&p).unwrap();
    assert_eq!(stamp.len, data.len() as u64);
    assert!(parse(&data).is_ok());
    assert!(matches!(
        read_file(p.parent().unwrap()),
        Err(PpmError::Io(_))
    ));
    assert!(matches!(
        read_file(&scratch("missing.ppm")),
        Err(PpmError::Io(_))
    ));
    std::fs::remove_file(&p).unwrap();
}

#[test]
fn read_file_refuses_a_file_over_16_mib() {
    let p = scratch("big.ppm");
    std::fs::write(&p, vec![0u8; usize::try_from(MAX_FILE_BYTES).unwrap() + 1]).unwrap();
    assert_eq!(read_file(&p), Err(PpmError::TooLarge(MAX_FILE_BYTES + 1)));
    std::fs::remove_file(&p).unwrap();
}

#[test]
fn the_gradient_has_the_right_size() {
    let g = gradient(16, 8);
    assert_eq!(g.bgra.len(), 16 * 8 * 4);
}

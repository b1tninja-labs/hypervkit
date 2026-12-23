use super::*;

/// A 2x2 frame with a 12-byte stride: two pixels then 4 bytes of padding per row, `[b, g, r, x]` each.
fn small() -> FbFrame {
    let bytes = vec![
        1, 2, 3, 0xEE, 4, 5, 6, 0xEE, 0xAA, 0xAA, 0xAA, 0xAA, //
        7, 8, 9, 0xEE, 10, 11, 12, 0xEE, 0xBB, 0xBB, 0xBB, 0xBB,
    ];
    FbFrame::new(2, 2, 12, bytes).unwrap()
}

#[test]
fn a_ppm_has_the_p6_header_and_rgb_triples_in_row_order() {
    let ppm = small().to_ppm();
    assert_eq!(&ppm[..11], b"P6\n2 2\n255\n");
    assert_eq!(
        &ppm[11..],
        &[3, 2, 1, 6, 5, 4, 9, 8, 7, 12, 11, 10],
        "red, green, blue; the unused byte is dropped"
    );
}

#[test]
fn cropping_drops_the_stride_padding() {
    let ppm = small().to_ppm();
    assert_eq!(ppm.len(), 11 + 2 * 2 * 3);
    assert!(!ppm.contains(&0xAA) && !ppm.contains(&0xBB) && !ppm.contains(&0xEE));
}

#[test]
fn the_last_rows_padding_may_be_missing_but_a_missing_pixel_is_refused() {
    // 2 pixels per row, stride 12: needs 12 + 8 = 20 bytes.
    assert!(FbFrame::new(2, 2, 12, vec![0; 20]).is_ok());
    assert_eq!(
        FbFrame::new(2, 2, 12, vec![0; 19]),
        Err(FrameError::Short {
            needed: 20,
            have: 19
        })
    );
    assert_eq!(
        FbFrame::new(2, 2, 12, Vec::new()),
        Err(FrameError::Short {
            needed: 20,
            have: 0
        })
    );
}

#[test]
fn dimensions_and_strides_are_bounded_before_anything_is_allocated() {
    for (w, h) in [
        (0, 1),
        (1, 0),
        (FB_MAX_WIDTH + 1, 1),
        (1, FB_MAX_HEIGHT + 1),
        (u32::MAX, u32::MAX),
    ] {
        assert_eq!(
            FbFrame::new(w, h, 4, Vec::new()),
            Err(FrameError::Dimensions {
                width: w,
                height: h
            })
        );
    }
    // A stride under one row of pixels, and a stride whose frame is over the byte cap (a u32 stride times a height
    // overflows 32 bits and is compared in 64).
    assert_eq!(
        FbFrame::new(2, 2, 7, vec![0; 100]),
        Err(FrameError::Stride { stride: 7 })
    );
    assert_eq!(
        FbFrame::new(2, 1200, u32::MAX, Vec::new()),
        Err(FrameError::Stride { stride: u32::MAX })
    );
    assert!(FbFrame::new(1, 1, 4, vec![0; 4]).is_ok());
}

#[test]
fn an_all_zero_buffer_is_a_black_frame_with_no_lit_pixels() {
    let frame = FbFrame::new(64, 64, 256, vec![0; 256 * 64]).unwrap();
    assert_eq!(frame.non_black_pixels(), 0);
    assert!(
        frame.to_ppm()[b"P6\n64 64\n255\n".len()..]
            .iter()
            .all(|&b| b == 0)
    );
    assert_eq!(frame.ascii_art(8, 4), "        \n".repeat(4));
}

#[test]
fn non_black_ignores_the_unused_byte_and_the_padding() {
    let mut bytes = vec![0u8; 12 * 2];
    bytes[3] = 0xFF; // the unused byte of pixel (0,0)
    bytes[10] = 0xFF; // padding of row 0
    assert_eq!(
        FbFrame::new(2, 2, 12, bytes.clone())
            .unwrap()
            .non_black_pixels(),
        0
    );
    bytes[16] = 1; // blue of pixel (1,1)
    let frame = FbFrame::new(2, 2, 12, bytes).unwrap();
    assert_eq!(frame.non_black_pixels(), 1);
    assert_eq!(frame.pixel(1, 1), Some([0, 0, 1]));
    assert_eq!(frame.pixel(2, 0), None);
    assert_eq!(frame.pixel(0, 2), None);
}

#[test]
fn ascii_art_is_light_where_the_pixels_are() {
    let mut bytes = vec![0u8; 4 * 4 * 4];
    bytes[..8].copy_from_slice(&[255; 8]); // the top row's first two pixels
    let art = FbFrame::new(4, 4, 16, bytes).unwrap().ascii_art(4, 4);
    assert_eq!(art, "@@  \n    \n    \n    \n");
}

#[test]
fn snapshot_paths_stay_in_the_directory_and_stop_at_eight() {
    let base = Path::new("out").join("boot.ppm");
    assert_eq!(snapshot_path(&base, 0), Some(base.clone()));
    assert_eq!(
        snapshot_path(&base, 1),
        Some(Path::new("out").join("boot-1.ppm"))
    );
    assert_eq!(
        snapshot_path(&base, 7),
        Some(Path::new("out").join("boot-7.ppm"))
    );
    assert_eq!(snapshot_path(&base, MAX_SNAPSHOT_FILES), None);
    assert_eq!(snapshot_path(&base, u32::MAX), None);
    // A stem with path-like characters cannot climb out: only the file name is replaced.
    assert_eq!(
        snapshot_path(Path::new("a/b.c.ppm"), 2),
        Some(Path::new("a").join("b.c-2.ppm"))
    );
}

#[test]
fn a_snapshot_path_must_be_a_new_or_existing_ppm_file_in_an_existing_directory() {
    let dirs = |p: &Path| p == Path::new("out") || p == Path::new("out/sub") || p == Path::new(".");
    assert!(check_snapshot_path(Path::new("out/boot.ppm"), dirs).is_ok());
    assert!(check_snapshot_path(Path::new("boot.ppm"), dirs).is_ok());
    for (path, why) in [
        ("out/sub", "directory"),
        ("out/boot.png", ".ppm"),
        ("out/boot", ".ppm"),
        ("nowhere/boot.ppm", "does not exist"),
        ("", "no file"),
    ] {
        let error = check_snapshot_path(Path::new(path), dirs)
            .unwrap_err()
            .to_string();
        assert!(error.contains(why), "{path}: {error}");
    }
}

#[test]
fn write_ppm_refuses_a_directory_and_writes_a_file() {
    let dir = std::env::temp_dir().join(format!("hypervkit-fb-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let frame = small();
    assert!(
        write_ppm(&dir, &frame)
            .unwrap_err()
            .to_string()
            .contains("directory")
    );
    let file = dir.join("f.ppm");
    write_ppm(&file, &frame).unwrap();
    assert_eq!(std::fs::read(&file).unwrap(), frame.to_ppm());
    std::fs::remove_dir_all(&dir).unwrap();
}

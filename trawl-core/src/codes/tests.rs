use super::*;

/// "flag{square}" as OpenCV draws it, a row to each number and the left in the top bit.
#[rustfmt::skip]
pub const SQUARE: [u64; 21] = [
    0x1fd97f, 0x104941, 0x17555d, 0x17525d, 0x175c5d, 0x104041, 0x1fd57f, 0x000c00, 0x1e549d,
    0x1d2599, 0x14fdeb, 0x0d893b, 0x1bc262, 0x001678, 0x1fc838, 0x104f9c, 0x17498e, 0x175faa,
    0x175b48, 0x1058f1, 0x1fdacc,
];
pub const SAYS: &[u8] = b"flag{square}";

/// Rows of modules, `unit` pixels to each, with four modules clear all round.
pub fn drawn(rows: &[u64], unit: usize) -> Tones {
    let side = rows.len() + 8;
    let dark = (0..side * unit * side * unit).map(|i| {
        let (x, y) = (i % (side * unit) / unit, i / (side * unit) / unit);
        let inside = (4..side - 4).contains(&x) && (4..side - 4).contains(&y);
        inside && rows[y - 4] >> (rows.len() + 3 - x) & 1 == 1
    });
    Tones {
        width: side * unit,
        height: side * unit,
        dark: dark.collect(),
    }
}

fn painted(tones: &Tones, dark: [u8; 4], light: [u8; 4]) -> Vec<u8> {
    tones
        .dark
        .iter()
        .flat_map(|&d| if d { dark } else { light })
        .collect()
}

fn places(found: &[Found]) -> Vec<(&str, &[u8])> {
    found
        .iter()
        .map(|one| (one.place.as_str(), &one.text[..]))
        .collect()
}

#[test]
fn a_code_is_read_as_it_looks_and_only_reported_once() {
    let tones = drawn(&SQUARE, 3);
    let side = tones.width;
    for (dark, light) in [
        ([0, 0, 0, 255], [255; 4]),
        ([250, 240, 90, 255], [30, 0, 60, 255]),
    ] {
        let found = in_picture(&painted(&tones, dark, light), side, side, false);
        assert_eq!(places(&found), [("the picture", SAYS)]);
        assert_eq!(found[0].kind, "QR code");
    }
}

#[test]
fn a_code_drawn_in_one_bit_is_found_there() {
    let tones = drawn(&SQUARE, 3);
    let side = tones.width;
    // Brightness is taken up by the stripes.
    let mut rgba = painted(&tones, [0, 0, 8, 255], [0, 0, 0, 255]);
    for (i, p) in rgba.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        p[1] = if i / 5 % 2 == 0 { 200 } else { 10 };
    }
    assert_eq!(
        places(&in_picture(&rgba, side, side, false)),
        [("blue bit 3", SAYS)]
    );

    let clear = painted(&tones, [9, 9, 9, 254], [9, 9, 9, 255]);
    assert_eq!(
        places(&in_picture(&clear, side, side, true)),
        [("alpha bit 0", SAYS)]
    );
    assert!(in_picture(&clear, side, side, false).is_empty());
}

#[test]
fn a_message_spelled_over_frames_is_joined() {
    let first = drawn(&SQUARE, 7);
    let side = first.width;
    let (black, white) = ([0, 0, 0, 255], [255; 4]);
    let square = painted(&first, black, white);
    let bars = barcode::tests::drawn(barcode::tests::CODE_128, side);
    assert_eq!(bars.width, side);
    let bars = painted(&bars, black, white);

    let same = in_frames(&[square.clone(), square.clone()], &[], side, side);
    assert_eq!(places(&same), [("frame 1", SAYS)]);

    let all = in_frames(
        &[square.clone(), bars.clone(), square.clone()],
        &[],
        side,
        side,
    );
    let joined = [SAYS, barcode::tests::SAYS, SAYS].concat();
    let want = [
        ("frame 1", SAYS),
        ("frame 2", barcode::tests::SAYS),
        ("every frame, joined", &joined[..]),
    ];
    assert_eq!(places(&all), want);

    let changed = painted(&first, [7, 0, 0, 0], [0; 4]);
    let blank = vec![255; square.len()];
    let found = in_frames(&[blank.clone(), blank], &[changed], side, side);
    assert_eq!(places(&found), [("what changes from frame 1 to 2", SAYS)]);
}

#[test]
fn a_picture_with_nothing_in_it_has_no_codes() {
    assert!(in_picture(&[], 0, 0, true).is_empty());
    assert!(in_picture(&[0; 4], 1, 1, true).is_empty());
    assert!(in_picture(&[0; 8], 2, 9, true).is_empty());
    let mut state = 1u32;
    let noise: Vec<u8> = (0..300 * 200 * 4)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 24) as u8
        })
        .collect();
    assert!(in_picture(&noise, 300, 200, true).is_empty());
    assert!(in_gif(b"GIF89a").is_empty());
}

#[test]
fn what_is_packed_names_each_code() {
    let found = vec![
        Found {
            kind: "QR code",
            place: "the picture".into(),
            text: b"one".to_vec(),
        },
        Found {
            kind: "EAN barcode",
            place: "red bit 0".into(),
            text: b"1234".to_vec(),
        },
    ];
    let json = r#"[{"kind":"QR code","place":"the picture","size":3},{"kind":"EAN barcode","place":"red bit 0","size":4}]"#;
    let packed = packed(found);
    assert_eq!(packed[..4], (json.len() as u32).to_le_bytes());
    assert_eq!(&packed[4..], [json.as_bytes(), b"one1234"].concat());
}

#[test]
fn a_picture_full_of_corners_is_soon_read_and_hides_no_other_code() {
    const SIDE: usize = 240;
    let ring = |x: usize, y: usize| x.abs_diff(3).max(y.abs_diff(3));
    let mut dark: Vec<bool> = (0..SIDE * SIDE)
        .map(|i| (i % SIDE % 30 / 2, i / SIDE % 30 / 2))
        .map(|(x, y)| x < 7 && y < 7 && ring(x, y) != 2)
        .collect();
    let crowd = Tones {
        width: SIDE,
        height: SIDE,
        dark: dark.clone(),
    };
    let started = std::time::Instant::now();
    let rgba = painted(&crowd, [0, 0, 0, 255], [255; 4]);
    assert!(in_picture(&rgba, SIDE, SIDE, false).is_empty());
    assert!(started.elapsed().as_secs() < 10, "{:?}", started.elapsed());

    let code = drawn(&SQUARE, 4);
    for (row, from) in dark.chunks_mut(SIDE).zip(code.dark.chunks(code.width)) {
        row[..code.width].copy_from_slice(from);
    }
    let both = Tones {
        width: SIDE,
        height: SIDE,
        dark,
    };
    let rgba = painted(&both, [0, 0, 0, 255], [255; 4]);
    let found = in_picture(&rgba, SIDE, SIDE, false);
    assert_eq!(places(&found), [("the picture", SAYS)]);
}

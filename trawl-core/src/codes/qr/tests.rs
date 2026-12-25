use super::super::tests::{SAYS, SQUARE, drawn};
use super::*;

fn read(tones: &Tones) -> Vec<Vec<u8>> {
    super::read(tones, &mut 10_000_000)
}

/// Version 7, as OpenCV draws it.
#[rustfmt::skip]
const SEVEN: [u64; 45] = [
    0x1fd6ff06c97f, 0x1059d5b23241, 0x175708cd825d, 0x175ba947335d, 0x17408bf2675d, 0x1052db1cc041,
    0x1fd55555557f, 0x00009d127d00, 0x19cdebf2d82f, 0x00b245ddf354, 0x0d431857ca52, 0x13087f736e39,
    0x0d5e56673b7f, 0x1481a0ed91d7, 0x14d3c9888487, 0x1218423c9e81, 0x0643062ef060, 0x1b39fc3ee968,
    0x1bd7eaa7e95e, 0x0294084d82d6, 0x0ff55df8c5f5, 0x0910a3126d11, 0x175935533d50, 0x1513bd125512,
    0x09f9ebfe5df3, 0x07124456ca86, 0x0bcbddf5f1d2, 0x0d1df4436d39, 0x0cc15f17381d, 0x1036829d91ab,
    0x0bcfca688707, 0x1ca973545e71, 0x1dd3058654c0, 0x1a99fce67979, 0x01742c3fca2e, 0x0f02c0ad8187,
    0x13657ff8c5f6, 0x0019a1126d19, 0x1fc735533f5c, 0x10559d189b1a, 0x175debfe7bf3, 0x174a45e7f9f7,
    0x174754ef6912, 0x105dfdc36fb8, 0x1fd4df573a8d,
];
const SEVEN_SAYS: &[u8] =
    b"Version seven has a grid of small squares, its number and 2 kinds of block.";

/// What a picture shows at each point another one is asked for.
fn seen(tones: &Tones, side: usize, from: impl Fn(f32, f32) -> Point) -> Tones {
    let points = (0..side * side).map(|i| ((i % side) as f32 + 0.5, (i / side) as f32 + 0.5));
    let dark = points.map(|(x, y)| tones.near(from(x, y)));
    Tones {
        width: side,
        height: side,
        dark: dark.collect(),
    }
}

#[test]
fn a_code_is_read_at_any_size_turn_and_tilt() {
    for (rows, says) in [(&SQUARE[..], SAYS), (&SEVEN[..], SEVEN_SAYS)] {
        for unit in [1, 2, 5] {
            assert_eq!(
                read(&drawn(rows, unit)),
                [says],
                "{unit} pixels to a module"
            );
        }

        let tones = drawn(rows, 6);
        let side = tones.width as f32;
        let middle = side / 2.0;
        let mirrored = seen(&tones, tones.width, |x, y| (side - x, y));
        assert_eq!(read(&mirrored), [says], "mirrored");
        for degrees in (0..360).step_by(30) {
            let (sin, cos) = (degrees as f32).to_radians().sin_cos();
            let turned = seen(&tones, tones.width * 3 / 2, |x, y| {
                let (x, y) = (x - side * 0.75, y - side * 0.75);
                (x * cos - y * sin + middle, x * sin + y * cos + middle)
            });
            assert_eq!(read(&turned), [says], "turned {degrees} degrees");
        }
    }

    let tones = drawn(&SEVEN, 6);
    let side = tones.width as f32;
    let tilted = seen(&tones, tones.width, |x, y| {
        let away = 1.0 + 0.15 * y / side;
        ((x - side / 2.0) * away + side / 2.0, y * away / 1.15)
    });
    assert_eq!(read(&tilted), [SEVEN_SAYS], "tilted");
}

#[test]
fn specks_can_be_taken_out() {
    let mut tones = drawn(&SQUARE, 6);
    (0..tones.dark.len())
        .step_by(13)
        .for_each(|i| tones.dark[i] = !tones.dark[i]);
    assert_eq!(read(&tones), [[0u8; 0]; 0]);
    assert_eq!(read(&tones.settled()), [SAYS]);
}

#[test]
fn damage_is_put_right_up_to_what_the_code_allows() {
    let mut rows = SEVEN;
    rows[20] ^= 0x3f << 20;
    rows[21] ^= 0x3f << 20;
    assert_eq!(read(&drawn(&rows, 3)), [SEVEN_SAYS]);

    for row in &mut rows[9..36] {
        *row ^= 0x155555 << 12;
    }
    assert_eq!(read(&drawn(&rows, 3)), [[0u8; 0]; 0]);
}

#[test]
fn a_code_without_its_corners_is_read_too() {
    let mut rows = SQUARE;
    for (y, row) in rows.iter_mut().enumerate() {
        match y {
            0..7 => *row &= 0x003f80,
            14.. => *row &= 0x003fff,
            _ => {}
        }
    }
    // Something at each end still says how far the code goes.
    rows[0] |= 1 << 20 | 1;
    rows[20] |= 1 << 20;
    assert_eq!(read(&drawn(&rows, 4)), [SAYS]);
}

/// Bits written as text, padded to whole bytes.
fn bits(parts: &[&str]) -> Vec<u8> {
    let mut all: Vec<u8> = parts.concat().bytes().map(|b| b - b'0').collect();
    all.resize(all.len().next_multiple_of(8), 0);
    all.chunks(8)
        .map(|byte| byte.iter().fold(0, |n, bit| n << 1 | bit))
        .collect()
}

#[test]
fn every_way_of_writing_text_is_read() {
    let digits = [
        "0001",
        "0000001000",
        "0000001100",
        "0101011001",
        "1000011",
        "0000",
    ];
    assert_eq!(
        segments(&bits(&digits), 1).as_deref(),
        Some(&b"01234567"[..])
    );

    let letters = [
        "0010",
        "000000101",
        "00111001110",
        "11100111001",
        "000010",
        "0000",
    ];
    assert_eq!(segments(&bits(&letters), 1).as_deref(), Some(&b"AC-42"[..]));

    let bytes = ["0100", "00000010", "01101000", "01101001", "0000"];
    assert_eq!(segments(&bits(&bytes), 1).as_deref(), Some(&b"hi"[..]));

    let cut = ["0100", "00001000", "01101000"];
    assert_eq!(segments(&bits(&cut), 1), None);
}

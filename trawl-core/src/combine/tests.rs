use super::*;

const SIDE: usize = 64;

/// The same noise for the same seed, so a failure is the same failure every time.
fn noise(seed: u32, len: usize) -> Vec<u8> {
    let mut state = seed;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            (state >> 8) as u8
        })
        .collect()
}

fn image(rgb: &[u8]) -> Raster {
    Raster {
        width: SIDE,
        height: SIDE,
        declared_height: SIDE,
        rgba: rgb.chunks(3).flat_map(|p| [p[0], p[1], p[2], 255]).collect(),
        has_alpha: false,
        format: "PNG",
    }
}

fn paint(value: impl Fn(usize, usize) -> u8) -> Vec<u8> {
    (0..SIDE * SIDE)
        .flat_map(|at| [value(at % SIDE, at / SIDE); 3])
        .collect()
}

/// A smooth picture with a little grain, which is what a photograph is to these measures.
fn photo(seed: u32, across: f64, down: f64) -> Vec<u8> {
    let grain = noise(seed, SIDE * SIDE * 3);
    paint(|x, y| (128.0 + 90.0 * (x as f64 * across + y as f64 * down).sin()) as u8)
        .iter()
        .zip(grain)
        .map(|(v, g)| v.wrapping_add(g % 6))
        .collect()
}

fn page(seed: u32) -> Vec<u8> {
    let ink = noise(seed, SIDE * SIDE);
    paint(|x, y| if ink[y * SIDE + x] < 13 { 0 } else { 255 })
}

fn zip(a: &[u8], b: &[u8], way: fn(u8, u8) -> u8) -> Vec<u8> {
    a.iter().zip(b).map(|(&a, &b)| way(a, b)).collect()
}

fn tags() -> Vec<String> {
    vec!["flag".to_string()]
}

fn both(a: &[u8], b: &[u8]) -> Option<Made> {
    images(&image(a), &image(b), &tags(), &[])
}

fn block(x: usize, y: usize) -> bool {
    (16..48).contains(&x) && (24..40).contains(&y)
}

#[test]
fn noise_that_xors_to_a_picture_is_kept_as_that_picture() {
    let a = noise(1, SIDE * SIDE * 3);
    let secret = paint(|x, y| if block(x, y) { 200 } else { 10 });
    let made = both(&a, &zip(&a, &secret, xor)).unwrap();

    assert_eq!(made.how, "XOR");
    let shown = crate::pixels::decode(&made.bytes, &[]).unwrap();
    assert_eq!((shown.width, shown.height), (SIDE, SIDE));
    assert_eq!(shown.rgba, image(&secret).rgba);
}

#[test]
fn noise_that_subtracts_to_a_picture_is_kept_as_the_difference() {
    let b = noise(2, SIDE * SIDE * 3);
    let secret = photo(3, 0.05, 0.03);
    let made = both(&zip(&b, &secret, u8::wrapping_add), &b).unwrap();

    assert_eq!(made.how, "minus");
    let shown = crate::pixels::decode(&made.bytes, &[]).unwrap();
    assert_eq!(shown.rgba, image(&secret).rgba);
}

#[test]
fn a_photo_with_something_drawn_over_it_is_kept() {
    let a = photo(4, 0.2, 0.1);
    let strokes = paint(|x, y| if block(x, y) && x % 4 < 2 { 255 } else { 0 });
    assert_eq!(both(&a, &zip(&a, &strokes, xor)).unwrap().how, "XOR");
}

#[test]
fn a_photo_with_bits_changed_is_kept() {
    let a = photo(5, 0.2, 0.1);
    let bits: Vec<u8> = noise(6, a.len()).iter().map(|b| b & 1).collect();
    assert!(both(&a, &zip(&a, &bits, xor)).is_some());
}

#[test]
fn a_flag_in_the_low_bits_of_an_xor_is_kept_when_the_xor_is_noise() {
    let a = noise(7, SIDE * SIDE * 3);
    let mut secret = noise(8, a.len());
    for (at, value) in secret.iter_mut().enumerate() {
        let message = b"flag{low_bits_of_two}\0\0\0";
        let bit = message[at / 8 % message.len()] >> (7 - at % 8) & 1;
        *value = *value & 0xfe | bit;
    }
    let b = zip(&a, &secret, xor);
    assert!(both(&a, &b).is_some());
    let (a, b) = (image(&a), image(&b));
    assert!(images(&a, &b, &tags(), &["flag{low_bits_of_two}"]).is_none());
}

#[test]
fn a_flag_spelled_by_changed_pixels_comes_out_as_text() {
    let a = photo(9, 0.2, 0.1);
    let mut b = a.clone();
    for (i, letter) in b"flag{changed_pixels}".iter().enumerate() {
        b[i * 300] = a[i * 300].wrapping_add(*letter);
    }
    let made = both(&a, &b).unwrap();
    assert_eq!((made.how, made.bytes.as_slice()), ("differ", &b"flag{changed_pixels}"[..]));
}

#[test]
fn unrelated_pictures_make_nothing() {
    let (one, two) = (photo(10, 0.2, 0.1), photo(11, 0.07, 0.31));
    let pictures = [one, two, page(12), page(13), noise(14, SIDE * SIDE * 3), vec![0; SIDE * SIDE * 3]];
    for (i, a) in pictures.iter().enumerate() {
        for (j, b) in pictures.iter().enumerate() {
            assert!(both(a, b).is_none(), "{i} and {j}");
        }
    }
}

#[test]
fn a_brighter_copy_and_another_size_make_nothing() {
    let a = photo(15, 0.2, 0.1);
    let brighter: Vec<u8> = a.iter().map(|v| v.wrapping_add(9)).collect();
    let mut small = image(&a);
    small.width = SIDE / 2;
    assert!(images(&image(&a), &small, &tags(), &[]).is_none());
    assert_eq!(both(&a, &brighter).map(|made| made.how), None);
}

#[test]
fn a_picture_cut_short_is_compared_as_far_as_it_goes() {
    let a = noise(16, SIDE * SIDE * 3);
    let secret = paint(|x, y| if block(x, y) { 200 } else { 10 });
    let mut b = image(&zip(&a, &secret, xor));
    b.height = 32;
    b.rgba.truncate(SIDE * 32 * 4);
    let made = images(&image(&a), &b, &tags(), &[]).unwrap();
    assert_eq!(crate::pixels::decode(&made.bytes, &[]).unwrap().height, 32);

    b.height = 0;
    b.rgba.clear();
    assert!(images(&image(&a), &b, &tags(), &[]).is_none());
}

#[test]
fn a_pad_beside_its_message_gives_the_message() {
    let message = b"meet me by the old harbour wall at nine, and bring the second key";
    let pad = noise(17, message.len());
    let made = files(&pad, &zip(&pad, message, xor), &tags(), &[]).unwrap();
    assert_eq!((made.how, made.bytes.as_slice()), ("XOR", &message[..]));
}

#[test]
fn a_flag_spelled_by_byte_differences_is_found_from_either_side() {
    let a = noise(18, 5000);
    let mut b = a.clone();
    for (i, letter) in b"flag{one_byte_at_a_time}".iter().enumerate() {
        b[i * 200 + 7] = a[i * 200 + 7].wrapping_add(*letter);
    }
    for (x, y) in [(&a, &b), (&b, &a)] {
        assert_eq!(files(x, y, &tags(), &[]).unwrap().bytes, b"flag{one_byte_at_a_time}");
    }
}

#[test]
fn ordinary_files_of_one_length_make_nothing() {
    let text = b"The quick brown fox jumps over the lazy dog. ".repeat(20);
    let other = b"Pack my box with five dozen liquor jugs, now. ".repeat(20);
    let other = &other[..text.len()];
    let zeros = vec![0; text.len()];
    let random = noise(19, text.len());
    let all: [&[u8]; 4] = [&text, other, &zeros, &random];
    for (i, a) in all.iter().enumerate() {
        for (j, b) in all.iter().enumerate() {
            assert!(files(a, b, &tags(), &[]).is_none(), "{i} and {j}");
        }
    }
    assert!(files(&text, &text[1..], &tags(), &[]).is_none());
    assert!(files(&[], &[], &tags(), &[]).is_none());
}

#[test]
fn a_flag_short_of_letters_both_files_share_is_not_a_new_one() {
    let whole = "flag{the_real_one}";
    let a = format!("The word for tonight is {whole}, and no other.");
    let mut b: Vec<u8> = noise(7, a.len()).iter().map(|byte| byte | 0x80).collect();
    let shared = a.find("real").unwrap() + 1;
    b[shared] = a.as_bytes()[shared];
    assert!(files(a.as_bytes(), &b, &tags(), &[]).is_some());
    assert!(files(a.as_bytes(), &b, &tags(), &[whole]).is_none());
}

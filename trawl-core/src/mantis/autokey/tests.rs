use super::*;
use crate::mantis::{Rng, affine, json, substitution, transposition, vigenere};

const PROSE: &[u8] = b"The ferry leaves the island at seven, so we packed the lamps and the last of the \
bread before the sun was up. Nobody spoke on the walk down to the water. My brother carried the box with \
both hands and would not say what was in it, only that flag{the_tide_keeps_its_own_time} was painted under \
the lid, and that we should open it when the harbour was out of sight and not a moment before.";

fn encipher(data: &[u8], key: &[u8]) -> Vec<u8> {
    let letters = vigenere::indices(data);
    let mut hidden = letters.iter().enumerate().map(|(at, letter)| {
        let shift = if at < key.len() { key[at] - b'a' } else { letters[at - key.len()] };
        (letter + shift) % 26
    });
    data.iter()
        .map(|&byte| match byte {
            b'A'..=b'Z' => b'A' + hidden.next().unwrap(),
            b'a'..=b'z' => b'a' + hidden.next().unwrap(),
            _ => byte,
        })
        .collect()
}

#[test]
fn enciphers_the_textbook_example() {
    assert_eq!(encipher(b"attack at dawn", b"queenly"), b"qnxepv yt wtwp");
}

#[test]
fn finds_the_key_and_the_text() {
    for key in [&b"d"[..], b"fog", b"lantern", b"candlestick"] {
        let found = solve(&encipher(PROSE, key)).expect("no key found");
        assert_eq!(found.key, key);
        assert_eq!(found.plaintext, PROSE);
    }
}

#[test]
fn reaches_the_paste_box() {
    let out = json(&encipher(PROSE, b"lantern"));
    assert!(out.contains("\"autokey\":{\"key\":\"lantern\""), "{out}");
}

#[test]
fn leaves_text_that_is_not_autokey_alone() {
    assert_eq!(solve(PROSE), None);
    assert_eq!(solve(&vigenere::encipher(PROSE, b"lantern")), None);
    assert_eq!(solve(b""), None);
    assert_eq!(solve(b"{}"), None);

    for hidden in [
        affine::encipher(PROSE, 7, 11),
        substitution::encipher(PROSE, &b"qwertyuiopasdfghjklzxcvbnm".map(|letter| letter - b'a')),
        transposition::rail_encipher(PROSE, 4),
        transposition::columnar_encipher(PROSE, &[2, 0, 4, 1, 3]),
    ] {
        assert_eq!(solve(&hidden), None);
    }
}

#[test]
fn finds_no_key_in_short_strings_that_have_none() {
    let mut rng = Rng::seeded(b"short");
    for length in [8, 12, 20, 30, 40, 120] {
        for from in (0..PROSE.len() - 150).step_by(5) {
            let piece = &PROSE[from..from + length * 5 / 4];
            let mut noise = |spaced: bool| -> Vec<u8> {
                (0..length)
                    .map(|at| if spaced && at % 6 == 5 { b' ' } else { b'a' + (rng.next() % 26) as u8 })
                    .collect()
            };
            for text in [
                noise(false),
                noise(true),
                vigenere::encipher(piece, b"h"),
                vigenere::encipher(piece, b"lemon"),
            ] {
                assert_eq!(solve(&text), None);
            }
        }
    }
}

/// `cargo test --release probe_autokey -- --ignored --nocapture`
#[test]
#[ignore = "a measurement, for choosing MIN_CHAIN"]
fn probe_autokey_floor() {
    for key in [&b"fog"[..], b"lantern", b"candlestick"] {
        for per in [5, 6, 8, 10, 12, 16, 24] {
            let (mut right, mut wrong, mut tried) = (0, 0, 0);
            for from in (0..PROSE.len()).step_by(9) {
                let Some(piece) = PROSE.get(from..from + per * key.len() * 5 / 4) else { break };
                tried += 1;
                match solve(&encipher(piece, key)) {
                    Some(found) if found.plaintext == piece => right += 1,
                    Some(_) => wrong += 1,
                    None => {}
                }
            }
            println!("key {} per {per}: {right} right, {wrong} wrong of {tried}", key.len());
        }
    }
}

use super::*;
use crate::png::crc_of;

fn sure(text: &str) -> Key<'_> {
    Key { text, sure: true }
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn png() -> Vec<u8> {
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    for (kind, body) in [(b"IHDR", vec![0, 0, 0, 1, 0, 0, 0, 1, 8, 0, 0, 0, 0]), (b"IEND", vec![])] {
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        let chunk: Vec<u8> = kind.iter().copied().chain(body).collect();
        out.extend_from_slice(&chunk);
        out.extend_from_slice(&crc_of(&chunk).to_be_bytes());
    }
    out
}

/// A thousand keys that open nothing.
fn wrong() -> Vec<String> {
    (0..1024u32)
        .map(|n| {
            let mut n = n.wrapping_mul(2_654_435_761);
            (0..7)
                .map(|_| {
                    let letter = (b'a' + (n % 26) as u8) as char;
                    n = n.wrapping_mul(1_664_525).wrapping_add(1_013_904_223) >> 1;
                    letter
                })
                .collect()
        })
        .collect()
}

#[test]
fn a_key_opens_each_letter_cipher() {
    let plain = b"flag{r3us3d_k3ys}";
    let cases = [
        ("Vigenère", vigenere::encipher(plain, b"orchard")),
        ("Beaufort", crate::mantis::keyed::beaufort(plain, b"orchard")),
    ];
    for (how, sealed) in cases {
        let Some(found) = text(&sealed, &[sure("wrong"), sure("orchard")], &[], &[]) else {
            panic!("{how} did not open {}", String::from_utf8_lossy(&sealed));
        };
        assert_eq!((found.key, found.how.as_str()), (Some(1), how));
        assert!(found.plain.starts_with(b"flag{"));
    }
}

#[test]
fn a_key_nobody_labelled_also_has_to_read() {
    let token = vigenere::encipher(b"flag{x9q_zzk}", b"orchard");
    let weak = |data: &[u8]| text(data, &[Key { text: "orchard", sure: false }], &[], &[]);
    assert_eq!(weak(&token), None);

    let prose = b"the treasure is hidden under the old bridge near the river flag{well_done}";
    assert!(weak(&vigenere::encipher(prose, b"orchard")).is_some());
}

#[test]
fn a_flag_already_there_is_not_a_solve() {
    assert_eq!(text(b"flag{plain_as_day}", &[sure("aaaa")], &[], &[]), None);
}

#[test]
fn a_thousand_wrong_keys_report_nothing() {
    let sealed = vigenere::encipher(b"flag{nobody_wrote_the_key_down}", b"orchard");
    let blob = hex(&xor::apply(b"flag{nobody_wrote_the_key_down}", b"orchard"));
    let words = wrong();
    let keys: Vec<Key> = words.iter().map(|text| Key { text, sure: false }).collect();
    assert_eq!(text(&sealed, &keys, &[], &[]), None);
    assert_eq!(text(blob.as_bytes(), &keys, &[], &[]), None);
    assert_eq!(file(&xor::apply(&png(), b"orchard"), &keys, &[], &[], true), None);
}

#[test]
fn a_key_opens_xored_hex_inside_prose() {
    let blob = hex(&xor::apply(b"well done: flag{xor_again}", b"hunter2"));
    let found = text(format!("the note says {blob}, nothing else").as_bytes(), &[sure("hunter2")], &[], &[]);
    let found = found.unwrap();
    assert_eq!(found.how, "XOR");
    assert_eq!(found.plain, b"well done: flag{xor_again}");
}

#[test]
fn a_key_opens_aes_however_the_iv_is_given() {
    // openssl enc -aes-128-cbc over "flag{cbc_with_a_key_from_elsewhere}", key and IV below.
    let sealed =
        "2eeabeef795f78e1c1701660290965d1e65a6d417202a6fb5c56b773e4b6ba7bf34be4f08e609ac4a16581365a2d8bec";
    let iv = "0f0e0d0c0b0a09080706050403020100";
    let key = [sure("00112233445566778899aabbccddeeff")];
    let plain = b"flag{cbc_with_a_key_from_elsewhere}";

    let named = text(sealed.as_bytes(), &key, &[iv.to_string()], &[]).unwrap();
    assert_eq!((named.how.as_str(), named.plain.as_slice()), ("AES-128-CBC", &plain[..]));
    let in_front = text(format!("{iv}{sealed}").as_bytes(), &key, &[], &[]).unwrap();
    assert_eq!(in_front.plain, plain);
    assert_eq!(text(sealed.as_bytes(), &key, &[], &[]), None, "no IV says what the first block was");
}

#[test]
fn a_key_opens_a_xored_file() {
    let found = file(&xor::apply(&png(), b"hunter2"), &[sure("nope"), sure("hunter2")], &[], &[], true);
    assert_eq!(found, Some(Opened { key: Some(1), how: "XOR".into(), plain: png() }));

    let single = file(&xor::apply(&png(), &[0x5a]), &[], &[], &[], true).unwrap();
    assert_eq!((single.key, single.how.as_str()), (None, "XOR 0x5a"));
}

#[test]
fn a_key_that_shares_a_prefix_does_not_open_a_jpeg() {
    let mut jpeg = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xdb".to_vec();
    jpeg.extend(std::iter::repeat_n(0x11, 4000));
    jpeg.extend_from_slice(&[0xff, 0xd9]);
    let sealed = xor::apply(&jpeg, b"secrets");
    let found = file(&sealed, &[sure("secret"), sure("secrets")], &[], &[], false).unwrap();
    assert_eq!(found.key, Some(1));
}

#[test]
fn a_near_miss_loses_to_the_right_key() {
    let xored = hex(&xor::apply(b"flag{xor_again_and_again}", b"hunter2"));
    let shifted = vigenere::encipher(b"flag{r3us3d_k3ys_are_bad}", b"orchard");
    let cases = [
        (xored.as_bytes(), ["hunter3", "Hunter2", "hunter2"]),
        (&shifted, ["orchid", "orchestra", "orchard"]),
    ];
    for (sealed, keys) in cases {
        let found = text(sealed, &keys.map(sure), &[], &[]).unwrap();
        assert_eq!(found.key, Some(2), "{}", String::from_utf8_lossy(&found.plain));
        assert!(found.how.contains("best of"), "{}", found.how);
    }
}

#[test]
fn an_undamaged_png_beats_one_a_near_key_made() {
    let sealed = xor::apply(&png(), b"correct-horse-battery-staple");
    let keys = ["correct-horse-battery-stapla", "correct-horse-battery-staple"];
    let found = file(&sealed, &keys.map(sure), &[], &[], false).unwrap();
    assert_eq!((found.key, found.how.as_str()), (Some(1), "XOR (best of 2 answers)"));
    assert_eq!(found.plain, png());
}

#[test]
fn a_run_is_found_whatever_stands_beside_it() {
    let blob = hex(&xor::apply(b"flag{xor_again_and_again}", b"hunter2"));
    for written in [format!("cipher {blob}"), format!("ct={blob}"), format!("{blob}\n")] {
        let found = text(written.as_bytes(), &[sure("hunter2")], &[], &[]);
        assert_eq!(found.unwrap().plain, b"flag{xor_again_and_again}", "{written}");
    }
}

#[test]
fn an_iv_in_front_is_not_read_as_the_message() {
    let key = b"0011223344556677";
    let plain =
        [&b"the message goes on for some time before it says anything. "[..], b"flag{at_last}"].concat();
    // Some IVs decipher under the zero one to a block that is half readable by chance.
    for seed in 0..64u8 {
        let iv: [u8; 16] = std::array::from_fn(|at| seed.wrapping_mul(37).wrapping_add(at as u8 * 91));
        let sealed = [&iv[..], &aes::cbc_encrypt(key, &iv, &plain)].concat();
        let found = text(hex(&sealed).as_bytes(), &[sure("0011223344556677")], &[], &[]).unwrap();
        assert_eq!(found.plain, plain, "seed {seed}");
    }
}

#[test]
fn a_message_is_looked_for_only_in_so_many_bytes() {
    let sealed = |length| xor::apply(&[&vec![b' '; length][..], b"flag{at_the_end}"].concat(), b"hunter2");
    assert!(file(&sealed(1000), &[sure("hunter2")], &[], &[], false).is_some());
    assert_eq!(file(&sealed(MESSAGE_CAP), &[sure("hunter2")], &[], &[], false), None);
}

#[test]
#[ignore = "a measurement, printed"]
fn time_the_largest_trials() {
    let words = wrong();
    let keys: Vec<Key> = words.iter().map(|text| Key { text, sure: false }).collect();
    let prose = b"the treasure is hidden {under} the old bridge ".repeat(1400);
    let started = std::time::Instant::now();
    text(&prose, &keys, &[], &[]);
    println!("64 KiB of text, 1,024 keys: {:?}", started.elapsed());
    for (what, data) in [("zeros", vec![0u8; 1 << 20]), ("zeros past the cap", vec![0u8; 1 << 24])] {
        let started = std::time::Instant::now();
        file(&data, &keys, &[], &[], true);
        println!("{} bytes of {what}, 1,024 keys: {:?}", data.len(), started.elapsed());
    }
}

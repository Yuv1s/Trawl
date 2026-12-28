//! The files here were made by steghide 0.5.1. `pass` and `raw` ones open with "hunter2",
//! `plain` ones with an empty passphrase, and `raw` ones are neither encrypted nor checksummed.

use super::*;

const SECRET: &[u8] = b"picoCTF{st3gh1de_reads_this_one}\nA second line, so it is not all flag.\n";
const JPEG: &[u8] = include_bytes!("pass-c420.jpg");
const BMP: &[u8] = include_bytes!("pass-c8.bmp");

fn keys(texts: &[&str]) -> Vec<String> {
    texts.iter().map(ToString::to_string).collect()
}

#[test]
fn reads_what_steghide_hid() {
    let files: [(&[u8], usize); 7] = [
        (JPEG, 2),
        (include_bytes!("plain-cgray.jpg"), 1),
        (BMP, 2),
        (include_bytes!("pass-w8m.wav"), 2),
        (include_bytes!("raw-mu.au"), 2),
        (include_bytes!("pass-odd4.bmp"), 2),
        (include_bytes!("pass-w16s.wav"), 2),
    ];
    for (file, key) in files {
        let opened = open(file, &keys(&["wrong", "", "hunter2"]), 1 << 20).unwrap();
        assert_eq!((opened.key, opened.name.as_str()), (key, "secret.txt"));
        let content = opened.content.unwrap();
        assert_eq!((content.output.as_slice(), content.capped), (SECRET, false));
        assert!(open(file, &keys(&["wrong", "Hunter2"]), 1 << 20).is_none());
    }
}

#[test]
fn names_a_cipher_it_does_not_open() {
    let opened = open(include_bytes!("blowfish.bmp"), &keys(&["hunter2"]), 1 << 20).unwrap();
    assert!(opened.content.unwrap_err().contains("Blowfish in CBC mode"));
}

#[test]
fn refuses_more_than_it_takes_out() {
    let cover = |fill: &'static [u8]| Cover {
        count: fill.len(),
        per_value: 1,
        width: 1,
        sample: Box::new(move |at| fill[at]),
    };
    let mut bits = vec![0u8; 24 << 20];
    let mut header = u64::from(MAGIC) | (2 << 25) | (1 << 30);
    header |= ((PAYLOAD_LIMIT as u64 + 1) * 8) << 33;
    let order: Vec<usize> = {
        let empty = cover(vec![0; bits.len()].leak());
        let mut reader = Reader::new(&empty, b"");
        (0..65).map(|_| reader.draw()).collect()
    };
    for (at, place) in order.into_iter().take(64).enumerate() {
        bits[place] = (header >> at & 1) as u8;
    }
    let (_, content) = try_key(&cover(bits.leak()), b"", 1 << 30, &mut 1).unwrap();
    assert!(content.unwrap_err().starts_with("too large"));
}

#[test]
fn stops_after_a_few_failed_messages() {
    let cover = cover(JPEG).unwrap();
    assert!(try_key(&cover, b"hunter2", 1 << 20, &mut 1).is_some());
    assert!(try_key(&cover, b"hunter2", 1 << 20, &mut 0).is_none());
}

#[test]
fn the_checksum_decides() {
    let body = b"a.txt\0content";
    let sealed = |sum: u32| {
        // Not compressed, checksummed, then the checksum and the body, all from the low bit up.
        let bits: Vec<u8> = [0, 1]
            .into_iter()
            .chain((0..32).map(|at| (sum >> at & 1) as u8))
            .chain(body.iter().flat_map(|byte| (0..8).map(move |at| byte >> at & 1)))
            .collect();
        let bytes = |bits: &[u8]| bits.iter().rev().fold(0, |byte, bit| byte << 1 | bit);
        (bits.chunks(8).map(bytes).collect::<Vec<u8>>(), bits.len())
    };
    let sum = bzip2::crc_of(b"content");
    let (plain, bits) = sealed(sum);
    let (name, found) = message(&plain, bits, 64).unwrap();
    assert_eq!((name.as_str(), found.output.as_slice()), ("a.txt", &b"content"[..]));
    let (plain, bits) = sealed(sum ^ 1);
    assert!(message(&plain, bits, 64).is_none());
}

#[test]
fn stops_at_the_limit() {
    let content = open(JPEG, &keys(&["hunter2"]), 7).unwrap().content.unwrap();
    assert_eq!((content.output.as_slice(), content.capped), (&SECRET[..7], true));
}

#[test]
fn a_damaged_message_is_not_one() {
    let key = keys(&["hunter2"]);
    let mut damaged = BMP.to_vec();
    let start = bmp::header(BMP).unwrap().data_offset;
    damaged[start..].iter_mut().step_by(5).for_each(|byte| *byte ^= 1);
    assert!(open(&damaged, &key, 1 << 20).is_none());
    for length in 0..BMP.len().min(1200) {
        assert!(open(&BMP[..length], &key, 1 << 20).is_none());
        open(&JPEG[..length * 4], &key, 1 << 20);
    }
}

#[test]
fn no_deciphered_bits_break_the_reader() {
    let mut random = 1u32;
    for length in 1..400usize {
        let plain: Vec<u8> = (0..length)
            .map(|_| {
                random = random.wrapping_mul(1_367_208_549).wrapping_add(1);
                (random >> 24) as u8
            })
            .collect();
        for flag in 0..2 {
            let mut plain = plain.clone();
            plain[0] = plain[0] & !1 | flag;
            message(&plain, length * 8, 64);
            message(&plain, length * 8 - 7, 64);
        }
    }
}

#[test]
fn hashes_as_md5() {
    let long = "1234567890".repeat(8);
    for (text, hash) in [
        ("", "d41d8cd98f00b204e9800998ecf8427e"),
        ("abc", "900150983cd24fb0d6963f7d28e17f72"),
        (&long, "57edf4a22be3c955ac49da2e2107b67a"),
    ] {
        assert_eq!(md5(text.as_bytes()).map(|byte| format!("{byte:02x}")).concat(), hash);
    }
    // Lengths around where the padding needs another block.
    assert_eq!((54..66).map(|n| md5(&vec![b'a'; n])).collect::<std::collections::HashSet<_>>().len(), 12);
}

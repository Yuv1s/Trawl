use super::*;

const PLAIN: &[u8] = b"flag{the_check_byte_is_not_proof} flag flag flag flag flag";
const CRC: u32 = 0x0d98_2686;
const CHECK: u16 = 0x0d22;

// Written by Info-ZIP 3.0 with `zip -P hunter2`, deflated and stored.
const DEFLATED: &str = "6112508b84b4a499ac275d76f69016120f7d7e5807def46ef8a2512095399dadebd51ce88969a6f7515d1b6a08ae17c953c9b0349c";
const STORED: &str = "fba2dc7005f8cb4a99671ba7ee10ae5a840656df5f22cbae78465c5d5d495f43bc2b624f494f39d3cb614e50440f33a1293d43b97ea8eb83ec81cc4bfa29e7a6b39639364181";
// The same text and password under WinZip AES, made with OpenSSL's AES and Python's PBKDF2.
const AES: [&str; 3] = [
    "01020304050607088c27c0bbffe4cc2003557f38176151ed4ab352fedc8d019e5d93aaa9323aea9de427f7a26e662ae7d839d7e7860b0702af04cdffde",
    "0102030405060708090a0b0ccb83b5eeac53a156db2fcc718083b0ba82efe60877a6e458ee2206bef324e7a5556c24ef5ef31930f067989a4203b6e564fb0f4089",
    "0102030405060708090a0b0c0d0e0f108789e165b6cc3479961b6efbab7291b6176545999851fdf4f11fb4de6e721ca2c6eab821249cde227a6c219d170441b2ea02287e2a",
];

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap()).collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn output(found: Option<Inflated>) -> Option<Vec<u8>> {
    found.map(|found| {
        assert_eq!(found.error, None);
        found.output
    })
}

#[test]
fn sha1_matches_fips_180() {
    let hash = |data: &[u8]| hex(&sha1_from(SHA1_START, 0, data));
    assert_eq!(hash(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    assert_eq!(hash(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
    assert_eq!(
        hash(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
    );
    assert_eq!(hash(&[b'a'; 1_000_000]), "34aa973cd4c4daa4f61eeb2bdbad27316534016f");
}

#[test]
fn hmac_matches_rfc_2202() {
    assert_eq!(
        hex(&Hmac::new(b"Jefe").of(b"what do ya want for nothing?")),
        "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
    );
    assert_eq!(
        hex(&Hmac::new(&[0xaa; 80]).of(b"Test Using Larger Than Block-Size Key - Hash Key First")),
        "aa4ae5e15272d00e95705637ce8a3b55ed402112"
    );
}

#[test]
fn pbkdf2_matches_rfc_6070() {
    let one = |rounds| hex(&pbkdf2_block(&Hmac::new(b"password"), b"salt", rounds, 1));
    assert_eq!(one(1), "0c60c80f961f0e71f3a9b524af6012062fe037a6");
    assert_eq!(one(4096), "4b007901b765489abead49d926f721d065a429c1");
}

#[test]
fn opens_what_info_zip_locked() {
    for (data, deflated) in [(DEFLATED, true), (STORED, false)] {
        let data = unhex(data);
        let lock = Lock::from_parts(0, CHECK).unwrap();
        let keys = ["wrong", "hunter2", "Hunter2"].map(String::from);
        assert!(try_keys(&data[..18], lock, &keys).contains(&1));
        assert_eq!(output(open(&data, lock, deflated, CRC, "hunter2", 1 << 20)).as_deref(), Some(PLAIN));
        assert!(open(&data, lock, deflated, CRC, "Hunter2", 1 << 20).is_none());
    }
}

#[test]
fn opens_every_strength_of_winzip_aes() {
    for (strength, data) in (1..).zip(AES) {
        let data = unhex(data);
        let lock = Lock::from_parts(strength, 0).unwrap();
        let keys = ["wrong", "hunter2"].map(String::from);
        assert_eq!(try_keys(&data[..18], lock, &keys), [1]);
        // AE-2 leaves the checksum at zero, so it is not asked for.
        assert_eq!(output(open(&data, lock, true, 0, "hunter2", 1 << 20)).as_deref(), Some(PLAIN));
    }
}

#[test]
fn a_changed_aes_entry_is_refused_by_its_signature() {
    let lock = Lock::from_parts(3, 0).unwrap();
    let mut data = unhex(AES[2]);
    data[20] ^= 1;
    assert_eq!(try_keys(&data, lock, &["hunter2".into()]), [0]);
    assert!(open(&data, lock, true, 0, "hunter2", 1 << 20).is_none());
}

#[test]
fn a_password_that_passes_the_check_byte_still_has_to_match_the_crc() {
    let data = unhex(STORED);
    let lock = Lock::from_parts(0, CHECK).unwrap();
    let keys: Vec<String> = (0..4096).map(|n| format!("guess{n}")).collect();
    let passed = try_keys(&data, lock, &keys);
    // Two bytes are accepted, so about 32 of these get through.
    assert!((10..80).contains(&passed.len()), "{} passed", passed.len());
    for index in passed {
        assert!(open(&data, lock, false, CRC, &keys[index as usize], 1 << 20).is_none());
    }
}

#[test]
fn short_or_unknown_entries_open_nothing() {
    for strength in 0..=3 {
        let lock = Lock::from_parts(strength, CHECK).unwrap();
        for length in 0..30 {
            let data = vec![7u8; length];
            try_keys(&data, lock, &["a".into()]);
            assert!(open(&data, lock, true, CRC, "a", 100).is_none());
        }
        // A real head with the body cut off.
        let whole = unhex(if strength == 0 { DEFLATED } else { AES[strength as usize - 1] });
        for length in 0..28.min(whole.len()) {
            assert!(open(&whole[..length], lock, true, CRC, "hunter2", 100).is_none());
        }
    }
    assert!(Lock::from_parts(4, 0).is_none());
}

#[test]
fn an_aes_entry_past_the_limit_comes_back_short_and_says_so() {
    let found = open(&unhex(AES[0]), Lock::from_parts(1, 0).unwrap(), true, 0, "hunter2", 10).unwrap();
    assert!(found.capped);
    assert_eq!(found.output, PLAIN[..10]);
}

/// An entry's data under ZipCrypto, its header ending in the byte a password is checked by.
fn seal(plain: &[u8], check: u8, password: &str) -> Vec<u8> {
    let mut keys = ZipCrypto::new(password.as_bytes());
    let header = [[7u8; 11].as_slice(), &[check]].concat();
    let sealed = header.iter().chain(plain).map(|&byte| {
        let mask = (keys.0[2] | 2) as u16;
        keys.take(byte);
        byte ^ (mask.wrapping_mul(mask ^ 1) >> 8) as u8
    });
    sealed.collect()
}

#[test]
fn either_check_byte_lets_a_password_through() {
    for byte in [0x0d, 0x22] {
        let data = seal(PLAIN, byte, "hunter2");
        let lock = |check| Lock::from_parts(0, check).unwrap();
        assert_eq!(output(open(&data, lock(CHECK), false, CRC, "hunter2", 1 << 20)).as_deref(), Some(PLAIN));
        assert!(open(&data, lock(0x4444), false, CRC, "hunter2", 1 << 20).is_none());
    }
}

#[test]
fn a_zipcrypto_entry_past_the_limit_comes_back_short_and_says_so() {
    let lock = Lock::from_parts(0, CHECK).unwrap();
    let stored = open(&seal(PLAIN, 0x0d, "hunter2"), lock, false, CRC, "hunter2", 10).unwrap();
    assert!(stored.capped);
    assert_eq!(stored.output, PLAIN[..10]);
    assert!(open(&seal(PLAIN, 0x0d, "hunter2"), lock, false, !CRC, "hunter2", 10).is_none());

    // Three stored blocks of deflate, cut off inside the third.
    let block = [&[0u8, 0xff, 0xff, 0, 0][..], &[b'a'; 0xffff]].concat();
    let deflated = seal(&block.repeat(3), 0x0d, "hunter2");
    let found = open(&deflated, lock, true, CRC, "hunter2", INFLATES * 2).unwrap();
    assert!(found.capped && found.output.len() == INFLATES * 2);
    assert!(open(&deflated, lock, true, CRC, "hunter2", 100).is_none(), "too little to prove it");
}

//! Opening an encrypted ZIP entry with a password somebody already found.
//!
//! Two schemes are in use. ZipCrypto is the original, with a one-byte check that a
//! wrong password passes every few hundred tries, so only the CRC-32 of the unpacked
//! entry proves one. WinZip's AES has a two-byte check and an HMAC over the
//! ciphertext, and the HMAC is the proof. Nothing is returned without it.
//!
//! This holds no list of passwords and makes none up. It is handed the ones the file's
//! own contents gave away.

use crate::aes;
use crate::inflate::{self, Inflated, Wrapper};
use crate::png::{CRC_TABLE, crc_of};

const SHA1_START: [u32; 5] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476, 0xc3d2_e1f0];
const BLOCK: usize = 64;
const DIGEST: usize = 20;

fn sha1_block(state: &mut [u32; 5], block: &[u8; BLOCK]) {
    let mut words = [0u32; 80];
    for (word, bytes) in words.iter_mut().zip(block.chunks_exact(4)) {
        *word = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    }
    for i in 16..80 {
        words[i] = (words[i - 3] ^ words[i - 8] ^ words[i - 14] ^ words[i - 16]).rotate_left(1);
    }

    let [mut a, mut b, mut c, mut d, mut e] = *state;
    for (i, &word) in words.iter().enumerate() {
        let (mixed, constant) = match i {
            0..20 => ((b & c) | (!b & d), 0x5a82_7999),
            20..40 => (b ^ c ^ d, 0x6ed9_eba1),
            40..60 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
            _ => (b ^ c ^ d, 0xca62_c1d6u32),
        };
        let next =
            a.rotate_left(5).wrapping_add(mixed).wrapping_add(e).wrapping_add(constant).wrapping_add(word);
        (e, d, c, b, a) = (d, c, b.rotate_left(30), a, next);
    }
    for (held, new) in state.iter_mut().zip([a, b, c, d, e]) {
        *held = held.wrapping_add(new);
    }
}

/// Finishes a hash that has already taken in `before` bytes, a whole number of blocks.
fn sha1_from(mut state: [u32; 5], before: usize, data: &[u8]) -> [u8; DIGEST] {
    let mut chunks = data.chunks_exact(BLOCK);
    for chunk in &mut chunks {
        sha1_block(&mut state, chunk.try_into().unwrap());
    }

    let rest = chunks.remainder();
    let mut last = [0u8; BLOCK * 2];
    last[..rest.len()].copy_from_slice(rest);
    last[rest.len()] = 0x80;
    let length = if rest.len() < BLOCK - 8 { BLOCK } else { BLOCK * 2 };
    last[length - 8..length].copy_from_slice(&((before + data.len()) as u64 * 8).to_be_bytes());
    for chunk in last[..length].chunks_exact(BLOCK) {
        sha1_block(&mut state, chunk.try_into().unwrap());
    }

    let mut out = [0u8; DIGEST];
    for (bytes, word) in out.chunks_exact_mut(4).zip(state) {
        bytes.copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// HMAC-SHA1 with the key's two blocks already hashed, since PBKDF2 reuses them
/// thousands of times.
struct Hmac {
    inner: [u32; 5],
    outer: [u32; 5],
}

impl Hmac {
    fn new(key: &[u8]) -> Self {
        let mut block = [0u8; BLOCK];
        if key.len() > BLOCK {
            block[..DIGEST].copy_from_slice(&sha1_from(SHA1_START, 0, key));
        } else {
            block[..key.len()].copy_from_slice(key);
        }
        let started = |pad: u8| {
            let mut state = SHA1_START;
            sha1_block(&mut state, &block.map(|byte| byte ^ pad));
            state
        };
        Self { inner: started(0x36), outer: started(0x5c) }
    }

    fn of(&self, data: &[u8]) -> [u8; DIGEST] {
        sha1_from(self.outer, BLOCK, &sha1_from(self.inner, BLOCK, data))
    }
}

/// One 20-byte block of PBKDF2-HMAC-SHA1 output, counted from 1.
fn pbkdf2_block(hmac: &Hmac, salt: &[u8], rounds: usize, index: u32) -> [u8; DIGEST] {
    let mut first = salt.to_vec();
    first.extend_from_slice(&index.to_be_bytes());
    let mut last = hmac.of(&first);
    let mut out = last;
    for _ in 1..rounds {
        last = hmac.of(&last);
        for (byte, new) in out.iter_mut().zip(last) {
            *byte ^= new;
        }
    }
    out
}

const AES_ROUNDS: usize = 1000;
const VERIFIER: usize = 2;
const AUTH_CODE: usize = 10;

/// How an entry is locked, as its headers describe it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Lock {
    /// Either byte can be the check, depending on what wrote the archive.
    ZipCrypto { check: [u8; 2] },
    /// `strength` is 1, 2 or 3, for keys of 128, 192 and 256 bits.
    Aes { strength: u8 },
}

impl Lock {
    /// `strength` 0 is ZipCrypto. None for a strength WinZip never defined.
    pub fn from_parts(strength: u8, check: u16) -> Option<Self> {
        match strength {
            0 => Some(Self::ZipCrypto { check: check.to_be_bytes() }),
            1..=3 => Some(Self::Aes { strength }),
            _ => None,
        }
    }
}

fn aes_sizes(strength: u8) -> (usize, usize) {
    let key = 8 + 8 * strength as usize;
    (key / 2, key)
}

struct ZipCrypto([u32; 3]);

impl ZipCrypto {
    fn new(password: &[u8]) -> Self {
        let mut keys = Self([0x1234_5678, 0x2345_6789, 0x3456_7890]);
        for &byte in password {
            keys.take(byte);
        }
        keys
    }

    fn take(&mut self, byte: u8) {
        let step = |crc: u32, byte: u8| CRC_TABLE[((crc ^ byte as u32) & 0xff) as usize] ^ (crc >> 8);
        let [a, b, c] = &mut self.0;
        *a = step(*a, byte);
        *b = b.wrapping_add(*a & 0xff).wrapping_mul(134_775_813).wrapping_add(1);
        *c = step(*c, (*b >> 24) as u8);
    }

    fn open(&mut self, byte: u8) -> u8 {
        let mask = (self.0[2] | 2) as u16;
        let plain = byte ^ (mask.wrapping_mul(mask ^ 1) >> 8) as u8;
        self.take(plain);
        plain
    }
}

const CRYPTO_HEADER: usize = 12;
/// How much a stream cut off at the limit has to inflate to before that stands in for its
/// checksum. A wrong password gives noise, which stops being deflate long before this.
const INFLATES: usize = 1 << 16;

/// Whether a password gets past an entry's quick check. `head` is the start of its data.
fn passes(head: &[u8], lock: Lock, password: &[u8]) -> bool {
    match lock {
        Lock::ZipCrypto { check } => {
            let Some(header) = head.get(..CRYPTO_HEADER) else {
                return false;
            };
            let mut keys = ZipCrypto::new(password);
            let last = header.iter().fold(0, |_, &byte| keys.open(byte));
            check.contains(&last)
        }
        Lock::Aes { strength } => {
            let (salt, key) = aes_sizes(strength);
            let Some(verifier) = head.get(salt..salt + VERIFIER) else {
                return false;
            };
            // Only the block the verifier falls in, a quarter of the work at 256 bits.
            let at = key * 2;
            let block =
                pbkdf2_block(&Hmac::new(password), &head[..salt], AES_ROUNDS, (at / DIGEST) as u32 + 1);
            block[at % DIGEST..at % DIGEST + VERIFIER] == *verifier
        }
    }
}

/// Which of these passwords get past an entry's quick check, by position.
pub fn try_keys(head: &[u8], lock: Lock, passwords: &[String]) -> Vec<u32> {
    (0..passwords.len() as u32)
        .filter(|&index| passes(head, lock, passwords[index as usize].as_bytes()))
        .collect()
}

/// An entry unpacked with this password, or nothing when the archive's own check says
/// the password is wrong or the data was changed.
pub fn open(
    data: &[u8],
    lock: Lock,
    deflated: bool,
    crc: u32,
    password: &str,
    limit: usize,
) -> Option<Inflated> {
    if !passes(data, lock, password.as_bytes()) {
        return None;
    }

    let unpack = |plain: Vec<u8>| {
        if deflated {
            return inflate::inflate(&plain, Wrapper::Raw, limit);
        }
        let capped = plain.len() > limit;
        let mut output = plain;
        output.truncate(limit);
        Inflated { output, error: None, capped, trailing: 0 }
    };

    match lock {
        Lock::ZipCrypto { .. } => {
            let mut keys = ZipCrypto::new(password.as_bytes());
            let mut plain: Vec<u8> = data.iter().map(|&byte| keys.open(byte)).collect();
            plain.drain(..CRYPTO_HEADER);
            if !deflated {
                return (crc_of(&plain) == crc).then(|| unpack(plain));
            }
            let found = unpack(plain);
            let right = match found.capped {
                true => found.error.is_none() && found.output.len() >= INFLATES,
                false => crc_of(&found.output) == crc,
            };
            right.then_some(found)
        }
        Lock::Aes { strength } => {
            let (salt, key) = aes_sizes(strength);
            let body = data.get(salt + VERIFIER..data.len().checked_sub(AUTH_CODE)?)?;
            let hmac = Hmac::new(password.as_bytes());
            let made: Vec<u8> = (1..=(key * 2).div_ceil(DIGEST) as u32)
                .flat_map(|index| pbkdf2_block(&hmac, &data[..salt], AES_ROUNDS, index))
                .collect();
            let code = Hmac::new(&made[key..key * 2]).of(body);
            if code[..AUTH_CODE] != data[data.len() - AUTH_CODE..] {
                return None;
            }
            Some(unpack(aes::ctr_little_endian(&made[..key], body)?))
        }
    }
}

#[cfg(test)]
mod tests;

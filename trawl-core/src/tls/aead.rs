//! The two ciphers modern TLS seals its records with: AES-GCM and ChaCha20-Poly1305.

use crate::aes;

const TAG: usize = 16;

pub enum Aead {
    Gcm { key: aes::Decryptor, table: Box<[[u128; 16]; 32]> },
    ChaCha { key: [u32; 8] },
}

/// Every multiple of the hash key GCM needs, by four bits of the other number at a time.
/// GCM counts bits from the top, so multiplying by x is a shift to the right.
fn multiples(hash_key: u128) -> Box<[[u128; 16]; 32]> {
    let mut table = Box::new([[0u128; 16]; 32]);
    let mut power = hash_key;
    for row in table.iter_mut() {
        for bit in [8, 4, 2, 1] {
            for (at, product) in row.iter_mut().enumerate() {
                if at & bit != 0 {
                    *product ^= power;
                }
            }
            power = (power >> 1) ^ ((power & 1) * (0xe1 << 120));
        }
    }
    table
}

fn ghash(table: &[[u128; 16]; 32], aad: &[u8], sealed: &[u8]) -> u128 {
    let times = |sum: u128| {
        let rows = table.iter().enumerate();
        rows.fold(0, |all, (at, row)| all ^ row[(sum >> (124 - 4 * at)) as usize & 15])
    };
    let mut sum = 0;
    for part in [aad, sealed] {
        for chunk in part.chunks(16) {
            sum = times(sum ^ padded(chunk, u128::from_be_bytes));
        }
    }
    times(sum ^ ((aad.len() as u128 * 8) << 64) ^ (sealed.len() as u128 * 8))
}

fn padded(chunk: &[u8], number: fn([u8; 16]) -> u128) -> u128 {
    let mut block = [0; 16];
    block[..chunk.len()].copy_from_slice(chunk);
    number(block)
}

fn chacha_block(key: &[u32; 8], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut start = [0u32; 16];
    start[..4].copy_from_slice(&[0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]);
    start[4..12].copy_from_slice(key);
    start[12] = counter;
    for (word, bytes) in start[13..].iter_mut().zip(nonce.as_chunks().0) {
        *word = u32::from_le_bytes(*bytes);
    }

    let mut state = start;
    let mut quarter = |a: usize, b: usize, c: usize, d: usize| {
        for (first, second) in [(16, 12), (8, 7)] {
            state[a] = state[a].wrapping_add(state[b]);
            state[d] = (state[d] ^ state[a]).rotate_left(first);
            state[c] = state[c].wrapping_add(state[d]);
            state[b] = (state[b] ^ state[c]).rotate_left(second);
        }
    };
    for _ in 0..10 {
        for at in 0..4 {
            quarter(at, 4 + at, 8 + at, 12 + at);
        }
        for at in 0..4 {
            quarter(at, 4 + (at + 1) % 4, 8 + (at + 2) % 4, 12 + (at + 3) % 4);
        }
    }

    let mut out = [0; 64];
    for ((bytes, word), before) in out.as_chunks_mut().0.iter_mut().zip(state).zip(start) {
        *bytes = word.wrapping_add(before).to_le_bytes();
    }
    out
}

/// Poly1305 over the numbers given, each already carrying its closing bit. The sum is kept in
/// five limbs of 26 bits, so a product of two and all its carries fit in 64.
fn poly1305(key: &[u8; 32], blocks: impl Iterator<Item = u128>) -> u128 {
    const LIMB: u64 = (1 << 26) - 1;
    let (halves, _) = key.as_chunks::<16>();
    let clamped = u128::from_le_bytes(halves[0]) & 0x0fff_fffc_0fff_fffc_0fff_fffc_0fff_ffff;
    let limb = |number: u128, at: usize| (number >> (26 * at)) as u64 & LIMB;
    let r: [u64; 5] = std::array::from_fn(|at| limb(clamped, at));

    let mut sum = [0u64; 5];
    for block in blocks {
        for (at, held) in sum.iter_mut().enumerate() {
            *held += limb(block, at) | if at == 4 { 1 << 24 } else { 0 };
        }
        // 2^130 is 5, so what passes the top limb comes back in at the bottom five times over.
        let mut next: [u64; 5] = std::array::from_fn(|at| {
            (0..5).map(|i| sum[i] * if i <= at { r[at - i] } else { 5 * r[5 + at - i] }).sum()
        });
        for _ in 0..2 {
            for at in 0..5 {
                let carry = next[at] >> 26;
                next[at] &= LIMB;
                next[(at + 1) % 5] += if at == 4 { 5 * carry } else { carry };
            }
        }
        sum = next;
    }

    // The sum less the prime, kept when that isn't below zero.
    let mut less = sum;
    less[0] += 5;
    for at in 0..4 {
        less[at + 1] += less[at] >> 26;
        less[at] &= LIMB;
    }
    let reduced = if less[4] >> 26 > 0 { less } else { sum };
    let whole = (0..5).fold(0u128, |all, at| all | (reduced[at] as u128 & LIMB as u128) << (26 * at));
    whole.wrapping_add(u128::from_le_bytes(halves[1]))
}

impl Aead {
    /// Nothing when an AES key is not a length AES has.
    pub fn gcm(key: &[u8]) -> Option<Self> {
        let key = aes::Decryptor::new(key)?;
        let table = multiples(u128::from_be_bytes(key.encrypt(&[0; 16])));
        Some(Aead::Gcm { key, table })
    }

    pub fn chacha(key: &[u8]) -> Option<Self> {
        let (words, _) = <&[u8; 32]>::try_from(key).ok()?.as_chunks();
        Some(Aead::ChaCha { key: std::array::from_fn(|at| u32::from_le_bytes(words[at])) })
    }

    fn cover(&self, nonce: &[u8; 12], data: &mut [u8]) {
        match self {
            Aead::Gcm { key, .. } => {
                let mut block = [0; 16];
                block[..12].copy_from_slice(nonce);
                for (at, chunk) in data.chunks_mut(16).enumerate() {
                    block[12..].copy_from_slice(&(at as u32 + 2).to_be_bytes());
                    chunk.iter_mut().zip(key.encrypt(&block)).for_each(|(byte, mask)| *byte ^= mask);
                }
            }
            Aead::ChaCha { key } => {
                for (at, chunk) in data.chunks_mut(64).enumerate() {
                    let mask = chacha_block(key, at as u32 + 1, nonce);
                    chunk.iter_mut().zip(mask).for_each(|(byte, mask)| *byte ^= mask);
                }
            }
        }
    }

    fn tag(&self, nonce: &[u8; 12], aad: &[u8], sealed: &[u8]) -> [u8; TAG] {
        match self {
            Aead::Gcm { key, table } => {
                let mut block = [0; 16];
                block[..12].copy_from_slice(nonce);
                block[15] = 1;
                (ghash(table, aad, sealed) ^ u128::from_be_bytes(key.encrypt(&block))).to_be_bytes()
            }
            Aead::ChaCha { key } => {
                let start = chacha_block(key, 0, nonce);
                let (halves, _) = start.as_chunks::<32>();
                let lengths = (sealed.len() as u128) << 64 | aad.len() as u128;
                let blocks = [aad, sealed].into_iter().flat_map(|part| part.chunks(16));
                let blocks = blocks.map(|chunk| padded(chunk, u128::from_le_bytes));
                poly1305(&halves[0], blocks.chain([lengths])).to_le_bytes()
            }
        }
    }

    /// What was sealed, or nothing when the tag at its end does not check.
    pub fn open(&self, nonce: &[u8; 12], aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
        let (body, tag) = sealed.split_last_chunk::<TAG>()?;
        if self.tag(nonce, aad, body) != *tag {
            return None;
        }
        let mut out = body.to_vec();
        self.cover(nonce, &mut out);
        Some(out)
    }

    #[cfg(test)]
    pub fn seal(&self, nonce: &[u8; 12], aad: &[u8], plain: &[u8]) -> Vec<u8> {
        let mut out = plain.to_vec();
        self.cover(nonce, &mut out);
        let tag = self.tag(nonce, aad, &out);
        [&out[..], &tag].concat()
    }
}

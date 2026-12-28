//! What steghide hid in a JPEG, BMP, WAV or AU file, given its passphrase.
//!
//! The passphrase picks which samples hold the message, so without it nothing in the
//! file says there is one. Under the right one the first 24 bits are a fixed number and a
//! checksum closes the message, which is what proves a passphrase here.
//!
//! This holds no list of passphrases. It is handed the ones the files' own contents gave
//! away, and the empty one.

use std::collections::HashMap;

use crate::inflate::{self, Inflated, Wrapper};
use crate::jpeg::dct::{self, ZIGZAG};
use crate::{aes, bmp, bzip2, wav};

const MAGIC: u32 = 0x73_688d;

/// The ciphers steghide offers, by the number it writes, with nothing where it uses none.
const CIPHERS: [&str; 23] = [
    "none", "Twofish", "Rijndael-128", "Rijndael-192", "Rijndael-256", "SAFER+", "RC2", "XTEA",
    "Serpent", "", "", "CAST-256", "LOKI97", "GOST", "", "CAST-128", "Blowfish", "DES",
    "Triple DES", "Enigma", "RC4", "", "WAKE",
];
const MODES: [&str; 8] = ["ECB", "CBC", "OFB", "CFB", "nOFB", "nCFB", "CTR", "stream"];
const NONE: usize = 0;
const RIJNDAEL_128: usize = 2;
const CBC: usize = 1;

/// The most drawn out of one cover. Each bit takes a jump to a new place in the file, so ten
/// times this would hold a tab for most of a minute.
const PAYLOAD_LIMIT: usize = 1 << 20;

/// Messages drawn out in one go. A wrong passphrase starts one by chance once in 32 million,
/// so a file where several do was built to waste time.
const MESSAGES: usize = 2;

/// The message a passphrase brought out, or why it stays shut under the right one.
#[derive(Debug)]
pub struct Opened {
    /// Which passphrase, by position.
    pub key: usize,
    /// The hidden file's own name, empty when steghide was told not to keep it.
    pub name: String,
    pub content: Result<Inflated, String>,
}

fn md5(data: &[u8]) -> [u8; 16] {
    const TURNS: [[u32; 4]; 4] = [[7, 12, 17, 22], [5, 9, 14, 20], [4, 11, 16, 23], [6, 10, 15, 21]];
    let mut padded = data.to_vec();
    padded.push(0x80);
    padded.resize(padded.len().next_multiple_of(64), 0);
    if padded.len() - data.len() < 9 {
        padded.resize(padded.len() + 64, 0);
    }
    let end = padded.len();
    padded[end - 8..].copy_from_slice(&(data.len() as u64 * 8).to_le_bytes());

    let mut state = [0x6745_2301u32, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    for block in padded.as_chunks::<64>().0 {
        let words = block.as_chunks::<4>().0;
        let [mut a, mut b, mut c, mut d] = state;
        for i in 0..64 {
            let (mixed, word) = match i / 16 {
                0 => (b & c | !b & d, i),
                1 => (d & b | !d & c, (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), 7 * i % 16),
            };
            let constant = (((i + 1) as f64).sin().abs() * 4_294_967_296.0) as u32;
            let sum = a
                .wrapping_add(mixed)
                .wrapping_add(constant)
                .wrapping_add(u32::from_le_bytes(words[word]));
            (a, d, c) = (d, c, b);
            b = b.wrapping_add(sum.rotate_left(TURNS[i / 16][i % 4]));
        }
        for (word, add) in state.iter_mut().zip([a, b, c, d]) {
            *word = word.wrapping_add(add);
        }
    }

    let mut out = [0; 16];
    for (bytes, word) in out.as_chunks_mut().0.iter_mut().zip(state) {
        *bytes = word.to_le_bytes();
    }
    out
}

/// A file's samples as steghide counts them, and how many it adds up for one value.
struct Cover<'a> {
    count: usize,
    per_value: usize,
    /// Bits in a value: a sum is kept modulo 2 or 4.
    width: u32,
    sample: Box<dyn Fn(usize) -> u8 + 'a>,
}

fn jpeg_cover(file: &[u8]) -> Option<Cover<'_>> {
    let read = dct::coefficients(file).ok()?;
    let mut low = Vec::new();
    for block in read.blocks.iter().flatten() {
        let mut natural = [0; 64];
        for (&at, &value) in ZIGZAG.iter().zip(block) {
            natural[at] = value;
        }
        low.extend(natural.iter().filter(|&&value| value != 0).map(|value| (value & 1) as u8));
    }
    Some(Cover { count: low.len(), per_value: 3, width: 1, sample: Box::new(move |at| low[at]) })
}

fn bmp_cover(file: &[u8]) -> Option<Cover<'_>> {
    let header = bmp::header(file).ok()?;
    let (stride, body) = bmp::pixel_bytes(&header)?;
    let pixels = file.get(header.data_offset..header.data_offset.checked_add(body)?)?;
    let (width, depth) = (header.width, header.bits_per_pixel as usize);
    let count = width.checked_mul(header.height)?;
    let (per_value, bits) = match depth {
        1 | 4 => (2, 1),
        8 => (3, 2),
        24 => (2, 2),
        _ => return None,
    };
    let sample = move |at: usize| {
        let (row, x) = (&pixels[at / width * stride..], at % width);
        if depth == 24 {
            let [b, g, r] = [row[x * 3], row[x * 3 + 1], row[x * 3 + 2]];
            return ((r ^ g) & 1) << 1 | (r ^ b) & 1;
        }
        let shift = 8 - depth - x * depth % 8;
        row[x * depth / 8] >> shift
    };
    Some(Cover { count, per_value, width: bits, sample: Box::new(sample) })
}

/// Sound, whose low bits count: `low` is where a sample keeps its lowest byte.
fn sound_cover(data: &[u8], bytes: usize, low: usize) -> Cover<'_> {
    Cover {
        count: data.len() / bytes,
        per_value: 2,
        width: 1,
        sample: Box::new(move |at| data[at * bytes + low]),
    }
}

fn wav_cover(file: &[u8]) -> Option<Cover<'_>> {
    let read = wav::parse(file).ok()?;
    let bytes = match read.format.bits_per_sample {
        8 => 1,
        16 => 2,
        _ => return None,
    };
    let data = &file[read.data_offset..read.data_offset + read.data_length];
    (read.format.tag == wav::PCM).then(|| sound_cover(data, bytes, 0))
}

fn au_cover(file: &[u8]) -> Option<Cover<'_>> {
    let field = |at: usize| Some(u32::from_be_bytes(file.get(at..at + 4)?.try_into().ok()?));
    let data = file.get(field(4)? as usize..)?;
    let data = &data[..data.len().min(field(8)? as usize)];
    match field(12)? {
        // Mu-law and 8-bit samples.
        1 | 2 => Some(sound_cover(data, 1, 0)),
        3 => Some(sound_cover(data, 2, 1)),
        _ => None,
    }
}

fn cover(file: &[u8]) -> Option<Cover<'_>> {
    match file {
        [0xff, 0xd8, ..] => jpeg_cover(file),
        [b'B', b'M', ..] => bmp_cover(file),
        [b'R', b'I', b'F', b'F', ..] => wav_cover(file),
        [b'.', b's', b'n', b'd', ..] => au_cover(file),
        _ => None,
    }
}

/// The hidden bits in the order one passphrase puts them.
struct Reader<'a> {
    cover: &'a Cover<'a>,
    /// Samples drawn so far. Each draw swaps one from the rest of the file into place.
    drawn: usize,
    random: u32,
    /// Where a swap put something, for the places not drawn yet.
    moved: HashMap<usize, usize>,
    value: u32,
    left: u32,
}

impl<'a> Reader<'a> {
    fn new(cover: &'a Cover<'a>, passphrase: &[u8]) -> Self {
        let random = md5(passphrase)
            .as_chunks()
            .0
            .iter()
            .fold(0, |seed, word| seed ^ u32::from_le_bytes(*word));
        Self { cover, drawn: 0, random, moved: HashMap::new(), value: 0, left: 0 }
    }

    /// How many bits are still to come.
    fn room(&self) -> usize {
        let values = (self.cover.count - self.drawn) / self.cover.per_value;
        values * self.cover.width as usize + self.left as usize
    }

    fn draw(&mut self) -> usize {
        self.random = self.random.wrapping_mul(1_367_208_549).wrapping_add(1);
        let rest = (self.cover.count - self.drawn) as f64;
        let at = self.drawn + (self.random as f64 / 4_294_967_296.0 * rest) as usize;
        let here = self.moved.remove(&self.drawn).unwrap_or(self.drawn);
        let picked = match at == self.drawn {
            true => here,
            false => self.moved.insert(at, here).unwrap_or(at),
        };
        self.drawn += 1;
        picked
    }

    fn bit(&mut self) -> Option<u32> {
        if self.left == 0 {
            if self.room() == 0 {
                return None;
            }
            self.value = (0..self.cover.per_value)
                .map(|_| {
                    let at = self.draw();
                    (self.cover.sample)(at) as u32
                })
                .sum();
            self.left = self.cover.width;
        }
        let bit = self.value & 1;
        self.value >>= 1;
        self.left -= 1;
        Some(bit)
    }

    fn number(&mut self, bits: u32) -> Option<u32> {
        (0..bits).try_fold(0, |number, at| Some(number | self.bit()? << at))
    }

    fn bytes(&mut self, bits: usize) -> Option<Vec<u8>> {
        if bits > self.room() {
            return None;
        }
        (0..bits.div_ceil(8))
            .map(|at| Some(self.number((bits - at * 8).min(8) as u32)? as u8))
            .collect()
    }
}

/// The bytes that start `from` bits into these.
fn shifted(bytes: &[u8], from: usize) -> Vec<u8> {
    let rest = bytes.get(from / 8..).unwrap_or_default();
    let next = rest.iter().skip(1).chain([&0]);
    rest.iter()
        .zip(next)
        .map(|(&low, &high)| (u16::from_le_bytes([low, high]) >> (from % 8)) as u8)
        .collect()
}

/// The hidden file's name and content from the deciphered bits, or nothing when they are
/// not a message or its checksum fails.
fn message(plain: &[u8], bits: usize, limit: usize) -> Option<(String, Inflated)> {
    // Room for the checksum and a name before the content.
    let head = 1 << 10;
    let (mut found, bits) = if plain.first()? & 1 == 1 {
        let length = u32::from_le_bytes(*shifted(plain, 1).first_chunk()?) as usize;
        let found = inflate::inflate(&shifted(plain, 33), Wrapper::Zlib, limit.saturating_add(head));
        if found.error.is_some() || !found.capped && found.output.len() != length.div_ceil(8) {
            return None;
        }
        (found, length)
    } else {
        let output = shifted(plain, 1);
        (Inflated { output, error: None, capped: false, trailing: 0 }, bits - 1)
    };
    // The last byte of a deciphered block, or of the stream, is padding.
    found.trailing = 0;

    let checked = found.output.first()? & 1 == 1;
    let start = if checked { 33 } else { 1 };
    let mut body = shifted(&found.output, start);
    body.truncate(bits.checked_sub(start)? / 8);
    let ends = body.iter().position(|&byte| byte == 0)?;
    let name = String::from_utf8_lossy(&body[..ends]).into_owned();
    body.drain(..=ends);
    if checked && !found.capped {
        let sum = u32::from_le_bytes(*shifted(&found.output, 1).first_chunk()?);
        if bzip2::crc_of(&body) != sum {
            return None;
        }
    }
    found.capped |= body.len() > limit;
    body.truncate(limit);
    found.output = body;
    Some((name, found))
}

fn try_key(
    cover: &Cover,
    passphrase: &[u8],
    limit: usize,
    messages: &mut usize,
) -> Option<(String, Result<Inflated, String>)> {
    let mut reader = Reader::new(cover, passphrase);
    // The bit after the number is the version, and only one was ever written.
    if reader.number(25)? != MAGIC {
        return None;
    }
    let (cipher, mode) = (reader.number(5)? as usize, reader.number(3)? as usize);
    let bits = reader.number(32)? as usize;
    let named = CIPHERS.get(cipher).filter(|name| !name.is_empty())?;
    if bits == 0 || bits > reader.room() {
        return None;
    }
    if bits.div_ceil(8) > PAYLOAD_LIMIT {
        let reason = format!("too large for Trawl to take out, at {} bytes", bits.div_ceil(8));
        return Some((String::new(), Err(reason)));
    }
    *messages = messages.checked_sub(1)?;
    if cipher == NONE {
        let (name, found) = message(&reader.bytes(bits)?, bits, limit)?;
        return Some((name, Ok(found)));
    }
    if (cipher, mode) != (RIJNDAEL_128, CBC) {
        let shut = format!("encrypted with {named} in {} mode, which Trawl can't open", MODES[mode]);
        return Some((String::new(), Err(shut)));
    }

    let hidden = reader.bytes((16 + bits.div_ceil(128) * 16) * 8)?;
    let (iv, body) = hidden.split_first_chunk::<16>()?;
    let first = md5(passphrase);
    let second = md5(&[passphrase, &first].concat());
    let mut plain = aes::cbc_decrypt(&[first, second].concat(), iv, body)?;
    plain.truncate(bits.div_ceil(8));
    let (name, found) = message(&plain, bits, limit)?;
    Some((name, Ok(found)))
}

/// What the first of these passphrases to fit brings out of a file.
pub fn open(file: &[u8], passphrases: &[String], limit: usize) -> Option<Opened> {
    let cover = cover(file)?;
    let mut messages = MESSAGES;
    passphrases.iter().enumerate().find_map(|(key, passphrase)| {
        let (name, content) = try_key(&cover, passphrase.as_bytes(), limit, &mut messages)?;
        Some(Opened { key, name, content })
    })
}

#[cfg(test)]
mod tests;

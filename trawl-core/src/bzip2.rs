//! bzip2, unpacked as far as it can be read, the way [`crate::inflate`] does it.

use crate::inflate::Inflated;

const BLOCK: u64 = 0x3141_5926_5359;
const END: u64 = 0x1772_4538_5090;
const MAX_CODE_BITS: usize = 20;
/// Symbols each Huffman table is used for before the next one takes over.
const RUN: usize = 50;

enum Stop {
    Limit,
    Truncated,
    Invalid(&'static str),
}

/// Reads bits most significant first.
struct Bits<'a> {
    data: &'a [u8],
    at: usize,
    hold: u64,
    count: u32,
}

impl Bits<'_> {
    /// The next `n` bits, up to 32, with zeros past the end of the data.
    fn peek(&mut self, n: u32) -> u32 {
        while self.count <= 56 {
            let byte = self.data.get(self.at).copied().unwrap_or(0);
            self.hold |= (byte as u64) << (56 - self.count);
            self.at += 1;
            self.count += 8;
        }
        ((self.hold >> 32) >> (32 - n)) as u32
    }

    fn skip(&mut self, n: u32) -> Result<(), Stop> {
        self.hold <<= n;
        self.count -= n;
        if self.at - (self.count / 8) as usize > self.data.len() {
            return Err(Stop::Truncated);
        }
        Ok(())
    }

    fn take(&mut self, n: u32) -> Result<u32, Stop> {
        let value = self.peek(n);
        self.skip(n)?;
        Ok(value)
    }

    fn magic(&mut self) -> Result<u64, Stop> {
        Ok((self.take(24)? as u64) << 24 | self.take(24)? as u64)
    }
}

struct Code {
    /// The first code past those of each length, moved up to `MAX_CODE_BITS` bits.
    ends: [u32; MAX_CODE_BITS + 1],
    /// What to take from a code of each length to get its place in `symbols`.
    starts: [i64; MAX_CODE_BITS + 1],
    symbols: Vec<u16>,
}

impl Code {
    fn build(lengths: &[u8]) -> Option<Self> {
        let mut found = Self {
            ends: [0; MAX_CODE_BITS + 1],
            starts: [0; MAX_CODE_BITS + 1],
            symbols: Vec::with_capacity(lengths.len()),
        };
        let mut code = 0u32;
        for length in 1..=MAX_CODE_BITS {
            code <<= 1;
            found.starts[length] = code as i64 - found.symbols.len() as i64;
            for (symbol, _) in lengths.iter().enumerate().filter(|(_, l)| **l as usize == length) {
                found.symbols.push(symbol as u16);
                code += 1;
            }
            if code > 1 << length {
                return None;
            }
            found.ends[length] = code << (MAX_CODE_BITS - length);
        }
        Some(found)
    }

    fn decode(&self, bits: &mut Bits) -> Result<u16, Stop> {
        let next = bits.peek(MAX_CODE_BITS as u32);
        let length = (1..=MAX_CODE_BITS)
            .find(|&length| next < self.ends[length])
            .ok_or(Stop::Invalid("a code in the stream means nothing in its table"))?;
        bits.skip(length as u32)?;
        let code = (next >> (MAX_CODE_BITS - length)) as i64;
        Ok(self.symbols[(code - self.starts[length]) as usize])
    }
}

/// Reads one block's Huffman tables, and which of them each run of symbols uses.
fn tables(bits: &mut Bits, symbols: usize) -> Result<(Vec<Code>, Vec<u8>), Stop> {
    let count = bits.take(3)? as usize;
    let runs = bits.take(15)? as usize;
    if !(2..=6).contains(&count) || runs == 0 {
        return Err(Stop::Invalid("a block's Huffman tables are missing"));
    }

    let mut order = [0u8, 1, 2, 3, 4, 5];
    let mut chosen = Vec::with_capacity(runs);
    for _ in 0..runs {
        let mut at = 0;
        while bits.take(1)? == 1 {
            at += 1;
            if at >= count {
                return Err(Stop::Invalid("a block names a Huffman table it does not have"));
            }
        }
        order[..=at].rotate_right(1);
        chosen.push(order[0]);
    }

    let mut codes = Vec::with_capacity(count);
    for _ in 0..count {
        let mut length = bits.take(5)?;
        let mut lengths = Vec::with_capacity(symbols);
        for _ in 0..symbols {
            loop {
                if !(1..=MAX_CODE_BITS as u32).contains(&length) {
                    return Err(Stop::Invalid("a Huffman code has an impossible length"));
                }
                if bits.take(1)? == 0 {
                    break;
                }
                length = if bits.take(1)? == 0 { length + 1 } else { length - 1 };
            }
            lengths.push(length as u8);
        }
        codes.push(Code::build(&lengths).ok_or(Stop::Invalid("a Huffman table holds too many codes"))?);
    }
    Ok((codes, chosen))
}

/// The bytes a block uses, in order.
fn alphabet(bits: &mut Bits) -> Result<Vec<u8>, Stop> {
    let rows = bits.take(16)?;
    let mut used = Vec::with_capacity(256);
    for row in (0..16).filter(|row| rows >> (15 - row) & 1 == 1) {
        let columns = bits.take(16)?;
        used.extend((0..16).filter(|at| columns >> (15 - at) & 1 == 1).map(|at| (row << 4 | at) as u8));
    }
    if used.is_empty() {
        return Err(Stop::Invalid("a block uses no bytes at all"));
    }
    Ok(used)
}

/// Undoes the Huffman, run-length and move-to-front steps of one block.
fn symbols(bits: &mut Bits, most: usize, block: &mut Vec<u32>) -> Result<(), Stop> {
    let mut order = alphabet(bits)?;
    let end = order.len() as u16 + 1;
    let (codes, chosen) = tables(bits, order.len() + 2)?;
    block.clear();

    let (mut run, mut weight) = (0usize, 1usize);
    for table in chosen {
        let code = &codes[table as usize];
        for _ in 0..RUN {
            let symbol = code.decode(bits)?;
            if symbol < 2 {
                run += weight << symbol;
                weight <<= 1;
                if run > most {
                    return Err(Stop::Invalid("a block is longer than its header allows"));
                }
                continue;
            }
            if block.len() + run + usize::from(symbol != end) > most {
                return Err(Stop::Invalid("a block is longer than its header allows"));
            }
            block.resize(block.len() + run, order[0] as u32);
            (run, weight) = (0, 1);
            if symbol == end {
                return Ok(());
            }
            order[..symbol as usize].rotate_right(1);
            block.push(order[0] as u32);
        }
    }
    Err(Stop::Invalid("a block never ends"))
}

/// bzip2's CRC-32, which takes its bits in the opposite order to everyone else's.
const CRC: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut at = 0;
    while at < 256 {
        let mut value = (at as u32) << 24;
        let mut bit = 0;
        while bit < 8 {
            value = value << 1 ^ if value >> 31 == 1 { 0x04c1_1db7 } else { 0 };
            bit += 1;
        }
        table[at] = value;
        at += 1;
    }
    table
};

pub fn crc_of(bytes: &[u8]) -> u32 {
    !bytes.iter().fold(u32::MAX, |crc, &byte| crc << 8 ^ CRC[(crc >> 24) as usize ^ byte as usize])
}

/// Undoes the Burrows-Wheeler transform and the run-length step before it.
fn write(block: &mut [u32], start: usize, out: &mut Vec<u8>, limit: usize) -> Result<u32, Stop> {
    if start >= block.len() {
        return Err(Stop::Invalid("a block starts outside itself"));
    }
    // Each entry keeps its byte in the low eight bits and gains the place of the next above.
    let mut places = [0u32; 256];
    for &entry in block.iter() {
        places[(entry & 0xff) as usize] += 1;
    }
    let mut sum = 0;
    for place in &mut places {
        (*place, sum) = (sum, sum + *place);
    }
    for at in 0..block.len() {
        let place = &mut places[(block[at] & 0xff) as usize];
        block[*place as usize] |= (at as u32) << 8;
        *place += 1;
    }

    let (mut crc, mut last, mut repeats) = (u32::MAX, None, 0);
    let mut next = block[start] >> 8;
    for _ in 0..block.len() {
        let entry = block[next as usize];
        next = entry >> 8;
        let byte = entry as u8;
        let copies = if repeats == 4 {
            repeats = 0;
            byte as usize
        } else {
            repeats = if last == Some(byte) { repeats + 1 } else { 1 };
            last = Some(byte);
            1
        };
        let value = last.unwrap_or(byte);
        for _ in 0..copies {
            if out.len() >= limit {
                return Err(Stop::Limit);
            }
            out.push(value);
            crc = crc << 8 ^ CRC[(crc >> 24) as usize ^ value as usize];
        }
        if repeats == 0 {
            last = None;
        }
    }
    Ok(!crc)
}

/// Reads one stream after another until the data stops being bzip2.
fn streams(bits: &mut Bits, found: &mut Inflated, limit: usize) -> Result<(), Stop> {
    let mut block = Vec::new();
    loop {
        let level = bits.take(32)?.wrapping_sub(0x425a_6830);
        if !(1..=9).contains(&level) {
            return Err(Stop::Invalid("it does not start as bzip2 does"));
        }
        let mut whole = 0u32;
        loop {
            match bits.magic()? {
                BLOCK => {}
                END => break,
                _ => return Err(Stop::Invalid("a block does not start as one should")),
            }
            let stored = bits.take(32)?;
            if bits.take(1)? == 1 {
                return Err(Stop::Invalid("a block is scrambled in a way only bzip2 0.9 wrote"));
            }
            let start = bits.take(24)? as usize;
            symbols(bits, level as usize * 100_000, &mut block)?;
            let actual = write(&mut block, start, &mut found.output, limit)?;
            whole = whole.rotate_left(1) ^ stored;
            if stored != actual && found.error.is_none() {
                found.error = Some(format!(
                    "a block's checksum is wrong: the stream says {stored:08x}, the data gives {actual:08x}"
                ));
            }
        }
        if bits.take(32)? != whole && found.error.is_none() {
            found.error = Some("the stream's checksum is wrong, so a block may be missing".to_string());
        }
        bits.skip(bits.count % 8)?;
        let at = bits.at - (bits.count / 8) as usize;
        let rest = &bits.data[at..];
        if !matches!(rest, [b'B', b'Z', b'h', b'1'..=b'9', ..]) {
            found.trailing = rest.len();
            return Ok(());
        }
    }
}

/// Unpacks as much as can be read, up to `limit` bytes of output.
pub fn unpack(data: &[u8], limit: usize) -> Inflated {
    let mut found = Inflated::default();
    let mut bits = Bits { data, at: 0, hold: 0, count: 0 };
    match streams(&mut bits, &mut found, limit) {
        Ok(()) => {}
        Err(Stop::Limit) => found.capped = true,
        Err(Stop::Truncated) => found.error = Some("the stream is cut short".to_string()),
        Err(Stop::Invalid(why)) => found.error = Some(format!("the stream is damaged: {why}")),
    }
    found
}

#[cfg(test)]
mod tests;

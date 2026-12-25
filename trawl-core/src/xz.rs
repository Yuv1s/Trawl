//! xz, unpacked as far as it can be read, the way [`crate::inflate`] does it.
//!
//! Only LZMA2 on its own is read, which is what `xz` writes unless told otherwise.

use crate::inflate::Inflated;

const FILTER: &str = "the stream uses a filter Trawl does not read";
const MAGIC: &[u8] = b"\xfd7zXZ\0";
const LZMA2: u64 = 0x21;
/// Most chunks read from one file. Each can ask for its tables afresh, and a compressor
/// writes one for every 64 KB or so.
const MAX_CHUNKS: usize = 1 << 18;

enum Stop {
    Limit,
    Truncated,
    Invalid(&'static str),
}

struct Input<'a> {
    data: &'a [u8],
    at: usize,
    chunks: usize,
}

impl<'a> Input<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Stop> {
        let taken = self.data[self.at..].get(..n).ok_or(Stop::Truncated)?;
        self.at += n;
        Ok(taken)
    }

    fn byte(&mut self) -> Result<u8, Stop> {
        Ok(self.take(1)?[0])
    }

    fn pair(&mut self) -> Result<usize, Stop> {
        let taken = self.take(2)?;
        Ok((taken[0] as usize) << 8 | taken[1] as usize)
    }

    /// A number seven bits to a byte, lowest first.
    fn number(&mut self) -> Result<u64, Stop> {
        let mut value = 0;
        for at in 0..9 {
            let byte = self.byte()?;
            value |= ((byte & 0x7f) as u64) << (7 * at);
            if byte < 0x80 {
                return Ok(value);
            }
        }
        Err(Stop::Invalid("a number in it runs too long"))
    }

    fn pad(&mut self, from: usize) -> Result<(), Stop> {
        self.take((self.at - from).wrapping_neg() % 4).map(|_| ())
    }
}

/// The range decoder: an adaptive probability for every bit it reads.
struct Range<'a> {
    data: &'a [u8],
    at: usize,
    range: u32,
    code: u32,
}

impl<'a> Range<'a> {
    fn new(data: &'a [u8]) -> Result<Self, Stop> {
        let first = data.first_chunk::<5>().ok_or(Stop::Truncated)?;
        let code = u32::from_be_bytes([first[1], first[2], first[3], first[4]]);
        Ok(Self { data, at: 5, range: u32::MAX, code })
    }

    fn refill(&mut self) {
        if self.range < 1 << 24 {
            self.range <<= 8;
            self.code = self.code << 8 | self.data.get(self.at).copied().unwrap_or(0) as u32;
            self.at += 1;
        }
    }

    #[inline]
    fn bit(&mut self, chance: &mut u16) -> usize {
        self.refill();
        let bound = (self.range >> 11) * *chance as u32;
        if self.code < bound {
            self.range = bound;
            *chance += (2048 - *chance) >> 5;
            0
        } else {
            self.range -= bound;
            self.code -= bound;
            *chance -= *chance >> 5;
            1
        }
    }

    /// Fails once anything has been read from past the end, which is only zeros.
    fn check(&self) -> Result<(), Stop> {
        if self.at > self.data.len() {
            return Err(Stop::Invalid("a chunk holds less than it says"));
        }
        Ok(())
    }

    fn even(&mut self, count: u32) -> usize {
        let mut value = 0;
        for _ in 0..count {
            self.refill();
            self.range >>= 1;
            let one = self.code >= self.range;
            if one {
                self.code -= self.range;
            }
            value = value << 1 | usize::from(one);
        }
        value
    }

    fn tree(&mut self, chances: &mut [u16], count: u32) -> usize {
        let mut node = 1;
        for _ in 0..count {
            node = node << 1 | self.bit(&mut chances[node]);
        }
        node - (1 << count)
    }

    fn tree_reversed(&mut self, chances: &mut [u16], count: u32) -> usize {
        let (mut node, mut value) = (1, 0);
        for at in 0..count {
            let bit = self.bit(&mut chances[node]);
            node = node << 1 | bit;
            value |= bit << at;
        }
        value
    }
}

const EVEN: u16 = 1024;

struct Lengths {
    choice: [u16; 2],
    low: [[u16; 8]; 16],
    middle: [[u16; 8]; 16],
    high: [u16; 256],
}

impl Lengths {
    fn new() -> Self {
        Self { choice: [EVEN; 2], low: [[EVEN; 8]; 16], middle: [[EVEN; 8]; 16], high: [EVEN; 256] }
    }

    fn read(&mut self, range: &mut Range, place: usize) -> usize {
        if range.bit(&mut self.choice[0]) == 0 {
            2 + range.tree(&mut self.low[place], 3)
        } else if range.bit(&mut self.choice[1]) == 0 {
            10 + range.tree(&mut self.middle[place], 3)
        } else {
            18 + range.tree(&mut self.high, 8)
        }
    }
}

struct Chances {
    literal: Vec<u16>,
    is_match: [[u16; 16]; 12],
    is_repeat: [u16; 12],
    is_repeat_older: [u16; 12],
    is_repeat_long: [[u16; 16]; 12],
    is_repeat_third: [u16; 12],
    is_repeat_fourth: [u16; 12],
    slot: [[u16; 64]; 4],
    special: [[u16; 32]; 10],
    align: [u16; 16],
    lengths: Lengths,
    repeat_lengths: Lengths,
}

impl Chances {
    fn new(literal_bits: u32) -> Self {
        Self {
            literal: vec![EVEN; 0x300 << literal_bits],
            is_match: [[EVEN; 16]; 12],
            is_repeat: [EVEN; 12],
            is_repeat_older: [EVEN; 12],
            is_repeat_long: [[EVEN; 16]; 12],
            is_repeat_third: [EVEN; 12],
            is_repeat_fourth: [EVEN; 12],
            slot: [[EVEN; 64]; 4],
            special: [[EVEN; 32]; 10],
            align: [EVEN; 16],
            lengths: Lengths::new(),
            repeat_lengths: Lengths::new(),
        }
    }
}

struct Decoder {
    /// How many bits of the last byte, and of the position, choose a literal's chances.
    context: u32,
    position: u32,
    /// The bits of the position that choose everything else's.
    mask: usize,
    chances: Chances,
    state: usize,
    repeats: [usize; 4],
}

impl Decoder {
    fn new(properties: u8) -> Result<Self, Stop> {
        let (context, rest) = (properties as u32 % 9, properties as u32 / 9);
        let (position, places) = (rest % 5, rest / 5);
        if context + position > 4 || places > 4 {
            return Err(Stop::Invalid("a chunk's settings are impossible"));
        }
        Ok(Self {
            context,
            position,
            mask: (1 << places) - 1,
            chances: Chances::new(context + position),
            state: 0,
            repeats: [0; 4],
        })
    }

    fn reset(&mut self) {
        self.chances = Chances::new(self.context + self.position);
        self.state = 0;
        self.repeats = [0; 4];
    }

    fn literal(&mut self, range: &mut Range, out: &[u8], start: usize) -> u8 {
        let last = if out.len() > start { out[out.len() - 1] as usize } else { 0 };
        let low = (out.len() - start) & ((1 << self.position) - 1);
        let set = low << self.context | last >> (8 - self.context);
        let chances = &mut self.chances.literal[0x300 * set..][..0x300];
        let mut node = 1;
        if self.state >= 7 {
            let mut like = out[out.len() - 1 - self.repeats[0]] as usize;
            while node < 0x100 {
                let expected = like >> 7 & 1;
                like <<= 1;
                let bit = range.bit(&mut chances[0x100 * (1 + expected) + node]);
                node = node << 1 | bit;
                if bit != expected {
                    break;
                }
            }
        }
        while node < 0x100 {
            node = node << 1 | range.bit(&mut chances[node]);
        }
        self.state = match self.state {
            0..4 => 0,
            4..10 => self.state - 3,
            _ => self.state - 6,
        };
        node as u8
    }

    fn distance(&mut self, range: &mut Range, length: usize) -> usize {
        let slot = range.tree(&mut self.chances.slot[(length - 2).min(3)], 6);
        if slot < 4 {
            return slot;
        }
        let bits = (slot >> 1) as u32 - 1;
        let base = (2 | slot & 1) << bits;
        if slot < 14 {
            return base + range.tree_reversed(&mut self.chances.special[slot - 4], bits);
        }
        base + (range.even(bits - 4) << 4) + range.tree_reversed(&mut self.chances.align, 4)
    }

    /// The length of the next copy, whose distance goes to the front of `repeats`.
    fn copy(&mut self, range: &mut Range, place: usize) -> usize {
        let (state, chances) = (self.state, &mut self.chances);
        let after_literal = state < 7;
        if range.bit(&mut chances.is_repeat[state]) == 0 {
            let length = chances.lengths.read(range, place);
            self.state = if after_literal { 7 } else { 10 };
            self.repeats.rotate_right(1);
            self.repeats[0] = self.distance(range, length);
            return length;
        }
        if range.bit(&mut chances.is_repeat_older[state]) == 0 {
            if range.bit(&mut chances.is_repeat_long[state][place]) == 0 {
                self.state = if after_literal { 9 } else { 11 };
                return 1;
            }
        } else {
            let which = if range.bit(&mut chances.is_repeat_third[state]) == 0 {
                1
            } else {
                2 + range.bit(&mut chances.is_repeat_fourth[state])
            };
            self.repeats[..=which].rotate_right(1);
        }
        self.state = if after_literal { 8 } else { 11 };
        chances.repeat_lengths.read(range, place)
    }

    /// Reads one chunk. `start` is where the output this stream may copy from begins.
    fn chunk(
        &mut self,
        data: &[u8],
        size: usize,
        out: &mut Vec<u8>,
        start: usize,
        limit: usize,
    ) -> Result<(), Stop> {
        let mut range = Range::new(data)?;
        let end = out.len() + size;
        while out.len() < end {
            if out.len() >= limit {
                return Err(Stop::Limit);
            }
            let place = (out.len() - start) & self.mask;
            if range.bit(&mut self.chances.is_match[self.state][place]) == 0 {
                let byte = self.literal(&mut range, out, start);
                range.check()?;
                out.push(byte);
                continue;
            }
            let length = self.copy(&mut range, place);
            range.check()?;
            let back = self.repeats[0];
            if back >= out.len() - start {
                return Err(Stop::Invalid("a copy reaches back before the data starts"));
            }
            if length > end - out.len() {
                return Err(Stop::Invalid("a copy runs past the end of its chunk"));
            }
            for _ in 0..length.min(limit - out.len()) {
                out.push(out[out.len() - 1 - back]);
            }
        }
        Ok(())
    }
}

fn lzma2(input: &mut Input, out: &mut Vec<u8>, limit: usize) -> Result<(), Stop> {
    let mut start = out.len();
    let mut decoder: Option<Decoder> = None;
    let mut first = true;
    while input.chunks < MAX_CHUNKS {
        input.chunks += 1;
        let control = input.byte()?;
        if control == 0 {
            return Ok(());
        }
        if control == 1 || control >= 0xe0 {
            start = out.len();
            decoder = None;
        } else if first {
            return Err(Stop::Invalid("its first chunk leans on one before it"));
        }
        first = false;
        if control < 0x80 {
            if control > 2 {
                return Err(Stop::Invalid("a chunk is of no known kind"));
            }
            let size = input.pair()? + 1;
            let rest = &input.data[input.at..];
            let kept = size.min(rest.len()).min(limit - out.len());
            out.extend_from_slice(&rest[..kept]);
            input.take(size)?;
            if kept < size {
                return Err(Stop::Limit);
            }
            continue;
        }
        let size = ((control as usize & 0x1f) << 16 | input.pair()?) + 1;
        let packed = input.pair()? + 1;
        if control >= 0xc0 {
            decoder = Some(Decoder::new(input.byte()?)?);
        }
        let Some(decoder) = &mut decoder else {
            return Err(Stop::Invalid("a chunk comes before the settings it needs"));
        };
        if (0xa0..0xc0).contains(&control) {
            decoder.reset();
        }
        let rest = &input.data[input.at..];
        let whole = rest.len() >= packed;
        let read = decoder.chunk(&rest[..packed.min(rest.len())], size, out, start, limit);
        if !whole && !matches!(read, Err(Stop::Limit)) {
            return Err(Stop::Truncated);
        }
        read?;
        input.at += packed;
    }
    Err(Stop::Invalid("it holds more chunks than any compressor writes"))
}

fn crc64(data: &[u8]) -> u64 {
    const TABLE: [u64; 256] = {
        let mut table = [0u64; 256];
        let mut at = 0;
        while at < 256 {
            let mut value = at as u64;
            let mut bit = 0;
            while bit < 8 {
                value = value >> 1 ^ if value & 1 == 1 { 0xc96c_5795_d787_0f42 } else { 0 };
                bit += 1;
            }
            table[at] = value;
            at += 1;
        }
        table
    };
    !data.iter().fold(u64::MAX, |crc, &byte| crc >> 8 ^ TABLE[(crc as u8 ^ byte) as usize])
}

/// Reads one block, and says whether the check after it agrees. A SHA-256 is not checked.
fn block(input: &mut Input, check: u8, out: &mut Vec<u8>, limit: usize) -> Result<bool, Stop> {
    let from = input.at;
    let mut head = Input { data: input.data, at: from, chunks: 0 };
    let size = (head.byte()? as usize + 1) * 4;
    input.take(size)?;
    let flags = head.byte()?;
    for _ in 0..(flags >> 6 & 1) + (flags >> 7) {
        head.number()?;
    }
    if flags & 3 != 0 || head.number()? != LZMA2 {
        return Err(Stop::Invalid(FILTER));
    }

    let start = out.len();
    lzma2(input, out, limit)?;
    input.pad(from)?;
    let size = if check == 0 { 0 } else { 4 << ((check - 1) / 3) };
    let stored = input.take(size)?;
    Ok(match check {
        1 => stored == crate::png::crc_of(&out[start..]).to_le_bytes(),
        4 => stored == crc64(&out[start..]).to_le_bytes(),
        _ => true,
    })
}

fn streams(input: &mut Input, found: &mut Inflated, limit: usize) -> Result<(), Stop> {
    loop {
        if input.take(MAGIC.len())? != MAGIC {
            return Err(Stop::Invalid("it does not start as xz does"));
        }
        let check = input.take(6)?[1] & 0xf;
        while *input.data.get(input.at).ok_or(Stop::Truncated)? != 0 {
            if !block(input, check, &mut found.output, limit)? && found.error.is_none() {
                found.error = Some("a block's checksum is wrong".to_string());
            }
        }

        // The index, its checksum and the footer, none of which hold anything to read.
        let from = input.at;
        input.byte()?;
        for _ in 0..input.number()? {
            input.number()?;
            input.number()?;
        }
        input.pad(from)?;
        input.take(16)?;

        let rest = &input.data[input.at..];
        let zeros = rest.iter().take_while(|&&byte| byte == 0).count();
        if !rest[zeros..].starts_with(MAGIC) {
            found.trailing = rest.len() - if zeros == rest.len() { zeros } else { 0 };
            return Ok(());
        }
        input.at += zeros;
    }
}

/// Unpacks as much as can be read, up to `limit` bytes of output.
pub fn unpack(data: &[u8], limit: usize) -> Inflated {
    let mut found = Inflated::default();
    match streams(&mut Input { data, at: 0, chunks: 0 }, &mut found, limit) {
        Ok(()) => {}
        Err(Stop::Limit) => found.capped = true,
        Err(Stop::Truncated) => found.error = Some("the stream is cut short".to_string()),
        Err(Stop::Invalid(FILTER)) => found.error = Some(FILTER.to_string()),
        Err(Stop::Invalid(why)) => found.error = Some(format!("the stream is damaged: {why}")),
    }
    found
}

#[cfg(test)]
mod tests;

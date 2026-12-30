//! The macros of an Office file. Their source is kept compressed in streams of a compound file,
//! which is an old document itself, or `vbaProject.bin` in a new one.

use crate::bytes;

pub const MAGIC: &[u8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1";

/// Most bytes of source unpacked for one file, kept or not.
const MAX_SOURCE: usize = 4 << 20;
/// Most sectors of the directory read, at four streams or more in each.
const MAX_FOLDER: usize = 1 << 12;
/// Sector numbers from here on end a chain or stand for no sector.
const NO_SECTOR: usize = 0xffff_fffa;
/// A chunk of source comes to this many bytes at most.
const CHUNK: usize = 4096;

const STREAM: u8 = 2;
const ROOT: u8 = 5;

/// The source of every module that says more than its attributes, one after another.
///
/// shortcut: a file whose source was wiped and only its compiled code left gives nothing, read
/// the compiled code when a challenge needs it.
pub fn source(data: &[u8]) -> Option<Vec<u8>> {
    let file = File::open(data)?;
    // Sound streams never share a sector, so all of them come to less than the file.
    let mut left = data.len();
    let mut unpacked = MAX_SOURCE;
    let mut out = Vec::new();
    for &(start, size) in &file.streams {
        let stream = file.stream(start, size, left);
        left -= stream.len();
        let source = module(&stream, unpacked);
        unpacked -= source.len();
        let is_code = |line: &[u8]| {
            let line = line.trim_ascii();
            !line.is_empty() && !line.starts_with(b"Attribute ")
        };
        if source.split(|&b| b == b'\n').any(is_code) {
            out.extend(source);
        }
    }
    (!out.is_empty()).then_some(out)
}

struct File<'a> {
    data: &'a [u8],
    sector: usize,
    /// The sector after each sector.
    next: Vec<usize>,
    small_sector: usize,
    next_small: Vec<usize>,
    /// What holds the small sectors.
    small: Vec<u8>,
    /// A stream smaller than this is kept in small sectors.
    cutoff: usize,
    /// Where each stream starts, and its size.
    streams: Vec<(usize, usize)>,
}

impl<'a> File<'a> {
    fn open(data: &'a [u8]) -> Option<Self> {
        if !data.starts_with(MAGIC) {
            return None;
        }
        let sector = match data.get(30..32)? {
            [9, 0] => 512,
            [12, 0] => 4096,
            _ => return None,
        };
        let mut file = File {
            data,
            sector,
            next: Vec::new(),
            small_sector: 64,
            next_small: Vec::new(),
            small: Vec::new(),
            cutoff: word(data, 56)?,
            streams: Vec::new(),
        };

        // The table of next sectors is in pieces, listed in the header and then in a chain.
        let most = data.len() / sector;
        let mut listed = words(data.get(76..512)?);
        let mut more = word(data, 68)?;
        while listed.len() < most && let Some(list) = file.at(more) {
            let mut list = words(list);
            more = list.pop()?;
            listed.extend(list);
        }
        listed.truncate(most);
        for place in listed {
            match file.at(place) {
                Some(piece) => file.next.extend(words(piece)),
                // The pieces after it still have to land in their own places.
                None => file.next.resize(file.next.len() + sector / 4, usize::MAX),
            }
        }

        file.next_small = words(&file.sectors(word(data, 60)?, data.len()));
        let folder = file.sectors(word(data, 48)?, MAX_FOLDER * sector);
        for entry in folder.as_chunks::<128>().0 {
            let (start, size) = (word(entry, 116)?, word(entry, 120)?);
            match entry[66] {
                ROOT if file.small.is_empty() => file.small = file.sectors(start, size),
                STREAM => file.streams.push((start, size)),
                _ => {}
            }
        }
        Some(file)
    }

    fn at(&self, place: usize) -> Option<&'a [u8]> {
        if place >= NO_SECTOR {
            return None;
        }
        let start = place.checked_add(1)?.checked_mul(self.sector)?;
        self.data.get(start..start.checked_add(self.sector)?)
    }

    fn sectors(&self, start: usize, size: usize) -> Vec<u8> {
        follow(start, &self.next, size.min(self.data.len()), |place| self.at(place))
    }

    /// Up to `most` bytes of a stream, whose full size says which sectors it is in.
    fn stream(&self, start: usize, size: usize, most: usize) -> Vec<u8> {
        if size >= self.cutoff {
            return self.sectors(start, size.min(most));
        }
        follow(start, &self.next_small, size.min(most), |place| {
            let start = place.checked_mul(self.small_sector)?;
            self.small.get(start..start.checked_add(self.small_sector)?)
        })
    }
}

/// The sectors of a chain, joined, up to `size` bytes, which also ends a chain that loops.
fn follow<'a>(
    mut place: usize,
    next: &[usize],
    size: usize,
    at: impl Fn(usize) -> Option<&'a [u8]>,
) -> Vec<u8> {
    let mut out = Vec::new();
    while out.len() < size && let Some(sector) = at(place) {
        out.extend(sector);
        let Some(&after) = next.get(place) else { break };
        place = after;
    }
    out.truncate(size);
    out
}

fn word(data: &[u8], at: usize) -> Option<usize> {
    let bytes = data.get(at..at + 4)?.try_into().ok()?;
    usize::try_from(u32::from_le_bytes(bytes)).ok()
}

fn words(data: &[u8]) -> Vec<usize> {
    data.as_chunks::<4>().0.iter().map(|&word| u32::from_le_bytes(word) as usize).collect()
}

/// The source a module's stream holds after its compiled code, up to `limit` bytes. It opens with
/// an attribute, whose first eight letters are always kept as they are.
fn module(stream: &[u8], limit: usize) -> Vec<u8> {
    let mut from = 3;
    while let Some(at) = bytes::find(stream, from, b"\0Attribut") {
        if stream[at - 3] == 1 {
            let source = unpack(&stream[at - 2..], limit);
            if !source.is_empty() {
                return source;
            }
        }
        from = at + 1;
    }
    Vec::new()
}

/// Undoes the compression of [MS-OVBA] 2.4.1, as far as it goes.
fn unpack(mut data: &[u8], limit: usize) -> Vec<u8> {
    let mut out = Vec::new();
    while out.len() < limit && let [low, high, rest @ ..] = data {
        let header = u16::from_le_bytes([*low, *high]);
        // Every chunk is marked the same way, so anything else comes after the source.
        if header & 0x7000 != 0x3000 {
            break;
        }
        let (chunk, after) = rest.split_at(rest.len().min((header & 0x0fff) as usize + 1));
        data = after;
        if header & 0x8000 == 0 {
            out.extend(chunk);
            continue;
        }
        if unpack_chunk(chunk, &mut out).is_none() {
            break;
        }
    }
    out.truncate(limit);
    out
}

fn unpack_chunk(chunk: &[u8], out: &mut Vec<u8>) -> Option<()> {
    let start = out.len();
    let mut bytes = chunk.iter().copied();
    while let Some(kinds) = bytes.next() {
        for kind in 0..8 {
            let Some(byte) = bytes.next() else { return Some(()) };
            let so_far = out.len() - start;
            if so_far >= CHUNK {
                return None;
            }
            if kinds >> kind & 1 == 0 {
                out.push(byte);
                continue;
            }
            // How far back and how long, with more bits for the first the more there is.
            let copy = u16::from_le_bytes([byte, bytes.next()?]);
            let bits = so_far.next_power_of_two().trailing_zeros().max(4);
            let back = usize::from(copy >> (16 - bits)) + 1;
            let length = usize::from(copy & (0xffff >> bits)) + 3;
            if back > so_far {
                return None;
            }
            for _ in 0..length.min(CHUNK - so_far) {
                out.push(out[out.len() - back]);
            }
        }
    }
    Some(())
}

#[cfg(test)]
mod tests;

//! tar, as the list of files in it. Nothing in one is packed, so each is a stretch of the archive.

use crate::json::{push_field, push_number};

const BLOCK: usize = 512;
const MAX_ENTRIES: usize = 1 << 16;
/// Longest name read, which can come from anywhere in the archive.
const MAX_NAME: usize = 4096;

#[derive(Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub offset: usize,
    /// What the header says, which can run past the end of the archive.
    pub size: usize,
}

/// A number in octal, or in plain bytes after a first one of 0x80.
fn number(field: &[u8]) -> Option<usize> {
    if let [0x80, rest @ ..] = field {
        return rest.iter().try_fold(0usize, |sum, &b| sum.checked_mul(256)?.checked_add(b as usize));
    }
    let text = std::str::from_utf8(field).ok()?;
    usize::from_str_radix(text.trim_matches(['\0', ' ']), 8).ok()
}

/// Whether a block is a file's header, which its own checksum says.
pub fn is_header(block: &[u8]) -> bool {
    let Some(block) = block.get(..BLOCK) else {
        return false;
    };
    let sum: usize = block.iter().map(|&b| b as usize).sum();
    let field: usize = block[148..156].iter().map(|&b| b as usize).sum();
    // The checksum is taken with its own field full of spaces.
    block[0] != 0 && number(&block[148..156]) == Some(sum - field + 8 * b' ' as usize)
}

fn text(field: &[u8]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end.min(MAX_NAME)]).into_owned()
}

/// The value of one of a pax header's records, each `length key=value` and a line feed.
fn pax<'a>(mut records: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let mut found = None;
    while let Some(space) = records.iter().position(|&b| b == b' ') {
        let length: usize = std::str::from_utf8(&records[..space]).ok()?.parse().ok()?;
        let record = records.get(space + 1..length)?;
        if let Some(value) = record.strip_prefix(key).and_then(|rest| rest.strip_prefix(b"=")) {
            found = Some(value.strip_suffix(b"\n").unwrap_or(value));
        }
        records = &records[length..];
    }
    found
}

/// Every file in an archive that holds anything. Blocks that are not headers are stepped over, so
/// one spoiled header, or the two empty blocks that end an archive, hide nothing after them.
pub fn read(data: &[u8]) -> Vec<Entry> {
    let mut out = Vec::new();
    if !is_header(data) {
        return out;
    }

    let (mut long_name, mut long_size) = (None, None);
    let mut at = 0;
    while at + BLOCK <= data.len() && out.len() < MAX_ENTRIES {
        let header = &data[at..at + BLOCK];
        at += BLOCK;
        if !is_header(header) {
            continue;
        }
        let kind = header[156];
        let size = match kind {
            // Links, devices and folders have no data, whatever they say.
            b'1'..=b'6' => 0,
            b'L' | b'K' | b'x' | b'g' => number(&header[124..136]).unwrap_or(0),
            _ => long_size.take().or(number(&header[124..136])).unwrap_or(0),
        };
        let body = &data[at..at.saturating_add(size).min(data.len())];
        match kind {
            b'L' => long_name = Some(text(body)),
            b'x' => {
                long_name = pax(body, b"path").map(text).or(long_name);
                long_size = pax(body, b"size")
                    .and_then(|value| std::str::from_utf8(value).ok()?.parse().ok());
            }
            b'K' | b'g' => {}
            _ => {
                let name = long_name.take().unwrap_or_else(|| {
                    let name = text(&header[..100]);
                    if header[257..].starts_with(b"ustar\0") && header[345] != 0 {
                        format!("{}/{name}", text(&header[345..500]))
                    } else {
                        name
                    }
                });
                long_size = None;
                if size > 0 {
                    out.push(Entry { name, offset: at, size });
                }
            }
        }
        at = at.saturating_add(size.div_ceil(BLOCK).saturating_mul(BLOCK)).min(data.len());
    }
    out
}

/// What [`read`] finds, as JSON.
pub fn json(data: &[u8]) -> String {
    let mut out = String::from("[");
    for entry in read(data) {
        if out.len() > 1 {
            out.push(',');
        }
        out.push('{');
        push_field(&mut out, "name", &entry.name);
        out.push(',');
        push_number(&mut out, "offset", entry.offset);
        out.push(',');
        push_number(&mut out, "size", entry.size);
        out.push('}');
    }
    out.push(']');
    out
}

#[cfg(test)]
mod tests;

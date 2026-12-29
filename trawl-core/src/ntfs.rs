//! NTFS disk images, as the list of files in them: also the streams a folder never lists, and
//! deleted files whose record is still there.

use crate::json::{push_field, push_u64};
use std::collections::HashMap;
use std::ops::Range;

pub const MAGIC: &[u8] = b"\xeb\x52\x90NTFS    ";
const MAX_ENTRIES: usize = 1 << 14;
/// Longest path given, once a folder has taken it past this.
const MAX_NAME: usize = 1024;
const MAX_FOLDERS: usize = 32;
/// Most stretches given, all files together.
const MAX_SPANS: usize = 1 << 18;
const ROOT: u64 = 5;
/// The first records are the file system's own.
const OWN: u64 = 16;
/// The low 48 bits of a reference are a record's number, and the rest how often it was reused.
const NUMBER: u64 = (1 << 48) - 1;

const NAME: u64 = 0x30;
const DATA: u64 = 0x80;
const END: u64 = 0xffff_ffff;

#[derive(Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    /// The stream's own name, empty for what a file normally holds.
    pub stream: String,
    /// What the record says, which can be more than the image holds.
    pub size: u64,
    /// Where its data is, in order.
    pub spans: Spans,
    /// Why its data cannot be read.
    pub shut: Option<&'static str>,
}

struct Volume {
    cluster: u64,
    record: usize,
    table: u64,
}

/// Stretches of the image, each an offset and a length. One with no offset reads as zeros.
type Spans = Vec<(Option<usize>, u64)>;

/// A stretch of clusters. One that starts nowhere is a hole, which reads as zeros.
struct Run {
    start: Option<u64>,
    length: u64,
}

fn le(data: &[u8], at: usize, width: usize) -> Option<u64> {
    let bytes = data.get(at..)?.get(..width)?;
    Some(bytes.iter().rev().fold(0, |sum, &b| sum << 8 | b as u64))
}

fn volume(data: &[u8]) -> Option<Volume> {
    if !data.starts_with(MAGIC) {
        return None;
    }
    // Past 128, a size is a power of two instead of a count.
    let power = |byte: u64| 1u64.checked_shl(256 - byte as u32);
    let sector = le(data, 11, 2)?;
    let cluster = match le(data, 13, 1)? {
        count @ 0..=128 => count,
        byte => power(byte)?,
    }
    .checked_mul(sector)?;
    let record = match le(data, 64, 1)? {
        count @ 0..=127 => count.checked_mul(cluster)?,
        byte => power(byte)?,
    };
    let sound = cluster.is_power_of_two()
        && (256..=1 << 21).contains(&cluster)
        && record.is_power_of_two()
        && (512..=1 << 16).contains(&record);
    let table = le(data, 48, 8)?.checked_mul(cluster)?;
    sound.then_some(Volume { cluster, record: record as usize, table })
}

/// Whether a file opens as an NTFS volume whose sizes make sense.
pub fn is_volume(data: &[u8], _: usize) -> bool {
    volume(data).is_some()
}

/// The last two bytes of each sector of a record, and where the list that keeps them has them.
fn moved(record: &[u8]) -> Vec<(usize, usize)> {
    let Some(list) = le(record, 4, 2) else {
        return Vec::new();
    };
    let list = list as usize;
    (1..=record.len() / 512)
        .map(|sector| (512 * sector - 2, list + 2 * sector))
        .filter(|&(to, from)| {
            from + 2 <= record.len() && record[to..to + 2] == record[list..list + 2]
        })
        .collect()
}

/// A record, with the last two bytes of each sector put back.
fn record(data: &[u8], at: usize, size: usize) -> Option<Vec<u8>> {
    let mut record = data.get(at..)?.get(..size)?.to_vec();
    if !record.starts_with(b"FILE") {
        return None;
    }
    for (to, from) in moved(&record) {
        record.copy_within(from..from + 2, to);
    }
    Some(record)
}

fn attributes(record: &[u8]) -> Vec<(usize, u64, &[u8])> {
    let mut out = Vec::new();
    let mut at = le(record, 20, 2).unwrap_or(0) as usize;
    while let (Some(kind), Some(length)) = (le(record, at, 4), le(record, at + 4, 4)) {
        let Some(attribute) = record[at..].get(..length as usize) else {
            break;
        };
        if kind == END || length < 24 {
            break;
        }
        out.push((at, kind, attribute));
        at += length as usize;
    }
    out
}

fn utf16(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes.as_chunks::<2>().0.iter().map(|&b| u16::from_le_bytes(b)).collect();
    String::from_utf16_lossy(&units)
}

fn is_resident(attribute: &[u8]) -> bool {
    attribute[8] == 0
}

/// Where the value of an attribute kept in its record is, inside the attribute.
fn value(attribute: &[u8]) -> Option<(usize, &[u8])> {
    let start = le(attribute, 20, 2)? as usize;
    let length = le(attribute, 16, 4)? as usize;
    Some((start, attribute.get(start..)?.get(..length)?))
}

fn runs(attribute: &[u8]) -> Vec<Run> {
    let mut out = Vec::new();
    let mut at = le(attribute, 32, 2).unwrap_or(0) as usize;
    let mut cluster = 0i64;
    while let Some(&head) = attribute.get(at) {
        let (wide, moved) = ((head & 15) as usize, (head >> 4) as usize);
        if !(1..=8).contains(&wide) || moved > 8 {
            break;
        }
        let (Some(length), Some(step)) =
            (le(attribute, at + 1, wide), le(attribute, at + 1 + wide, moved))
        else {
            break;
        };
        let start = if moved == 0 {
            None
        } else {
            // Each start is a signed step from the one before.
            let unused = 64 - 8 * moved as u32;
            let next = cluster.checked_add((step << unused) as i64 >> unused);
            let Some(next) = next.filter(|&next| next >= 0) else {
                break;
            };
            cluster = next;
            Some(next as u64)
        };
        out.push(Run { start, length });
        at += 1 + wide + moved;
    }
    out
}

/// Where a run starts in the image, and how much of it the image holds.
fn held(data: &[u8], volume: &Volume, start: u64, length: u64) -> (usize, u64) {
    let from = start.saturating_mul(volume.cluster).min(data.len() as u64);
    (from as usize, length.saturating_mul(volume.cluster).min(data.len() as u64 - from))
}

/// Where the value of an attribute kept in the record at `at` is, around the sector ends.
fn resident_spans(data: &[u8], at: usize, size: usize, value: Range<usize>) -> Spans {
    let mut out = Vec::new();
    let mut push = |from: usize, length: usize| {
        if length > 0 {
            out.push((Some(at + from), length as u64));
        }
    };
    let mut done = value.start;
    for (to, from) in moved(&data[at..at + size]) {
        let (first, last) = (to.max(done), (to + 2).min(value.end));
        if first < last {
            push(done, first - done);
            push(from + first - to, last - first);
            done = last;
        }
    }
    push(done, value.end.saturating_sub(done));
    out
}

/// Where data kept outside its record is. It is short when the image or its runs are.
fn stored_spans(data: &[u8], volume: &Volume, runs: Vec<Run>, size: u64, written: u64) -> Spans {
    let mut out = Vec::new();
    let mut left = written;
    for Run { start, length } in runs {
        let want = length.saturating_mul(volume.cluster).min(left);
        if want == 0 {
            break;
        }
        let (from, there) = match start {
            Some(start) => {
                let (from, there) = held(data, volume, start, length);
                (Some(from), there.min(want))
            }
            None => (None, want),
        };
        if there > 0 {
            out.push((from, there));
        }
        if there < want {
            return out;
        }
        left -= want;
    }
    if left == 0 && size > written {
        out.push((None, size - written));
    }
    out
}

fn is_unnamed(attribute: &[u8]) -> bool {
    attribute[9] == 0
}

/// Where each record is, with its number.
fn table(data: &[u8], volume: &Volume) -> Vec<(u64, usize)> {
    let first = usize::try_from(volume.table).ok().and_then(|at| record(data, at, volume.record));
    let first = first.unwrap_or_default();
    let most = data.len() / volume.record;
    let mut out = Vec::new();
    // shortcut: a table in so many pieces that its list outgrew the first record is read in part,
    // read the attribute list when an image needs it.
    for (_, kind, attribute) in attributes(&first) {
        if kind != DATA || is_resident(attribute) || !is_unnamed(attribute) {
            continue;
        }
        let size = volume.record as u64;
        let mut before = 0u64;
        for Run { start, length } in runs(attribute) {
            let (from, piece) = held(data, volume, start.unwrap_or(u64::MAX), length);
            let mut number = before.div_ceil(size);
            while out.len() < most && (number + 1) * size <= before + piece {
                out.push((number, from + (number * size - before) as usize));
                number += 1;
            }
            before = before.saturating_add(length.saturating_mul(volume.cluster)).min(1 << 62);
        }
    }
    out
}

/// Names, each with a reference to the folder it is in, by the reference of its own record. A
/// reference is a record's number and, above it, how often the record had been used.
type Names = HashMap<u64, (String, u64)>;

fn path(names: &Names, file: u64) -> String {
    let Some((name, folder)) = names.get(&file) else {
        return format!("record {}", file & NUMBER);
    };
    let (mut path, mut folder) = (name.clone(), *folder);
    for _ in 0..MAX_FOLDERS {
        match names.get(&folder) {
            Some((name, next)) if folder & NUMBER != ROOT && path.len() < MAX_NAME => {
                path = format!("{name}/{path}");
                folder = *next;
            }
            _ => break,
        }
    }
    path
}

/// An attribute in a record: where the record is, and where the attribute is in it.
type Place = (usize, Range<usize>);

/// The runs of a file, those in its first record and then those in others, by the cluster of the
/// file each starts at.
fn all_runs(data: &[u8], volume: &Volume, first: Place, mut rest: Vec<(u64, Place)>) -> Vec<Run> {
    rest.sort_by_key(|&(from, _)| from);
    rest.insert(0, (0, first));
    let mut out = Vec::new();
    let mut next = 0u64;
    for (from, (at, inside)) in rest {
        if from != next || out.len() > MAX_SPANS {
            break;
        }
        let Some(record) = record(data, at, volume.record) else {
            break;
        };
        let more = runs(&record[inside]);
        next = more.iter().fold(next, |sum, run| sum.saturating_add(run.length));
        out.extend(more);
    }
    out
}

/// Every stream that holds anything, but for the file system's own.
pub fn read(data: &[u8]) -> Vec<Entry> {
    let Some(volume) = volume(data) else {
        return Vec::new();
    };
    let mut names = Names::new();
    let mut found = Vec::new();
    let mut rest: HashMap<(u64, String), Vec<(u64, Place)>> = HashMap::new();
    let mut kept = 0;
    for (number, at) in table(data, &volume) {
        let Some(record) = record(data, at, volume.record) else {
            continue;
        };
        let deleted = le(&record, 22, 2).unwrap_or(0) & 1 == 0;
        // What does not fit in a file's record goes on in others, which refer to the first.
        let owner = match le(&record, 32, 8).unwrap_or(0) {
            0 => {
                // Deleting a file counts as a use, and what refers to it keeps the count before.
                let used = le(&record, 16, 2).unwrap_or(0).saturating_sub(deleted as u64);
                used << 48 | number & NUMBER
            }
            first => first,
        };
        for (inside, kind, attribute) in attributes(&record) {
            if kind == NAME && is_resident(attribute) {
                let Some((_, value)) = value(attribute) else {
                    continue;
                };
                let (Some(folder), Some(&[length, space])) = (le(value, 0, 8), value.get(64..66))
                else {
                    continue;
                };
                // The short name kept for DOS is a second one.
                let name = value.get(66..66 + 2 * length as usize);
                if let (Some(name), false) = (name, space == 2) {
                    names.entry(owner).or_insert_with(|| (utf16(name), folder));
                }
            }
            if kind != DATA || kept >= MAX_ENTRIES {
                continue;
            }
            let start = le(attribute, 10, 2).unwrap_or(0) as usize;
            let stream = attribute.get(start..start + 2 * attribute[9] as usize);
            let stream = utf16(stream.unwrap_or_default());
            if owner & NUMBER < OWN && (stream.is_empty() || stream.starts_with('$')) {
                continue;
            }
            let mut entry =
                Entry { name: String::new(), stream, size: 0, spans: Vec::new(), shut: None };
            let mut stored = None;
            if is_resident(attribute) {
                let Some((start, value)) = value(attribute) else {
                    continue;
                };
                let start = inside + start;
                entry.size = value.len() as u64;
                entry.spans = resident_spans(data, at, volume.record, start..start + value.len());
            } else {
                let (Some(from), Some(size), Some(flags)) =
                    (le(attribute, 16, 8), le(attribute, 48, 8), le(attribute, 12, 2))
                else {
                    continue;
                };
                let place = (at, inside..inside + attribute.len());
                if from > 0 {
                    rest.entry((owner, entry.stream)).or_default().push((from, place));
                    kept += 1;
                    continue;
                }
                entry.size = size;
                if flags & 0x4000 != 0 {
                    entry.shut = Some("encrypted by Windows");
                } else if flags & 0xff != 0 {
                    entry.shut = Some("compressed by NTFS, which Trawl does not read");
                } else {
                    // Past what was ever written, a file reads as zeros, whatever its clusters
                    // held before.
                    stored = Some((place, le(attribute, 56, 8).unwrap_or(size).min(size)));
                }
            }
            if entry.size > 0 {
                found.push((owner, deleted, entry, stored));
                kept += 1;
            }
        }
    }
    let mut given = 0;
    found
        .into_iter()
        .map(|(owner, deleted, mut entry, stored)| {
            if let Some((first, written)) = stored {
                let rest = rest.remove(&(owner, entry.stream.clone())).unwrap_or_default();
                let runs = all_runs(data, &volume, first, rest);
                let spans = stored_spans(data, &volume, runs, entry.size, written);
                if spans.len() > MAX_SPANS - given {
                    entry.shut = Some("in more pieces than Trawl follows");
                } else {
                    given += spans.len();
                    entry.spans = spans;
                }
            }
            entry.name = path(&names, owner);
            if !entry.stream.is_empty() {
                entry.name = format!("{}:{}", entry.name, entry.stream);
            }
            if deleted {
                entry.name.push_str(" (deleted)");
            }
            entry
        })
        .collect()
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
        push_field(&mut out, "stream", &entry.stream);
        out.push(',');
        push_u64(&mut out, "size", entry.size);
        out.push_str(",\"spans\":[");
        for (at, (from, length)) in entry.spans.iter().enumerate() {
            let comma = if at > 0 { "," } else { "" };
            let from = from.map_or("null".to_string(), |from| from.to_string());
            out.push_str(&format!("{comma}[{from},{length}]"));
        }
        out.push(']');
        if let Some(shut) = entry.shut {
            out.push(',');
            push_field(&mut out, "shut", shut);
        }
        out.push('}');
    }
    out.push(']');
    out
}

#[cfg(test)]
mod tests;

//! Text a .NET program joins from pieces. Its strings sit in one table, in any order, often
//! encoded and among decoys, and the code that joins them says which ones count and how.

use std::cell::Cell;
use std::collections::HashMap;

use super::MAX_BUILT;
use crate::bytes;
use crate::mantis::encodings::{base64, hex};

/// Longest piece read, in UTF-16 units.
const MAX_PIECE: usize = 4096;
/// Most bytes of its strings read while following one program's code.
const MAX_LOADED: usize = 16 << 20;
/// Most fields remembered in one program.
const MAX_FIELDS: usize = 1 << 16;
/// Most places tried as the start of the metadata.
const MAX_ROOTS: usize = 16;
/// Most times one text is thought to be encoded over.
const MAX_LAYERS: usize = 8;

const LOAD_TEXT: u8 = 0x72;
const LOAD_FIELD: u8 = 0x7b;
const LOAD_STATIC: u8 = 0x7e;
const STORE_FIELD: u8 = 0x7d;
const STORE_STATIC: u8 = 0x80;
const NEW_ARRAY: u8 = 0x8d;
const CALL: u8 = 0x28;

/// Every text joined from two pieces or more that holds a flag, as it stands or in hex or base64.
///
/// shortcut: only constants, and fields given one constant, are read as pieces, and only `dup`
/// arrays of up to 127, add locals, `+=` and what a method returns when a challenge needs them.
pub fn joined(data: &[u8]) -> Vec<Vec<u8>> {
    let Some(texts) = texts(data) else {
        return Vec::new();
    };
    let fields = fields(data);
    let left = Cell::new(MAX_LOADED);
    let piece = |at: usize| -> Option<(String, usize)> {
        // An instance's own field is loaded from `this`.
        let at = if data.get(at..at + 2)? == [0x02, LOAD_FIELD] { at + 1 } else { at };
        let token = token(data, at + 1)?;
        let text = match data[at] {
            LOAD_TEXT => token,
            LOAD_FIELD | LOAD_STATIC => (*fields.get(&token)?)?,
            _ => return None,
        };
        let units = units_at(texts, text)?;
        left.set(left.get().checked_sub(units.len() + 1)?);
        Some((utf16(units)?, at + 5))
    };
    let mut found: Vec<Vec<u8>> = Vec::new();
    for at in 0..data.len() {
        if found.len() == MAX_BUILT || left.get() == 0 {
            break;
        }
        let text = match data[at] {
            NEW_ARRAY => array(data, at, &piece),
            LOAD_TEXT | LOAD_FIELD | LOAD_STATIC => arguments(data, at, &piece),
            _ => None,
        };
        let Some(text) = text else { continue };
        if holds_flag(text.as_bytes()) && !found.iter().any(|one| *one == text.as_bytes()) {
            found.push(text.into_bytes());
        }
    }
    found
}

/// The pieces loaded from `at` up to a call, joined. An argument of another call can come before
/// them, so each load is tried as the first.
fn arguments(
    data: &[u8],
    at: usize,
    piece: &impl Fn(usize) -> Option<(String, usize)>,
) -> Option<String> {
    let (mut text, mut end) = piece(at)?;
    // `String.Concat` takes four at most, and more go in an array.
    for _ in 1..4 {
        let (next, after) = piece(end)?;
        text.push_str(&next);
        end = after;
        if data.get(end) == Some(&CALL) {
            return Some(text);
        }
    }
    None
}

/// The array made at `at`, joined, when every one of its items is a known text.
fn array(
    data: &[u8],
    at: usize,
    piece: &impl Fn(usize) -> Option<(String, usize)>,
) -> Option<String> {
    let count = match data[..at] {
        [.., 0x1f, count @ 9..=0x7f] => count,
        [.., small @ 0x18..=0x1e] => small - 0x16,
        _ => return None,
    };
    let mut at = at + 5;
    let mut text = String::new();
    for index in 0..count {
        // A copy of the array, then the place in it.
        at += match (index, data.get(at..at + 3)?) {
            (0..=8, [0x25, place, _]) if *place == 0x16 + index => 2,
            (9.., [0x25, 0x1f, place]) if *place == index => 3,
            _ => return None,
        };
        let (next, end) = piece(at)?;
        text.push_str(&next);
        if data.get(end) != Some(&0xa2) {
            return None;
        }
        at = end + 1;
    }
    Some(text)
}

/// The constant each field is given, by its token, or none for one given two.
fn fields(data: &[u8]) -> HashMap<usize, Option<usize>> {
    let mut fields: HashMap<usize, Option<usize>> = HashMap::new();
    for at in 0..data.len().saturating_sub(9) {
        if data[at] != LOAD_TEXT || !matches!(data[at + 5], STORE_FIELD | STORE_STATIC) {
            continue;
        }
        let (Some(text), Some(field)) = (token(data, at + 1), token(data, at + 6)) else {
            continue;
        };
        let room = fields.len() < MAX_FIELDS || fields.contains_key(&field);
        if text >> 24 == 0x70 && field >> 24 == 0x04 && room {
            fields
                .entry(field)
                .and_modify(|known| *known = known.filter(|&one| one == text))
                .or_insert(Some(text));
        }
    }
    fields
}

fn token(data: &[u8], at: usize) -> Option<usize> {
    let bytes = data.get(at..at + 4)?.try_into().ok()?;
    usize::try_from(u32::from_le_bytes(bytes)).ok()
}

/// The table of the program's strings, `#US` in its metadata.
fn texts(data: &[u8]) -> Option<&[u8]> {
    let next = |from: usize| bytes::find(data, from, b"BSJB");
    std::iter::successors(next(0), |&at| next(at + 4))
        .take(MAX_ROOTS)
        .find_map(|root| texts_in(&data[root..]))
}

fn texts_in(metadata: &[u8]) -> Option<&[u8]> {
    let mut at = 16usize.checked_add(token(metadata, 12)?)?;
    let streams = metadata.get(at.checked_add(2)?)?;
    at += 4;
    for _ in 0..*streams {
        let (offset, size) = (token(metadata, at)?, token(metadata, at + 4)?);
        let name = metadata.get(at + 8..)?;
        let length = name.iter().take(32).position(|&b| b == 0)?;
        if &name[..length] == b"#US" {
            return metadata.get(offset..offset.checked_add(size)?);
        }
        at += 8 + (length / 4 + 1) * 4;
    }
    None
}

/// The string a token names, in UTF-16: its length comes first, and a flag byte last.
fn units_at(texts: &[u8], token: usize) -> Option<&[u8]> {
    if token >> 24 != 0x70 {
        return None;
    }
    let entry = texts.get(token & 0xff_ffff..)?;
    let (length, start) = match *entry {
        [first @ 0..=0x7f, ..] => (usize::from(first), 1),
        [first @ 0x80..=0xbf, second, ..] => (usize::from(first & 0x3f) << 8 | usize::from(second), 2),
        _ => return None,
    };
    if length > MAX_PIECE * 2 + 1 {
        return None;
    }
    entry.get(start..start + length)
}

fn utf16(units: &[u8]) -> Option<String> {
    let units: Vec<u16> = units
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| u16::from_le_bytes(pair))
        .collect();
    String::from_utf16(&units).ok()
}

fn holds_flag(text: &[u8]) -> bool {
    let mut layer = text.to_vec();
    for _ in 0..MAX_LAYERS {
        if !bytes::flag_candidates(&layer).is_empty() {
            return true;
        }
        match hex(&layer).or_else(|| base64(&layer)) {
            Some(next) => layer = next,
            None => return false,
        }
    }
    false
}

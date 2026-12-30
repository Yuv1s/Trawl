//! Messages written in characters nobody sees: zero-width ones, Unicode tags, variation
//! selectors, and the spaces and tabs at the ends of lines. Also text a program puts together
//! in its code, or joins or checks in pieces, which no search of the file's bytes would meet.
//!
//! The cover around them reads perfectly well, so nothing about it says there is more. Every
//! reading here is a guess at someone's alphabet, and is kept only when it comes out as text
//! or as a file.

use std::collections::BTreeMap;

use crate::binary;
use crate::bytes;
use crate::inflate::pack;
use crate::json::{push_field, push_number};
use crate::mantis::plainness;

mod dotnet;
pub mod macros;

pub struct Hidden {
    pub method: &'static str,
    pub bytes: Vec<u8>,
}

/// Longest text looked through. A cover is something a person can paste.
const MAX_INPUT: usize = 4 << 20;

/// Fewest characters a message can have. Shorter ones turn up by chance.
const MIN_MESSAGE: usize = 4;

/// Characters that take no room on screen and are easy to leave in a text unseen.
fn zero_width(c: char) -> bool {
    matches!(
        c,
        '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{feff}'
    )
}

/// The alphabet the most used tool writes with, in order. A short message need not use all
/// four, so what is present does not give it away.
const USUAL: [char; 4] = ['\u{200c}', '\u{200d}', '\u{202c}', '\u{feff}'];

/// Fewest bytes stored side by side that are looked at as text.
const MIN_STORED: usize = 8;

/// Most stored bytes tried as text, since each is tried under every key.
const MAX_STORED: usize = 1 << 16;

/// Most texts taken from one program.
const MAX_BUILT: usize = 64;

/// Most comparisons looked at in one program, since each asks every segment for its address.
const MAX_COMPARED: usize = 4096;

/// Longest piece a program is thought to compare at once.
const MAX_PIECE: usize = 64;

/// Everything hidden in a text, at most one reading for each way of hiding it, or every text
/// a program builds in its code, or joins or checks in pieces, or an Office file's macros.
pub fn read(data: &[u8]) -> Vec<Hidden> {
    if let Some(bytes) = macros::source(data) {
        return vec![Hidden { method: "the macros of an Office file", bytes }];
    }
    if data.contains(&0) {
        if !data.starts_with(b"\x7fELF") && !data.starts_with(b"MZ") {
            return Vec::new();
        }
        let mut found = in_code(data);
        found.extend(in_pieces(data));
        found.extend(
            dotnet::joined(data)
                .into_iter()
                .map(|bytes| Hidden { method: "the pieces a .NET program joins", bytes }),
        );
        return found;
    }
    let text = String::from_utf8_lossy(&data[..data.len().min(MAX_INPUT)]);

    [
        ("zero-width characters", in_zero_width(&text)),
        ("Unicode tag characters", in_tags(&text)),
        ("variation selectors", in_selectors(&text)),
        ("stegsnow whitespace", in_snow(&text)),
        ("trailing whitespace", in_line_ends(&text)),
    ]
    .into_iter()
    .filter_map(|(method, found)| found.map(|bytes| Hidden { method, bytes }))
    .collect()
}

/// What `read` finds, as a JSON list of each method and size, then the messages end to end.
pub fn packed(data: &[u8]) -> Vec<u8> {
    let mut meta = String::from("[");
    let mut messages = Vec::new();
    for hidden in read(data) {
        if meta.len() > 1 {
            meta.push(',');
        }
        meta.push('{');
        push_field(&mut meta, "method", hidden.method);
        meta.push(',');
        push_number(&mut meta, "size", hidden.bytes.len());
        meta.push('}');
        messages.extend(hidden.bytes);
    }
    meta.push(']');
    pack(&meta, messages)
}

/// Whether bytes are a message rather than the wrong alphabet. Marks that only alternate, as
/// they do in Persian or Arabic, come out as the same one or two letters over and over.
fn is_message(data: &[u8]) -> bool {
    if bytes::identify(data).is_some() {
        return true;
    }
    let Ok(text) = std::str::from_utf8(data) else {
        return false;
    };
    let length = text.chars().count();
    let ascii = text.chars().filter(char::is_ascii).count();
    let mut distinct: Vec<char> = text.chars().collect();
    distinct.sort_unstable();
    distinct.dedup();
    length >= MIN_MESSAGE
        && ascii * 5 >= length * 4
        && distinct.len() > 2
        && !text.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
}

/// Whether bytes read as words or hold a flag. Seven bits are printable three times in four, so
/// a reading made of them, or of one bit a line, needs more than printing to be believed.
fn reads_well(data: &[u8]) -> bool {
    is_message(data) && (plainness(data) >= 0.45 || !bytes::flag_candidates(data).is_empty())
}

/// The reading most like text, and the first of those that tie.
fn best(readings: impl IntoIterator<Item = Vec<u8>>) -> Option<Vec<u8>> {
    readings
        .into_iter()
        .filter(|bytes| is_message(bytes))
        .map(|bytes| (plainness(&bytes), bytes))
        .reduce(|best, next| if next.0 > best.0 { next } else { best })
        .map(|(_, bytes)| bytes)
}

/// Digits read `width` at a time, most significant first. What is left over is dropped.
fn numbers(digits: &[u8], radix: u32, width: usize) -> impl Iterator<Item = u32> + '_ {
    digits
        .chunks_exact(width)
        .map(move |group| group.iter().fold(0, |sum, &digit| sum * radix + u32::from(digit)))
}

/// Digits as a string of bytes, when every number fits in one.
fn as_bytes(digits: &[u8], radix: u32, width: usize) -> Option<Vec<u8>> {
    numbers(digits, radix, width).map(|n| u8::try_from(n).ok()).collect()
}

/// Digits as UTF-16, which is how a script in a browser sees a string.
fn as_utf16(digits: &[u8], radix: u32, width: usize) -> Option<Vec<u8>> {
    let units: Option<Vec<u16>> =
        numbers(digits, radix, width).map(|n| u16::try_from(n).ok()).collect();
    String::from_utf16(&units?).ok().map(String::into_bytes)
}

/// Digits it takes to write every number below `limit`.
fn width_for(limit: u32, radix: u32) -> usize {
    let (mut width, mut reach) = (1, radix);
    while reach < limit {
        reach *= radix;
        width += 1;
    }
    width
}

fn digits_in(symbols: &[char], alphabet: &[char]) -> Option<Vec<u8>> {
    symbols
        .iter()
        .map(|c| alphabet.iter().position(|a| a == c).map(|at| at as u8))
        .collect()
}

/// Every reading of symbols that stand for the digits of `alphabet`.
fn in_alphabet(symbols: &[char], alphabet: &[char]) -> Vec<Vec<u8>> {
    let radix = alphabet.len() as u32;
    let Some(digits) = digits_in(symbols, alphabet) else {
        return Vec::new();
    };
    let mut out = vec![
        as_bytes(&digits, radix, width_for(256, radix)),
        as_utf16(&digits, radix, width_for(65536, radix)),
    ];
    if radix == 2 {
        out.push(as_bytes(&digits, 2, 7).filter(|bytes| reads_well(bytes)));
    }
    out.into_iter().flatten().collect()
}

/// Binary numbers of any length, with a third symbol between them.
fn separated(symbols: &[char], separator: char, bits: [char; 2]) -> Option<Vec<u8>> {
    let text: Option<String> = symbols
        .split(|&c| c == separator)
        .filter(|group| !group.is_empty())
        .map(|group| {
            let digits = digits_in(group, &bits).filter(|digits| digits.len() <= 21)?;
            char::from_u32(numbers(&digits, 2, digits.len()).next()?)
        })
        .collect();
    text.map(String::into_bytes)
}

fn in_zero_width(text: &str) -> Option<Vec<u8>> {
    let all: Vec<char> = text.chars().filter(|&c| zero_width(c)).collect();
    // A mark at the very start usually says how the file is encoded, and may not.
    let marked = text.starts_with('\u{feff}');
    let runs = [&all[usize::from(marked)..], &all[..]];

    best(runs.into_iter().take(1 + usize::from(marked)).flat_map(|symbols| {
        let mut alphabet = symbols.to_vec();
        alphabet.sort_unstable();
        alphabet.dedup();
        if alphabet.len() < 2 {
            return Vec::new();
        }

        // That tool skips any other mark the cover held already.
        let usual: Vec<char> = symbols.iter().copied().filter(|c| USUAL.contains(c)).collect();
        let mut out = in_alphabet(&usual, &USUAL);
        out.extend(in_alphabet(symbols, &alphabet));
        if let [a, b, c] = alphabet[..] {
            for (separator, x, y) in [(a, b, c), (b, a, c), (c, a, b)] {
                out.extend(separated(symbols, separator, [x, y]));
                out.extend(separated(symbols, separator, [y, x]));
            }
        }
        alphabet.reverse();
        out.extend(in_alphabet(symbols, &alphabet));
        out
    }))
}

/// ASCII moved up to where no font draws it. The flags of England, Scotland and Wales are
/// spelled the same way, after a black flag, and hide nothing.
fn in_tags(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut in_flag = false;
    for c in text.chars() {
        match c {
            '\u{e0020}'..='\u{e007e}' if !in_flag => out.push((u32::from(c) - 0xe0000) as u8),
            '\u{e0000}'..='\u{e007f}' => {}
            _ => in_flag = c == '\u{1f3f4}',
        }
    }
    best([out])
}

/// A byte for each variation selector, of which there are 256. An emoji carries one at most,
/// so only two or more together count, and not the emoji's own one doubled.
fn in_selectors(text: &str) -> Option<Vec<u8>> {
    let byte = |c: char| match c {
        '\u{fe00}'..='\u{fe0f}' => Some((u32::from(c) - 0xfe00) as u8),
        '\u{e0100}'..='\u{e01ef}' => Some((u32::from(c) - 0xe0100 + 16) as u8),
        _ => None,
    };
    let mut out = Vec::new();
    let mut run = Vec::new();
    for c in text.chars().chain([' ']) {
        match byte(c) {
            Some(b) => run.push(b),
            None => {
                if run.len() > 1 && run.iter().any(|b| !matches!(b, 14 | 15)) {
                    out.append(&mut run);
                }
                run.clear();
            }
        }
    }
    best([out])
}

/// The whitespace each line ends with.
fn line_ends(text: &str) -> impl Iterator<Item = &str> {
    text.lines().map(|line| &line[line.trim_end().len()..])
}

/// What `stegsnow` appends when it is given no password and told not to compress: up to seven
/// spaces for three bits, lowest first, with tabs between. A tab on its own opens the message.
fn in_snow(text: &str) -> Option<Vec<u8>> {
    let mut ends = text
        .lines()
        .map(|line| &line[line.trim_end_matches([' ', '\t']).len()..])
        .skip_while(|end| !end.starts_with('\t'));
    let first = &ends.next()?[1..];

    let mut bits = Vec::new();
    for end in std::iter::once(first).chain(ends) {
        let mut runs = end.split('\t').peekable();
        while let Some(run) = runs.next() {
            if run.len() > 7 || !run.bytes().all(|b| b == b' ') {
                return None;
            }
            if !run.is_empty() || runs.peek().is_some() {
                bits.extend([0, 1, 2].map(|bit| (run.len() >> bit & 1) as u8));
            }
        }
    }
    best(as_bytes(&bits, 2, 8))
}

/// Two kinds of space as the two bits, or a space at the end of a line as one bit and none as
/// the other. A file of nothing but spaces is all line end.
fn in_line_ends(text: &str) -> Option<Vec<u8>> {
    let symbols: Vec<char> = line_ends(text).flat_map(str::chars).collect();
    let mut kinds = symbols.clone();
    kinds.sort_unstable();
    kinds.dedup();

    let mut out = Vec::new();
    if let [a, b] = kinds[..] {
        let readings = [[a, b], [b, a]].into_iter().flat_map(|bits| in_alphabet(&symbols, &bits));
        // A handful of stray tabs and spaces can spell a few printable bytes.
        out.extend(readings.filter(|bytes| bytes.len() >= 8 || reads_well(bytes)));
    }
    for spaced in [true, false] {
        let bits: Vec<u8> = line_ends(text).map(|end| u8::from(end.is_empty() != spaced)).collect();
        let readings = [8, 7].into_iter().filter_map(|width| as_bytes(&bits, 2, width));
        out.extend(readings.filter(|bytes| reads_well(bytes)));
    }
    best(out)
}

/// A constant that an x86 instruction writes at an offset from a register.
struct Store {
    length: usize,
    register: u8,
    offset: i32,
    width: usize,
    value: [u8; 8],
}

/// The `mov [register + offset], constant` that `code` opens with, if it does.
///
/// shortcut: text moved through a register is not read, nor is text stored by an index or
/// eight bytes at a time from r8 to r15, add them when a challenge needs one.
fn store(code: &[u8]) -> Option<Store> {
    let prefix = matches!(code.first()?, 0x48 | 0x66);
    let mut at = usize::from(prefix);
    let (width, constant) = match (code[0], *code.get(at)?) {
        (0x48, 0xc7) => (8, 4),
        (0x66, 0xc7) => (2, 2),
        (0xc7, _) => (4, 4),
        (0xc6, _) => (1, 1),
        _ => return None,
    };
    let form = *code.get(at + 1)?;
    let (reach, register) = (form >> 6, form & 7);
    if form & 0x38 != 0 || reach == 3 || (reach == 0 && register == 5) {
        return None;
    }
    at += 2;
    if register == 4 {
        // The stack pointer takes a byte more, and 0x24 says nothing is added to it.
        if *code.get(at)? != 0x24 {
            return None;
        }
        at += 1;
    }
    let offset = match reach {
        0 => 0,
        1 => i32::from(*code.get(at)? as i8),
        _ => i32::from_le_bytes(code.get(at..at + 4)?.try_into().ok()?),
    };
    at += [0, 1, 4][usize::from(reach)];
    let written = code.get(at..at + constant)?;
    // Only the eight-byte store is wider than its constant, and it extends the sign.
    let mut value = [if written[constant - 1] & 0x80 == 0 { 0 } else { 0xff }; 8];
    value[..constant].copy_from_slice(written);
    Some(Store { length: at + constant, register, offset, width, value })
}

/// Text a program writes into memory a piece at a time, as it stands or under a one-byte XOR.
fn in_code(data: &[u8]) -> Vec<Hidden> {
    let mut found: Vec<Hidden> = Vec::new();
    let mut tried = 0;
    let mut at = 0;
    while at < data.len() && tried < MAX_STORED && found.len() < MAX_BUILT {
        let mut written = BTreeMap::new();
        let mut register = None;
        while let Some(store) = store(&data[at..]) {
            let moved = register.is_some_and(|register| register != store.register);
            if moved || written.len() == MAX_STORED {
                break;
            }
            register = Some(store.register);
            written.insert(store.offset, (store.width, store.value));
            at += store.length;
        }
        if register.is_none() {
            at += 1;
        }
        let written: Vec<_> = written.into_iter().collect();
        for run in written.chunk_by(|a, b| i64::from(a.0) + a.1.0 as i64 == i64::from(b.0)) {
            if tried >= MAX_STORED || found.len() == MAX_BUILT {
                break;
            }
            let mut bytes = stored(run);
            bytes.truncate(MAX_STORED);
            if bytes.len() < MIN_STORED {
                continue;
            }
            tried += bytes.len();
            if let Some(hidden) = unmasked(&bytes)
                && !found.iter().any(|one| one.bytes == hidden.bytes)
            {
                found.push(hidden);
            }
        }
    }
    found
}

/// The bytes a run of stores spells: one for each, when none holds more, or all they wrote.
fn stored(run: &[(i32, (usize, [u8; 8]))]) -> Vec<u8> {
    let single = run.iter().all(|(_, (width, value))| value[1..*width].iter().all(|&b| b == 0));
    let mut bytes: Vec<u8> = run
        .iter()
        .flat_map(|(_, (width, value))| &value[..if single { 1 } else { *width }])
        .copied()
        .collect();
    // What sits beside the text is often a counter set to zero.
    while bytes.last() == Some(&0) {
        bytes.pop();
    }
    bytes.drain(..bytes.iter().take_while(|&&b| b == 0).count());
    bytes
}

/// Stored bytes as text. A flag under any key comes first, since a masked one can still look
/// like words, and hex under one key is often hex under the next.
fn unmasked(bytes: &[u8]) -> Option<Hidden> {
    // Under some key `entries[index]` and `des_menu` are shaped like flags, so what is mostly
    // letters already has to come out with a tag that is known.
    let letters = bytes.iter().filter(|b| b.is_ascii_alphanumeric() || b" _\0".contains(b)).count();
    let words = letters * 3 >= bytes.len() * 2;
    let under = |key: u8| -> Vec<u8> { bytes.iter().map(|b| b ^ key).collect() };
    let hidden = |key: u8| Hidden {
        method: if key == 0 { "program code" } else { "program code under a one-byte XOR" },
        bytes: under(key),
    };
    let has_flag = |key: &u8| {
        let text = under(*key);
        let flags = if *key != 0 && words {
            bytes::flag_candidates_for_tags(&text, &[])
        } else {
            bytes::flag_candidates(&text)
        };
        (is_message(&text) && !flags.is_empty())
            || from_hex(&text).is_some_and(|hex| !bytes::flag_candidates(&hex).is_empty())
    };
    if let Some(key) = (0..=255).find(has_flag) {
        return Some(hidden(key));
    }
    if reads_well(bytes) {
        return Some(hidden(0));
    }
    (0..=255)
        .filter_map(|key| Some((plainness(&from_hex(&under(key))?), key)))
        .reduce(|best, next| if next.0 > best.0 { next } else { best })
        .map(|(_, key)| hidden(key))
}

/// The message that text is hex for, with or without spaces between the pairs.
fn from_hex(text: &[u8]) -> Option<Vec<u8>> {
    let digits: Vec<u8> = text
        .iter()
        .filter(|&&b| b != b' ')
        .map(|&b| char::from(b).to_digit(16).map(|digit| digit as u8))
        .collect::<Option<_>>()?;
    if digits.len() < 2 * MIN_STORED || !digits.len().is_multiple_of(2) {
        return None;
    }
    as_bytes(&digits, 16, 2).filter(|bytes| is_message(bytes))
}

/// Flags a program checks a piece at a time, as `strncmp(input + 8, "piece", 5)` does. The
/// pieces can lie in the file in any order, and the offsets say which one is right.
///
/// shortcut: only the calls GCC makes in 64-bit ELF files built without optimisation are read,
/// and only the first piece a function compares at each offset, add more when a challenge needs it.
fn in_pieces(data: &[u8]) -> Vec<Hidden> {
    let mut segments = binary::read(data).map(|binary| binary.segments).unwrap_or_default();
    segments.retain(|segment| segment.kind == "LOAD");
    let shift = |from: u64, to: u64, at: u64, size: u64| {
        at.checked_sub(from).filter(|&inside| inside < size).and_then(|inside| to.checked_add(inside))
    };
    // Every function has its own stack, so the same place in another is another input.
    let mut function = 0;
    let compared = (0..data.len()).filter_map(|at| {
        if data[at..].starts_with(&[0x55, 0x48, 0x89, 0xe5]) {
            function = at;
        }
        comparison(data, at).map(|found| (function, found))
    });
    let pieces = compared.take(MAX_COMPARED).filter_map(|(function, found)| {
        let (input, offset, length, reach, next) = found;
        let address = segments.iter().find_map(|s| shift(s.offset, s.address, next, s.file_size))?;
        let target = address.checked_add_signed(reach)?;
        let start = segments.iter().find_map(|s| shift(s.address, s.offset, target, s.file_size))?;
        let piece = data.get(usize::try_from(start).ok()?..)?.get(..length)?;
        piece.iter().all(|b| (b' '..=b'~').contains(b)).then_some(((function, input), offset, piece))
    });
    let mut inputs: BTreeMap<_, BTreeMap<usize, &[u8]>> = BTreeMap::new();
    for (input, offset, piece) in pieces {
        inputs.entry(input).or_default().entry(offset).or_insert(piece);
    }
    let mut found: Vec<Hidden> = Vec::new();
    for pieces in inputs.into_values() {
        let pieces: Vec<_> = pieces.into_iter().collect();
        for run in pieces.chunk_by(|a, b| a.0 + a.1.len() == b.0).filter(|run| run.len() > 1) {
            let bytes: Vec<u8> = run.iter().flat_map(|(_, piece)| *piece).copied().collect();
            if !bytes::flag_candidates(&bytes).is_empty()
                && found.len() < MAX_BUILT
                && !found.iter().any(|one| one.bytes == bytes)
            {
                found.push(Hidden { method: "the pieces a program checks", bytes });
            }
        }
    }
    found
}

/// What is compared when the address of a constant is loaded at `at`, just after a length: how
/// the input is reached, the offset in it, the length, and how far past `next` the constant is.
fn comparison(data: &[u8], at: usize) -> Option<(&[u8], usize, usize, i64, u64)> {
    let &[0x48, 0x8d, form, a, b, c, d] = data.get(at..at + 7)? else {
        return None;
    };
    let (before, &[0xba, length, 0, 0, 0]) = data[..at].split_last_chunk::<5>()? else {
        return None;
    };
    if form & 0xc7 != 5 || length == 0 || usize::from(length) > MAX_PIECE {
        return None;
    }
    let (before, offset) = match before {
        [before @ .., 0x48, 0x83, 0xc0, offset @ 0..=0x7f] => (before, usize::from(*offset)),
        // A longer offset takes four bytes, and no flag needs more than two of them.
        [before @ .., 0x48, 0x05, low, high, 0, 0] => {
            (before, usize::from(u16::from_le_bytes([*low, *high])))
        }
        _ => (before, 0),
    };
    // The input is an array on the stack, or a pointer kept there, near or far.
    let input = match before {
        [.., 0x48, 0x8d | 0x8b, 0x45, _] => 4,
        [.., 0x48, 0x8d | 0x8b, 0x85, _, _, _, _] => 7,
        _ => return None,
    };
    let reach = i64::from(i32::from_le_bytes([a, b, c, d]));
    Some((&before[before.len() - input..], offset, usize::from(length), reach, at as u64 + 7))
}

#[cfg(test)]
mod tests;

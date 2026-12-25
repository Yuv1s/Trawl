//! Code 128, Code 39 and EAN barcodes, read along the rows and columns of a picture.

use super::Tones;

/// Bar and space widths of Code 128's symbols, by value.
#[rustfmt::skip]
const CODE_128: [&[u8; 6]; 106] = [
    b"212222", b"222122", b"222221", b"121223", b"121322", b"131222", b"122213", b"122312", b"132212",
    b"221213", b"221312", b"231212", b"112232", b"122132", b"122231", b"113222", b"123122", b"123221",
    b"223211", b"221132", b"221231", b"213212", b"223112", b"312131", b"311222", b"321122", b"321221",
    b"312212", b"322112", b"322211", b"212123", b"212321", b"232121", b"111323", b"131123", b"131321",
    b"112313", b"132113", b"132311", b"211313", b"231113", b"231311", b"112133", b"112331", b"132131",
    b"113123", b"113321", b"133121", b"313121", b"211331", b"231131", b"213113", b"213311", b"213131",
    b"311123", b"311321", b"331121", b"312113", b"312311", b"332111", b"314111", b"221411", b"431111",
    b"111224", b"111422", b"121124", b"121421", b"141122", b"141221", b"112214", b"112412", b"122114",
    b"122411", b"142112", b"142211", b"241211", b"221114", b"413111", b"241112", b"134111", b"111242",
    b"121142", b"121241", b"114212", b"124112", b"124211", b"411212", b"421112", b"421211", b"212141",
    b"214121", b"412121", b"111143", b"111341", b"131141", b"114113", b"114311", b"411113", b"411311",
    b"113141", b"114131", b"311141", b"411131", b"211412", b"211214", b"211232",
];
const STOP: &[u8; 7] = b"2331112";

const LETTERS_39: &[u8; 44] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-. $/+%*";
/// Which of Code 39's nine bars and spaces are wide, the first in the top bit.
#[rustfmt::skip]
const CODE_39: [u16; 44] = [
    0x034, 0x121, 0x061, 0x160, 0x031, 0x130, 0x070, 0x025, 0x124, 0x064, 0x109, 0x049, 0x148, 0x019,
    0x118, 0x058, 0x00d, 0x10c, 0x04c, 0x01c, 0x103, 0x043, 0x142, 0x013, 0x112, 0x052, 0x007, 0x106,
    0x046, 0x016, 0x181, 0x0c1, 0x1c0, 0x091, 0x190, 0x0d0, 0x085, 0x184, 0x0c4, 0x0a8, 0x0a2, 0x08a,
    0x02a, 0x094,
];

/// Widths of EAN's digits, and which of the first six are turned round for each leading digit.
const EAN: [&[u8; 4]; 10] = [
    b"3211", b"2221", b"2122", b"1411", b"1132", b"1231", b"1114", b"1312", b"1213", b"3112",
];
const LEADING: [u16; 10] = [
    0, 0b001011, 0b001101, 0b001110, 0b010011, 0b011001, 0b011100, 0b010101, 0b010110, 0b011010,
];

/// How far runs are from a pattern, in modules, or nothing when they are not that pattern.
fn off_by(runs: &[usize], pattern: &[u8]) -> Option<f32> {
    let modules: usize = pattern.iter().map(|&w| (w - b'0') as usize).sum();
    let unit = runs.iter().sum::<usize>() as f32 / modules as f32;
    let mut off = 0.0;
    for (&run, &width) in runs.iter().zip(pattern) {
        let by = (run as f32 / unit - (width - b'0') as f32).abs();
        if by > 0.8 {
            return None;
        }
        off += by;
    }
    (runs.len() == pattern.len() && off < modules as f32 * 0.25).then_some(off)
}

fn closest<const N: usize>(runs: &[usize], patterns: &[&[u8; N]]) -> Option<usize> {
    let ranked = patterns
        .iter()
        .enumerate()
        .filter_map(|(i, &p)| Some((off_by(runs, p)?, i)));
    ranked.min_by(|a, b| a.0.total_cmp(&b.0)).map(|(_, i)| i)
}

/// Far more than a scanner reads.
const LONGEST: usize = 250;

fn code_128(runs: &[usize], left: &mut usize) -> Option<Vec<u8>> {
    let start = 103 + closest(runs.get(..6)?, &CODE_128[103..])?;
    let mut values = vec![start];
    let mut rest = &runs[6..];
    while off_by(rest.get(..7)?, STOP).is_none() {
        if values.len() == LONGEST {
            return None;
        }
        *left = left.checked_sub(CODE_128.len())?;
        values.push(closest(&rest[..6], &CODE_128)?);
        rest = &rest[6..];
    }
    let check = values.pop()?;
    let sum = values
        .iter()
        .enumerate()
        .map(|(i, &v)| v * i.max(1))
        .sum::<usize>();
    if values.len() < 2 || sum % 103 != check {
        return None;
    }

    let mut out = Vec::new();
    let mut set = start - 103;
    let mut shifted = false;
    for &value in &values[1..] {
        let now = if shifted { 1 - set } else { set };
        shifted = false;
        match (now, value) {
            (2, 0..=99) => out.extend(format!("{value:02}").bytes()),
            (0, 64..=95) => out.push(value as u8 - 64),
            (_, 0..=95) => out.push(value as u8 + 32),
            (0 | 1, 98) => shifted = true,
            (0 | 1, 99) => set = 2,
            (0 | 2, 100) => set = 1,
            (1 | 2, 101) => set = 0,
            (_, 103..) => return None,
            // The function codes speak to the scanner.
            _ => {}
        }
    }
    Some(out)
}

fn code_39(runs: &[usize], left: &mut usize) -> Option<Vec<u8>> {
    let letter = |nine: &[usize]| {
        let mut sorted = [0; 9];
        sorted.copy_from_slice(nine);
        sorted.sort();
        // Three are wide, by two to three times before the picture's own rounding.
        let (narrow, wide) = (
            sorted[..6].iter().sum::<usize>(),
            sorted[6..].iter().sum::<usize>(),
        );
        let apart = sorted[6] > sorted[5] && (narrow * 8..=narrow * 20).contains(&(wide * 10));
        if !apart || sorted[8] > sorted[6] * 2 || sorted[5] > sorted[0] * 3 {
            return None;
        }
        let wide = nine
            .iter()
            .fold(0, |bits, &run| bits << 1 | (run >= sorted[6]) as u16);
        CODE_39
            .iter()
            .position(|&code| code == wide)
            .map(|i| LETTERS_39[i])
    };
    if letter(runs.get(..9)?)? != b'*' {
        return None;
    }
    let mut out = Vec::new();
    for ten in runs[9..].as_chunks::<10>().0.iter() {
        *left = left.checked_sub(CODE_39.len())?;
        match letter(&ten[1..])? {
            b'*' => return (out.len() > 1).then(|| full_ascii(&out).unwrap_or(out)),
            other => out.push(other),
        }
    }
    None
}

/// Code 39 spells small letters and most marks as a sign and a letter. None when this text does
/// not, or has a sign that stands for itself.
fn full_ascii(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut small = false;
    let mut text = text.iter();
    while let Some(&byte) = text.next() {
        if !b"$/+%".contains(&byte) {
            out.push(byte);
            continue;
        }
        let place = text.next()?.checked_sub(b'A').filter(|&place| place < 26)?;
        small |= byte == b'+';
        out.push(match (byte, place) {
            (b'+', _) => b'a' + place,
            (b'$', _) => place + 1,
            (b'/', 0..=14) => b'!' + place,
            (b'/', 25) => b':',
            (b'%', 0..=4) => 27 + place,
            (b'%', 5..=9) => b';' + place - 5,
            (b'%', 10..=14) => b'[' + place - 10,
            (b'%', 15..=19) => b'{' + place - 15,
            (b'%', 20) => 0,
            (b'%', 21) => b'@',
            (b'%', 22) => b'`',
            (b'%', 23..=25) => 127,
            _ => return None,
        });
    }
    small.then_some(out)
}

fn ean(runs: &[usize]) -> Option<Vec<u8>> {
    [6usize, 4].into_iter().find_map(|half| {
        let runs = runs.get(..half * 8 + 11)?;
        let unit = runs.iter().sum::<usize>() as f32 / (half * 14 + 11) as f32;
        let (left, right) = (3 + half * 4, 8 + half * 4);
        let guards = runs[..3]
            .iter()
            .chain(&runs[left..right])
            .chain(&runs[right + half * 4..]);
        if guards
            .into_iter()
            .any(|&run| (run as f32 / unit - 1.0).abs() > 0.6)
        {
            return None;
        }
        let mut digits = Vec::new();
        let mut turned = 0u16;
        for four in runs[3..left]
            .as_chunks::<4>()
            .0
            .iter()
            .chain(runs[right..].as_chunks::<4>().0.iter().take(half))
        {
            let back = [four[3], four[2], four[1], four[0]];
            let ahead = closest(four, &EAN).map(|d| (off_by(four, EAN[d]), d));
            let behind = closest(&back, &EAN).map(|d| (off_by(&back, EAN[d]), d));
            let second = match (ahead, behind) {
                (Some(a), Some(b)) => b.0 < a.0,
                (None, None) => return None,
                (a, _) => a.is_none(),
            };
            turned = turned << 1 | second as u16;
            digits.push(if second { behind?.1 } else { ahead?.1 });
        }
        // The right half is never turned round, nor is any of the short kind.
        if half == 6 {
            if turned & 63 != 0 {
                return None;
            }
            digits.insert(0, LEADING.iter().position(|&l| l == turned >> 6)?);
        } else if turned != 0 {
            return None;
        }
        let sum: usize = digits
            .iter()
            .rev()
            .enumerate()
            .map(|(i, d)| d * (1 + i % 2 * 2))
            .sum();
        sum.is_multiple_of(10)
            .then(|| digits.iter().map(|&d| b'0' + d as u8).collect())
    })
}

/// The barcodes along one line, which starts with a light run.
fn along(runs: &[usize], left: &mut usize) -> Vec<Code> {
    let mut out = Vec::new();
    for at in (1..runs.len()).step_by(2) {
        let bars = &runs[at..];
        // Every kind wants a clear stretch before it, and noise has none.
        if bars.len() < 27 || runs[at - 1] < bars[..3].iter().sum::<usize>() {
            continue;
        }
        // No space inside a Code 128 is wider than four modules.
        let clear = runs[at - 1] * 11 >= bars[..6].iter().sum::<usize>() * 5;
        let read = (clear.then(|| code_128(bars, left)).flatten())
            .map(|text| ("Code 128 barcode", text))
            .or_else(|| code_39(bars, left).map(|text| ("Code 39 barcode", text)))
            .or_else(|| ean(bars).map(|text| ("EAN barcode", text)));
        out.extend(read);
    }
    out
}

const LINES: usize = 80;

/// The kind of a barcode and what it says.
type Code = (&'static str, Vec<u8>);

/// Barcodes lying square to the picture, whichever way up, as far as the `left` patterns go.
pub fn read(tones: &Tones, left: &mut usize) -> Vec<Code> {
    // Each with the last line it was on, and whether that was true of the line before.
    let mut seen: Vec<(Code, usize, bool)> = Vec::new();
    let mut count = 0;
    for sideways in [false, true] {
        let (lines, long) = if sideways {
            (tones.width, tones.height)
        } else {
            (tones.height, tones.width)
        };
        // A gap, so the last line down is not beside the first across.
        count += 1;
        for line in (0..lines).step_by(lines.div_ceil(LINES)) {
            count += 1;
            let dark = |i: usize| {
                tones.dark[if sideways {
                    i * tones.width + line
                } else {
                    line * tones.width + i
                }]
            };
            // The edge of the picture is as good as a clear stretch.
            let mut runs = vec![long];
            let mut was = false;
            for i in 0..long {
                if dark(i) == was {
                    *runs.last_mut().unwrap() += 1;
                } else {
                    was = !was;
                    runs.push(1);
                }
            }
            if was {
                runs.push(0);
            }
            *runs.last_mut().unwrap() += long;
            let mut found = along(&runs, left);
            runs.reverse();
            found.extend(along(&runs, left));
            for code in found {
                if seen.len() == 256 {
                    seen.retain(|&(_, last, twice)| twice || last + 1 >= count);
                }
                let room = seen.len() < 256;
                match seen.iter_mut().find(|(other, ..)| *other == code) {
                    Some((_, last, twice)) => {
                        *twice |= *last + 1 == count;
                        *last = count;
                    }
                    None if room => seen.push((code, count, false)),
                    None => {}
                }
            }
        }
    }
    // One line can be read wrong, or be a chance.
    seen.into_iter()
        .filter(|&(.., twice)| twice)
        .map(|(code, ..)| code)
        .collect()
}

#[cfg(test)]
pub mod tests;

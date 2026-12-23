//! What two files of one shape make together.

use crate::pixels::Raster;
use crate::{bytes, cuttlefish};

/// Bytes read from the places two files differ.
const DIFFERING: usize = 1 << 20;
/// Bytes the pixel sweep reads for each combination, the same as for a file by itself.
const SWEEP_BYTES: usize = 4096;
/// Too few bytes read as text by chance.
const TEXT_AT_LEAST: usize = 16;

pub struct Made {
    pub how: &'static str,
    /// Kept for a flag, and not for what it looks like.
    pub flag: bool,
    pub bytes: Vec<u8>,
}

fn xor(a: u8, b: u8) -> u8 {
    a ^ b
}

type Way = fn(u8, u8) -> u8;

const WAYS: [(&str, Way); 2] = [("XOR", xor), ("minus", u8::wrapping_sub)];

/// Whether `data` holds a configured flag that is not `known`.
fn flag_beyond(data: &[u8], tags: &[String], known: impl Fn(&str) -> bool) -> bool {
    bytes::scan_flags(data, tags, true).found.iter().any(|flag| !known(&flag.text))
}

fn new_flag(data: &[u8], tags: &[String], seen: &[&str]) -> bool {
    flag_beyond(data, tags, |flag| seen.contains(&flag))
}

/// Whether `whole` is `part` with letters added.
fn within(part: &str, whole: &str) -> bool {
    let mut rest = whole.chars();
    part.chars().all(|letter| rest.any(|other| other == letter))
}

/// The bytes two files differ in, read each way that spells a flag.
fn differing(
    pairs: impl Iterator<Item = (u8, u8)>,
    tags: &[String],
    seen: &[&str],
) -> Option<Made> {
    let (a, b): (Vec<u8>, Vec<u8>) = pairs.filter(|(a, b)| a != b).take(DIFFERING).unzip();
    let joined = |way: Way| a.iter().zip(&b).map(|(&a, &b)| way(a, b)).collect();
    let streams: [Vec<u8>; 3] = [
        joined(xor),
        joined(u8::wrapping_sub),
        joined(|a, b| b.wrapping_sub(a)),
    ];
    // A flag one file holds whole comes out short of the letters the other happens to share.
    let short = |flag: &str| seen.iter().any(|whole| within(flag, whole));
    [a, b]
        .into_iter()
        .find(|stream| flag_beyond(stream, tags, short))
        .or_else(|| streams.into_iter().find(|stream| new_flag(stream, tags, seen)))
        .map(|bytes| Made { how: "differ", flag: true, bytes })
}

/// How busy a picture is: how many horizontal neighbours differ, and by how much on average,
/// going the short way round 256.
fn busyness(width: usize, height: usize, pixel: impl Fn(usize) -> [u8; 3]) -> (f64, f64) {
    let (mut differ, mut step) = (0u64, 0u64);
    for row in 0..height {
        for x in 1..width {
            let (left, here) = (pixel(row * width + x - 1), pixel(row * width + x));
            if left == here {
                continue;
            }
            differ += 1;
            for (l, h) in left.into_iter().zip(here) {
                let gap = l.abs_diff(h);
                step += u64::from(gap.min(gap.wrapping_neg()));
            }
        }
    }
    let neighbours = ((width - 1) * height).max(1) as f64;
    (differ as f64 / neighbours, step as f64 / neighbours)
}

fn bmp(width: usize, height: usize, pixel: impl Fn(usize) -> [u8; 3]) -> Vec<u8> {
    let stride = (width * 3).next_multiple_of(4);
    let size = 54 + stride * height;
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(b"BM");
    for field in [size as u32, 0, 54, 40, width as u32, height as u32] {
        out.extend_from_slice(&field.to_le_bytes());
    }
    out.extend_from_slice(&[1, 0, 24, 0]);
    out.resize(54, 0);
    for row in (0..height).rev() {
        for x in 0..width {
            let [r, g, b] = pixel(row * width + x);
            out.extend_from_slice(&[b, g, r]);
        }
        out.resize(54 + stride * (height - row), 0);
    }
    out
}

/// Two pictures of one size, as whichever of their XOR and their difference shows something.
///
/// Unrelated pictures combine into something at least as busy as the busier of the two, so one
/// plainer than their average means they share something.
pub fn images(a: &Raster, b: &Raster, tags: &[String], seen: &[&str]) -> Option<Made> {
    if (a.width, a.declared_height) != (b.width, b.declared_height) {
        return None;
    }
    let (width, height) = (a.width, a.height.min(b.height));
    let count = width * height;
    let rgb = |image: &Raster, at: usize| -> [u8; 3] {
        [image.rgba[at * 4], image.rgba[at * 4 + 1], image.rgba[at * 4 + 2]]
    };
    if (0..count).all(|at| rgb(a, at) == rgb(b, at)) {
        return None;
    }

    let values = (0..count).flat_map(|at| rgb(a, at).into_iter().zip(rgb(b, at)));
    if let Some(made) = differing(values, tags, seen) {
        return Some(made);
    }

    let combined = |way: fn(u8, u8) -> u8| {
        move |at: usize| {
            let (a, b) = (rgb(a, at), rgb(b, at));
            [way(a[0], b[0]), way(a[1], b[1]), way(a[2], b[2])]
        }
    };
    let (a_differ, a_step) = busyness(width, height, |at| rgb(a, at));
    let (b_differ, b_step) = busyness(width, height, |at| rgb(b, at));
    let plainest = WAYS
        .into_iter()
        .map(|(how, way)| (how, way, busyness(width, height, combined(way))))
        .filter(|(_, _, (differ, step))| {
            // One flat colour is a change of brightness, with nothing in it to see.
            *differ > 0.0
                && (*differ < 0.75 * (a_differ + b_differ) / 2.0
                    || *step < 0.5 * (a_step + b_step) / 2.0)
        })
        .min_by(|x, y| x.2.1.total_cmp(&y.2.1));
    if let Some((how, way, _)) = plainest {
        return Some(Made { how, flag: false, bytes: bmp(width, height, combined(way)) });
    }

    WAYS.into_iter().find_map(|(how, way)| {
        let pixel = combined(way);
        let rgba: Vec<u8> = (0..count)
            .flat_map(|at| {
                let [r, g, b] = pixel(at);
                [r, g, b, 255]
            })
            .collect();
        cuttlefish::sweep_naming(&rgba, width, height, false, SWEEP_BYTES, tags)
            .iter()
            .flat_map(|candidate| &candidate.flags)
            .any(|flag| new_flag(flag.as_bytes(), tags, seen))
            .then(|| Made { how, flag: true, bytes: bmp(width, height, pixel) })
    })
}

/// Two files of one length, when their XOR is a file, text or a flag.
pub fn files(a: &[u8], b: &[u8], tags: &[String], seen: &[&str]) -> Option<Made> {
    if a.len() != b.len() || a == b {
        return None;
    }
    let made: Vec<u8> = a.iter().zip(b).map(|(a, b)| a ^ b).collect();
    // One of them is all zeros.
    if made == a || made == b {
        return None;
    }
    let text = made.len() >= TEXT_AT_LEAST && bytes::printable_ratio(&made, made.len()) >= 0.85;
    if text || bytes::identify(&made).is_some() || new_flag(&made, tags, seen) {
        return Some(Made { how: "XOR", flag: false, bytes: made });
    }
    differing(a.iter().copied().zip(b.iter().copied()), tags, seen)
}

#[cfg(test)]
mod tests;

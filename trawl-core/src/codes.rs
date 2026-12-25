//! QR codes and barcodes in a picture, also those drawn in one colour or one bit of it.

mod barcode;
mod qr;

use crate::json::{push_field, push_number};

/// A picture in two tones.
struct Tones {
    width: usize,
    height: usize,
    dark: Vec<bool>,
}

/// A code's text, what kind of code it was and where in the picture it showed.
pub struct Found {
    pub kind: &'static str,
    pub place: String,
    pub text: Vec<u8>,
}

const CODES_KEPT: usize = 64;
/// Points looked up to place squares that may be a QR code's corners, and patterns held against
/// bars, in one file and for one look at it. Anyone can draw a picture full of either.
const LOOKUPS: usize = 200_000_000;
const LOOKUPS_AT_ONCE: usize = 10_000_000;
/// Pixels read from one picture's bit planes.
// shortcut: past 16 megapixels the top bits go unread, raise it if a real picture needs them.
const PLANE_PIXELS: usize = 400_000_000;

/// A picture as it looks, and with its specks taken out when that shows nothing.
fn look(
    rgba: &[u8],
    width: usize,
    height: usize,
    place: &str,
    left: &mut [usize; 2],
) -> Vec<Found> {
    let mut tones = by_brightness(rgba, width, height);
    let mut out = Vec::new();
    add(&mut tones, place, left, &mut out);
    if out.is_empty() {
        add(&mut tones.settled(), place, left, &mut out);
    }
    out
}

fn add(tones: &mut Tones, place: &str, left: &mut [usize; 2], out: &mut Vec<Found>) {
    if !tones.dark.contains(&true) || !tones.dark.contains(&false) {
        return;
    }
    // Light on dark is as common as dark on light where only one bit is drawn on.
    for _ in 0..2 {
        let had = left.map(|left| left.min(LOOKUPS_AT_ONCE));
        let mut now = had;
        let squares = qr::read(tones, &mut now[0]).into_iter();
        let bars = barcode::read(tones, &mut now[1]);
        for (left, spent) in left.iter_mut().zip([had[0] - now[0], had[1] - now[1]]) {
            *left -= spent;
        }
        for (kind, text) in squares.map(|text| ("QR code", text)).chain(bars) {
            if out.len() < CODES_KEPT && !out.iter().any(|found| found.text == text) {
                out.push(Found {
                    kind,
                    place: place.to_string(),
                    text,
                });
            }
        }
        tones.dark.iter_mut().for_each(|dark| *dark = !*dark);
    }
}

/// Splits a picture where its brightness falls into two groups most cleanly (Otsu, 1979), as it
/// would look on white.
fn by_brightness(rgba: &[u8], width: usize, height: usize) -> Tones {
    let grey: Vec<u8> = rgba
        .as_chunks::<4>()
        .0
        .iter()
        .map(|p| {
            let on_white = |c: u8| (c as u32 * p[3] as u32 + 255 * (255 - p[3] as u32)) / 255;
            ((on_white(p[0]) * 77 + on_white(p[1]) * 150 + on_white(p[2]) * 29) >> 8) as u8
        })
        .collect();
    let mut counts = [0usize; 256];
    grey.iter().for_each(|&g| counts[g as usize] += 1);
    let sum = |range: &[usize]| {
        range
            .iter()
            .enumerate()
            .map(|(g, &n)| g as f64 * n as f64)
            .sum::<f64>()
    };
    let (all, whole) = (grey.len() as f64, sum(&counts));
    let (mut below, mut under) = (0.0, 0.0);
    let mut best = (0.0, 0);
    for (level, &count) in counts.iter().enumerate() {
        below += count as f64;
        under += level as f64 * count as f64;
        if below == 0.0 || below == all {
            continue;
        }
        let apart = under / below - (whole - under) / (all - below);
        let score = below * (all - below) * apart * apart;
        if score > best.0 {
            best = (score, level);
        }
    }
    Tones {
        width,
        height,
        dark: grey.iter().map(|&g| g as usize <= best.1).collect(),
    }
}

/// Every code in a picture whose bits mean nothing, being lossy.
pub fn in_photo(rgba: &[u8], width: usize, height: usize) -> Vec<Found> {
    if width == 0 || rgba.len() < width * height * 4 {
        return Vec::new();
    }
    let rgba = &rgba[..width * height * 4];
    look(rgba, width, height, "the picture", &mut [LOOKUPS; 2])
}

/// Every code in a picture: as it looks, then in each bit of each colour.
pub fn in_picture(rgba: &[u8], width: usize, height: usize, has_alpha: bool) -> Vec<Found> {
    if width == 0 || rgba.len() < width * height * 4 {
        return Vec::new();
    }
    let rgba = &rgba[..width * height * 4];
    let mut left = [LOOKUPS; 2];
    let mut out = look(rgba, width, height, "the picture", &mut left);
    let mut planes: Vec<(usize, u8)> = Vec::new();
    // The low bits first, where a change shows least.
    for (bit, channel) in (0..8).flat_map(|bit| (0..3 + has_alpha as usize).map(move |c| (bit, c)))
    {
        let at = |p: &[u8], (channel, bit): (usize, u8)| p[channel] >> bit & 1 == 0;
        let plane = (channel, bit);
        let repeats = |&other: &(usize, u8)| {
            let turned = at(rgba, plane) != at(rgba, other);
            rgba.as_chunks::<4>()
                .0
                .iter()
                .all(|p| (at(p, plane) != at(p, other)) == turned)
        };
        if (planes.len() + 1) * width * height > PLANE_PIXELS {
            break;
        }
        if planes.iter().any(repeats) {
            continue;
        }
        planes.push(plane);
        let dark = rgba
            .as_chunks::<4>()
            .0
            .iter()
            .map(|p| at(p, plane))
            .collect();
        let place = format!("{} bit {bit}", ["red", "green", "blue", "alpha"][channel]);
        add(
            &mut Tones {
                width,
                height,
                dark,
            },
            &place,
            &mut left,
            &mut out,
        );
    }
    out
}

/// Every code in a GIF's frames and in what changes between them.
pub fn in_gif(file: &[u8]) -> Vec<Found> {
    let Ok((header, frames, differences, _)) = crate::gif::decode_frames(file) else {
        return Vec::new();
    };
    match &frames[..] {
        [only] => in_picture(only, header.width, header.height, true),
        _ => in_frames(&frames, &differences, header.width, header.height),
    }
}

fn in_frames(
    frames: &[Vec<u8>],
    differences: &[Vec<u8>],
    width: usize,
    height: usize,
) -> Vec<Found> {
    let mut out: Vec<Found> = Vec::new();
    let mut left = [LOOKUPS; 2];
    let mut joined = Vec::new();
    let mut keep = |found: Vec<Found>| {
        for one in found {
            if out.len() < CODES_KEPT && !out.iter().any(|other| other.text == one.text) {
                out.push(one);
            }
        }
        out.len()
    };
    let mut kept = 0;
    for (index, frame) in frames.iter().enumerate() {
        let place = format!("frame {}", index + 1);
        let found = look(frame, width, height, &place, &mut left);
        found
            .iter()
            .for_each(|one| joined.extend_from_slice(&one.text));
        kept = keep(found);
    }
    // A message can be spelled a code at a time, and say the same letter twice.
    if kept > 1 {
        keep(vec![Found {
            kind: "codes",
            place: "every frame, joined".into(),
            text: joined,
        }]);
    }
    for (index, difference) in differences.iter().enumerate() {
        let dark = difference
            .as_chunks::<4>()
            .0
            .iter()
            .map(|p| p[..3] != [0; 3])
            .collect();
        let place = format!("what changes from frame {} to {}", index + 1, index + 2);
        let mut found = Vec::new();
        add(
            &mut Tones {
                width,
                height,
                dark,
            },
            &place,
            &mut left,
            &mut found,
        );
        keep(found);
    }
    out
}

/// Codes as a JSON list of each kind, place and size, then their texts end to end.
pub fn packed(codes: Vec<Found>) -> Vec<u8> {
    let mut meta = String::from("[");
    let mut texts = Vec::new();
    for Found { kind, place, text } in codes {
        if meta.len() > 1 {
            meta.push(',');
        }
        meta.push('{');
        push_field(&mut meta, "kind", kind);
        meta.push(',');
        push_field(&mut meta, "place", &place);
        meta.push(',');
        push_number(&mut meta, "size", text.len());
        meta.push('}');
        texts.extend(text);
    }
    meta.push(']');
    crate::inflate::pack(&meta, texts)
}

#[cfg(test)]
mod tests;

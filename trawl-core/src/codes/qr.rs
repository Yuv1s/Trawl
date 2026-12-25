//! QR codes, found by their three corner squares and read down to the bytes they carry.

use super::Tones;

impl Tones {
    fn at(&self, x: isize, y: isize) -> Option<bool> {
        let (x, y) = (usize::try_from(x).ok()?, usize::try_from(y).ok()?);
        (x < self.width && y < self.height).then(|| self.dark[y * self.width + x])
    }

    /// Each point as most of the nine around it are.
    pub(super) fn settled(&self) -> Tones {
        let Tones {
            width,
            height,
            ref dark,
        } = *self;
        // A light line above and below, so that every line has two beside it.
        let mut across = vec![0u8; width * (height + 2)];
        for (row, sums) in dark
            .chunks_exact(width)
            .zip(across.chunks_exact_mut(width).skip(1))
        {
            sums.iter_mut()
                .zip(row)
                .for_each(|(sum, &d)| *sum = d as u8);
            sums.iter_mut()
                .skip(1)
                .zip(row)
                .for_each(|(sum, &d)| *sum += d as u8);
            sums.iter_mut()
                .zip(&row[1..])
                .for_each(|(sum, &d)| *sum += d as u8);
        }
        let (own, below) = (&across[width..], &across[width * 2..]);
        let sums = across.iter().zip(own).zip(below);
        let dark = sums.map(|((a, b), c)| a + b + c >= 5).collect();
        Tones {
            width,
            height,
            dark,
        }
    }

    fn near(&self, point: Point) -> bool {
        self.at(point.0.floor() as isize, point.1.floor() as isize) == Some(true)
    }
}

type Point = (f32, f32);

const LARGEST: usize = 177;

/// Correction bytes in each block, by level (L, M, Q, H) and then version.
#[rustfmt::skip]
const PARITY: [[u8; 40]; 4] = [
    [7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28,
     28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
    [10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26,
     26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28],
    [13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30,
     28, 30, 30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
    [17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28,
     30, 24, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
];
/// Blocks a symbol is split into, laid out the same way.
#[rustfmt::skip]
const BLOCKS: [[u8; 40]; 4] = [
    [1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8,
     8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25],
    [1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16,
     17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49],
    [1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20,
     23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68],
    [1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25,
     25, 34, 30, 32, 35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81],
];

const EXP: [u8; 510] = {
    let mut table = [0; 510];
    let (mut value, mut i) = (1usize, 0);
    while i < 510 {
        table[i] = value as u8;
        value <<= 1;
        if value > 255 {
            value ^= 0x11d;
        }
        i += 1;
    }
    table
};
const LOG: [u8; 256] = {
    let mut table = [0; 256];
    let mut i = 0;
    while i < 255 {
        table[EXP[i] as usize] = i as u8;
        i += 1;
    }
    table
};

fn times(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        EXP[LOG[a as usize] as usize + LOG[b as usize] as usize]
    }
}

fn over(a: u8, b: u8) -> u8 {
    if a == 0 {
        0
    } else {
        EXP[LOG[a as usize] as usize + 255 - LOG[b as usize] as usize]
    }
}

/// A polynomial at a point, its constant term first.
fn value(poly: &[u8], x: u8) -> u8 {
    poly.iter().rev().fold(0, |sum, &c| times(sum, x) ^ c)
}

fn syndromes(block: &[u8], parity: usize) -> Vec<u8> {
    (0..parity)
        .map(|i| block.iter().fold(0, |sum, &b| times(sum, EXP[i]) ^ b))
        .collect()
}

/// Puts a block's wrong bytes right, or says there are too many of them.
fn correct(block: &mut [u8], parity: usize) -> bool {
    let found = syndromes(block, parity);
    if found.iter().all(|&s| s == 0) {
        return true;
    }

    // Berlekamp-Massey, for the polynomial whose roots say where the errors are.
    let (mut locator, mut last) = (vec![1u8], vec![1u8]);
    let (mut errors, mut shift, mut scale) = (0, 1, 1u8);
    for n in 0..parity {
        let off = (1..locator.len().min(n + 1))
            .fold(found[n], |sum, i| sum ^ times(locator[i], found[n - i]));
        if off == 0 {
            shift += 1;
            continue;
        }
        let before = locator.clone();
        let by = over(off, scale);
        locator.resize(locator.len().max(last.len() + shift), 0);
        for (i, &c) in last.iter().enumerate() {
            locator[i + shift] ^= times(by, c);
        }
        if 2 * errors <= n {
            (errors, last, scale, shift) = (n + 1 - errors, before, off, 1);
        } else {
            shift += 1;
        }
    }
    // The shortest blocks hold one back, being the likeliest to come out as another text.
    if errors > parity / 2 - (parity <= 10) as usize {
        return false;
    }

    // Forney, for how far out each one is.
    let mut evaluator = vec![0u8; parity];
    for (i, &a) in locator.iter().enumerate() {
        for (j, &b) in found.iter().enumerate().take(parity.saturating_sub(i)) {
            evaluator[i + j] ^= times(a, b);
        }
    }
    let slope: Vec<u8> = locator
        .iter()
        .enumerate()
        .skip(1)
        .map(|(i, &c)| if i % 2 == 1 { c } else { 0 })
        .collect();
    for power in 0..block.len() {
        let root = EXP[(255 - power % 255) % 255];
        if value(&locator, root) == 0 {
            let below = value(&slope, root);
            if below == 0 {
                return false;
            }
            let at = block.len() - 1 - power;
            block[at] ^= times(EXP[power], over(value(&evaluator, root), below));
        }
    }
    syndromes(block, parity).iter().all(|&s| s == 0)
}

/// Where the small squares sit, along either side.
fn alignment(version: usize) -> Vec<usize> {
    if version == 1 {
        return Vec::new();
    }
    let count = version / 7 + 2;
    let step = if version == 32 {
        26
    } else {
        (version * 4 + count * 2 + 1) / (count * 2 - 2) * 2
    };
    let end = version * 4 + 10;
    std::iter::once(6)
        .chain((0..count - 1).rev().map(|i| end - i * step))
        .collect()
}

/// The modules of a symbol, a side at a time.
struct Symbol {
    side: usize,
    dark: Vec<bool>,
}

impl Symbol {
    fn at(&self, x: usize, y: usize) -> bool {
        self.dark[y * self.side + x]
    }

    /// Level and mask pairs worth trying, the likeliest first.
    fn formats(&self) -> Vec<(usize, usize)> {
        let side = self.side;
        let (mut first, mut second) = (0u32, 0u32);
        for i in 0..15 {
            let (x, y) = match i {
                0..=5 => (8, i),
                6 => (8, 7),
                7 => (8, 8),
                8 => (7, 8),
                _ => (14 - i, 8),
            };
            first |= (self.at(x, y) as u32) << i;
            let (x, y) = if i < 8 {
                (side - 1 - i, 8)
            } else {
                (8, side - 15 + i)
            };
            second |= (self.at(x, y) as u32) << i;
        }
        let mut ranked: Vec<(u32, usize)> = (0..32usize)
            .map(|data| {
                let rest = (0..10).fold(data as u32, |r, _| (r << 1) ^ ((r >> 9) * 0x537));
                let whole = ((data as u32) << 10 | rest) ^ 0x5412;
                (
                    (whole ^ first)
                        .count_ones()
                        .min((whole ^ second).count_ones()),
                    data,
                )
            })
            .collect();
        ranked.sort();
        // Past three wrong bits neither copy says, and only the correction can.
        if ranked[0].0 <= 3 {
            ranked.retain(|&(off, _)| off <= 3);
        }
        ranked
            .into_iter()
            .map(|(_, data)| ([1, 0, 3, 2][data >> 3], data & 7))
            .collect()
    }

    fn read(&self) -> Option<Vec<u8>> {
        let side = self.side;
        let version = (side - 17) / 4;
        let squares = alignment(version);
        let fixed = |x: usize, y: usize| {
            let corner = (x < 9 && (y < 9 || y >= side - 8)) || (x >= side - 8 && y < 9);
            let release = version >= 7 && ((x < 6 && y >= side - 11) || (y < 6 && x >= side - 11));
            let small = || {
                let near = |v: usize| squares.iter().find(|&&at| v.abs_diff(at) <= 2);
                near(x).zip(near(y)).is_some_and(|(&a, &b)| {
                    !((a == 6 && (b == 6 || b == side - 7)) || (b == 6 && a == side - 7))
                })
            };
            corner || x == 6 || y == 6 || release || small()
        };

        // Up and down in pairs of columns, from the right.
        let mut order = Vec::with_capacity(side * side);
        let mut right = side - 1;
        loop {
            if right == 6 {
                right = 5;
            }
            for step in 0..side {
                let y = if (right + 1) & 2 == 0 {
                    side - 1 - step
                } else {
                    step
                };
                order.extend(
                    [right, right - 1]
                        .map(|x| (x, y))
                        .into_iter()
                        .filter(|&(x, y)| !fixed(x, y)),
                );
            }
            if right < 2 {
                break;
            }
            right -= 2;
        }

        self.formats().into_iter().find_map(|(level, mask)| {
            let flips = |x: usize, y: usize| match mask {
                0 => (x + y).is_multiple_of(2),
                1 => y.is_multiple_of(2),
                2 => x.is_multiple_of(3),
                3 => (x + y).is_multiple_of(3),
                4 => (x / 3 + y / 2).is_multiple_of(2),
                5 => x * y % 2 + x * y % 3 == 0,
                6 => (x * y % 2 + x * y % 3).is_multiple_of(2),
                _ => ((x + y) % 2 + x * y % 3).is_multiple_of(2),
            };
            let words: Vec<u8> = order
                .as_chunks::<8>()
                .0
                .iter()
                .map(|eight| {
                    eight.iter().fold(0, |byte, &(x, y)| {
                        byte << 1 | (self.at(x, y) ^ flips(x, y)) as u8
                    })
                })
                .collect();
            segments(&unblocked(&words, version, level)?, version)
        })
    }
}

/// The data bytes, with the blocks taken apart again and put right.
fn unblocked(words: &[u8], version: usize, level: usize) -> Option<Vec<u8>> {
    let parity = PARITY[level][version - 1] as usize;
    let count = BLOCKS[level][version - 1] as usize;
    let short = words.len() / count - parity;
    let shorts = count - words.len() % count;

    let mut blocks = vec![Vec::with_capacity(short + 1 + parity); count];
    let mut words = words.iter();
    for i in 0..=short {
        for (which, block) in blocks.iter_mut().enumerate() {
            if i < short || which >= shorts {
                block.push(*words.next()?);
            }
        }
    }
    for _ in 0..parity {
        for block in &mut blocks {
            block.push(*words.next()?);
        }
    }

    let mut out = Vec::new();
    for mut block in blocks {
        if !correct(&mut block, parity) {
            return None;
        }
        out.extend(&block[..block.len() - parity]);
    }
    Some(out)
}

/// What the segments spell, as far as they go.
fn segments(data: &[u8], version: usize) -> Option<Vec<u8>> {
    const LETTERS: &[u8; 45] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";
    let mut at = 0;
    let mut take = |bits: usize| {
        let end = at + bits;
        let taken = (end <= data.len() * 8).then(|| {
            (at..end).fold(0usize, |sum, i| {
                sum << 1 | (data[i / 8] >> (7 - i % 8) & 1) as usize
            })
        });
        at = end;
        taken
    };
    let size = if version < 10 {
        0
    } else {
        1 + (version > 26) as usize
    };

    let mut out = Vec::new();
    while let Some(mode) = take(4) {
        match mode {
            0 => break,
            1 => {
                let mut left = take([10, 12, 14][size])?;
                while left > 0 {
                    let digits = left.min(3);
                    let number = take(digits * 3 + 1)?;
                    out.extend(format!("{number:0digits$}").bytes());
                    left -= digits;
                }
            }
            2 => {
                let mut left = take([9, 11, 13][size])?;
                while left > 1 {
                    let pair = take(11)?;
                    out.extend([*LETTERS.get(pair / 45)?, LETTERS[pair % 45]]);
                    left -= 2;
                }
                if left == 1 {
                    out.push(*LETTERS.get(take(6)?)?);
                }
            }
            4 => {
                for _ in 0..take([8, 16, 16][size])? {
                    out.push(take(8)? as u8);
                }
            }
            // shortcut: no Shift JIS table, so each kanji is a mark; add one when a file needs it.
            8 => {
                for _ in 0..take([8, 10, 12][size])? {
                    take(13)?;
                    out.extend("\u{fffd}".bytes());
                }
            }
            // One of a set of codes, then the character set: neither changes the bytes.
            3 => drop(take(16)?),
            7 => {
                let first = take(8)?;
                take(if first < 128 {
                    0
                } else if first < 192 {
                    8
                } else {
                    16
                })?;
            }
            5 => {}
            9 => drop(take(8)?),
            _ => return None,
        }
    }
    (!out.is_empty()).then_some(out)
}

/// A corner square: its middle, and how wide a module is along a row.
#[derive(Clone, Copy)]
struct Corner {
    at: Point,
    unit: f32,
}

/// Whether five runs are in the proportions 1:1:3:1:1, which any line through a corner's middle is.
fn in_proportion(runs: [usize; 5]) -> bool {
    let unit = runs.iter().sum::<usize>() as f32 / 7.0;
    runs.iter().enumerate().all(|(i, &run)| {
        let want = if i == 2 { 3.0 } else { 1.0 };
        run > 0 && (run as f32 - want * unit).abs() <= unit * if i == 2 { 1.0 } else { 0.6 }
    })
}

/// The five runs through a point in one direction and its opposite, and how far off middle it is.
fn through(
    tones: &Tones,
    x: usize,
    y: usize,
    step: (isize, isize),
    most: usize,
) -> Option<([usize; 5], f32)> {
    let mut runs = [0usize; 5];
    let mut middle = [0usize; 2];
    for (way, sign) in [1isize, -1].into_iter().enumerate() {
        let (mut px, mut py) = (x as isize, y as isize);
        for ring in 0..3 {
            let mut run = 0;
            while tones.at(px, py) == Some(ring % 2 == 0) {
                run += 1;
                if run > most {
                    return None;
                }
                px += step.0 * sign;
                py += step.1 * sign;
            }
            match ring {
                0 => middle[way] = run,
                _ => runs[if way == 0 { 2 + ring } else { 2 - ring }] = run,
            }
        }
    }
    // The point itself was counted both ways.
    runs[2] = middle[0] + middle[1] - 1;
    Some((runs, (middle[0] as f32 - middle[1] as f32) / 2.0))
}

const CORNERS_KEPT: usize = 60;

fn corners(tones: &Tones) -> Vec<Corner> {
    let mut found: Vec<(Corner, usize)> = Vec::new();
    // The middle of a corner is three modules high, and they are seldom under two pixels in a
    // picture this large.
    for y in (0..tones.height).step_by((tones.height / 1000).clamp(1, 3)) {
        let row = &tones.dark[y * tones.width..][..tones.width];
        let mut runs = [0usize; 5];
        let mut x = 0;
        while x < row.len() {
            let start = x;
            while x < row.len() && row[x] == row[start] {
                x += 1;
            }
            runs.rotate_left(1);
            runs[4] = x - start;
            if !row[start] || !in_proportion(runs) {
                continue;
            }
            let total: usize = runs.iter().sum();
            let middle = x - runs[4] - runs[3] - runs[2] + runs[2] / 2;
            let Some((down, off)) = through(tones, middle, y, (0, 1), total) else {
                continue;
            };
            if !in_proportion(down) {
                continue;
            }
            let row_at = (y as f32 + off).floor() as usize;
            let Some((across, aside)) = through(tones, middle, row_at, (1, 0), total) else {
                continue;
            };
            let round = |step| {
                through(tones, middle, row_at, step, total)
                    .is_some_and(|(runs, _)| in_proportion(runs))
            };
            if !in_proportion(across) || !round((1, 1)) || !round((1, -1)) {
                continue;
            }
            let unit = across.iter().sum::<usize>() as f32 / 7.0;
            let at = (middle as f32 + 0.5 + aside, y as f32 + 0.5 + off);
            let room = found.len() < CORNERS_KEPT * 8;
            let same = found.iter_mut().find(|(corner, _)| {
                (corner.at.0 - at.0).abs() < 2.0 * unit && (corner.at.1 - at.1).abs() < 2.0 * unit
            });
            match same {
                Some((corner, seen)) => {
                    let share = 1.0 / (*seen as f32 + 1.0);
                    corner.at.0 += (at.0 - corner.at.0) * share;
                    corner.at.1 += (at.1 - corner.at.1) * share;
                    corner.unit += (unit - corner.unit) * share;
                    *seen += 1;
                }
                None if room => found.push((Corner { at, unit }, 1)),
                None => {}
            }
        }
    }
    // One line across is a chance.
    found.retain(|&(_, seen)| seen > 1);
    found.sort_by_key(|&(_, seen)| std::cmp::Reverse(seen));
    found
        .into_iter()
        .take(CORNERS_KEPT)
        .map(|(corner, _)| corner)
        .collect()
}

fn between(a: Point, b: Point) -> Point {
    (b.0 - a.0, b.1 - a.1)
}

fn length(v: Point) -> f32 {
    v.0.hypot(v.1)
}

/// Where a symbol lies in the picture, from its corners and how much it tilts away.
struct Place {
    corner: Point,
    right: Point,
    down: Point,
    tilt: Point,
    side: usize,
}

impl Place {
    /// A point of the picture, for one counted in modules from the symbol's top left.
    fn point(&self, x: f32, y: f32) -> Point {
        let span = self.side as f32 - 7.0;
        let (u, v) = ((x - 3.5) / span, (y - 3.5) / span);
        let depth = 1.0 + self.tilt.0 * u + self.tilt.1 * v;
        let along = |corner: f32, right: f32, down: f32| {
            (corner
                + (right * (1.0 + self.tilt.0) - corner) * u
                + (down * (1.0 + self.tilt.1) - corner) * v)
                / depth
        };
        (
            along(self.corner.0, self.right.0, self.down.0),
            along(self.corner.1, self.right.1, self.down.1),
        )
    }

    /// The same place tilted so the last small square falls where it is seen.
    fn tilted(&self, tones: &Tones) -> Option<Place> {
        let middle = self.side as f32 - 6.5;
        let ring = |dx: f32, dy: f32| dx.abs().max(dy.abs()) != 1.0;
        let mut best = (22, f32::MAX, (0.0, 0.0));
        for down in -16..=16 {
            for right in -16..=16 {
                let (dx, dy) = (right as f32 / 4.0, down as f32 / 4.0);
                let mut score = 0;
                for y in -2..=2 {
                    for x in -2..=2 {
                        let (x, y) = (x as f32, y as f32);
                        let seen = tones.near(self.point(middle + dx + x, middle + dy + y));
                        score += (seen == ring(x, y)) as i32;
                    }
                }
                let far = dx.hypot(dy);
                if score > best.0 || (score == best.0 && far < best.1) {
                    best = (score, far, (dx, dy));
                }
            }
        }
        if best.1 == f32::MAX {
            return None;
        }

        let seen = self.point(middle + best.2.0, middle + best.2.1);
        let share = (self.side as f32 - 10.0) / (self.side as f32 - 7.0);
        let (a, b) = (between(seen, self.right), between(seen, self.down));
        let (right, down) = (
            between(self.corner, self.right),
            between(self.corner, self.down),
        );
        let off = between(self.corner, seen);
        let want = (
            off.0 / share - right.0 - down.0,
            off.1 / share - right.1 - down.1,
        );
        let whole = a.0 * b.1 - a.1 * b.0;
        if whole.abs() < 1e-3 {
            return None;
        }
        let tilt = (
            (want.0 * b.1 - want.1 * b.0) / whole,
            (a.0 * want.1 - a.1 * want.0) / whole,
        );
        (tilt.0.abs() < 0.9 && tilt.1.abs() < 0.9).then_some(Place { tilt, ..*self })
    }

    /// Whether the dotted lines between the corners are mostly there.
    fn has_timing(&self, tones: &Tones) -> bool {
        let dots = 8..self.side - 8;
        let wanted = dots.len() * 2 * 7;
        let right: usize = dots
            .map(|i| {
                let (along, dark) = (i as f32 + 0.5, i % 2 == 0);
                (tones.near(self.point(along, 6.5)) == dark) as usize
                    + (tones.near(self.point(6.5, along)) == dark) as usize
            })
            .sum();
        right * 10 >= wanted
    }

    fn sample(&self, tones: &Tones) -> Symbol {
        let side = self.side;
        let dark = (0..side * side)
            .map(|i| tones.near(self.point((i % side) as f32 + 0.5, (i / side) as f32 + 0.5)))
            .collect();
        Symbol { side, dark }
    }
}

/// What a symbol with these corners says, the first being the one between the others.
fn between_corners(
    tones: &Tones,
    [corner, right, down]: [Corner; 3],
    left: &mut usize,
) -> Option<Vec<u8>> {
    let (across, along) = (between(corner.at, right.at), between(corner.at, down.at));
    // A row crosses a turned square on the slant, which makes its modules look wider.
    let slant = across.0.abs().max(across.1.abs()) / length(across);
    let unit = (corner.unit + right.unit + down.unit) / 3.0 * slant;
    let version =
        (((length(across) + length(along)) / 2.0 / unit + 7.0 - 17.0) / 4.0).round() as isize;

    [0, 1, -1, 2, -2].into_iter().find_map(|off| {
        let version = usize::try_from(version + off)
            .ok()
            .filter(|v| (1..=40).contains(v))?;
        let flat = Place {
            corner: corner.at,
            right: right.at,
            down: down.at,
            tilt: (0.0, 0.0),
            side: version * 4 + 17,
        };
        let mut read = |place: &Place| {
            *left = left.checked_sub(place.side * 2)?;
            if !place.has_timing(tones) {
                return None;
            }
            *left = left.checked_sub(place.side * place.side * 8)?;
            place.sample(tones).read()
        };
        if let Some(text) = read(&flat) {
            return Some(text);
        }
        if version == 1 {
            return None;
        }
        *left = left.checked_sub(33 * 33 * 25)?;
        flat.tilted(tones).and_then(|place| {
            *left = left.checked_sub(place.side * place.side * 8)?;
            place
                .has_timing(tones)
                .then(|| place.sample(tones).read())?
        })
    })
}

/// Every code in a picture of two tones, whichever way up or mirrored, as far as the `left`
/// lookups go.
pub fn read(tones: &Tones, left: &mut usize) -> Vec<Vec<u8>> {
    let found = corners(tones);
    let mut used = vec![false; found.len()];
    let mut out = Vec::new();
    // The corners seen best come first, so each three wait only for those at least as good.
    for last in 2..found.len() {
        for (first, middle) in (1..last).flat_map(|m| (0..m).map(move |f| (f, m))) {
            for [a, b, c] in [
                [first, middle, last],
                [middle, first, last],
                [last, first, middle],
            ] {
                if used[a] || used[b] || used[c] {
                    continue;
                }
                let [corner, one, other] = [found[a], found[b], found[c]];
                let (to_one, to_other) = (between(corner.at, one.at), between(corner.at, other.at));
                let (near, far) = (length(to_one), length(to_other));
                let turn = to_one.0 * to_other.1 - to_one.1 * to_other.0;
                let lean = to_one.0 * to_other.0 + to_one.1 * to_other.1;
                let (small, large) = [one.unit, other.unit]
                    .into_iter()
                    .fold((corner.unit, corner.unit), |(s, l), u| (s.min(u), l.max(u)));
                if large > small * 1.6
                    || near.max(far) > near.min(far) * 1.4
                    || lean.abs() > near * far * 0.35
                    || near < small * 10.0
                {
                    continue;
                }
                let (right, down) = if turn > 0.0 {
                    (one, other)
                } else {
                    (other, one)
                };
                let read = between_corners(tones, [corner, right, down], left)
                    .or_else(|| between_corners(tones, [corner, down, right], left));
                if let Some(bytes) = read {
                    (used[a], used[b], used[c]) = (true, true, true);
                    out.push(bytes);
                }
            }
        }
    }
    if out.is_empty() {
        out.extend(squared(tones));
    }
    out
}

/// A code drawn square to the picture, with corners missing: its edges say where it is, and its
/// shortest run how wide a module is.
fn squared(tones: &Tones) -> Option<Vec<u8>> {
    let Tones {
        width,
        height,
        dark,
    } = tones;
    let columns = |y: usize| &dark[y * width..][..*width];
    let top = (0..*height).find(|&y| columns(y).contains(&true))?;
    let bottom = (0..*height).rfind(|&y| columns(y).contains(&true))? + 1;
    let left = (top..bottom)
        .filter_map(|y| columns(y).iter().position(|&d| d))
        .min()?;
    let right = (top..bottom)
        .filter_map(|y| columns(y).iter().rposition(|&d| d))
        .max()?
        + 1;
    let across = right - left;
    if across.abs_diff(bottom - top) > across / 20 || across < 21 {
        return None;
    }

    let mut unit = across;
    for y in top..bottom {
        let row = &columns(y)[left..right];
        unit = row
            .chunk_by(|a, b| a == b)
            .map(<[bool]>::len)
            .min()
            .unwrap_or(across)
            .min(unit);
    }
    let side = (across as f32 / unit as f32).round() as usize;
    if !(21..=LARGEST).contains(&side) || side % 4 != 1 {
        return None;
    }
    let step = across as f32 / side as f32;
    let dark = (0..side * side)
        .map(|i| {
            tones.near((
                left as f32 + ((i % side) as f32 + 0.5) * step,
                top as f32 + ((i / side) as f32 + 0.5) * step,
            ))
        })
        .collect();
    Symbol { side, dark }.read()
}

#[cfg(test)]
mod tests;

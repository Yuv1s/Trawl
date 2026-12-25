//! USB traffic in a capture: what was typed on a keyboard, and what a mouse drew.
//!
//! Linux's usbmon and Windows' USBPcap each put a header of their own before the bytes a
//! transfer carried. A keyboard and a mouse report over an interrupt endpoint, and nothing in
//! a report says which device sent it, so an endpoint is judged by all it sent.

use super::{Frame, be32, u16_at, u32_at};

/// Keys typed out from one capture, and points a drawing is spent on. Far past what a person
/// does by hand; a crafted capture could otherwise ask for hours of both.
pub const KEYS_KEPT: usize = 20_000;
/// Keyboards and mice read in one capture. A desk has a few.
pub const DEVICES_READ: usize = 64;
const DRAWN_POINTS: usize = 20_000_000;
/// The longest side of a drawing, and the paper left around it.
const DRAWING_SIDE: i64 = 1200;
const MARGIN: i64 = 12;
/// A mouse moves this much before it is worth a picture.
const MOVES_NEEDED: usize = 16;
/// The furthest a mouse goes between two reports. Wrongly read bytes go much further.
const LONGEST_MOVE: i64 = 2048;

const SHIFT: u8 = 0x22;
const CAPS_LOCK: u8 = 0x39;

pub struct Packet {
    /// The endpoint as `bus.device.endpoint`.
    pub device: String,
    pub to_host: bool,
    pub kind: &'static str,
    pub at: usize,
    pub len: usize,
}

pub fn link_name(link_type: u16) -> Option<&'static str> {
    match link_type {
        189 | 220 => Some("USB on Linux"),
        249 => Some("USB on Windows"),
        _ => None,
    }
}

/// Peels the capture's header off one USB frame.
pub fn packet(file: &[u8], frame: &Frame) -> Option<Packet> {
    let data = file.get(frame.offset..frame.offset + frame.len)?;
    let (bus, device, endpoint, transfer, mut from, len) = match frame.link_type {
        189 | 220 => {
            let le = frame.le;
            let mut from = if frame.link_type == 189 { 48 } else { 64 };
            if frame.link_type == 220 && data.get(9) == Some(&0) {
                let descriptors = u32_at(data, 60, le)? as usize;
                from = descriptors.checked_mul(16)?.checked_add(from)?;
            }
            let device = u16::from(*data.get(11)?);
            let len = u32_at(data, 36, le)? as usize;
            (u16_at(data, 12, le)?, device, data[10], data[9], from, len)
        }
        249 => {
            let from = u16_at(data, 0, true)? as usize;
            let len = u32_at(data, 23, true)? as usize;
            let (bus, device) = (u16_at(data, 17, true)?, u16_at(data, 19, true)?);
            (bus, device, data[21], data[22], from, len)
        }
        _ => return None,
    };
    let kind = match transfer {
        0 => "isochronous",
        1 => "interrupt",
        2 => "control",
        3 => "bulk",
        _ => return None,
    };
    let mut end = data.len().min(from.saturating_add(len));
    // USBPcap puts the eight setup bytes of a control transfer before what it carries.
    if frame.link_type == 249 && transfer == 2 && data.get(27) == Some(&0) {
        from = from.saturating_add(8);
    }
    let from = from.min(data.len());
    end = end.max(from);
    // A USB stick wraps each command in these. Left in, they would cut up the file it carried.
    let body = &data[from..end];
    let command = body.len() == 31 && be32(body, 0) == Some(0x5553_4243);
    let status = body.len() == 13 && be32(body, 0) == Some(0x5553_4253);
    if transfer == 3 && (command || status) {
        end = from;
    }
    Some(Packet {
        device: format!("USB {bus}.{device}.{}", endpoint & 0x7f),
        to_host: endpoint & 0x80 != 0,
        kind,
        at: frame.offset + from,
        len: end - from,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Typed {
    pub device: String,
    /// What was left on the page, corrections made.
    pub text: String,
    /// Every key in the order it was pressed, where that says more than the text does.
    pub keys: Option<String>,
}

/// The reports as a keyboard sends them: modifiers, a spare byte, then up to six keys held.
/// Some put a report number in front, and send media keys under another number or length.
fn keyboard<'a>(reports: &[&'a [u8]]) -> Option<Vec<&'a [u8]>> {
    let number = reports.iter().find(|r| r.len() == 9).map(|r| r[0]);
    let (mut any, mut read) = (false, 0);
    let mut out = Vec::with_capacity(reports.len());
    for report in reports {
        let report = match report.len() {
            8 => report,
            9 if Some(report[0]) == number => &report[1..],
            _ => continue,
        };
        let held = &report[2..];
        // Six ones say too many keys are down to tell apart.
        let full = held.iter().all(|&key| key == 1);
        let real = held.iter().enumerate().all(|(at, &key)| {
            key == 0 || ((4..=0xa4).contains(&key) && !held[..at].contains(&key))
        });
        if report[1] != 0 || !(full || real) {
            return None;
        }
        read += 1;
        if !full {
            any |= held.iter().any(|&key| key != 0);
            out.push(report);
        }
    }
    (any && read * 2 > reports.len()).then_some(out)
}

/// What a key types on a US keyboard, plain and with shift.
fn character(key: u8) -> Option<(char, char)> {
    const ROWS: &[u8] = b"1!2@3#4$5%6^7&8*9(0)";
    const SIGNS: &[u8] = b"-_=+[{]}\\|#~;:'\"`~,<.>/?";
    const PAD: &[u8] = b"/*-+\n1234567890.";
    let pair = |row: &[u8], at: u8| {
        let at = usize::from(at) * 2;
        (char::from(row[at]), char::from(row[at + 1]))
    };
    Some(match key {
        0x04..=0x1d => (char::from(b'a' + key - 4), char::from(b'A' + key - 4)),
        0x1e..=0x27 => pair(ROWS, key - 0x1e),
        0x28 => ('\n', '\n'),
        0x2b => ('\t', '\t'),
        0x2c => (' ', ' '),
        0x2d..=0x38 => pair(SIGNS, key - 0x2d),
        0x54..=0x63 => {
            let one = char::from(PAD[usize::from(key - 0x54)]);
            (one, one)
        }
        0x64 => ('\\', '|'),
        0x67 => ('=', '='),
        _ => return None,
    })
}

fn key_name(key: u8) -> String {
    match key {
        0x28 => "Enter",
        0x29 => "Esc",
        0x2a => "Backspace",
        0x2b => "Tab",
        0x2c => "Space",
        CAPS_LOCK => "Caps Lock",
        0x3a..=0x45 => return format!("F{}", key - 0x39),
        0x46 => "Print Screen",
        0x49 => "Insert",
        0x4a => "Home",
        0x4b => "Page Up",
        0x4c => "Delete",
        0x4d => "End",
        0x4e => "Page Down",
        0x4f => "Right",
        0x50 => "Left",
        0x51 => "Down",
        0x52 => "Up",
        _ => {
            return character(key).map_or_else(|| format!("key {key}"), |(plain, _)| plain.into());
        }
    }
    .to_string()
}

/// Text with a cursor in it, so arrows and corrections land where they did for the typist.
#[derive(Default)]
struct Page {
    text: Vec<char>,
    cursor: usize,
}

impl Page {
    fn line_start(&self) -> usize {
        let before = &self.text[..self.cursor];
        before
            .iter()
            .rposition(|&c| c == '\n')
            .map_or(0, |at| at + 1)
    }

    fn line_end(&self) -> usize {
        let after = self.text[self.cursor..].iter().position(|&c| c == '\n');
        after.map_or(self.text.len(), |at| self.cursor + at)
    }

    fn insert(&mut self, c: char) {
        self.text.insert(self.cursor, c);
        self.cursor += 1;
    }

    /// Whether the key moved the cursor or took something out.
    fn edit(&mut self, key: u8) -> bool {
        match key {
            0x2a if self.cursor > 0 => {
                self.cursor -= 1;
                self.text.remove(self.cursor);
            }
            0x4c if self.cursor < self.text.len() => {
                self.text.remove(self.cursor);
            }
            0x2a | 0x4c => {}
            0x4a => self.cursor = self.line_start(),
            0x4d => self.cursor = self.line_end(),
            0x4f => self.cursor = (self.cursor + 1).min(self.text.len()),
            0x50 => self.cursor = self.cursor.saturating_sub(1),
            0x51 | 0x52 => {
                let start = self.line_start();
                let column = self.cursor - start;
                if key == 0x52 {
                    if start == 0 {
                        return true;
                    }
                    self.cursor = start - 1;
                    self.cursor = self.line_start();
                } else {
                    let end = self.line_end();
                    if end == self.text.len() {
                        return true;
                    }
                    self.cursor = end + 1;
                }
                self.cursor = (self.cursor + column).min(self.line_end());
            }
            _ => return false,
        }
        true
    }
}

/// Types out one endpoint's reports, or says it was no keyboard. `left` is how many more keys
/// the capture may have typed out.
pub fn typed(device: &str, reports: &[&[u8]], left: &mut usize) -> Option<Typed> {
    let reports = keyboard(reports)?;
    let mut page = Page::default();
    let mut keys = String::new();
    let mut named = false;
    let mut caps = false;
    let mut before: &[u8] = &[];
    'reports: for report in reports {
        let (modifiers, held) = (report[0], &report[2..]);
        for &key in held {
            if key == 0 || before.contains(&key) {
                continue;
            }
            if *left == 0 {
                keys.push_str("[more keys were not typed out]");
                named = true;
                break 'reports;
            }
            *left -= 1;
            let shift = modifiers & SHIFT != 0;
            let command = modifiers & !SHIFT != 0;
            match character(key) {
                Some((plain, shifted)) if !command => {
                    let upper = shift != (caps && plain.is_ascii_lowercase());
                    let c = if upper { shifted } else { plain };
                    page.insert(c);
                    keys.push(c);
                }
                _ => {
                    named = true;
                    keys.push('[');
                    for (bits, name) in [(0x11, "Ctrl+"), (0x44, "Alt+"), (0x88, "Win+")] {
                        if modifiers & bits != 0 {
                            keys.push_str(name);
                        }
                    }
                    keys.push_str(&key_name(key));
                    keys.push(']');
                    if key == CAPS_LOCK {
                        caps = !caps;
                    } else if !command {
                        page.edit(key);
                    }
                }
            }
        }
        before = held;
    }
    Some(Typed {
        device: device.to_string(),
        text: page.text.into_iter().collect(),
        keys: named.then_some(keys),
    })
}

/// Where a mouse's reports keep the buttons and the two distances, each one byte or two.
#[derive(Clone, Copy)]
struct Layout {
    buttons: usize,
    across: usize,
    down: usize,
    wide: bool,
}

type Move = (u8, i64, i64);

impl Layout {
    fn read(self, report: &[u8]) -> Option<Move> {
        let distance = |at: usize| {
            let low = *report.get(at)?;
            Some(if self.wide {
                i64::from(i16::from_le_bytes([low, *report.get(at + 1)?]))
            } else {
                i64::from(low as i8)
            })
        };
        let buttons = *report.get(self.buttons)?;
        Some((buttons, distance(self.across)?, distance(self.down)?))
    }

    /// Every report read this way, if they all make sense so.
    fn read_all(self, reports: &[&[u8]]) -> Option<Vec<Move>> {
        let mut moves = Vec::with_capacity(reports.len());
        let (mut some, mut across, mut down) = (0, false, false);
        for report in reports {
            let (buttons, x, y) = self.read(report)?;
            // One-byte distances have the wheel after them and then nothing.
            let rest = report.get(self.down + 2..).unwrap_or(&[]);
            let leftover = !self.wide && rest.iter().any(|&b| b != 0);
            if leftover || buttons > 0x1f || x.abs() > LONGEST_MOVE || y.abs() > LONGEST_MOVE {
                return None;
            }
            some += usize::from((x, y) != (0, 0));
            across |= x != 0;
            down |= y != 0;
            moves.push((buttons, x, y));
        }
        (some >= MOVES_NEEDED && across && down).then_some(moves)
    }
}

/// Reads an endpoint's reports as a mouse's: which buttons were held, and how far it went.
pub fn mouse(reports: &[&[u8]]) -> Option<Vec<Move>> {
    let first = reports.first()?;
    if !(3..=8).contains(&first.len()) || reports.iter().any(|r| r.len() != first.len()) {
        return None;
    }
    let layout = |buttons, across, down, wide| Layout {
        buttons,
        across,
        down,
        wide,
    };
    // A first byte that never changes and is not zero is a report number, or a button held
    // throughout.
    let numbered = first[0] != 0 && reports.iter().all(|r| r[0] == first[0]);
    let narrow = [layout(1, 2, 3, false), layout(0, 1, 2, false)];
    let wide = [
        layout(1, 2, 4, true),
        layout(0, 1, 3, true),
        layout(0, 2, 4, true),
    ];
    let skip = usize::from(!numbered);
    let total = |moves: &Vec<Move>| moves.iter().map(|m| m.1.abs() + m.2.abs()).sum::<i64>();
    narrow[skip..]
        .iter()
        .find_map(|layout| layout.read_all(reports))
        // Read a byte out of place, a distance comes out hundreds of times too long.
        .or_else(|| {
            let read = wide[skip..]
                .iter()
                .filter_map(|layout| layout.read_all(reports));
            read.min_by_key(total)
        })
}

/// The path a mouse took as a BMP: what was drawn with a button held in ink, the rest in grey.
pub fn drawing(moves: &[Move]) -> Vec<u8> {
    let (mut x, mut y) = (0i64, 0i64);
    let (mut left, mut top, mut right, mut bottom) = (0, 0, 0, 0);
    let mut path = Vec::with_capacity(moves.len());
    for &(buttons, across, down) in moves {
        let from = (x, y);
        (x, y) = (x + across, y + down);
        (left, right) = (left.min(x), right.max(x));
        (top, bottom) = (top.min(y), bottom.max(y));
        path.push((buttons, from, (x, y)));
    }
    let longest = (right - left).max(bottom - top).max(1);
    let scaled = |v: i64| {
        if longest > DRAWING_SIDE {
            v * DRAWING_SIDE / longest
        } else {
            v
        }
    };
    let place = |(x, y): (i64, i64)| (scaled(x - left) + MARGIN, scaled(y - top) + MARGIN);
    let (width, height) = place((right, bottom));
    let (width, height) = ((width + MARGIN) as usize, (height + MARGIN) as usize);

    let row = (width * 3).next_multiple_of(4);
    let mut out = Vec::with_capacity(54 + row * height);
    out.extend_from_slice(b"BM");
    for field in [54 + row * height, 0, 54, 40, width, height, 0x0018_0001] {
        out.extend_from_slice(&(field as u32).to_le_bytes());
    }
    out.resize(54, 0);
    out.resize(54 + row * height, 0xff);

    let mut points = DRAWN_POINTS;
    // Ink goes on last, so grey never covers it.
    for inked in [false, true] {
        for &(buttons, from, to) in &path {
            if (buttons != 0) != inked {
                continue;
            }
            let colour = match buttons {
                0 => [0xd8, 0xd8, 0xd8],
                1 => [0, 0, 0],
                2 => [0x20, 0x20, 0xc0],
                _ => [0xc0, 0x40, 0x20],
            };
            let ((x, y), (to_x, to_y)) = (place(from), place(to));
            let steps = (to_x - x).abs().max((to_y - y).abs()).max(1);
            for step in 0..=steps {
                if points == 0 {
                    return out;
                }
                points -= 1;
                let across = (x + (to_x - x) * step / steps) as usize;
                let down = (y + (to_y - y) * step / steps) as usize;
                // Two pixels thick. The margin keeps both inside.
                for (across, down) in [(0, 0), (1, 0), (0, 1), (1, 1)]
                    .map(|(right, below)| (across + right, down + below))
                {
                    let at = 54 + (height - 1 - down) * row + across * 3;
                    out[at..at + 3].copy_from_slice(&colour);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests;

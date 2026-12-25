use super::*;

fn read(tones: &Tones) -> Vec<Code> {
    super::read(tones, &mut 10_000_000)
}

// Drawn from the tables Wikipedia gives, as the widths of each bar and space.
pub const CODE_128: &str =
    "2112142131311331211231221321131142123112221113411213222122224311112212313121132331112";
pub const SAYS: &[u8] = b"UO0Es8}$ ^4";
const CONTROLS: &str =
    "2112144211122122221112243131211123312212134113111422114113111211241133212331112";
const DIGITS: &str =
    "2112142411123121312133112212311322121341113122121131412212313212211122323112221323112331112";
const DIGITS_SAY: &[u8] = b"n7T4(o;20261224";
const CODE_39: &str =
    "13113131113111131131131113131111311311311313111311313113111113131311113113111131131131311";
const SPELLED: &str = "131131311113111313111131133111131113131131311311111311131311111131331113111313111131331111111313131111313113111311131311113113113111133111311311131311311111331111131313113111113311131131311";
const EAN_13: &str = "11112221123231111232212213111111131221221321213111321321111";
const EAN_8: &str = "1111132321131123112111112221111431121114111";

/// Bars three pixels to a narrow one, or as many as fit, in a square of `side`.
pub fn drawn(widths: &str, side: usize) -> Tones {
    let widths = widths.bytes().map(|w| (w - b'0') as usize);
    let modules: usize = widths.clone().sum();
    let unit = ((side.saturating_sub(4)) / modules).clamp(1, 3);
    let side = side.max(modules * unit + 24);
    let mut row: Vec<bool> = widths
        .enumerate()
        .flat_map(|(i, w)| vec![i % 2 == 0; w * unit])
        .collect();
    row.splice(0..0, vec![false; (side - row.len()) / 2]);
    row.resize(side, false);
    Tones {
        width: side,
        height: side,
        dark: row.repeat(side),
    }
}

fn turned(tones: &Tones) -> Tones {
    let side = tones.width;
    let dark = (0..side * side).map(|i| tones.dark[(side - 1 - i % side) * side + i / side]);
    Tones {
        width: side,
        height: side,
        dark: dark.collect(),
    }
}

#[test]
fn every_kind_is_read_whichever_way_up() {
    let all: [(&str, &str, &[u8]); 7] = [
        ("Code 128 barcode", CODE_128, SAYS),
        ("Code 128 barcode", CONTROLS, b"w _PK)\n\x01"),
        ("Code 128 barcode", DIGITS, DIGITS_SAY),
        ("Code 39 barcode", CODE_39, b"A+B/C$1"),
        ("Code 39 barcode", SPELLED, b"ictf{b4r}"),
        ("EAN barcode", EAN_13, b"4547527720401"),
        ("EAN barcode", EAN_8, b"40991696"),
    ];
    for (kind, widths, says) in all {
        let mut tones = drawn(widths, 400);
        for turn in 0..4 {
            assert_eq!(
                read(&tones),
                [(kind, says.to_vec())],
                "{kind} turned {turn} times"
            );
            tones = turned(&tones);
        }
    }
}

#[test]
fn a_wrong_bar_is_not_read_as_another_text() {
    for (widths, says) in [
        (CODE_128, SAYS),
        (EAN_13, b"4547527720401"),
        (EAN_8, b"40991696"),
    ] {
        for at in (3..widths.len() - 8).step_by(2) {
            // One module moves from a bar to the space after it.
            let mut other = widths.as_bytes().to_vec();
            if other[at + 1] == b'1' {
                continue;
            }
            other[at] += 1;
            other[at + 1] -= 1;
            let tones = drawn(std::str::from_utf8(&other).unwrap(), 400);
            assert!(
                read(&tones).iter().all(|(_, text)| text == says),
                "{widths} changed at {at}"
            );
        }
    }
}

#[test]
fn one_line_is_not_enough() {
    let mut tones = drawn(EAN_13, 400);
    let width = tones.width;
    let line = tones.dark[..width].to_vec();
    tones.dark[width..].fill(false);
    assert_eq!(read(&tones), []);
    tones.dark[width * 300..][..width].copy_from_slice(&line);
    assert_eq!(read(&tones), [], "nor two far apart");
}

#[test]
fn signs_that_stand_for_themselves_are_kept() {
    assert_eq!(full_ascii(b"+H+E+L+L+O/A").as_deref(), Some(&b"hello!"[..]));
    assert_eq!(full_ascii(b"$1 +A"), None);
    assert_eq!(full_ascii(b"$A"), None);
    assert_eq!(full_ascii(b"A+"), None);
}

fn lined(bars: &[u8], unit: impl Fn(usize) -> usize, times: usize) -> Tones {
    let row: Vec<bool> = (bars.iter().enumerate())
        .flat_map(|(i, w)| vec![i % 2 == 0; (w - b'0') as usize * unit(i)])
        .collect();
    Tones {
        width: row.len() * times,
        height: 80,
        dark: row.repeat(times * 80),
    }
}

#[test]
fn a_line_of_starts_that_lead_nowhere_is_soon_read() {
    for tones in [
        lined(b"111224211214", |_| 1, 1500),
        lined(b"111224211214", |i| 2 - i / 6, 6000),
    ] {
        let started = std::time::Instant::now();
        assert_eq!(read(&tones), []);
        assert!(started.elapsed().as_secs() < 5, "{:?}", started.elapsed());
    }
}

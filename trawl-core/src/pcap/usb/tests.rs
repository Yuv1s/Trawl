use super::super::tests::{pcap_file, pcapng_file};
use super::super::{drawing, read, stream};
use super::*;

/// A Linux usbmon packet, with the header length its link type has.
fn usbmon(header: usize, transfer: u8, endpoint: u8, device: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; header];
    out[8] = b'C';
    out[9] = transfer;
    out[10] = endpoint;
    out[11] = device;
    out[12..14].copy_from_slice(&1u16.to_le_bytes());
    out[32..36].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    out[36..40].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    out
}

/// A Windows USBPcap packet. `extra` is the rest of a header longer than the plain 27 bytes.
fn usbpcap(transfer: u8, endpoint: u8, device: u16, extra: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = ((27 + extra.len()) as u16).to_le_bytes().to_vec();
    out.extend_from_slice(&[0; 15]);
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&device.to_le_bytes());
    out.extend_from_slice(&[endpoint, transfer]);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(extra);
    out.extend_from_slice(payload);
    out
}

/// Each key pressed and let go: its modifiers and its code.
fn presses(keys: &[(u8, u8)]) -> Vec<[u8; 8]> {
    let press = |&(modifiers, key): &(u8, u8)| [[modifiers, 0, key, 0, 0, 0, 0, 0], [0; 8]];
    keys.iter().flat_map(press).collect()
}

/// The keys that type `text` on a US keyboard.
fn keys_for(text: &str) -> Vec<(u8, u8)> {
    let find = |wanted: char| {
        (4..=0x38).find_map(|key| {
            let (plain, shifted) = character(key)?;
            let modifiers = [(plain, 0), (shifted, 2)];
            let hit = modifiers.into_iter().find(|&(c, _)| c == wanted)?;
            Some((hit.1, key))
        })
    };
    text.chars().map(|c| find(c).unwrap()).collect()
}

fn type_out(keys: &[(u8, u8)]) -> Typed {
    let reports = presses(keys);
    let reports: Vec<&[u8]> = reports.iter().map(|r| r.as_slice()).collect();
    typed("USB 1.2.1", &reports, &mut 1000).unwrap()
}

const FLAG: &str = "flag{Typed_0n-A_k3yboard!}";

#[test]
fn a_keyboard_is_typed_out_from_every_link_type() {
    let presses = presses(&keys_for(FLAG));
    let linux = |header| -> Vec<Vec<u8>> {
        presses
            .iter()
            .map(|r| usbmon(header, 1, 0x81, 2, r))
            .collect()
    };
    let windows: Vec<_> = presses
        .iter()
        .map(|r| usbpcap(1, 0x81, 2, &[], r))
        .collect();
    for (file, device) in [
        (pcap_file(189, &linux(48)), "USB 1.2.1"),
        (pcap_file(220, &linux(64)), "USB 1.2.1"),
        (pcapng_file(220, &linux(64)), "USB 1.2.1"),
        (pcap_file(249, &windows), "USB 2.2.1"),
    ] {
        let capture = read(&file, &[]).unwrap();
        let expected = Typed {
            device: device.into(),
            text: FLAG.into(),
            keys: None,
        };
        assert_eq!(capture.typed, [expected]);
        assert!(capture.mice.is_empty());
        assert_eq!(capture.protocols[0].name, "interrupt");
        assert_eq!(capture.conversation_count, 1);
    }
}

#[test]
fn a_big_endian_file_has_big_endian_usb_headers() {
    let mut frame = vec![0u8; 48];
    frame[8..12].copy_from_slice(&[b'C', 3, 0x82, 5]);
    frame[12..14].copy_from_slice(&3u16.to_be_bytes());
    frame[36..40].copy_from_slice(&5u32.to_be_bytes());
    frame.extend_from_slice(b"hello");
    let mut file = vec![0xa1, 0xb2, 0xc3, 0xd4, 0, 2, 0, 4];
    file.extend_from_slice(&[0; 8]);
    file.extend_from_slice(&65535u32.to_be_bytes());
    file.extend_from_slice(&189u32.to_be_bytes());
    file.extend_from_slice(&[0; 8]);
    file.extend_from_slice(&53u32.to_be_bytes());
    file.extend_from_slice(&53u32.to_be_bytes());
    file.extend_from_slice(&frame);
    let capture = read(&file, &[]).unwrap();
    assert_eq!(capture.link_type, "USB on Linux");
    assert_eq!(capture.streams[0].src, "USB 3.5.2");
    assert_eq!(capture.streams[0].text, "hello");
}

#[test]
fn corrections_and_arrows_land_where_they_did() {
    let mut keys = keys_for("fla");
    keys.extend(keys_for("x"));
    keys.push((0, 0x2a));
    keys.extend(keys_for("g}"));
    keys.push((0, 0x50));
    keys.extend(keys_for("{hi"));
    let out = type_out(&keys);
    assert_eq!(out.text, "flag{hi}");
    assert_eq!(out.keys.unwrap(), "flax[Backspace]g}[Left]{hi");
}

#[test]
fn arrows_move_between_lines() {
    let mut keys = keys_for("ab\ncd");
    keys.extend([(0, 0x52), (0, 0x2a)]);
    keys.extend(keys_for("X"));
    keys.push((0, 0x51));
    keys.extend(keys_for("Y"));
    keys.push((0, 0x4a));
    keys.push((0, 0x4c));
    assert_eq!(type_out(&keys).text, "aX\ndY");
}

#[test]
fn caps_lock_turns_letters_only() {
    let mut keys = vec![(0, CAPS_LOCK)];
    keys.extend(keys_for("ab1"));
    keys.extend(keys_for("C"));
    assert_eq!(type_out(&keys).text, "AB1c");
}

#[test]
fn a_shortcut_is_named_and_not_typed() {
    let mut keys = keys_for("ab");
    keys.push((1, 0x06));
    let out = type_out(&keys);
    assert_eq!(out.text, "ab");
    assert_eq!(out.keys.unwrap(), "ab[Ctrl+c]");
}

#[test]
fn a_key_still_held_is_typed_once() {
    let reports: [&[u8]; 4] = [
        &[0, 0, 4, 0, 0, 0, 0, 0],
        &[0, 0, 4, 5, 0, 0, 0, 0],
        &[0, 0, 1, 1, 1, 1, 1, 1],
        &[0, 0, 5, 0, 0, 0, 0, 0],
    ];
    assert_eq!(typed("k", &reports, &mut 9).unwrap().text, "ab");
}

#[test]
fn a_numbered_keyboard_report_is_read() {
    let reports: [&[u8]; 2] = [&[1, 0, 0, 4, 0, 0, 0, 0, 0], &[1, 2, 0, 5, 0, 0, 0, 0, 0]];
    assert_eq!(typed("k", &reports, &mut 9).unwrap().text, "aB");
}

#[test]
fn media_keys_among_the_reports_do_not_lose_the_typing() {
    let (a, up, media): (&[u8], &[u8], &[u8]) = (
        &[1, 0, 0, 4, 0, 0, 0, 0, 0],
        &[1, 0, 0, 0, 0, 0, 0, 0, 0],
        &[3, 0xe9, 0],
    );
    assert_eq!(typed("k", &[media, a, up, a], &mut 9).unwrap().text, "aa");
    assert_eq!(typed("k", &[media, a, media, up], &mut 9), None);
}

#[test]
fn text_that_could_be_a_mouse_is_still_searched() {
    let text = b"flag{a_mouse_it_is_not_but_text_all_the_same}...";
    let frames: Vec<_> = text
        .chunks(2)
        .map(|two| usbmon(64, 1, 0x81, 4, &[0, two[0], two[1], 0]))
        .collect();
    let capture = read(&pcap_file(220, &frames), &[]).unwrap();
    assert_eq!(capture.mice, ["USB 1.4.1"]);
    assert_eq!(capture.streams.len(), 1);
}

#[test]
fn a_crowd_of_keyboards_is_not_all_typed_out() {
    let frames: Vec<_> = (1..=100)
        .map(|device| usbmon(64, 1, 0x81, device, &[0, 0, 4, 0, 0, 0, 0, 0]))
        .collect();
    let capture = read(&pcap_file(220, &frames), &[]).unwrap();
    assert_eq!(capture.typed.len(), DEVICES_READ);
    assert_eq!(capture.stream_count, 100);
}

#[test]
fn typing_stops_at_its_limit_and_says_so() {
    let reports = presses(&keys_for("abcd"));
    let reports: Vec<&[u8]> = reports.iter().map(|r| r.as_slice()).collect();
    let mut left = 2;
    let out = typed("k", &reports, &mut left).unwrap();
    assert_eq!((out.text.as_str(), left), ("ab", 0));
    assert!(out.keys.unwrap().ends_with("not typed out]"));
}

/// A square walked with the button held, reached by a move without it.
fn square() -> Vec<Move> {
    let mut out = vec![(0, 5, 3); 10];
    for (x, y) in [(5, 0), (0, 5), (-5, 0), (0, -5)] {
        out.extend([(1, x, y); 20]);
    }
    out
}

#[test]
fn a_mouse_is_read_whatever_shape_its_reports_have() {
    let expected = square();
    let shapes: [fn(Move) -> Vec<u8>; 7] = [
        |(b, x, y)| vec![b, x as u8, y as u8],
        |(b, x, y)| vec![b, x as u8, y as u8, 1],
        |(b, x, y)| vec![b, x as u8, y as u8, 0, 0, 0],
        |(b, x, y)| vec![2, b, x as u8, y as u8, 0],
        |(b, x, y)| {
            [
                &[b][..],
                &(x as i16).to_le_bytes(),
                &(y as i16).to_le_bytes(),
                &[0],
            ]
            .concat()
        },
        |(b, x, y)| {
            let (x, y) = ((x as i16).to_le_bytes(), (y as i16).to_le_bytes());
            [&[b, 0][..], &x, &y, &[0, 0]].concat()
        },
        |(b, x, y)| {
            let (x, y) = ((x as i16).to_le_bytes(), (y as i16).to_le_bytes());
            [&[1, b][..], &x, &y, &[0]].concat()
        },
    ];
    for (at, shape) in shapes.iter().enumerate() {
        let reports: Vec<_> = expected.iter().map(|&m| shape(m)).collect();
        let reports: Vec<&[u8]> = reports.iter().map(Vec::as_slice).collect();
        assert_eq!(mouse(&reports), Some(expected.clone()), "shape {at}");
        assert_eq!(typed("m", &reports, &mut 9), None, "shape {at}");
    }
}

#[test]
fn a_mouse_is_drawn_in_ink_where_the_button_was_held() {
    let frames: Vec<_> = square()
        .into_iter()
        .map(|(b, x, y)| usbmon(64, 1, 0x82, 7, &[b, x as u8, y as u8, 0]))
        .collect();
    let file = pcap_file(220, &frames);
    let capture = read(&file, &[]).unwrap();
    assert_eq!(capture.mice, ["USB 1.7.2"]);
    assert!(capture.typed.is_empty());

    let (picture, rgba) = crate::bmp::decode(&drawing(&file, "USB 1.7.2")).unwrap();
    let pixel = |x: usize, y: usize| rgba[(y * picture.width + x) * 4];
    let edge = MARGIN as usize;
    // The square starts 50 across and 30 down, and is 100 on a side.
    assert_eq!(
        (picture.width, picture.height),
        (150 + 2 * edge, 130 + 2 * edge)
    );
    assert_eq!(pixel(edge + 100, edge + 30), 0);
    assert_eq!(pixel(edge + 150, edge + 80), 0);
    assert_eq!(pixel(edge + 100, edge + 80), 0xff);
    assert_eq!(pixel(edge + 25, edge + 15), 0xd8);
    assert!(drawing(&file, "USB 9.9.9").is_empty());
}

#[test]
fn a_long_drawing_is_scaled_down_and_its_work_is_capped() {
    let moves: Vec<Move> = (0..200_000)
        .map(|i| (1, if i % 2 == 0 { 2048 } else { -2047 }, 7))
        .collect();
    let (picture, _) = crate::bmp::decode(&drawing_of(&moves)).unwrap();
    assert_eq!(picture.height, (DRAWING_SIDE + 2 * MARGIN) as usize);
}

fn drawing_of(moves: &[Move]) -> Vec<u8> {
    super::drawing(moves)
}

#[test]
fn a_file_from_a_usb_stick_is_joined_without_the_wrappers() {
    let mut command = b"USBC".to_vec();
    command.resize(31, 1);
    let mut status = b"USBS".to_vec();
    status.resize(13, 1);
    let frames = [
        usbpcap(3, 0x02, 4, &[], &command),
        usbpcap(3, 0x81, 4, &[], b"%PDF-1.7 flag{over_"),
        usbpcap(3, 0x81, 4, &[], &status),
        usbpcap(3, 0x02, 4, &[], &command),
        usbpcap(3, 0x81, 4, &[], b"two_reads} and the rest"),
        usbpcap(3, 0x81, 4, &[], &status),
    ];
    let file = pcap_file(249, &frames);
    let capture = read(&file, &[]).unwrap();
    assert_eq!(capture.link_type, "USB on Windows");
    assert_eq!(capture.stream_count, 1);
    let found = &capture.streams[0];
    assert_eq!(
        (found.src.as_str(), found.dst.as_str()),
        ("USB 2.4.1", "host")
    );
    assert_eq!(found.flags, ["flag{over_two_reads}"]);
    assert!(found.embedded_file.is_some());
    let whole = stream(&file, "USB 2.4.1", "host", 1000);
    assert_eq!(whole, b"%PDF-1.7 flag{over_two_reads} and the rest");
}

#[test]
fn a_control_transfer_loses_its_setup_bytes() {
    let mut setup = vec![0x21, 9, 0, 2, 0, 0, 4, 0];
    setup.extend_from_slice(b"sent");
    let frames = [
        usbpcap(2, 0x00, 4, &[0], &setup),
        usbpcap(2, 0x80, 4, &[0], &setup[..8]),
        usbpcap(2, 0x80, 4, &[3], b"back"),
    ];
    let capture = read(&pcap_file(249, &frames), &[]).unwrap();
    let mut texts: Vec<_> = capture.streams.iter().map(|s| s.text.as_str()).collect();
    texts.sort_unstable();
    assert_eq!(texts, ["back", "sent"]);
}

#[test]
fn isochronous_descriptors_are_not_payload() {
    let mut frame = usbmon(64, 0, 0x83, 6, &[]);
    frame[60..64].copy_from_slice(&2u32.to_le_bytes());
    frame[36..40].copy_from_slice(&5u32.to_le_bytes());
    frame.extend_from_slice(&[9; 32]);
    frame.extend_from_slice(b"sound");
    let capture = read(&pcap_file(220, &[frame]), &[]).unwrap();
    assert_eq!(capture.streams[0].text, "sound");
}

#[test]
fn damaged_usb_headers_are_survived() {
    let whole = [
        (189, usbmon(48, 1, 0x81, 2, &[0, 0, 4, 0, 0, 0, 0, 0])),
        (220, usbmon(64, 0, 0x81, 2, b"abc")),
        (249, usbpcap(2, 0x80, 2, &[0], &[1; 8])),
    ];
    for (link, frame) in whole {
        for end in 0..frame.len() {
            let mut bad = frame[..end].to_vec();
            read(&pcap_file(link, &[bad.clone()]), &[]).unwrap();
            bad.fill(0xff);
            read(&pcap_file(link, &[bad.clone()]), &[]).unwrap();
            if let Some(first) = bad.get_mut(9) {
                *first = 0;
            }
            if let Some(transfer) = bad.get_mut(22) {
                *transfer = 2;
            }
            read(&pcap_file(link, &[bad]), &[]).unwrap();
        }
    }
}

use super::*;

const SIZE: usize = 1024;
/// The table starts at the third cluster, and what files hold after its records.
const TABLE: usize = 2;
const CLUSTER: usize = 512;

fn attribute(kind: u32, name: &str, body: &[u8], rest: &[u8]) -> Vec<u8> {
    let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut out = vec![0; 16];
    out.extend(body);
    let at = out.len();
    out.extend(&name);
    out.extend(rest);
    out.resize(out.len().next_multiple_of(8), 0);
    let length = out.len() as u32;
    out[..4].copy_from_slice(&kind.to_le_bytes());
    out[4..8].copy_from_slice(&length.to_le_bytes());
    out[9] = (name.len() / 2) as u8;
    out[10..12].copy_from_slice(&(at as u16).to_le_bytes());
    out
}

fn resident(kind: u32, name: &str, value: &[u8]) -> Vec<u8> {
    let start = 24 + 2 * name.len() as u16;
    let body = [&(value.len() as u32).to_le_bytes()[..], &start.to_le_bytes(), &[0, 0]].concat();
    attribute(kind, name, &body, value)
}

fn stored(name: &str, flags: u16, size: u64, runs: &[u8]) -> Vec<u8> {
    let start = 64 + 2 * name.len() as u16;
    let mut body = [0u8; 48];
    body[16..18].copy_from_slice(&start.to_le_bytes());
    for at in [24, 32, 40] {
        body[at..at + 8].copy_from_slice(&size.to_le_bytes());
    }
    let mut out = attribute(0x80, name, &body, runs);
    out[8] = 1;
    out[12..14].copy_from_slice(&flags.to_le_bytes());
    out
}

fn named(name: &str, folder: u64, space: u8) -> Vec<u8> {
    let mut value = vec![0; 66];
    value[..8].copy_from_slice(&folder.to_le_bytes());
    value[64] = name.len() as u8;
    value[65] = space;
    value.extend(name.encode_utf16().flat_map(u16::to_le_bytes));
    resident(0x30, "", &value)
}

/// A record in use for the second time, its sector ends moved out as NTFS does.
fn sealed(flags: u16, owner: u64, attributes: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![0; 56];
    out[..4].copy_from_slice(b"FILE");
    out[4..8].copy_from_slice(&[48, 0, 3, 0]);
    out[16] = 2;
    out[20] = 56;
    out[22..24].copy_from_slice(&flags.to_le_bytes());
    out[32..40].copy_from_slice(&owner.to_le_bytes());
    out.extend(attributes.concat());
    out.extend(0xffff_ffffu32.to_le_bytes());
    out.resize(SIZE, 0);
    out[48..50].copy_from_slice(&[7, 7]);
    for sector in 1..=2 {
        let end = sector * 512 - 2;
        out.copy_within(end..end + 2, 48 + 2 * sector);
        out[end..end + 2].copy_from_slice(&[7, 7]);
    }
    out
}

fn reference(number: u64) -> u64 {
    2 << 48 | number
}

/// An image of these records from the 16th on, then `after`.
fn image(records: &[Vec<u8>], after: &[u8]) -> Vec<u8> {
    let mut out = vec![0; TABLE * CLUSTER];
    out[..11].copy_from_slice(MAGIC);
    out[11..14].copy_from_slice(&[0, 2, 1]);
    out[48] = TABLE as u8;
    out[64] = 0xf6;
    let clusters = (16 + records.len()) * 2;
    let own = stored("", 0, (clusters * CLUSTER) as u64, &[0x11, clusters as u8, TABLE as u8, 0]);
    out.extend(sealed(1, 0, &[named("$MFT", reference(5), 3), own]));
    out.resize((TABLE + 32) * CLUSTER, 0);
    out.extend(records.concat());
    out.extend(after);
    out
}

/// The cluster what comes after this many records starts at.
fn after(records: usize) -> u8 {
    (TABLE + 32 + 2 * records) as u8
}

/// The data of an entry, to a megabyte.
fn gathered(image: &[u8], entry: &Entry) -> Vec<u8> {
    let mut out = Vec::new();
    for &(from, length) in &entry.spans {
        let length = length.min(1 << 20) as usize;
        match from {
            Some(from) => out.extend(&image[from..from + length]),
            None => out.resize(out.len() + length, 0),
        }
    }
    out
}

fn contents(image: &[u8]) -> Vec<(String, Vec<u8>)> {
    read(image)
        .into_iter()
        .map(|entry| {
            let bytes = gathered(image, &entry);
            (entry.name, bytes)
        })
        .collect()
}

fn text(name: &str, value: &str) -> (String, Vec<u8>) {
    (name.to_string(), value.as_bytes().to_vec())
}

#[test]
fn lists_files_hidden_streams_and_deleted_files_by_their_folders() {
    let image = image(
        &[
            sealed(3, 0, &[named("docs", reference(5), 1)]),
            sealed(
                1,
                0,
                &[
                    named("READM~1.TXT", reference(16), 2),
                    named("readme.txt", reference(16), 1),
                    resident(0x80, "", b"nothing here"),
                    resident(0x80, "part1", b"but here"),
                ],
            ),
            sealed(0, 0, &[named("gone.txt", reference(5), 3), resident(0x80, "", b"still here")]),
            sealed(1, 0, &[named("empty", reference(5), 3), resident(0x80, "", b"")]),
            // What a file could not fit in its record, and a folder whose record was reused.
            sealed(1, reference(17), &[resident(0x80, "part2", b"and here")]),
            sealed(1, 0, &[named("moved", 9 << 48 | 16, 3), resident(0x80, "", b"x")]),
        ],
        b"",
    );
    assert_eq!(crate::bytes::identify(&image), Some("NTFS disk image"));
    assert_eq!(
        contents(&image),
        [
            text("docs/readme.txt", "nothing here"),
            text("docs/readme.txt:part1", "but here"),
            text("gone.txt (deleted)", "still here"),
            text("docs/readme.txt:part2", "and here"),
            text("moved", "x"),
        ]
    );
    assert!(json(&image)
        .contains(r#"{"name":"docs/readme.txt:part1","stream":"part1","size":8,"spans":[["#));
}

#[test]
fn puts_back_the_sector_ends_inside_a_file_kept_in_its_record() {
    let value: Vec<u8> = (0..600).map(|n| (n % 251) as u8).collect();
    let kept = resident(0x80, "", &value);
    let image = image(&[sealed(1, 0, &[named("a", reference(5), 3), kept])], b"");
    let entry = &read(&image)[0];
    assert_eq!(entry.spans.len(), 3);
    assert_ne!(&image[entry.spans[0].0.unwrap()..][..600], &value[..]);
    assert_eq!(contents(&image), [("a".to_string(), value)]);
}

#[test]
fn follows_a_file_in_pieces_backwards_and_over_a_hole() {
    let at = after(1);
    let mut data = vec![b'b'; CLUSTER];
    data.extend(vec![b'a'; CLUSTER]);
    // The second cluster, a hole of one, then a step back to the first.
    let runs = [0x11, 1, at + 1, 0x01, 1, 0x11, 1, 0xff, 0];
    let size = 2 * CLUSTER as u64 + 5;
    let split = stored("", 0x8000, size, &runs);
    let image = image(&[sealed(1, 0, &[named("a", reference(5), 3), split])], &data);
    let expected = [vec![b'a'; CLUSTER], vec![0; CLUSTER], vec![b'b'; 5]].concat();
    assert_eq!(contents(&image), [("a".to_string(), expected)]);
}

#[test]
fn follows_a_file_whose_runs_go_on_in_other_records() {
    let at = after(4);
    let part = |from: u8, cluster: u8| {
        let mut part = stored("", 0, 0, &[0x11, 1, cluster, 0]);
        part[16] = from;
        part
    };
    let first = stored("", 0, 3 * CLUSTER as u64, &[0x11, 1, at, 0]);
    let data = [[b'a'; CLUSTER], [b'b'; CLUSTER], [b'c'; CLUSTER]].concat();
    let records = [
        sealed(1, 0, &[named("a", reference(5), 3), first]),
        sealed(1, reference(16), &[part(2, at + 2)]),
        sealed(1, reference(16), &[part(1, at + 1)]),
        // Left over from a file that had the record before.
        sealed(1, 1 << 48 | 16, &[part(1, at + 2), resident(0x80, "old", b"left")]),
    ];
    let whole = [("a".to_string(), data.clone()), text("record 16:old", "left")];
    assert_eq!(contents(&image(&records, &data)), whole);

    let missing = [records[0].clone(), records[1].clone(), vec![0; SIZE], vec![0; SIZE]];
    assert_eq!(contents(&image(&missing, &data)), [text("a", &"a".repeat(CLUSTER))]);
}

#[test]
fn names_a_deleted_file_by_its_deleted_folder() {
    let image = image(
        &[
            sealed(2, 0, &[named("docs", reference(5), 3)]),
            sealed(0, 0, &[named("a", 1 << 48 | 16, 3), resident(0x80, "", b"x")]),
        ],
        b"",
    );
    assert_eq!(contents(&image), [text("docs/a (deleted)", "x")]);
}

#[test]
fn reads_what_was_never_written_as_zeros() {
    let mut data = stored("", 0, 600, &[0x11, 2, after(1), 0]);
    data[56..64].copy_from_slice(&500u64.to_le_bytes());
    let image = image(&[sealed(1, 0, &[named("a", reference(5), 3), data])], &[b'c'; 1024]);
    assert_eq!(contents(&image), [("a".to_string(), [vec![b'c'; 500], vec![0; 100]].concat())]);
}

#[test]
fn says_why_a_file_stays_shut_and_gives_what_is_left_of_a_cut_one() {
    let at = after(3);
    let runs = [0x11, 2, at, 0];
    let file_of = |name, flags| {
        sealed(1, 0, &[named(name, reference(5), 3), stored("", flags, 1024, &runs)])
    };
    let image = image(&[file_of("a", 0x4000), file_of("b", 1), file_of("c", 0)], &[b'c'; 700]);
    let entries = read(&image);
    assert_eq!(entries[0].shut, Some("encrypted by Windows"));
    assert!(entries[1].shut.unwrap().starts_with("compressed"));
    assert_eq!((entries[2].shut, entries[2].size), (None, 1024));
    assert_eq!(gathered(&image, &entries[2]), [b'c'; 700]);
}

#[test]
fn leaves_out_the_files_of_the_file_system_but_not_a_stream_hung_on_one() {
    let mut image = image(&[], b"");
    let root = sealed(3, 0, &[named(".", reference(5), 3), resident(0x80, "note", b"on the root")]);
    let at = TABLE * CLUSTER + 5 * SIZE;
    image[at..at + SIZE].copy_from_slice(&root);
    assert_eq!(contents(&image), [text(".:note", "on the root")]);
}

#[test]
fn survives_any_damage() {
    let at = after(2);
    let whole = image(
        &[
            sealed(1, 0, &[named("a", reference(17), 3), stored("s", 0, 900, &[0x11, 2, at, 0])]),
            // A folder that is in itself.
            sealed(3, 0, &[named("loop", reference(17), 3), resident(0x80, "x", b"value")]),
        ],
        &[b'c'; 1024],
    );
    let records = TABLE * CLUSTER;
    let used = [0..80, records..records + 260, records + 16 * SIZE..records + 18 * SIZE];
    for place in used.into_iter().flatten() {
        for byte in [0, 1, 0x7f, 0x80, 0xff] {
            let mut image = whole.clone();
            image[place] = byte;
            for entry in read(&image) {
                gathered(&image, &entry);
            }
        }
    }
    for end in (0..whole.len()).step_by(37) {
        for entry in read(&whole[..end]) {
            gathered(&whole[..end], &entry);
        }
    }
}

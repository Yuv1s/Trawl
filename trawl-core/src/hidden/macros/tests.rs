use super::*;

const SECTOR: usize = 512;
const END: u32 = 0xffff_fffe;

fn code(name: &str, body: &str) -> String {
    format!("Attribute VB_Name = \"{name}\"\r\nAttribute VB_Exposed = True\r\n{body}")
}

/// A chunk for every 4,096 bytes, with the longest copy wherever three bytes were seen before.
fn pack(source: &[u8]) -> Vec<u8> {
    let mut out = vec![1];
    for text in source.chunks(CHUNK) {
        let mut chunk = Vec::new();
        let mut at = 0;
        while at < text.len() {
            let kinds = chunk.len();
            chunk.push(0);
            for kind in 0..8 {
                if at == text.len() {
                    break;
                }
                let bits = at.next_power_of_two().trailing_zeros().max(4);
                let most = (text.len() - at).min((0xffff >> bits) + 3);
                let same = |back: usize| {
                    (0..most).take_while(|&n| text[at + n] == text[at + n - back]).count()
                };
                match (1..=at).map(|back| (same(back), back)).max() {
                    Some((length, back)) if length >= 3 => {
                        let copy = (back as u16 - 1) << (16 - bits) | (length as u16 - 3);
                        chunk.extend(copy.to_le_bytes());
                        chunk[kinds] |= 1 << kind;
                        at += length;
                    }
                    _ => {
                        chunk.push(text[at]);
                        at += 1;
                    }
                }
            }
        }
        out.extend((0xb000 | (chunk.len() as u16 - 1)).to_le_bytes());
        out.extend(chunk);
    }
    out
}

fn compound(streams: &[Vec<u8>]) -> Vec<u8> {
    compound_of(SECTOR, streams)
}

/// A compound file of these streams. The sectors of each one are kept last to first.
fn compound_of(sector: usize, streams: &[Vec<u8>]) -> Vec<u8> {
    // The table of next sectors, the directory, and the table of next small sectors come first.
    let folder_sectors = (streams.len() + 1).div_ceil(sector / 128);
    let mut next = vec![0xffff_fffd];
    next.extend((1..=folder_sectors as u32).map(|at| if at == folder_sectors as u32 { END } else { at + 1 }));
    next.push(END);
    let mut body = Vec::new();
    let mut place = |data: &[u8], next: &mut Vec<u32>| {
        let first = next.len() as u32;
        for (at, piece) in data.chunks(sector).rev().enumerate() {
            body.extend(piece);
            body.resize(body.len().next_multiple_of(sector), 0);
            next.push(if at == 0 { END } else { first + at as u32 - 1 });
        }
        next.len() as u32 - 1
    };

    let (mut small, mut next_small) = (Vec::new(), Vec::new());
    let mut entries = Vec::new();
    for stream in streams {
        let start = if stream.len() < 4096 {
            let first = next_small.len() as u32;
            let count = stream.len().div_ceil(64) as u32;
            for (at, piece) in stream.chunks(64).rev().enumerate() {
                small.extend(piece);
                small.resize(small.len().next_multiple_of(64), 0);
                next_small.push(if at == 0 { END } else { first + at as u32 - 1 });
            }
            first + count - 1
        } else {
            place(stream, &mut next)
        };
        entries.push((STREAM, start, stream.len() as u32));
    }
    entries.insert(0, (ROOT, place(&small, &mut next), small.len() as u32));

    let mut out = MAGIC.to_vec();
    out.resize(sector, 0);
    let mut set = |at: usize, value: u32| out[at..at + 4].copy_from_slice(&value.to_le_bytes());
    set(30, 0x0006_0000 | sector.trailing_zeros());
    set(44, 1);
    set(48, 1);
    set(56, 4096);
    set(60, folder_sectors as u32 + 1);
    set(68, END);
    (76..SECTOR).step_by(4).for_each(|at| set(at, 0xffff_ffff));
    set(76, 0);

    let table = |values: &[u32]| {
        let mut table: Vec<u8> = values.iter().flat_map(|value| value.to_le_bytes()).collect();
        assert!(table.len() <= sector);
        table.resize(sector, 0xff);
        table
    };
    out.extend(table(&next));
    let mut folder = Vec::new();
    for (kind, start, size) in entries {
        let mut entry = [0; 128];
        entry[66] = kind;
        entry[116..120].copy_from_slice(&start.to_le_bytes());
        entry[120..124].copy_from_slice(&size.to_le_bytes());
        folder.extend(entry);
    }
    folder.resize(folder_sectors * sector, 0);
    out.extend(folder);
    out.extend(table(&next_small));
    out.extend(body);
    out
}

/// A module's stream: its compiled code, then its source.
fn stream(compiled: usize, source: &str) -> Vec<u8> {
    [vec![0xcc; compiled], pack(source.as_bytes())].concat()
}

fn read(data: &[u8]) -> Option<String> {
    source(data).map(|source| String::from_utf8(source).unwrap())
}

#[test]
fn the_example_microsoft_gives_is_unpacked() {
    let packed = b"\x2f\xb0\x00#aaabcde\x82f\x00paghij\x018\x08akl\x000mnop\x06q\x02p\x04\x10rstuv\x10wxyz\x00<";
    let text = b"#aaabcdefaaaaghijaaaaaklaaamnopqaaaaaaaaaaaarstuvwxyzaaa";
    assert_eq!(unpack(packed, MAX_SOURCE), text);
}

#[test]
fn macros_are_read_from_small_streams_and_large_ones() {
    let small = code("Module1", "Sub Hello()\r\n    MsgBox \"flag{in_a_macro}\"\r\nEnd Sub\r\n");
    let lines: String = (0..400).map(|n| format!("    Cells({n}, 1) = {}\r\n", n * 7919)).collect();
    let large = code("Module2", &lines);
    assert!(large.len() > CHUNK);
    let sheet = code("Sheet1", "\r\n");
    let file = compound(&[
        b"not a module".to_vec(),
        stream(100, &small),
        stream(0, &sheet),
        stream(6000, &large),
    ]);
    assert_eq!(read(&file), Some(small + &large));
}

#[test]
fn a_file_with_large_sectors_is_read() {
    let (small, large) = (code("A", "Beep\r\n"), code("B", "Beep Beep\r\n"));
    let file = compound_of(4096, &[stream(100, &small), stream(6000, &large)]);
    assert_eq!(read(&file), Some(small + &large));
}

#[test]
fn a_table_listed_outside_the_header_is_followed() {
    let text = code("A", "Beep\r\n");
    let module = stream(5000, &text);
    let mut file = compound(std::slice::from_ref(&module));
    // The header lists 109 pieces of 128 sectors, so the next one starts at this sector.
    let first = 109 * 128;
    let set = |file: &mut Vec<u8>, at: usize, value: u32| {
        file[at..at + 4].copy_from_slice(&value.to_le_bytes());
    };
    let start = |place: usize| (place + 1) * SECTOR;
    file.resize(start(first), 0);
    file.extend(&module);
    file.resize(file.len().next_multiple_of(SECTOR), 0);
    let entry = start(1) + 128;
    set(&mut file, entry + 116, first as u32);
    set(&mut file, 68, first as u32 - 1);
    file[start(first - 2)..start(first)].fill(0xff);
    set(&mut file, start(first - 1), first as u32 - 2);
    set(&mut file, start(first) - 4, END);
    let count = module.len().div_ceil(SECTOR);
    for at in 0..count {
        let next = if at + 1 == count { END } else { (first + at + 1) as u32 };
        set(&mut file, start(first - 2) + at * 4, next);
    }
    assert_eq!(read(&file), Some(text));
}

#[test]
fn a_large_stream_cut_short_is_not_taken_for_a_small_one() {
    let file = compound(&[stream(0, &code("A", "Beep\r\n")), vec![b'x'; 5000]]);
    let file = File::open(&file).unwrap();
    let (start, size) = file.streams[1];
    assert_eq!(file.stream(start, size, 100), [b'x'; 100]);
}

#[test]
fn chunks_are_read_as_they_are_marked() {
    let raw = [b'r'; CHUNK];
    let packed = [b"\x02\xb0\0ab\xff\x3f".as_slice(), &raw, b"\0\0A"].concat();
    assert_eq!(unpack(&packed, MAX_SOURCE), [b"ab".as_slice(), &raw].concat());
}

#[test]
fn compiled_code_that_looks_like_the_start_of_a_module_is_passed_over() {
    let text = code("A", "Beep\r\n");
    let stream = [b"abc\0Attribute \x01zz\0Attribute ".as_slice(), &stream(9, &text)].concat();
    assert_eq!(module(&stream, MAX_SOURCE), text.as_bytes());
}

#[test]
fn a_file_with_no_macros_gives_nothing() {
    assert_eq!(read(&compound(&[b"Attribute VB_Name".to_vec(), stream(9, &code("Sheet1", ""))])), None);
    assert_eq!(read(b"Attribute VB_Name = \"Module1\""), None);
}

#[test]
fn a_file_cut_short_or_damaged_is_read_safely() {
    let file = compound(&[stream(20, &code("A", "Beep\r\n")), stream(4200, &code("B", "Beep Beep\r\n"))]);
    assert!(read(&file).is_some());
    for end in 0..file.len() {
        source(&file[..end]);
    }
    for at in 0..file.len() {
        for value in [0, 1, 0xff] {
            let mut damaged = file.clone();
            damaged[at] = value;
            source(&damaged);
        }
    }
}

#[test]
fn a_file_made_to_be_slow_or_large_does_not_take_long() {
    let started = std::time::Instant::now();
    // Every sector is a directory of streams that all claim the whole file, in a chain that loops.
    let mut file = compound(&[stream(4200, &code("A", "Beep\r\n"))]);
    let mut entry = [0; 128];
    entry[66] = STREAM;
    entry[116..120].copy_from_slice(&3u32.to_le_bytes());
    entry[120..124].copy_from_slice(&0x7fff_ffffu32.to_le_bytes());
    file[SECTOR * 2..SECTOR * 3].copy_from_slice(&entry.repeat(4));
    file[SECTOR + 4..SECTOR + 8].copy_from_slice(&1u32.to_le_bytes());
    file[SECTOR + 12..SECTOR + 16].copy_from_slice(&3u32.to_le_bytes());
    file.resize(20 << 20, 0);
    source(&file);

    // Chunks of a letter and one long copy each, which come to 680 times their size and are
    // all one attribute, so none of it is kept.
    let chunk = b"\x03\xb0\x02a\xff\x0f";
    let bomb = [b"\x01\x0b\xb0\0Attribut\0e ".as_slice(), &chunk.repeat(256)].concat();
    assert_eq!(module(&bomb, MAX_SOURCE).len(), 10 + 256 * 4096);
    let mut file = compound_of(1 << 12, &[bomb]);
    let folder = file[2 << 12..(2 << 12) + 256].to_vec();
    let streams = folder[128..].repeat(32);
    // Every later sector is more of the directory, each stream in it the same bomb.
    let first = (file.len() >> 12) as u32 - 1;
    let more = 900;
    let set = |file: &mut Vec<u8>, at: usize, value: u32| {
        file[at..at + 4].copy_from_slice(&value.to_le_bytes());
    };
    set(&mut file, (1 << 12) + 4, first);
    for at in 0..more {
        set(&mut file, (1 << 12) + 4 * (first + at) as usize, if at + 1 == more { END } else { first + at + 1 });
        file.extend(&streams);
    }
    assert!(File::open(&file).unwrap().streams.len() > 28_000);
    assert_eq!(source(&file), None);
    assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
}

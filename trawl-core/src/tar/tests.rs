use super::*;

/// One file as `tar` lays it out, with its data filled up to a whole block.
fn file(name: &[u8], kind: u8, magic: &[u8], data: &[u8]) -> Vec<u8> {
    let mut head = [0u8; BLOCK];
    head[..name.len()].copy_from_slice(name);
    head[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
    head[156] = kind;
    head[257..257 + magic.len()].copy_from_slice(magic);
    let mut out = signed(head).to_vec();
    out.extend(data);
    out.resize(out.len().next_multiple_of(BLOCK), 0);
    out
}

fn signed(mut head: [u8; BLOCK]) -> [u8; BLOCK] {
    head[148..156].fill(b' ');
    let sum: usize = head.iter().map(|&b| b as usize).sum();
    head[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    head
}

fn entry(name: &str, offset: usize, size: usize) -> Entry {
    Entry { name: name.to_string(), offset, size }
}

const POSIX: &[u8] = b"ustar\x0000";

#[test]
fn lists_files_and_leaves_out_folders_links_and_empty_ones() {
    let archive = [
        file(b"docs/", b'5', POSIX, b""),
        file(b"docs/a.txt", b'0', POSIX, b"hello"),
        file(b"link", b'2', POSIX, b""),
        file(b"empty", b'0', POSIX, b""),
        file(b"old.txt", 0, b"", &[7; 600]),
        vec![0; 1024],
    ]
    .concat();
    assert_eq!(read(&archive), [entry("docs/a.txt", 1024, 5), entry("old.txt", 3072, 600)]);
    assert_eq!(crate::bytes::identify(&archive), Some("tar archive"));
    assert_eq!(json(&archive[512..1536]), r#"[{"name":"docs/a.txt","offset":512,"size":5}]"#);
}

#[test]
fn reads_long_names_and_sizes_from_every_kind_of_header() {
    let long = "d/".repeat(80) + "flag.txt";
    let mut folder: [u8; BLOCK] = file(b"b.txt", b'0', POSIX, b"x")[..BLOCK].try_into().unwrap();
    folder[345..350].copy_from_slice(b"a/dir");
    let mut binary: [u8; BLOCK] = file(b"big", b'0', POSIX, b"")[..BLOCK].try_into().unwrap();
    binary[124..136].copy_from_slice(b"\x80\0\0\0\0\0\0\0\0\0\x02\x01");
    let archive = [
        file(b"././@LongLink", b'L', b"ustar  \0", format!("{long}\0").as_bytes()),
        file(b"short", b'0', b"ustar  \0", b"one"),
        file(b"pax", b'x', POSIX, "17 path=n\u{e9}w.txt\n9 size=4\n".as_bytes()),
        file(b"plain", b'0', POSIX, b"four and more"),
        signed(folder).to_vec(),
        vec![b'x'; BLOCK],
        signed(binary).to_vec(),
    ]
    .concat();
    let found = read(&archive);
    let names: Vec<(&str, usize)> = found.iter().map(|e| (e.name.as_str(), e.size)).collect();
    assert_eq!(names, [(long.as_str(), 3), ("n\u{e9}w.txt", 4), ("a/dir/b.txt", 1), ("big", 513)]);
}

#[test]
fn a_spoiled_header_hides_only_its_own_file() {
    let mut archive = [
        file(b"a", b'0', POSIX, b"1"),
        file(b"b", b'0', POSIX, b"2"),
        vec![0; 1024],
        file(b"c", b'0', POSIX, b"3"),
    ]
    .concat();
    archive[1024] = b'x';
    assert_eq!(read(&archive), [entry("a", 512, 1), entry("c", 3584, 1)]);
    archive[0] = b'x';
    assert_eq!(read(&archive), []);
}

#[test]
fn an_impossible_size_ends_the_list() {
    let huge = format!("size={}\n", usize::MAX);
    let record = format!("{} {huge}", huge.len() + 3);
    let archive = [file(b"p", b'x', POSIX, record.as_bytes()), file(b"a", b'0', POSIX, b"1")];
    assert_eq!(read(&archive.concat()), [entry("a", 1536, usize::MAX)]);

    let mut head: [u8; BLOCK] = file(b"a", b'0', POSIX, b"")[..BLOCK].try_into().unwrap();
    head[124..136].copy_from_slice(b"\x80\0\0\0\0\0\0\0\x7f\xff\xff\xff");
    let archive = [signed(head).to_vec(), file(b"b", b'0', POSIX, b"2")].concat();
    assert_eq!(read(&archive), [entry("a", 512, 0x7fff_ffff)]);
    for kind in *b"Lxg" {
        head[156] = kind;
        assert_eq!(read(&signed(head)), []);
    }
}

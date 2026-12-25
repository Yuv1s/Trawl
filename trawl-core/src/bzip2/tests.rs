use super::*;

/// Lines that repeat a little, then a long run.
fn text() -> Vec<u8> {
    let mut out: Vec<u8> = (0..120).flat_map(|i| format!("line {i}: {}\n", i * 7919 % 1000).into_bytes()).collect();
    out.extend([b'z'; 700]);
    out
}

const PACKED: &[u8] = b"BZh91AY&SY\xa9\xb8\xd00\x00\x02\x90\xd9\x88\x80\x10@\x00\x7f\xf0\x02%\x00\x10\x00\x10\x00\x08@\
    \x02\xb3\x82\x00\x10\xa6\x13M\x01\xa6!\x13\xd0\x0fR\x95M0\x0aa4\xd0\x1ab\x0c\xf5R\x99\x0f\xd5M\
    \xeaG\xa8\xd2#\xef\xbe\xfb\xef\xbe\xf8`\x00\x03wwwwt@\x00\x18\x0e\x00\x05\x81\x00\x01@\x12\x00H\
    \x01@\x10\x00\x16\x03\x81\x99\x99\xe31\x99\x99\x99\x99\xe7&o\xdc\xb0\x90\xa5\xa2\x22\x08\xaa\x22\
    \x20\x8a\x08\xa0@\xa2*\x88\x8a\x22\xa0\x8a\x84EAQQQ\x22\xaa!\x15\x04T\x15\x10UA\x22!\x11\x11B\xa0\
    \x88\x82\xfa\xf5=\xef{\xde\xf7\xbd\xe3\xbb\x84\xd7\x8dvM;\xaf\x14\xf3\x86n\xdfu\xeb\x11zn\x99\
    \xbc\xcd\xea\xd7\xf3y\xd9.wQ\xce\xd0\x93)L\xea\x13\xa1\xdeu\xfd\x09eW\x18w\x1c\xf2\xd8U\xe1\xdc7\
    jk^\x89y^\x94\xd0\x84\xcd\x09\xa15\xd1\xb9\x9d\xdcg`\xd1:vn\xf2\xcf5&x\x7f4&gM\xaa1\xd9\xa5\x11e\
    q\x81\xce\xd4\xd8Uf\xe1\xcf\xcd\xab\xd5o)\x9aSB\xa4\xcd\x03\xcai^\x9c\xac\xae\xed\xd3\x96\xf3\
    \x5c\xd9\xd7\xdb\xd1\xda\xbdV\xfe\x95)\x9a\x17\x9cvh^nz7\xaf\x84r\x86\xac*\xaf\x0e\x98\xf6c\xb7\
    \xa1B\xb4\xcd\x14\xf2\xbd+\xd0\xaec\x8a\xbeA\xd64\xc5N\xf7i]\xed\xd7kR\x99\xa5bh\xb7f\x95+\xd0\
    \x99\xfb\xbb(\xc5\xc7k\xb4\xecu^\x1d}\x89\x9a\x94/y\xed\xe17\x9dR\xf2\xdc\x83\x16\xe7wV\x19\x15\
    \x9aq\xdd\xa9\xb15&hZ\x9a1\xfd*W\xa15\xae\x87\xbb\x16\xe6\x9d\xd7=S\x91\x992L\x90\x13%\xd6Y\x96V\
    \xdd\xee]\x9392mQ2L\x9bT\x15O\xb5P\x1b\x93\x95D\xcd\xedQ2L\x9bTL\x93\x9c\xbc\xf3\xce\xb3\x8dv\
    \xc8\xe3<\xf3\xceq\xc6u$\xb6\xf5$\xb6\xffum\x96\xfe\xc9-\xbf&\xbeI\x7f\xc5\xdc\x91N\x14$*n4\x0c\
    \x00";

#[test]
fn reads_what_python_wrote() {
    let found = unpack(PACKED, 1 << 20);
    assert_eq!(found, Inflated { output: text(), ..Default::default() });
}

#[test]
fn reads_streams_end_to_end_and_counts_what_follows() {
    let mut two = [PACKED, PACKED].concat();
    let whole = unpack(&two, 1 << 20);
    assert_eq!((whole.output, whole.trailing), ([text(), text()].concat(), 0));
    two.extend(b"extra");
    assert_eq!(unpack(&two, 1 << 20).trailing, 5);
}

#[test]
fn stops_at_the_limit() {
    let found = unpack(PACKED, 100);
    assert!(found.capped && found.error.is_none());
    assert_eq!(found.output, text()[..100]);
}

/// Every cut and every spoiled byte is said, or changes nothing, and none of them panics.
#[test]
fn says_when_it_is_cut_short_or_damaged() {
    for end in 0..PACKED.len() {
        let found = unpack(&PACKED[..end], 1 << 20);
        assert_eq!(found.error.as_deref(), Some("the stream is cut short"), "{end}");
        assert!(text().starts_with(&found.output), "{end}");
    }
    for at in 0..PACKED.len() {
        let mut spoiled = PACKED.to_vec();
        spoiled[at] ^= 0x10;
        let found = unpack(&spoiled, 1 << 20);
        assert!(found.error.is_some() || found.output == text(), "{at}");
    }
}

#[test]
fn an_end_that_does_not_match_its_blocks_is_said() {
    // An empty stream whose checksum, which should be nothing, is one.
    let found = unpack(b"BZh9\x17\x72\x45\x38\x50\x90\0\0\0\x01", 100);
    let said = "the stream's checksum is wrong, so a block may be missing";
    assert_eq!((found.error.as_deref(), found.trailing), (Some(said), 0));
}

#[test]
fn an_empty_file_is_empty() {
    assert_eq!(unpack(b"BZh9\x17rE8P\x90\0\0\0\0", 10), Inflated::default());
}

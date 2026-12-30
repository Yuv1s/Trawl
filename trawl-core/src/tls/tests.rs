use super::aead::Aead;
use super::hashes::Hash;
use super::*;
use crate::pcap::tests::{pcap_file, tcp_frame};

fn hex(text: &str) -> Vec<u8> {
    crate::aes::from_hex(text.as_bytes()).unwrap()
}

/// Node's own crypto gave these, and they agree with the published ones: FIPS 180-4 for "abc"
/// and RFC 4231 for the long key.
#[test]
fn the_hashes_match() {
    let cases = [
        (Hash::Sha256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "31eba51c313a5c08226adf18d4a359cfdfd8d2e816b13f4af952f7ea6584dcfb", "c2a908d98f5df987ade41b5fce213067efbcc21ef2240212a41e54b5e7c28ae5", "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
        (Hash::Sha384, "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7", "c2fbb1911d6889e3db556b482236ab82f3c736f00a22c088641a09fdbbca27e3f1e3b6235bad20aee1ca083c76ac590c", "0691b6e978614b67d60557b2a2cddd53406508522efa21c624dbbfa8ab6e726d5c586b489c7c09f24109a64c10211d48", "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952"),
    ];
    for (hash, abc, two_blocks, long, keyed) in cases {
        assert_eq!(hash.of(b"abc"), hex(abc));
        assert_eq!(hash.of(&[b'a'; 119]), hex(two_blocks));
        assert_eq!(hash.of(&[b'a'; 200]), hex(long));
        let message = b"Test Using Larger Than Block-Size Key - Hash Key First";
        assert_eq!(hash.hmac(&[0xaa; 131], message), hex(keyed));
    }
}

/// The server's handshake secret in RFC 8448, section 3, and what it derives.
#[test]
fn a_secret_gives_its_key_and_nonce() {
    let secret = hex("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38");
    let key = Hash::Sha256.expand_label(&secret, "key", 16);
    assert_eq!(key, hex("3fce516009c21727d0f2e4e86ee403bc"));
    let iv = Hash::Sha256.expand_label(&secret, "iv", 12);
    assert_eq!(iv, hex("5d313eb2671276ee13000b30"));
    let next = Hash::Sha384.expand_label(&[7; 48], "traffic upd", 48);
    assert_eq!(next, hex("76eb5e0655ece81316ee028f0064bd573f0d57551094dd89316ce1d0f194da645649f31bf6f077cbf870aa584ca16022"));
}

#[test]
fn the_older_key_derivation_matches() {
    let secret = hex("9bbe436ba940f017b17652849a71db35");
    let out = Hash::Sha256.prf(&secret, "test label", &hex("a0ba9f936cda311827a6f796ffd5198c"), 100);
    assert_eq!(out, hex("e3f229ba727be17b8d122620557cd453c2aab21d07c3d495329b52d4e61edb5a6b301791e90d35c9c9a46b4e14baf9af0fa022f7077def17abfd3797c0564bab4fbc91666e9def9b97fce34f796789baa48082d122ee42c5a72e5a5110fff70187347b66"));
    let out = Hash::Sha384.prf(&[7; 48], "key expansion", &[9; 64], 60);
    assert_eq!(out, hex("fd9329dcea6386a584810cab4d9db4fe97e09244c3dc6032a543b89446d72db206df24b353ec8cac40a63647b1d3db2da3983aa115961f93d937187f"));
}

/// The second case in the GCM specification, and the message and key of RFC 8439, 2.8.2.
#[test]
fn records_open_only_whole() {
    let gcm = Aead::gcm(&[0; 16]).unwrap();
    let sealed = hex("0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf");
    assert_eq!(gcm.open(&[0; 12], b"", &sealed), Some(vec![0; 16]));

    let key: Vec<u8> = (0x80..0xa0).collect();
    let nonce = hex("070000004041424344454647").try_into().unwrap();
    let aad = hex("50515253c0c1c2c3c4c5c6c7");
    let plain = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for \
                  the future, sunscreen would be it.";
    let cases = [
        (Aead::gcm(&key), "7c0df61c33f0c998dbe516797c7908dcdfd52f1f10ec0b5ae2e4de9942ced85eeec8b953385268b2f9fb8414d169f7f4b24a93c0b5d29afbe1b442dc4077e8f48f22ad0a409f977cac9fcaf05be1ba04040f8b04667362fff434a71b9f2d09a3e14283372d3c5946111486e8c1a155a28965029f36e34e07302fbf985597bca58e5f"),
        (Aead::chacha(&key), "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691"),
    ];
    for (aead, sealed) in cases {
        let aead = aead.unwrap();
        let mut sealed = hex(sealed);
        assert_eq!(aead.seal(&nonce, &aad, plain), sealed);
        assert_eq!(aead.open(&nonce, &aad, &sealed).as_deref(), Some(&plain[..]));
        assert_eq!(aead.open(&nonce, b"", &sealed), None);
        sealed[40] ^= 1;
        assert_eq!(aead.open(&nonce, &aad, &sealed), None);
        assert_eq!(aead.open(&nonce, &aad, &sealed[..15]), None);
    }
    assert!(Aead::gcm(&[0; 15]).is_none() && Aead::chacha(&[0; 16]).is_none());
}

/// Full-size blocks of every bit set push each carry as far as it goes.
#[test]
fn a_long_record_of_ones_opens() {
    let aead = Aead::chacha(&[0xff; 32]).unwrap();
    let sealed = aead.seal(&[0xff; 12], &[0xff; 5], &[0xff; 16_384]);
    assert_eq!(sealed[16_384..], hex("4df9460aae77f1b3ba56b7ca2c689ee2"));
}

const CLIENT_AT: ([u8; 4], u16) = ([10, 0, 0, 1], 50_000);
const SERVER_AT: ([u8; 4], u16) = ([10, 0, 0, 2], 8443);

fn plain_record(kind: u8, body: &[u8]) -> Vec<u8> {
    [&[kind, 3, 3][..], &(body.len() as u16).to_be_bytes(), body].concat()
}

fn hello(kind: u8, random: [u8; 32], rest: &[u8]) -> Vec<u8> {
    let length = (34 + rest.len()) as u16;
    let body = [&[kind, 0][..], &length.to_be_bytes(), &[3, 3], &random, rest].concat();
    plain_record(HANDSHAKE, &body)
}

fn server_hello(random: u8, suite: u16, newer: bool) -> Vec<u8> {
    let [high, low] = suite.to_be_bytes();
    let extensions: &[u8] = if newer { &[0, 6, 0, 43, 0, 2, 3, 4] } else { &[0, 0] };
    hello(2, [random; 32], &[&[1, 0xee, high, low, 0], extensions].concat())
}

/// A TLS 1.3 record, padded as a sender may pad it.
fn sealed(suite_id: u16, secret: &[u8], count: u64, kind: u8, text: &[u8]) -> Vec<u8> {
    let mut key = Key::of_secret(suite(suite_id).unwrap(), secret).unwrap();
    key.count = count;
    let inner = [text, &[kind, 0, 0, 0]].concat();
    let header = [&[DATA, 3, 3][..], &(inner.len() as u16 + 16).to_be_bytes()].concat();
    let body = key.aead.seal(&key.nonce(), &header, &inner);
    [header, body].concat()
}

fn line(label: usize, random: u8, secret: &[u8]) -> String {
    let hex = |bytes: &[u8]| bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    format!("{} {} {}\r\n", LABELS[label], hex(&[random; 32]), hex(secret))
}

/// Each side's bytes, cut into packets and dealt in turn from the side given.
fn capture(sides: &[(bool, u32, Vec<u8>)]) -> Vec<u8> {
    let frames: Vec<_> = sides
        .iter()
        .map(|(client, seq, bytes)| {
            let (from, to) = if *client { (CLIENT_AT, SERVER_AT) } else { (SERVER_AT, CLIENT_AT) };
            tcp_frame(from.0, to.0, from.1, to.1, *seq, bytes)
        })
        .collect();
    pcap_file(1, &frames)
}

fn streams(opened: &Opened) -> Vec<(u16, String)> {
    let flows = pcap::flows(&opened.capture);
    let text = |flow: &Flow| String::from_utf8_lossy(&flow.bytes).into_owned();
    flows.iter().map(|flow| (flow.src.port(), text(flow))).collect()
}

/// One TLS 1.3 connection with each secret in use, and its key log.
fn newer(suite_id: u16) -> (Vec<u8>, Vec<u8>, String) {
    let size = suite(suite_id).unwrap().hash.length();
    let secrets: Vec<Vec<u8>> = (0..6).map(|at| vec![at + 0x40; size]).collect();
    let log = (1..6).map(|label| line(label, 7, &secrets[label])).collect();
    let next = suite(suite_id).unwrap().hash.expand_label(&secrets[3], "traffic upd", size);
    let client = [
        hello(1, [7; 32], &[0; 60]),
        sealed(suite_id, &secrets[1], 0, DATA, b"early, "),
        plain_record(CHANGE_CIPHER, &[1]),
        sealed(suite_id, &secrets[2], 0, HANDSHAKE, b"finished"),
        sealed(suite_id, &secrets[3], 0, DATA, b"GET /"),
        sealed(suite_id, &secrets[3], 1, HANDSHAKE, b"key update"),
        sealed(suite_id, &next, 0, DATA, b"flag HTTP/1.1"),
    ];
    let server = [
        server_hello(9, suite_id, true),
        sealed(suite_id, &secrets[4], 0, HANDSHAKE, b"certificate"),
        sealed(suite_id, &secrets[4], 1, HANDSHAKE, b"finished"),
        sealed(suite_id, &secrets[5], 0, DATA, b"flag{in the "),
        sealed(suite_id, &secrets[5], 1, DATA, b"record layer}"),
    ];
    (client.concat(), server.concat(), log)
}

#[test]
fn a_newer_connection_opens_with_each_common_suite() {
    for suite_id in [0x1301, 0x1302, 0x1303] {
        let (client, server, log) = newer(suite_id);
        // The server's second packet comes first, and one is sent twice.
        let file = capture(&[
            (true, 100, client.clone()),
            (false, 900 + 200, server[200..].to_vec()),
            (false, 900, server[..200].to_vec()),
            (false, 900, server[..200].to_vec()),
        ]);
        let opened = open(&file, log.as_bytes());
        assert_eq!((opened.keyed, opened.opened, opened.partial, opened.unread), (1, 1, 0, 0));
        let texts = [(50_000, "early, GET /flag HTTP/1.1"), (8443, "flag{in the record layer}")];
        assert_eq!(streams(&opened), texts.map(|(port, text)| (port, text.to_string())));
    }
}

#[test]
fn an_older_connection_opens() {
    for (suite_id, iv) in [(0x009c, 4), (0xc030, 4), (0xcca8, 12)] {
        let used = suite(suite_id).unwrap();
        let log = line(MASTER, 7, &[5; 48]);
        let seed = [[9; 32], [7; 32]].concat();
        let block = used.hash.prf(&[5; 48], "key expansion", &seed, 2 * (used.key + iv));
        let side = |side: usize, kind: u8, count: u64, text: &[u8]| {
            let start = 2 * used.key + side * iv;
            let mut key =
                Key::new(used, &block[side * used.key..][..used.key], block[start..start + iv].to_vec())
                    .unwrap();
            key.count = count;
            let explicit = if iv == 4 { vec![count as u8 + 3; 8] } else { Vec::new() };
            let nonce = if iv == 4 {
                [&key.iv[..], &explicit].concat().try_into().unwrap()
            } else {
                key.nonce()
            };
            let length = (text.len() as u16).to_be_bytes();
            let aad = [&count.to_be_bytes()[..], &[kind, 3, 3], &length].concat();
            plain_record(kind, &[explicit, key.aead.seal(&nonce, &aad, text)].concat())
        };
        let started = plain_record(CHANGE_CIPHER, &[1]);
        // Mail servers and proxies speak in the clear before TLS begins.
        let client = [
            b"STARTTLS\r\n".to_vec(),
            hello(1, [7; 32], &[0; 60]),
            started.clone(),
            side(0, HANDSHAKE, 0, b"finished"),
            side(0, DATA, 1, b"asked"),
        ];
        let server = [
            b"220 ready\r\n".to_vec(),
            server_hello(9, suite_id, false),
            started,
            side(1, HANDSHAKE, 0, b"finished"),
            side(1, DATA, 1, b"answered"),
        ];
        let file = capture(&[(true, 1, client.concat()), (false, 1, server.concat())]);
        let opened = open(&file, log.as_bytes());
        let texts = [(50_000, "asked"), (8443, "answered")];
        assert_eq!(streams(&opened), texts.map(|(port, text)| (port, text.to_string())));
    }
}

#[test]
fn a_port_used_twice_is_two_connections() {
    let (client, server, log) = newer(0x1301);
    let mut other = client.clone();
    let mut answer = server.clone();
    other[11..43].fill(8);
    answer[11..43].fill(10);
    let file = capture(&[
        (true, 1, client.clone()),
        (false, 1, server.clone()),
        (true, 1 + client.len() as u32, other),
        (false, 1 + server.len() as u32, answer),
    ]);
    let opened = open(&file, (log.clone() + &log.replace("07", "08")).as_bytes());
    assert_eq!((opened.keyed, opened.opened), (2, 2));
    assert!(streams(&opened)[1].1.ends_with("record layer}flag{in the record layer}"));
}

#[test]
fn nothing_opens_without_its_key() {
    let (client, server, log) = newer(0x1301);
    let file = capture(&[(true, 1, client.clone()), (false, 1, server.clone())]);
    assert_eq!(open(&file, b"").keyed, 0);
    assert_eq!(open(&file, log.replace("07", "08").as_bytes()).keyed, 0);

    // Another connection's secrets, under this one's random.
    let wrong = log.replace("43", "33").replace("45", "35").replace("42", "32").replace("44", "34");
    let opened = open(&file, wrong.replace("41", "31").as_bytes());
    assert_eq!((opened.keyed, opened.opened, opened.capture.len()), (1, 0, 0));

    // An older suite this does not read.
    let mut cbc = server;
    cbc[45] = 0x2f;
    cbc[44] = 0;
    let opened = open(&capture(&[(true, 1, client), (false, 1, cbc)]), log.as_bytes());
    assert_eq!((opened.keyed, opened.opened, opened.unread), (1, 0, 1));
}

#[test]
fn a_lost_packet_ends_its_direction() {
    let (client, server, log) = newer(0x1301);
    let cut = server.len() - 30;
    let file = capture(&[
        (true, 1, client),
        (false, 1, server[..cut].to_vec()),
        (false, 1 + cut as u32 + 10, server[cut + 10..].to_vec()),
    ]);
    let opened = open(&file, log.as_bytes());
    assert_eq!((opened.opened, opened.partial), (1, 1));
    assert_eq!(streams(&opened)[1].1, "flag{in the ");
}

#[test]
fn a_key_log_inside_the_capture_is_enough() {
    let (client, server, log) = newer(0x1301);
    let upload = format!("POST /keys HTTP/1.1\r\n\r\n{log}");
    let (start, end) = upload.as_bytes().split_at(200);
    let mail = tcp_frame([10, 0, 0, 3], [10, 0, 0, 2], 40_000, 80, 1, start);
    let more = tcp_frame([10, 0, 0, 3], [10, 0, 0, 2], 40_000, 80, 201, end);
    let mut file = capture(&[(true, 1, client), (false, 1, server)]);
    file.extend_from_slice(&pcap_file(1, &[mail, more])[24..]);
    assert_eq!(open(&file, b"").opened, 1);

    // The log somebody brought is read before what the capture says.
    let wrong = log.replace("4", "3");
    file.extend_from_slice(&capture(&[(true, 1, wrong.clone().into_bytes())])[24..]);
    assert_eq!(open(&file, log.as_bytes()).partial, 0);
    assert_eq!(open(&file, wrong.as_bytes()).opened, 0);
}

#[test]
fn a_log_with_some_of_the_secrets_opens_a_part() {
    let (client, server, log) = newer(0x1301);
    let file = capture(&[(true, 1, client), (false, 1, server)]);
    let only = |word: &str| -> String { log.split_inclusive('\n').filter(|line| line.contains(word)).collect() };

    let handshake = open(&file, only("HANDSHAKE").as_bytes());
    assert_eq!((handshake.keyed, handshake.opened, handshake.partial), (1, 1, 1));
    assert!(handshake.capture.is_empty());

    let server = open(&file, only("SERVER").as_bytes());
    assert_eq!((server.opened, server.partial), (1, 1));
    assert_eq!(streams(&server), [(8443, "flag{in the record layer}".to_string())]);
}

#[test]
fn a_client_asked_to_try_again_is_one_connection() {
    let (client, server, log) = newer(0x1301);
    let again = [hello(1, [7; 32], &[0; 40]), client].concat();
    let asked = [server_hello(3, 0x1302, true), plain_record(CHANGE_CIPHER, &[1]), server].concat();
    let opened = open(&capture(&[(true, 1, again), (false, 1, asked)]), log.as_bytes());
    assert_eq!((opened.keyed, opened.opened, opened.partial), (1, 1, 0));
    assert_eq!(streams(&opened)[1].1, "flag{in the record layer}");
}

#[test]
fn a_connection_over_ipv6_comes_out_as_one() {
    let (client, server, log) = newer(0x1301);
    let frame = |from: u8, to: u8, sport: u16, dport: u16, bytes: &[u8]| {
        let tcp = tcp_frame([0; 4], [0; 4], sport, dport, 1, bytes)[34..].to_vec();
        let length = (tcp.len() as u16).to_be_bytes();
        let ip = [&[0x60, 0, 0, 0][..], &length, &[6, 64], &[from; 16], &[to; 16]].concat();
        [&[2; 12][..], &[0x86, 0xdd], &ip, &tcp].concat()
    };
    let frames = [frame(0x20, 0x21, 50_000, 443, &client), frame(0x21, 0x20, 443, 50_000, &server)];
    let opened = open(&pcap_file(1, &frames), log.as_bytes());
    assert_eq!(streams(&opened)[1], (443, "flag{in the record layer}".to_string()));
    assert_eq!(pcap::flows(&opened.capture)[1].src.ip(), IpAddr::from([0x21; 16]));
}

#[test]
fn a_flood_of_hellos_is_cut_short() {
    let random = |at: usize| std::array::from_fn(|byte| (at >> (8 * (byte % 2))) as u8);
    let flood: Vec<u8> = (0..MAX_REUSED + 9).flat_map(|at| hello(1, random(at), &[])).collect();
    let flows = pcap::flows(&capture(&[(true, 1, flood)]));
    assert_eq!(hellos(&flows[0], 1, MAX_REUSED).len(), MAX_REUSED);
    assert_eq!(hellos(&flows[0], 1, 3).len(), 3);
}

#[test]
fn a_capture_cut_anywhere_is_read_without_a_crash() {
    let (client, server, log) = newer(0x1303);
    let file = capture(&[(true, 1, client), (false, 1, server)]);
    for end in 0..file.len() {
        open(&file[..end], &log.as_bytes()[..end.min(log.len())]);
    }
}

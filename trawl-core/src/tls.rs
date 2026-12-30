//! TLS in a packet capture, opened with the secrets a key log gives for it.
//!
//! A client that keeps an `SSLKEYLOGFILE` writes down, for each connection, the random
//! number its hello opened with and the secrets the two ends agreed on. So a hello in the
//! capture leads to its secrets, the secrets to the keys, and every record carries a tag
//! that only the right key passes. Nothing is guessed, and nothing that fails its tag is
//! shown. What was sealed comes out as a capture of its own, between the same two ends.

mod aead;
mod hashes;

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};

use crate::aes;
use crate::pcap::{self, Flow};
use aead::Aead;
use hashes::Hash;

/// Hellos read in one capture, and in one direction between the same two ports.
const MAX_HELLOS: usize = 65_536;
const MAX_REUSED: usize = 1024;
const MAX_PLAIN: usize = 64 * 1024 * 1024;
/// The longest a sealed record may be (RFC 5246, 6.2.3).
const MAX_RECORD: usize = (1 << 14) + 2048;
/// Records in a row that no key opens before a direction is given up on. A handshake whose
/// secret was left out of the log, or early data the server turned down, comes to a few.
const MAX_SHUT: usize = 16;

const CHANGE_CIPHER: u8 = 20;
const HANDSHAKE: u8 = 22;
const DATA: u8 = 23;

type Random = [u8; 32];

/// What a key log says of one connection, by the order of `LABELS`.
type Secrets = [Option<Vec<u8>>; 6];

const LABELS: [&str; 6] = [
    "CLIENT_RANDOM",
    "CLIENT_EARLY_TRAFFIC_SECRET",
    "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
    "CLIENT_TRAFFIC_SECRET_0",
    "SERVER_HANDSHAKE_TRAFFIC_SECRET",
    "SERVER_TRAFFIC_SECRET_0",
];
const MASTER: usize = 0;
const CLIENT: std::ops::Range<usize> = 1..4;
const SERVER: std::ops::Range<usize> = 4..6;

/// Adds every key log line in `data` for a connection in `keys`, wherever it sits: a file
/// of its own, a pcapng's secrets block, or an upload somebody captured. The first of two
/// lines for the same secret stands.
fn read_keys(data: &[u8], keys: &mut HashMap<Random, Secrets>) {
    let mut at = 0;
    while let Some(next) = data[at..].iter().position(|byte| matches!(byte, b'C' | b'S')) {
        at += next;
        let rest = &data[at..];
        let line = LABELS.iter().enumerate().find_map(|(label, name)| {
            let rest = rest.strip_prefix(name.as_bytes())?.strip_prefix(b" ")?;
            let (random, rest) = rest.split_at_checked(64)?;
            let rest = rest.strip_prefix(b" ")?;
            let secret = &rest[..rest.iter().take_while(|byte| byte.is_ascii_hexdigit()).count()];
            let random: Random = aes::from_hex(random)?.try_into().ok()?;
            Some((label, random, matches!(secret.len(), 64 | 96).then(|| aes::from_hex(secret))??))
        });
        if let Some((label, random, secret)) = line
            && let Some(known) = keys.get_mut(&random)
        {
            known[label].get_or_insert(secret);
        }
        at += 1;
    }
}

#[derive(Clone, Copy)]
struct Suite {
    chacha: bool,
    key: usize,
    hash: Hash,
}

/// The suites sealed with AES-GCM or ChaCha20-Poly1305 and a 16-byte tag.
fn suite(id: u16) -> Option<Suite> {
    let gcm = |long: bool| match long {
        false => Suite { chacha: false, key: 16, hash: Hash::Sha256 },
        true => Suite { chacha: false, key: 32, hash: Hash::Sha384 },
    };
    match id {
        0x1301 | 0xd001 => Some(gcm(false)),
        0x1302 | 0xd002 => Some(gcm(true)),
        0x1303 | 0xcca8..=0xccae => Some(Suite { chacha: true, key: 32, hash: Hash::Sha256 }),
        0x009c..=0x00ad => Some(gcm(id % 2 == 1)),
        0xc02b..=0xc032 => Some(gcm(id.is_multiple_of(2))),
        _ => None,
    }
}

/// The key and the starting nonce of one direction, and how many records it has sealed.
struct Key {
    aead: Aead,
    iv: Vec<u8>,
    count: u64,
}

impl Key {
    fn new(suite: Suite, key: &[u8], iv: Vec<u8>) -> Option<Self> {
        let aead = if suite.chacha { Aead::chacha(key) } else { Aead::gcm(key) }?;
        Some(Self { aead, iv, count: 0 })
    }

    fn of_secret(suite: Suite, secret: &[u8]) -> Option<Self> {
        if secret.len() != suite.hash.length() {
            return None;
        }
        let key = suite.hash.expand_label(secret, "key", suite.key);
        Self::new(suite, &key, suite.hash.expand_label(secret, "iv", 12))
    }

    /// The nonce of the next record, for a cipher that puts none in the record itself.
    fn nonce(&self) -> [u8; 12] {
        let mut nonce = [0; 12];
        nonce.copy_from_slice(&self.iv);
        for (byte, count) in nonce[4..].iter_mut().zip(self.count.to_be_bytes()) {
            *byte ^= count;
        }
        nonce
    }

    /// Opens a TLS 1.2 record.
    fn open_older(&mut self, header: &[u8], body: &[u8]) -> Option<Vec<u8>> {
        // With AES the record brings the last eight bytes of its nonce.
        let (nonce, sealed) = if self.iv.len() == 4 {
            let (explicit, sealed) = body.split_at_checked(8)?;
            ([&self.iv, explicit].concat().try_into().ok()?, sealed)
        } else {
            (self.nonce(), body)
        };
        let length = (sealed.len().checked_sub(16)? as u16).to_be_bytes();
        let aad = [&self.count.to_be_bytes()[..], &header[..3], &length].concat();
        let plain = self.aead.open(&nonce, &aad, sealed)?;
        self.count += 1;
        Some(plain)
    }

    /// Opens a TLS 1.3 record, giving what it holds and the kind it says that is.
    fn open(&mut self, header: &[u8], body: &[u8]) -> Option<(u8, Vec<u8>)> {
        let mut plain = self.aead.open(&self.nonce(), header, body)?;
        self.count += 1;
        let end = plain.iter().rposition(|&byte| byte != 0).unwrap_or(0);
        let kind = plain.get(end).copied().unwrap_or(0);
        plain.truncate(end);
        Some((kind, plain))
    }
}

/// How one direction's records open: TLS 1.2 with a key that starts when the direction says
/// so, TLS 1.3 with each of its secrets in turn.
enum Opener {
    Older { key: Key, started: bool },
    Newer { suite: Suite, secrets: Vec<Vec<u8>>, key: Option<Key> },
}

impl Opener {
    fn open(&mut self, header: &[u8], body: &[u8]) -> Option<Vec<u8>> {
        match self {
            Opener::Older { key, .. } => key.open_older(header, body),
            Opener::Newer { suite, secrets, key } => {
                if let Some((kind, plain)) = key.as_mut().and_then(|key| key.open(header, body)) {
                    return Some(if kind == DATA { plain } else { Vec::new() });
                }
                // The next secret takes over when its first record opens. Past the last one
                // in the log, each is made from the one before.
                let used = usize::from(key.is_some());
                let updated = suite.hash.expand_label(secrets.last()?, "traffic upd", suite.hash.length());
                let later = secrets.iter().skip(used).cloned().chain([updated]).enumerate();
                for (skipped, secret) in later {
                    let Some(mut next) = Key::of_secret(*suite, &secret) else { continue };
                    if let Some((kind, plain)) = next.open(header, body) {
                        secrets.drain(..used + skipped);
                        if secrets.is_empty() {
                            secrets.push(secret);
                        }
                        *key = Some(next);
                        return Some(if kind == DATA { plain } else { Vec::new() });
                    }
                }
                None
            }
        }
    }
}

/// The record at `at`: its header and what it holds.
fn record(bytes: &[u8], at: usize) -> Option<(&[u8], &[u8])> {
    let header = bytes.get(at..at + 5)?;
    let length = u16::from_be_bytes([header[3], header[4]]) as usize;
    if !(CHANGE_CIPHER..=24).contains(&header[0]) || header[1] != 3 || length > MAX_RECORD {
        return None;
    }
    Some((header, bytes.get(at + 5..at + 5 + length)?))
}

/// A client's or a server's hello: where it is, when it came, and what follows its random.
struct Hello<'a> {
    flow: &'a Flow,
    at: usize,
    frame: usize,
    random: Random,
    rest: &'a [u8],
}

/// The first `most` hellos of one kind in a flow. A client that is asked to try again sends
/// the same random twice, and that is one connection.
fn hellos(flow: &Flow, kind: u8, most: usize) -> Vec<Hello<'_>> {
    let mut out: Vec<Hello> = Vec::new();
    let bytes = &flow.bytes;
    let mut at = 0;
    while out.len() < most
        && let Some(next) = bytes[at..].windows(6).position(|w| w[0] == HANDSHAKE && w[1] == 3 && w[5] == kind)
    {
        at += next;
        // The message: its kind, three bytes of length, a version, the random.
        if let Some((_, body)) = record(bytes, at)
            && let Some((&[_, 0, _, _, 3, 1..=3], rest)) = body.split_first_chunk()
            && let Some((&random, rest)) = rest.split_first_chunk()
            && out.last().is_none_or(|last| last.random != random)
        {
            let (frame, _) = flow.arrival(at + 5 + body.len());
            out.push(Hello { flow, at, frame, random, rest });
        }
        at += 1;
    }
    out
}

/// The suite a server's hello picked, and whether it is TLS 1.3 it speaks.
fn picked(hello: &Hello) -> Option<(u16, bool)> {
    let (&session, rest) = hello.rest.split_first()?;
    let (&[high, low, _], rest) = rest.get(session as usize..)?.split_first_chunk()?;
    let mut extensions = rest.get(2..).unwrap_or(&[]);
    let mut newer = false;
    while let Some((&[a, b, c, d], after)) = extensions.split_first_chunk() {
        let Some((value, after)) = after.split_at_checked(u16::from_be_bytes([c, d]) as usize) else {
            break;
        };
        newer |= [a, b] == [0, 43] && value == [3, 4];
        extensions = after;
    }
    Some((u16::from_be_bytes([high, low]), newer))
}

/// A stretch of what was sealed, as one packet of the capture that comes out.
struct Sent {
    src: SocketAddr,
    dst: SocketAddr,
    frame: usize,
    time: f64,
    plain: Vec<u8>,
}

/// Opens a direction from its hello up to `end`. Says whether any record opened, and
/// whether it ended on one that did not.
fn open_records(
    hello: &Hello,
    end: usize,
    mut opener: Opener,
    room: &mut usize,
    out: &mut Vec<Sent>,
) -> (bool, bool) {
    let flow = hello.flow;
    let (mut at, mut shut, mut opened) = (hello.at, 0, false);
    while let Some((header, body)) = record(&flow.bytes[..end], at) {
        at += 5 + body.len();
        let sealed = match &mut opener {
            Opener::Older { started, .. } if header[0] == CHANGE_CIPHER => {
                *started = true;
                false
            }
            Opener::Older { started, .. } => *started,
            Opener::Newer { .. } => header[0] == DATA,
        };
        if !sealed {
            continue;
        }
        let Some(plain) = opener.open(header, body) else {
            shut += 1;
            if shut == MAX_SHUT {
                break;
            }
            continue;
        };
        (shut, opened) = (0, true);
        if header[0] != DATA || plain.is_empty() {
            continue;
        }
        let Some(left) = room.checked_sub(plain.len()) else {
            *room = 0;
            break;
        };
        *room = left;
        let (frame, time) = flow.arrival(at);
        out.push(Sent { src: flow.src, dst: flow.dst, frame, time, plain });
    }
    let cut = flow.bytes[..end].get(at).is_some_and(|kind| (CHANGE_CIPHER..=24).contains(kind));
    (opened, shut > 0 || cut)
}

/// The two directions' ways in, the client's first.
fn openers(suite: Suite, newer: bool, secrets: &Secrets, client: &Random, server: &Random) -> [Option<Opener>; 2] {
    if newer {
        return [CLIENT, SERVER].map(|labels| {
            let secrets: Vec<_> = secrets[labels].iter().flatten().cloned().collect();
            (!secrets.is_empty()).then_some(Opener::Newer { suite, secrets, key: None })
        });
    }
    let Some(master) = &secrets[MASTER] else { return [None, None] };
    let iv = if suite.chacha { 12 } else { 4 };
    let seed = [&server[..], client].concat();
    let block = suite.hash.prf(master, "key expansion", &seed, 2 * (suite.key + iv));
    let (keys, ivs) = block.split_at(2 * suite.key);
    [0, 1].map(|side| {
        let key = &keys[side * suite.key..][..suite.key];
        let key = Key::new(suite, key, ivs[side * iv..][..iv].to_vec())?;
        Some(Opener::Older { key, started: false })
    })
}

/// The parts as a capture of raw IP packets. Two connections between the same ports follow
/// on from each other, so both are read as one stream.
fn written(sent: &[Sent]) -> Vec<u8> {
    if sent.is_empty() {
        return Vec::new();
    }
    // Microseconds, version 2.4, and link type 101: a packet starts with its IP header.
    let mut out: Vec<u8> = [0xa1b2_c3d4, 0x0002_0004, 0, 0, 0x0004_0000, 101u32]
        .iter()
        .flat_map(|word| word.to_be_bytes())
        .collect();
    let mut next: HashMap<_, u32> = HashMap::new();
    for Sent { src, dst, time, plain, .. } in sent {
        let mut tcp = [src.port().to_be_bytes(), dst.port().to_be_bytes()].concat();
        let seq = next.entry((src, dst)).or_insert(1);
        tcp.extend(seq.to_be_bytes());
        *seq = seq.wrapping_add(plain.len() as u32);
        tcp.extend([0, 0, 0, 0, 0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
        let length = tcp.len() + plain.len();
        let ip = match (src.ip(), dst.ip()) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                let [high, low] = (20 + length as u16).to_be_bytes();
                let head = [0x45, 0, high, low, 0, 0, 0, 0, 64, 6, 0, 0];
                [&head[..], &src.octets(), &dst.octets()].concat()
            }
            (src, dst) => {
                let [high, low] = (length as u16).to_be_bytes();
                let wide = |ip| match ip {
                    IpAddr::V4(ip) => ip.to_ipv6_mapped().octets(),
                    IpAddr::V6(ip) => ip.octets(),
                };
                [&[0x60, 0, 0, 0, high, low, 6, 64][..], &wide(src), &wide(dst)].concat()
            }
        };
        let size = (ip.len() + length) as u32;
        let micros = (time.fract() * 1e6) as u32;
        out.extend([*time as u32, micros, size, size].iter().flat_map(|word| word.to_be_bytes()));
        [&ip[..], &tcp, plain].iter().for_each(|part| out.extend_from_slice(part));
    }
    out
}

/// What the key log opened of a capture.
#[derive(Default)]
pub struct Opened {
    /// The connections the log has a key for.
    pub keyed: usize,
    pub opened: usize,
    /// Those of the opened that ended on something no key opened, or in one direction only.
    pub partial: usize,
    /// Those sealed with a cipher this does not read.
    pub unread: usize,
    /// True when what came out was cut at its limit.
    pub capped: bool,
    /// What was sealed, as a capture. Empty when nothing opened.
    pub capture: Vec<u8>,
}

/// Opens every connection in `capture` that `log`, or the capture itself, has the key to.
pub fn open(capture: &[u8], log: &[u8]) -> Opened {
    let mut found = Opened::default();
    let flows = pcap::flows(capture);
    let mut left = MAX_HELLOS;
    let mut between: BTreeMap<_, (Vec<Hello>, Vec<Hello>)> = BTreeMap::new();
    for flow in &flows {
        let clients = hellos(flow, 1, left.min(MAX_REUSED));
        left -= clients.len();
        let servers = hellos(flow, 2, left.min(MAX_REUSED));
        left -= servers.len();
        between.entry((flow.src, flow.dst)).or_default().0.extend(clients);
        between.entry((flow.dst, flow.src)).or_default().1.extend(servers);
    }
    let clients = between.values().flat_map(|(clients, _)| clients);
    let mut keys: HashMap<_, _> = clients.map(|hello| (hello.random, Secrets::default())).collect();
    if keys.is_empty() {
        return found;
    }
    read_keys(log, &mut keys);
    read_keys(capture, &mut keys);
    flows.iter().for_each(|flow| read_keys(&flow.bytes, &mut keys));

    let mut room = MAX_PLAIN;
    let mut sent = Vec::new();
    for (clients, servers) in between.values_mut() {
        for hellos in [&mut *clients, &mut *servers] {
            hellos.sort_by_key(|hello| hello.frame);
            hellos.truncate(MAX_REUSED);
        }
        for (index, client) in clients.iter().enumerate() {
            let secrets = &keys[&client.random];
            if secrets.iter().all(Option::is_none) {
                continue;
            }
            found.keyed += 1;
            let next = clients.get(index + 1);
            let answers = servers.iter().filter(|hello| {
                hello.frame >= client.frame && next.is_none_or(|next| hello.frame < next.frame)
            });
            // A server that asks the client to try again answers twice, and picks one suite.
            let answers: Vec<_> = answers.collect();
            let (Some(first), Some(last)) = (answers.first(), answers.last()) else { continue };
            let Some((id, newer)) = picked(last) else { continue };
            let Some(suite) = suite(id) else {
                found.unread += 1;
                continue;
            };
            let sides = openers(suite, newer, secrets, &client.random, &last.random);
            let (mut any, mut partial) = (false, false);
            for (opener, hello) in sides.into_iter().zip([client, first]) {
                let Some(opener) = opener else {
                    partial = true;
                    continue;
                };
                let end = clients.iter().chain(&*servers).filter(|other| {
                    std::ptr::eq(other.flow, hello.flow) && next.is_some_and(|next| other.frame >= next.frame)
                });
                let end = end.map(|other| other.at).min().unwrap_or(hello.flow.bytes.len());
                let (opened, rest) = open_records(hello, end, opener, &mut room, &mut sent);
                any |= opened;
                partial |= rest;
            }
            found.opened += usize::from(any);
            found.partial += usize::from(any && partial);
        }
    }
    sent.sort_by_key(|part| part.frame);
    found.capped = room == 0;
    found.capture = written(&sent);
    found
}

#[cfg(test)]
mod tests;

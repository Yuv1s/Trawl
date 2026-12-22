//! Trying keys the file's own contents gave away on text and bytes it left enciphered.
//!
//! None of these ciphers says when a key is right, so the answer has to. That is a flag
//! with a name anyone would recognise, or a whole file with its own beginning and end.
//! Output that merely reads is never reported, since enough wrong keys will manage that.

use crate::mantis::{ngram, plainness, vigenere, xor};
use crate::{aes, bytes, png};

/// Longest message looked for in bytes nothing recognised. Only files run longer.
const MESSAGE_CAP: usize = 1 << 20;
/// Longest text worth trying, and most encoded runs taken from one.
const TEXT_CAP: usize = 1 << 16;
const BLOBS: usize = 16;
/// Largest file tried whole.
const FILE_CAP: usize = 1 << 24;
/// Shortest tag that proves a letter cipher's key, and the shortest key worth using.
/// Braces survive these ciphers, so a wrong key makes some three-letter tag by chance.
const TAG: usize = 4;
const KEYWORD: usize = 3;

pub struct Key<'a> {
    pub text: &'a str,
    /// Few enough of these are tried that a tag alone settles it. With any other key a
    /// letter cipher's output also has to read.
    pub sure: bool,
}

#[derive(Debug, PartialEq)]
pub struct Opened {
    /// None for a single byte nobody had to name.
    pub key: Option<usize>,
    pub how: String,
    pub plain: Vec<u8>,
}

/// The key that opens enciphered text, or an encoded run inside it.
pub fn text(data: &[u8], keys: &[Key], ivs: &[String], tags: &[String]) -> Option<Opened> {
    if data.len() > TEXT_CAP {
        return None;
    }
    let braced = data.contains(&b'{') && data.contains(&b'}');
    let blobs = blobs(data);
    let ivs = iv_bytes(ivs);

    best(keys, |key| {
        braced
            .then(|| letters(data, key, tags))
            .flatten()
            .or_else(|| blobs.iter().find_map(|blob| under(blob, key.text, &ivs, tags)))
    })
}

/// The key that opens a file nothing recognised. `singles` also tries each single byte,
/// which needs no key.
pub fn file(data: &[u8], keys: &[Key], ivs: &[String], tags: &[String], singles: bool) -> Option<Opened> {
    if data.len() > FILE_CAP {
        return None;
    }
    let ivs = iv_bytes(ivs);
    let single = singles.then(|| {
        (1..=255u8).find_map(|byte| {
            opens_file(data, |part| xor::apply(part, &[byte])).map(|plain| Opened {
                key: None,
                how: format!("XOR 0x{byte:02x}"),
                plain,
            })
        })
    });

    single.flatten().or_else(|| best(keys, |key| under(data, key.text, &ivs, tags)))
}

/// A key close to the right one can give a flag too, so every key is tried and the most
/// readable answer is kept.
fn best(keys: &[Key], opens: impl Fn(&Key) -> Option<(String, Vec<u8>)>) -> Option<Opened> {
    let mut best: Option<(f32, Opened)> = None;
    let mut answers = 0;
    for (index, key) in keys.iter().enumerate() {
        let Some((how, plain)) = opens(key) else {
            continue;
        };
        if best.as_ref().is_some_and(|(_, held)| held.plain == plain) {
            continue;
        }
        answers += 1;
        let score = reads(&plain);
        if best.as_ref().is_none_or(|(held, _)| score > *held) {
            best = Some((score, Opened { key: Some(index), how, plain }));
        }
    }

    let (_, mut opened) = best?;
    if answers > 1 {
        opened.how.push_str(&format!(" (best of {answers} answers)"));
    }
    Some(opened)
}

/// Which of two answers reads better, when they differ in a letter here and there. Letters
/// in an order English uses, all of it printable, and no capitals in the middle of a word.
/// Above any text comes a PNG whose own checksums all hold.
/// shortcut: a damaged ZIP, JPEG or PDF ranks as text would, check their insides if one ever wins.
fn reads(plain: &[u8]) -> f32 {
    let chunks = png::chunks(plain);
    if chunks.last().is_some_and(|last| last.is(b"IEND")) && chunks.iter().all(|chunk| chunk.crc_ok) {
        return f32::INFINITY;
    }
    let letters = ngram::letters(plain);
    let order = ngram::weight(&letters) as f32 / (255 * letters.len().max(1)) as f32;
    let capitals =
        plain.windows(2).filter(|pair| pair[0].is_ascii_lowercase() && pair[1].is_ascii_uppercase()).count();
    order + aes::printable_ratio(plain) - capitals as f32 / plain.len().max(1) as f32
}

/// Vigenère and Beaufort, which leave everything but letters where it was. Playfair drops
/// the braces, so nothing it gives could be proved.
fn letters(data: &[u8], key: &Key, tags: &[String]) -> Option<(String, Vec<u8>)> {
    let word: Vec<u8> =
        key.text.bytes().filter(u8::is_ascii_alphabetic).map(|byte| byte.to_ascii_lowercase()).collect();
    if word.len() < KEYWORD {
        return None;
    }

    let made = [
        ("Vigenère", vigenere::decipher(data, &word)),
        ("Beaufort", crate::mantis::keyed::beaufort(data, &word)),
    ];
    made.into_iter()
        .find(|(_, plain)| {
            whole_tag(data, plain, tags) && (key.sure || plainness(plain) >= crate::mantis::keyed::READS)
        })
        .map(|(how, plain)| (how.to_string(), plain))
}

/// Whether a flag came out whose tag is a known one from its first letter to its last,
/// and which was not there before.
fn whole_tag(before: &[u8], plain: &[u8], tags: &[String]) -> bool {
    bytes::flag_candidates_naming(plain, tags).iter().any(|found| {
        let Some(brace) = found.text.find('{') else {
            return false;
        };
        let end = found.offset + brace;
        let word = plain[..end.min(plain.len())]
            .rsplit(|byte| !byte.is_ascii_alphanumeric() && *byte != b'_')
            .next()
            .unwrap_or(&[]);
        let known = bytes::KNOWN_TAGS
            .iter()
            .copied()
            .chain(tags.iter().map(|tag| tag.trim()))
            .any(|tag| tag.len() >= TAG && word.eq_ignore_ascii_case(tag.as_bytes()));
        known && bytes::find(before, 0, found.text.as_bytes()).is_none()
    })
}

/// XOR with the key repeated, then AES.
fn under(data: &[u8], key: &str, ivs: &[[u8; 16]], tags: &[String]) -> Option<(String, Vec<u8>)> {
    let opens =
        |made: &dyn Fn(&[u8]) -> Vec<u8>| opens_file(data, made).or_else(|| opens_text(data, made, tags));
    if let Some(plain) = opens(&|part| xor::apply(part, key.as_bytes())) {
        return Some(("XOR".to_string(), plain));
    }
    if data.is_empty() || !data.len().is_multiple_of(16) {
        return None;
    }

    aes_keys(key).iter().find_map(|secret| {
        let cipher = aes::Decryptor::new(secret)?;
        let bits = secret.len() * 8;
        let ecb = |part: &[u8]| cipher.ecb(part);
        if let Some(plain) = opens(&ecb) {
            return Some((format!("AES-{bits}-ECB"), aes::unpadded(plain)));
        }
        // The first block as the IV as well, which is where most code that writes one puts it.
        let (front, body) = data.split_first_chunk::<16>()?;
        let starts = || ivs.iter().map(|iv| (iv, data)).chain([(front, body)]);
        starts()
            .find_map(|(iv, body)| opens_file(body, |part| cipher.cbc(iv, part)))
            .map(aes::unpadded)
            .or_else(|| {
                // A wrong IV spoils only the first block, so the cleanest answer is the right one.
                starts()
                    .filter_map(|(iv, body)| opens_text(body, |part| cipher.cbc(iv, part), tags))
                    .map(aes::unpadded)
                    .reduce(|best, next| {
                        let cleaner = aes::printable_ratio(&next) > aes::printable_ratio(&best);
                        if cleaner { next } else { best }
                    })
            })
            .map(|plain| (format!("AES-{bits}-CBC"), plain))
    })
}

/// Enough of the start to turn nearly every wrong key away before the rest is touched.
const PEEK: usize = 32;

/// The whole output, when it is a file whose own format says where it ends.
fn opens_file(data: &[u8], made: impl Fn(&[u8]) -> Vec<u8>) -> Option<Vec<u8>> {
    let head = made(&data[..data.len().min(PEEK)]);
    let label = bytes::identify(&head)?;
    // Three bytes are too few to trust, and keys often share their first three letters.
    if label == "JPEG image" && !matches!(head.get(6..10), Some(b"JFIF" | b"Exif")) {
        return None;
    }
    let plain = made(data);
    bytes::magic_scan(&plain).first().is_some_and(|hit| hit.offset == 0 && hit.bounded).then_some(plain)
}

/// The whole output, when it reads as text and holds a flag with a known name.
fn opens_text(data: &[u8], made: impl Fn(&[u8]) -> Vec<u8>, tags: &[String]) -> Option<Vec<u8>> {
    if data.len() > MESSAGE_CAP {
        return None;
    }
    // Padding can fill the last 16 bytes of a short message, so only its first 16 count. In a
    // longer one the next 16 tell more, since a wrong IV spoils the first.
    let head = made(&data[..data.len().min(PEEK)]);
    let (part, least) = match data.len() > 2 * PEEK {
        true => (&head[16..], 0.75),
        false => (&head[..head.len().min(16)], 0.5),
    };
    if aes::printable_ratio(part) < least {
        return None;
    }
    let plain = made(data);
    let shown = aes::unpadded(plain.clone());
    let named = || {
        bytes::flag_candidates_naming(&shown, tags).iter().any(|found| bytes::tag_is_named(&found.text, tags))
    };
    (aes::printable_ratio(&shown) >= 0.85 && named()).then_some(plain)
}

/// What a key can mean to AES: its own characters, or bytes written out as hex or base64.
fn aes_keys(key: &str) -> Vec<Vec<u8>> {
    [Some(key.as_bytes().to_vec()), decoded(key.as_bytes())]
        .into_iter()
        .flatten()
        .filter(|bytes| matches!(bytes.len(), 16 | 24 | 32))
        .collect()
}

/// The IVs the file names, then the zero one people leave in.
fn iv_bytes(named: &[String]) -> Vec<[u8; 16]> {
    named
        .iter()
        .flat_map(|iv| [Some(iv.as_bytes().to_vec()), decoded(iv.as_bytes())])
        .flatten()
        .filter_map(|bytes| bytes.try_into().ok())
        .chain([[0u8; 16]])
        .collect()
}

fn decoded(run: &[u8]) -> Option<Vec<u8>> {
    aes::from_hex(run)
        .or_else(|| aes::from_base64(run, aes::B64))
        .or_else(|| aes::from_base64(run, aes::B64_URL))
        .filter(|bytes| !bytes.is_empty())
}

/// The bytes behind a text's hex and base64: all of it read as one run broken over lines,
/// when it could be one, and each run in it.
fn blobs(data: &[u8]) -> Vec<Vec<u8>> {
    const SHORTEST: usize = 12;
    let joined: Vec<u8> = data.iter().copied().filter(|byte| !byte.is_ascii_whitespace()).collect();
    let whole = joined.len() >= SHORTEST && joined.iter().all(|&byte| aes::is_b64(byte));
    let mut found: Vec<Vec<u8>> = whole.then(|| decoded(&joined)).flatten().into_iter().collect();
    // An equals sign ends a run, or joins it to a name as in `ct=`.
    for run in aes::runs(data, |byte| byte != b'=' && aes::is_b64(byte), SHORTEST) {
        if found.len() == BLOBS {
            break;
        }
        if let Some(blob) = decoded(run).filter(|blob| !found.contains(blob)) {
            found.push(blob);
        }
    }
    found
}

#[cfg(test)]
mod tests;

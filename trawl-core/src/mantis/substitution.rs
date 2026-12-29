//! Simple substitution, solved by climbing rather than counting.
//!
//! Every letter is replaced by another, consistently, and the key is the whole
//! mapping: 26 letters in any of 403 septillion arrangements. Nothing can be
//! tried exhaustively and nothing splits into columns, which is what separates
//! this from every other cipher in Mantis. Caesar has 26 keys. Vigenère breaks
//! into Caesars once the period is known. Substitution offers neither.
//!
//! What it does offer is a smooth landscape. Swapping two letters of a key that
//! is half right usually makes the result more English or less, and rarely
//! leaves it unchanged, so a key can be walked uphill: try every swap, keep the
//! ones that improve it, repeat until none does. That lands on a local peak,
//! which is not always the answer, so the walk restarts from fresh keys and the
//! best peak of the lot wins.
//!
//! Letter frequency alone cannot judge the steps. A wrong key and the right one
//! have the same letter frequencies as each other by construction: the wrong one
//! has simply given the counts different names. Only the order letters arrive in
//! tells them apart, which is why this module is the one that needed the trigram
//! census, and why it arrives after everything that did not.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use super::{ENGLISH, Rng, ngram};

/// Ciphertext letters as numbers, nought for A. Case and punctuation carry no
/// trigram evidence and are put back only at the end.
fn indices(data: &[u8]) -> Vec<u8> {
    data.iter()
        .filter(|b| b.is_ascii_alphabetic())
        .map(|b| b.to_ascii_uppercase() - b'A')
        .collect()
}

/// Trigram weight of the ciphertext read through a key, without decrypting it.
///
/// Read once at the start of each climb. The swaps after that are scored by
/// [`weight_of`], which is the hot loop.
fn weight_under(cipher: &[u8], key: &[u8; 26]) -> u32 {
    if cipher.len() < 3 {
        return 0;
    }

    let mut cell = key[cipher[0] as usize] as usize * 26 + key[cipher[1] as usize] as usize;
    let mut total = 0u32;

    for &letter in &cipher[2..] {
        cell = (cell % 676) * 26 + key[letter as usize] as usize;
        total += ngram::cell(cell);
    }

    total
}

/// A fresh key to climb from.
fn shuffle(rng: &mut Rng, key: &mut [u8; 26]) {
    for i in (1..26).rev() {
        key.swap(i, (rng.next() % (i as u64 + 1)) as usize);
    }
}

/// A first key from letter counts: commonest ciphertext letter to E, and so on
/// down.
///
/// Wrong almost everywhere, but wrong in a useful way. It puts the vowels
/// roughly where vowels go, which is a better place to start climbing from than
/// a shuffle, and it costs one pass over the text.
fn by_frequency(cipher: &[u8]) -> [u8; 26] {
    let mut counts = [(0u32, 0u8); 26];
    for (letter, slot) in counts.iter_mut().enumerate() {
        slot.1 = letter as u8;
    }
    for &letter in cipher {
        counts[letter as usize].0 += 1;
    }
    counts.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));

    let mut english: Vec<u8> = (0..26).collect();
    english.sort_by(|&a, &b| ENGLISH[b as usize].total_cmp(&ENGLISH[a as usize]));

    let mut key = [0u8; 26];
    for (rank, &(_, letter)) in counts.iter().enumerate() {
        key[letter as usize] = english[rank];
    }
    key
}

/// The trigrams holding either letter of each pair, pairs in the order [`climb`] swaps them.
///
/// A swap leaves every other trigram as it was.
fn touched(cipher: &[u8]) -> Vec<Vec<[u8; 3]>> {
    (0..26u8)
        .flat_map(|a| (a + 1..26).map(move |b| (a, b)))
        .map(|(a, b)| {
            cipher
                .array_windows::<3>()
                .filter(|trigram| trigram.contains(&a) || trigram.contains(&b))
                .copied()
                .collect()
        })
        .collect()
}

fn weight_of(trigrams: &[[u8; 3]], key: &[u8; 26]) -> u32 {
    trigrams
        .iter()
        .map(|&[x, y, z]| {
            let [x, y, z] = [x, y, z].map(|letter| key[letter as usize] as usize);
            ngram::cell((x * 26 + y) * 26 + z)
        })
        .sum()
}

/// Walks one key uphill until no single swap improves it.
fn climb(cipher: &[u8], touched: &[Vec<[u8; 3]>], key: &mut [u8; 26]) -> u32 {
    let mut best = weight_under(cipher, key);

    loop {
        let mut improved = false;

        let mut pairs = touched.iter();
        for a in 0..26 {
            for (b, trigrams) in (a + 1..26).zip(&mut pairs) {
                let before = weight_of(trigrams, key);
                key.swap(a, b);
                let after = weight_of(trigrams, key);

                if after > before {
                    best += after - before;
                    improved = true;
                } else {
                    key.swap(a, b);
                }
            }
        }

        if !improved {
            return best;
        }
    }
}

/// Common English words, one to a line.
static WORDS: &str = include_str!("substitution/words.txt");

/// What a letter in a common word adds to a key's trigram weight.
///
/// Enough to settle a close call and no more: a wrong key that read 36 fewer letters of common
/// words was ahead by 25. It takes exact recoveries of 149 letters from 2 in 10 to 10.
const WORD_LETTER: u32 = 60;

/// Swaps two or three letters of a nearly right key where that spells more common words.
///
/// The climb reads letters alone, and in a short text a few rare ones can score better the wrong
/// way round: "did you mnow", with K, M and B each standing for the next. Only the spaces say
/// that is no word.
fn spell(data: &[u8], tags: &[String], key: &mut [u8; 26]) {
    let tags: Vec<String> = tags.iter().map(|tag| tag.to_ascii_lowercase()).collect();
    // The tag of a flag can hold the only Z or J in the text.
    let tags = tags.iter().flat_map(|tag| tag.split(|c: char| !c.is_ascii_alphabetic()));
    let known: HashSet<&[u8]> = WORDS.lines().chain(tags).map(str::as_bytes).collect();
    let mut left = MAX_CLIMBED;
    let words: Vec<(Vec<u8>, u32)> = data
        .split(|b| !b.is_ascii_alphabetic())
        .filter(|word| word.len() > 1)
        .map_while(|word| {
            left = left.checked_sub(word.len())?;
            Some(indices(word))
        })
        .map(|word| {
            let holds = word.iter().fold(0, |set, letter| set | 1 << letter);
            (word, holds)
        })
        .collect();
    // Letters in common words, among the words a change to the letters of `changed` can touch.
    let spelled = |key: &[u8; 26], changed: u32| -> u32 {
        let mut plain = Vec::new();
        words
            .iter()
            .filter(|(word, holds)| {
                plain.clear();
                holds & changed != 0 && {
                    plain.extend(word.iter().map(|&letter| b'a' + key[letter as usize]));
                    known.contains(plain.as_slice())
                }
            })
            .map(|(word, _)| word.len() as u32)
            .sum()
    };

    let cipher = indices(data);
    let cipher = &cipher[..cipher.len().min(MAX_CLIMBED)];
    let mut weight = weight_under(cipher, key);
    let mut improved = true;
    while improved {
        improved = false;
        for a in 0..26 {
            for b in a + 1..26 {
                // Every c but a and b gives each turn of three letters, and c = a the plain swap.
                for c in (a..26).filter(|&c| c != b) {
                    let changed = 1 << a | 1 << b | 1 << c;
                    let before = weight + spelled(key, changed) * WORD_LETTER;
                    let was = *key;
                    key.swap(a, b);
                    if c != a {
                        key.swap(b, c);
                    }
                    let turned = weight_under(cipher, key);
                    if turned + spelled(key, changed) * WORD_LETTER > before {
                        weight = turned;
                        improved = true;
                    } else {
                        *key = was;
                    }
                }
            }
        }
    }
}

/// Applies a key, putting case and punctuation back.
pub fn decipher(data: &[u8], key: &[u8; 26]) -> Vec<u8> {
    data.iter()
        .map(|&byte| {
            if !byte.is_ascii_alphabetic() {
                return byte;
            }

            let plain = b'a' + key[(byte.to_ascii_uppercase() - b'A') as usize];
            if byte.is_ascii_uppercase() {
                plain.to_ascii_uppercase()
            } else {
                plain
            }
        })
        .collect()
}

/// Enciphers under a key, for building test material.
pub fn encipher(data: &[u8], key: &[u8; 26]) -> Vec<u8> {
    let mut inverse = [0u8; 26];
    for (cipher, &plain) in key.iter().enumerate() {
        inverse[plain as usize] = cipher as u8;
    }
    decipher(data, &inverse)
}

#[derive(Debug, Clone, PartialEq)]
pub struct Candidate {
    /// The letters the ciphertext is written in, in order. A through Z unless it uses others.
    pub alphabet: String,
    /// Plaintext letter for each letter of `alphabet`.
    pub key: Vec<u8>,
    pub plaintext: Vec<u8>,
    pub score: f32,
}

/// Fresh starts before the best peak is taken as the answer.
///
/// Climbing lands on a local peak, and a peak can be a key that is right about
/// twenty letters and stuck, reading "peecs" where the text said "keeps". More
/// restarts is more chances to land on the real one. Exact recoveries out of 20,
/// from `tests::probe_restarts`:
///
/// ```text
/// letters     25     50    100    200 restarts
///     150      0      1      4      9
///     200     17     18     20     20
///     250     20     20     20     20
///     300     20     20     20     20
/// ```
///
/// A hundred is where 200 letters becomes reliable. Past that it buys nothing
/// any text this length needs, and below 200 letters no budget rescues it: the
/// evidence is not there, and the answer comes back readable with a few letters
/// still swapped.
const RESTARTS: usize = 100;

/// Shortest ciphertext worth attempting.
///
/// A key has 26 free choices in it, and on a short text there is enough freedom
/// to fit those choices to nothing. Climbing 100 letters that have English's
/// composition and no order — what a transposition leaves behind, and the
/// hardest thing to turn down — produces a reading that scores 0.808, which is
/// most of the way to prose. That fades as the text grows.
/// `tests::measure_separation` draws the two curves, worst of forty:
///
/// ```text
/// letters    noise    prose
///     100    0.808    0.926
///     120    0.736    0.914
///     150    0.642    0.905
///     180    0.584    0.922
/// ```
///
/// Prose holds above 0.90 at every length, so the two only need separating at
/// the short end. Cutting at 150 puts the bar 0.16 clear of the noise below it
/// and 0.10 clear of the prose above.
///
/// Clearing this is not a promise of the exact key. Between here and about 200
/// letters the climb comes back readable with a handful of letters still
/// swapped, which [`RESTARTS`] measures and [`spell`] mostly puts right.
const MIN_LETTERS: usize = 150;

/// Most letters a climb reads.
///
/// A key has only 26 choices in it, and a couple of thousand letters is far more
/// than it takes to settle them, while every swap of every restart reads each trigram it touches.
/// Past this the climb only gets slower, reaching a minute on a long paste. The key it
/// finds is then applied to the whole text.
const MAX_CLIMBED: usize = 2048;

/// How readable the result has to be before it is reported.
///
/// Some key always wins, so without a bar this reports a solution for any text
/// at all. See [`MIN_LETTERS`] for the other half of this.
///
/// Transposed text is the awkward case: the letters are already the right ones,
/// so a key can push a rearranged sentence to 0.507 without ever being the
/// answer. Readable text is the other one, at 0.916, because the identity is a
/// valid key and a sentence always solves to itself. [`MIN_GAIN`] is what turns
/// that one down.
///
/// ```text
///          input    affine   transposition   substitution
///          plain         -            -             0.916
///     rail fence         -         0.816            0.507
///       columnar         -         0.816            0.491
///         affine     0.816         0.343            0.904
///   substitution     0.315         0.328            0.916
///          noise     0.229         0.231              -
/// ```
///
/// Affine is the row that is not a false positive. An affine cipher genuinely
/// is a substitution, so 0.904 there is a correct answer that `read` sets aside
/// in favour of the smaller key.
const MIN_SCORE: f32 = 0.80;

/// How much more readable the result has to be than the text it came from.
///
/// The identity is a valid key, so without this a readable sentence solves to
/// itself and gets reported as a break.
const MIN_GAIN: f32 = 0.1;

/// A text in another script, Greek say, with its letters renamed from A on, and those letters.
fn renamed(data: &[u8]) -> Option<(Vec<u8>, String)> {
    let text = std::str::from_utf8(data).ok()?;
    let lower = |letter: char| letter.to_lowercase().next().unwrap_or(letter);
    let mut letters = BTreeSet::new();
    for letter in text.chars().filter(|c| c.is_alphabetic()) {
        letters.insert(lower(letter));
        if letter.is_ascii() || letters.len() > 26 {
            return None;
        }
    }
    if letters.is_empty() {
        return None;
    }

    let names: BTreeMap<char, char> = letters.iter().copied().zip('a'..='z').collect();
    let latin: String = text
        .chars()
        .map(|c| match names.get(&lower(c)) {
            Some(name) if c.is_uppercase() => name.to_ascii_uppercase(),
            Some(&name) => name,
            None => c,
        })
        .collect();
    Some((latin.into_bytes(), letters.into_iter().collect()))
}

pub fn solve(data: &[u8], tags: &[String]) -> Option<Candidate> {
    let Some((latin, alphabet)) = renamed(data) else {
        return solve_latin(data, tags);
    };
    let mut found = solve_latin(&latin, tags)?;
    found.key.truncate(alphabet.chars().count());
    Some(Candidate { alphabet, ..found })
}

fn solve_latin(data: &[u8], tags: &[String]) -> Option<Candidate> {
    let cipher = indices(data);
    if cipher.len() < MIN_LETTERS {
        return None;
    }

    let cipher = &cipher[..cipher.len().min(MAX_CLIMBED)];
    let before = ngram::fitness(data);
    let mut rng = Rng::seeded(cipher);
    let mut key = by_frequency(cipher);

    let touched = touched(cipher);
    let mut top = climb(cipher, &touched, &mut key);
    let mut best = key;

    for _ in 1..RESTARTS {
        shuffle(&mut rng, &mut key);
        let score = climb(cipher, &touched, &mut key);

        if score > top {
            top = score;
            best = key;
        }
    }

    spell(data, tags, &mut best);
    let plaintext = decipher(data, &best);
    let score = ngram::fitness(&plaintext);

    (score >= MIN_SCORE && score >= before + MIN_GAIN).then(|| Candidate {
        alphabet: ('a'..='z').collect(),
        key: best.iter().map(|&letter| b'a' + letter).collect(),
        plaintext,
        score,
    })
}

#[cfg(test)]
mod tests;

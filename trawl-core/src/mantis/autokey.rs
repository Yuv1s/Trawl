//! Autokey: a keyword starts the shifts, and the message's own letters carry them on.
//!
//! No column shares one shift, so counting columns as [`super::vigenere`] does finds nothing.
//! Each key letter still settles a chain on its own, though: undoing one letter gives the
//! shift for the letter a key length further on. Twenty-six tries a chain give a first key,
//! and climbing by trigrams puts right the chains that were too short to count.

use super::vigenere::{Candidate, MIN_GAIN, MIN_SCORE, climb, indices};
use super::{ENGLISH, ngram, plainness};

const MAX_KEY: usize = 20;

/// Letters a key position needs before a key is worth reporting.
const MIN_CHAIN: usize = 8;

/// Letters the search reads. More of them only slow it down.
const SEARCHED: usize = 600;

/// The letters, 0 for A, with the cipher undone.
fn undo(letters: &[u8], key: &[u8]) -> Vec<u8> {
    let mut plain: Vec<u8> = Vec::with_capacity(letters.len());
    for (at, letter) in letters.iter().enumerate() {
        let shift = if at < key.len() { key[at] } else { plain[at - key.len()] };
        plain.push((letter + 26 - shift) % 26);
    }
    plain
}

/// The first shift that leaves a chain's letters closest to English.
fn best_start(chain: &[u8]) -> u8 {
    let off = |start: u8| -> f32 {
        let mut counts = [0f32; 26];
        for letter in undo(chain, &[start]) {
            counts[letter as usize] += 1.0;
        }
        let expected = ENGLISH.map(|percent| chain.len() as f32 * percent / 100.0);
        counts.iter().zip(expected).map(|(seen, due)| (seen - due).powi(2) / due).sum()
    };
    (0..26).min_by(|&a, &b| off(a).total_cmp(&off(b))).unwrap_or(0)
}

fn key_of_length(letters: &[u8], length: usize) -> Vec<u8> {
    let counted: Vec<u8> = (0..length)
        .map(|at| best_start(&letters.iter().skip(at).step_by(length).copied().collect::<Vec<_>>()))
        .collect();
    climb(&counted, |key| {
        let trigram = |t: &[u8]| t.iter().fold(0, |cell, &letter| cell * 26 + letter as usize);
        undo(letters, key).windows(3).map(|t| ngram::cell(trigram(t))).sum::<u32>() as f64
    })
    .0
}

/// Undoes the cipher under a key of shifts, leaving everything but letters where it was.
fn decipher(data: &[u8], key: &[u8]) -> Vec<u8> {
    let mut plain = undo(&indices(data), key).into_iter();
    data.iter()
        .map(|&byte| match byte {
            b'A'..=b'Z' => b'A' + plain.next().unwrap_or(0),
            b'a'..=b'z' => b'a' + plain.next().unwrap_or(0),
            _ => byte,
        })
        .collect()
}

/// The key this text gives up, when what it reads as is plainly English.
pub fn solve(data: &[u8]) -> Option<Candidate> {
    let before = plainness(data);
    let letters = indices(data);
    if before >= 0.5 || letters.len() < MIN_CHAIN {
        return None;
    }
    let searched = &letters[..letters.len().min(SEARCHED)];

    (1..=MAX_KEY.min(searched.len() / MIN_CHAIN))
        .map(|length| {
            let key = key_of_length(searched, length);
            let plaintext = decipher(data, &key);
            Candidate {
                score: plainness(&plaintext),
                key: key.iter().map(|shift| b'a' + shift).collect(),
                plaintext,
            }
        })
        .filter(|found| found.score >= MIN_SCORE.max(before + MIN_GAIN))
        .max_by(|a, b| a.score.total_cmp(&b.score))
}

#[cfg(test)]
mod tests;

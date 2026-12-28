//! The LSB sweep, pointed at samples instead of pixels.
//!
//! An audio sample is a number the same way a colour channel is, so the attack
//! is the same one: take one bit from each, pack them into bytes, see whether
//! anything readable falls out. Only the traversal differs, since a waveform has
//! no second axis to walk down.
//!
//! Judgement is deliberately shared with the image sweep. Two copies of "is this
//! a payload" would drift, and the whole project rests on not claiming a find
//! the tool cannot check.

use super::assess;
use crate::bytes;
use crate::spectrogram::fft;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Params {
    /// None reads every channel interleaved, as stored.
    pub channel: Option<usize>,
    pub label: String,
    pub bit: u8,
    pub msb_first: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Candidate {
    pub params: Params,
    pub reason: String,
    pub preview: String,
    pub readable: usize,
    pub flags: Vec<String>,
    pub bytes_read: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ToneFinding {
    pub kind: &'static str,
    pub decoded: String,
    pub confidence: f32,
    pub units: usize,
}

fn mono(samples: &[i32], channels: usize) -> Vec<f32> {
    if channels == 0 {
        return Vec::new();
    }

    samples
        .chunks(channels)
        .map(|frame| frame.iter().map(|&v| v as f64).sum::<f64>() as f32 / frame.len() as f32)
        .collect()
}

fn goertzel(samples: &[f32], sample_rate: u32, frequency: f32) -> f64 {
    if samples.is_empty() || sample_rate == 0 {
        return 0.0;
    }

    let omega = 2.0 * core::f64::consts::PI * frequency as f64 / sample_rate as f64;
    let coeff = 2.0 * omega.cos();
    let mut one = 0.0f64;
    let mut two = 0.0f64;
    for &sample in samples {
        let next = sample as f64 + coeff * one - two;
        two = one;
        one = next;
    }
    (one * one + two * two - coeff * one * two).max(0.0)
}

fn strongest(samples: &[f32], sample_rate: u32, frequencies: &[f32]) -> (usize, f64, f64) {
    let mut ranked: Vec<(usize, f64)> = frequencies
        .iter()
        .enumerate()
        .map(|(i, &frequency)| (i, goertzel(samples, sample_rate, frequency)))
        .collect();
    ranked.sort_by(|a, b| b.1.total_cmp(&a.1));
    let first = ranked.first().copied().unwrap_or((0, 0.0));
    (first.0, first.1, ranked.get(1).map_or(0.0, |value| value.1))
}

/// Samples read for tones. Every frame is several filters over a window, so an hour of
/// audio is minutes of work, and a Morse or DTMF message is seconds long and at the
/// start of a file.
const MAX_TONE_SAMPLES: usize = 1 << 23;

/// Every channel averaged, as far as tones are looked for.
fn tone_signal(samples: &[i32], channels: usize) -> Vec<f32> {
    let frames = samples.len().min(MAX_TONE_SAMPLES.saturating_mul(channels.max(1)));
    mono(&samples[..frames], channels)
}

/// Samples in a span of time. The rate is a 32-bit field the file sets, so this is
/// counted wider than a WASM `usize` before it is divided back down.
fn milliseconds(sample_rate: u32, span: u64) -> usize {
    usize::try_from(sample_rate as u64 * span / 1000).unwrap_or(usize::MAX)
}

pub fn detect_dtmf(samples: &[i32], channels: usize, sample_rate: u32) -> Option<ToneFinding> {
    const LOW: [f32; 4] = [697.0, 770.0, 852.0, 941.0];
    const HIGH: [f32; 4] = [1209.0, 1336.0, 1477.0, 1633.0];
    const KEYS: [[char; 4]; 4] = [
        ['1', '2', '3', 'A'],
        ['4', '5', '6', 'B'],
        ['7', '8', '9', 'C'],
        ['*', '0', '#', 'D'],
    ];

    let signal = tone_signal(samples, channels);
    let window = milliseconds(sample_rate, 40).max(64);
    let hop = window / 2;
    if signal.len() < window || hop == 0 {
        return None;
    }

    let mut frames = Vec::new();
    for frame in signal.windows(window).step_by(hop) {
        let rms = (frame.iter().map(|v| (*v as f64) * (*v as f64)).sum::<f64>()
            / frame.len() as f64)
            .sqrt();
        if rms < 64.0 {
            frames.push(None);
            continue;
        }

        let (low, low_power, low_next) = strongest(frame, sample_rate, &LOW);
        let (high, high_power, high_next) = strongest(frame, sample_rate, &HIGH);
        let clean = low_power > low_next * 3.0 && high_power > high_next * 3.0;
        frames.push(clean.then_some(KEYS[low][high]));
    }

    let mut decoded = String::new();
    let mut at = 0;
    let mut accepted = 0usize;
    while at < frames.len() {
        let value = frames[at];
        let mut end = at + 1;
        while end < frames.len() && frames[end] == value {
            end += 1;
        }
        if let Some(key) = value
            && end - at >= 2
            && !decoded.ends_with(key)
        {
            decoded.push(key);
            accepted += end - at;
        }
        at = end;
    }

    (!decoded.is_empty()).then_some(ToneFinding {
        kind: "DTMF",
        decoded,
        confidence: accepted as f32 / frames.len().max(1) as f32,
        units: frames.len(),
    })
}

fn morse_char(code: &str) -> Option<char> {
    Some(match code {
        ".-" => 'A', "-..." => 'B', "-.-." => 'C', "-.." => 'D', "." => 'E',
        "..-." => 'F', "--." => 'G', "...." => 'H', ".." => 'I', ".---" => 'J',
        "-.-" => 'K', ".-.." => 'L', "--" => 'M', "-." => 'N', "---" => 'O',
        ".--." => 'P', "--.-" => 'Q', ".-." => 'R', "..." => 'S', "-" => 'T',
        "..-" => 'U', "...-" => 'V', ".--" => 'W', "-..-" => 'X', "-.--" => 'Y',
        "--.." => 'Z', ".----" => '1', "..---" => '2', "...--" => '3', "....-" => '4',
        "....." => '5', "-...." => '6', "--..." => '7', "---.." => '8', "----." => '9',
        "-----" => '0', _ => return None,
    })
}

/// The level that best parts a low group from a high one, and how much of the spread
/// that parting explains, from 0 to 1. This is Otsu's method.
fn split(values: &[f64]) -> Option<(f64, f64)> {
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let count = sorted.len() as f64;
    let total: f64 = sorted.iter().sum();
    let mean = total / count;
    let spread = sorted.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / count;

    let mut sum = 0.0;
    let mut best = (0.0, 0.0);
    for (i, value) in sorted.iter().enumerate().take(sorted.len().saturating_sub(1)) {
        sum += value;
        let low = (i + 1) as f64;
        let (below, above) = (sum / low, (total - sum) / (count - low));
        let between = low * (count - low) / (count * count) * (above - below).powi(2);
        if between > best.1 {
            best = ((below + above) / 2.0, between);
        }
    }
    (spread > 0.0).then(|| (best.0, best.1 / spread))
}

/// Whether the tone was on, and for how many readings.
type Run = (bool, f64);

/// Where a level is above `threshold` and where it is not. An edge falls between two
/// readings, since a quick dot is only a few of them long.
fn runs_of(levels: &[f64], threshold: f64) -> Vec<Run> {
    let mut runs = Vec::new();
    let mut from = 0.0;
    for (i, pair) in levels.windows(2).enumerate() {
        let on = pair[0] > threshold;
        if on != (pair[1] > threshold) {
            let edge = i as f64 + (threshold - pair[0]) / (pair[1] - pair[0]);
            runs.push((on, edge - from));
            from = edge;
        }
    }
    if let Some(last) = levels.last() {
        runs.push((*last > threshold, levels.len() as f64 - from));
    }
    runs
}

/// Joins runs, folding any shorter than `least` into the one before it.
fn join_runs(runs: impl IntoIterator<Item = Run>, least: f64) -> Vec<Run> {
    let mut out: Vec<Run> = Vec::new();
    for (on, length) in runs {
        match out.last_mut() {
            Some(last) if last.0 == on || length < least => last.1 += length,
            _ => out.push((on, length)),
        }
    }
    out
}

/// The usual length of a dot and of a dash.
fn dot_and_dash(runs: &[Run]) -> Option<(f64, f64)> {
    let mut lengths: Vec<f64> = runs.iter().filter(|run| run.0).map(|run| run.1).collect();
    if lengths.len() < 5 {
        return None;
    }
    lengths.sort_by(f64::total_cmp);
    let logs: Vec<f64> = lengths.iter().map(|length| length.ln()).collect();
    let (cut, _) = split(&logs)?;
    let (dots, dashes) = lengths.split_at(logs.partition_point(|&length| length <= cut));
    Some((*dots.get(dots.len() / 2)?, *dashes.get(dashes.len() / 2)?))
}

struct Keying {
    decoded: String,
    letters: usize,
    valid: usize,
    error: f64,
}

/// Reads one level over time as Morse, when its lengths fit Morse timing.
///
/// shortcut: needs five beeps with both dots and dashes among them, since beeps of one
/// length could be either. Take the unit from the gaps if a real file needs it.
fn read_keying(levels: &[f64]) -> Option<Keying> {
    let (threshold, clear) = split(levels)?;
    if clear < 0.8 {
        return None;
    }

    let mut runs = join_runs(runs_of(levels, threshold), 2.0);
    let (first_dot, _) = dot_and_dash(&runs)?;
    runs = join_runs(runs, first_dot * 0.6);
    let (dot, dash) = dot_and_dash(&runs)?;

    // A soft edge or an echo shortens every beep and lengthens every gap by the same
    // amount, or the reverse, so the unit comes from the difference between the two.
    let unit = (dash - dot) / 2.0;
    let slack = unit - dot;
    if dash < dot * 2.0 || !(-0.25..=0.6).contains(&(slack / unit)) {
        return None;
    }

    let first = runs.iter().position(|run| run.0)?;
    let last = runs.iter().rposition(|run| run.0)?;
    let mut read = Keying { decoded: String::new(), letters: 0, valid: 0, error: 0.0 };
    let mut code = String::new();
    let mut measured = 0usize;
    for &(on, length) in runs[first..=last].iter().chain([&(false, f64::INFINITY)]) {
        let units = if on { length + slack } else { length - slack } / unit;
        // People often stretch the gap between letters, so a long one is no misfit.
        if on || units < 3.0 {
            read.error += (units - 1.0).abs().min((units - 3.0).abs());
            measured += 1;
        }
        if on {
            code.push(if units > 2.0 { '-' } else { '.' });
        } else if units > 2.0 {
            let letter = morse_char(&code);
            read.decoded.push(letter.unwrap_or('?'));
            read.letters += 1;
            read.valid += letter.is_some() as usize;
            code.clear();
            if units > 5.0 {
                read.decoded.push(' ');
            }
        }
    }
    read.decoded.truncate(read.decoded.trim_end().len());
    read.error /= measured.max(1) as f64;

    // A tune's notes can fit the timing by chance, but as a few letters, or as lone
    // beeps, which are all E and T.
    let lone = read.decoded.chars().filter(|c| matches!(c, 'E' | 'T')).count();
    let fits = read.error <= if read.letters < 6 { 0.05 } else { 0.12 };
    (fits && read.letters >= 2 && read.valid * 4 >= read.letters * 3 && lone * 4 <= read.letters * 3)
        .then_some(read)
}

/// Morse is often laid over a song, where the sound as a whole never goes quiet, so
/// each of the strongest pitches is read by itself as well as the overall loudness.
///
/// shortcut: pitches are ranked over the whole recording, so a short message in a long
/// song can miss the cut, and so can beeps over 4 kHz, which the slowed-down copy blurs.
/// Rank a stretch at a time, or read the full rate, if a real file needs it.
pub fn detect_morse(samples: &[i32], channels: usize, sample_rate: u32) -> Option<ToneFinding> {
    const PITCHES: usize = 8;
    const LOWEST_PITCH: usize = 200;

    let factor = (sample_rate / 8000).max(1);
    let rate = (sample_rate / factor) as usize;
    if rate < 1000 {
        return None;
    }
    let hop = rate * 8 / 1000;
    let size = (rate / 50).next_power_of_two();

    let full = tone_signal(samples, channels);
    let loudness: Vec<f64> = full
        .chunks(hop * factor as usize)
        .map(|part| {
            (part.iter().map(|v| (*v as f64).powi(2)).sum::<f64>() / part.len() as f64).sqrt()
        })
        .collect();
    if loudness.iter().copied().fold(0.0, f64::max) < 64.0 {
        return None;
    }

    // Quiet at both ends lets a beep that starts or ends the recording be seen whole.
    let mut signal = vec![0.0f32; size];
    signal.extend(
        full.chunks(factor as usize).map(|chunk| chunk.iter().sum::<f32>() / chunk.len() as f32),
    );
    signal.resize(signal.len() + size, 0.0);
    drop(full);

    let window: Vec<f32> = (0..size)
        .map(|i| (core::f32::consts::PI * i as f32 / size as f32).sin().powi(2))
        .collect();
    let bins = size / 2;
    let mut spectra: Vec<f32> = Vec::with_capacity((signal.len() / hop + 1) * bins);
    for frame in signal.windows(size).step_by(hop) {
        let mut re: Vec<f32> = frame.iter().zip(&window).map(|(v, w)| v * w).collect();
        let mut im = vec![0.0; size];
        fft(&mut re, &mut im);
        spectra.extend(re.iter().zip(&im).take(bins).map(|(r, i)| r.hypot(*i)));
    }

    let mut strength = vec![0.0f64; bins];
    for frame in spectra.chunks_exact(bins) {
        for (sum, &value) in strength.iter_mut().zip(frame) {
            *sum += value as f64;
        }
    }
    let mut pitches: Vec<usize> = ((LOWEST_PITCH * size / rate).max(1)..bins - 1)
        .filter(|&k| strength[k] >= strength[k - 1] && strength[k] > strength[k + 1])
        .collect();
    pitches.sort_by(|&a, &b| strength[b].total_cmp(&strength[a]));
    pitches.truncate(PITCHES);

    let units = loudness.len();
    let read = pitches
        .iter()
        .map(|&pitch| spectra.iter().skip(pitch).step_by(bins).map(|&v| v as f64).collect())
        .chain([loudness])
        .filter_map(|levels: Vec<f64>| read_keying(&levels))
        .max_by(|a, b| a.valid.cmp(&b.valid).then(b.error.total_cmp(&a.error)))?;

    Some(ToneFinding {
        kind: "Morse",
        confidence: read.valid as f32 / read.letters as f32,
        decoded: read.decoded,
        units,
    })
}

/// Which channel selections are worth trying for a given channel count.
///
/// On a mono file "every channel" and "channel 0" are the same read, so listing
/// both would double the reported search space without searching anything.
pub fn channel_sets(channels: usize) -> Vec<(Option<usize>, String)> {
    if channels <= 1 {
        return vec![(None, "mono".to_string())];
    }

    let name = |c: usize| match (channels, c) {
        (2, 0) => "left".to_string(),
        (2, 1) => "right".to_string(),
        _ => format!("channel {}", c + 1),
    };

    let mut out = vec![(None, "all channels".to_string())];
    out.extend((0..channels).map(|c| (Some(c), name(c))));
    out
}

/// Packs one bit plane of the samples into bytes.
///
/// @param samples interleaved, as `wav::integer_samples` returns them
/// @param channel None for every sample, or one channel of an interleaved stream
pub fn extract(
    samples: &[i32],
    channels: usize,
    channel: Option<usize>,
    bit: u8,
    msb_first: bool,
    max_bytes: usize,
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut byte = 0u8;
    let mut filled = 0u8;

    let step = if channel.is_some() { channels } else { 1 };
    let start = channel.unwrap_or(0);

    for value in samples.iter().skip(start).step_by(step.max(1)) {
        // Two's complement means bit 0 of a negative sample is still bit 0.
        let b = ((*value as u32) >> bit) & 1;

        byte = if msb_first {
            (byte << 1) | b as u8
        } else {
            byte | ((b as u8) << filled)
        };
        filled += 1;

        if filled == 8 {
            out.push(byte);
            byte = 0;
            filled = 0;

            if out.len() >= max_bytes {
                break;
            }
        }
    }

    out
}

pub fn sweep(samples: &[i32], channels: usize, max_bytes: usize) -> Vec<Candidate> {
    sweep_naming(samples, channels, max_bytes, &[])
}

/// [`sweep`], with configured flag tags let past what an unnamed flag has to look like.
pub fn sweep_naming(samples: &[i32], channels: usize, max_bytes: usize, tags: &[String]) -> Vec<Candidate> {
    let mut out = Vec::new();

    for (channel, label) in channel_sets(channels) {
        for bit in 0..3u8 {
            for msb_first in [true, false] {
                let stream = extract(samples, channels, channel, bit, msb_first, max_bytes);

                let flags: Vec<String> = bytes::flag_candidates_naming(&stream, tags)
                    .into_iter()
                    .map(|f| f.text)
                    .collect();

                let assessed = assess(&stream);
                if flags.is_empty() && assessed.is_none() {
                    continue;
                }

                let (reason, preview, readable) = assessed.unwrap_or_else(|| {
                    let joined = flags.join("  ");
                    let shown = joined.chars().count();
                    (
                        "flag-shaped string in the extracted stream".to_string(),
                        joined,
                        shown,
                    )
                });

                out.push(Candidate {
                    params: Params {
                        channel,
                        label: label.clone(),
                        bit,
                        msb_first,
                    },
                    reason,
                    preview,
                    readable,
                    flags,
                    bytes_read: stream.len(),
                });
            }
        }
    }

    out
}

/// Channel selections, times three bit planes, times two bit orders.
pub fn combination_count(channels: usize) -> usize {
    channel_sets(channels).len() * 3 * 2
}

pub fn sweep_json(samples: &[i32], channels: usize, sample_rate: u32, max_bytes: usize) -> String {
    sweep_json_naming(samples, channels, sample_rate, max_bytes, &[])
}

/// [`sweep_json`], with configured flag tags.
pub fn sweep_json_naming(
    samples: &[i32],
    channels: usize,
    sample_rate: u32,
    max_bytes: usize,
    tags: &[String],
) -> String {
    use crate::json::{push_bool, push_field, push_number, push_string};

    let found = sweep_naming(samples, channels, max_bytes, tags);
    let mut out = String::from("{");

    push_number(&mut out, "samples", samples.len());
    out.push(',');
    push_number(&mut out, "combinations", combination_count(channels));
    out.push(',');
    push_string(&mut out, "candidates");
    out.push_str(":[");

    for (i, candidate) in found.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('{');
        push_field(&mut out, "channels", &candidate.params.label);
        out.push(',');
        push_string(&mut out, "channelIndex");
        match candidate.params.channel {
            Some(c) => out.push_str(&format!(":{c}")),
            None => out.push_str(":null"),
        }
        out.push(',');
        push_number(&mut out, "bit", candidate.params.bit as usize);
        out.push(',');
        push_bool(&mut out, "msbFirst", candidate.params.msb_first);
        out.push(',');
        push_field(&mut out, "reason", &candidate.reason);
        out.push(',');
        push_field(&mut out, "preview", &candidate.preview);
        out.push(',');
        push_number(&mut out, "readable", candidate.readable);
        out.push(',');
        push_number(&mut out, "bytesRead", candidate.bytes_read);
        out.push(',');
        push_string(&mut out, "flags");
        out.push_str(":[");
        for (j, flag) in candidate.flags.iter().enumerate() {
            if j > 0 {
                out.push(',');
            }
            push_string(&mut out, flag);
        }
        out.push_str("]}");
    }

    out.push_str("],");
    push_string(&mut out, "tones");
    out.push_str(":[");
    let tones: Vec<ToneFinding> = [
        detect_morse(samples, channels, sample_rate),
        detect_dtmf(samples, channels, sample_rate),
    ]
    .into_iter()
    .flatten()
    .collect();
    for (i, tone) in tones.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('{');
        push_field(&mut out, "kind", tone.kind);
        out.push(',');
        push_field(&mut out, "decoded", &tone.decoded);
        out.push(',');
        push_string(&mut out, "confidence");
        out.push_str(&format!(":{:.4}", tone.confidence));
        out.push(',');
        push_number(&mut out, "units", tone.units);
        out.push('}');
    }
    out.push_str("]}");
    out
}

#[cfg(test)]
mod tests;

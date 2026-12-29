use super::*;

/// Writes a message into bit 0 of a run of samples, the way an audio stego tool
/// would, so the sweep has something real to find.
fn hide(message: &[u8], channels: usize, channel: Option<usize>, bit: u8, msb_first: bool) -> Vec<i32> {
    let bits: Vec<u32> = message
        .iter()
        .flat_map(|byte| {
            (0..8).map(move |i| {
                let shift = if msb_first { 7 - i } else { i };
                ((byte >> shift) & 1) as u32
            })
        })
        .collect();

    let step = if channel.is_some() { channels } else { 1 };
    let start = channel.unwrap_or(0);
    let mut samples = vec![0i32; start + bits.len() * step + channels];

    for (i, b) in bits.iter().enumerate() {
        let at = start + i * step;
        // Sit on a mid-scale value so the payload is not the only thing present.
        samples[at] = (0x1234 & !(1 << bit)) | ((*b as i32) << bit);
    }

    samples
}

#[test]
fn an_hour_of_audio_is_not_all_read_for_tones() {
    assert_eq!(tone_signal(&vec![0; 100], 2).len(), 50);
    let long = vec![0i32; MAX_TONE_SAMPLES + 50];
    assert_eq!(tone_signal(&long, 1).len(), MAX_TONE_SAMPLES);
    assert!(tone_signal(&[], 0).is_empty());
}

#[test]
fn a_huge_sample_rate_does_not_wrap_a_window_length() {
    // The rate is a 32-bit field. Times forty it wraps a 32-bit usize to something
    // small, which would pass for a real window.
    assert_eq!(milliseconds(u32::MAX, 40), 171_798_691);
    assert_eq!(milliseconds(8000, 10), 80);
    assert_eq!(detect_dtmf(&[0; 64], 1, u32::MAX), None);
    assert_eq!(detect_morse(&[0; 64], 1, u32::MAX), None);
}

/// THE FLAG IS SOS 73, with a space between letters and a slash between words.
const KEYED: &str = "- .... ./..-. .-.. .- --./.. .../... --- .../--... ...--";

/// Beeps at `pitch`, each `slack` seconds shorter than it should be, and each gap longer.
fn key(code: &str, rate: usize, pitch: f64, unit: f64, slack: f64) -> Vec<f64> {
    let mut out = vec![0.0; rate / 4];
    let mut tone = |seconds: f64, on: bool| {
        let count = (seconds * rate as f64) as usize;
        let wave = |i: usize| (core::f64::consts::TAU * pitch * i as f64 / rate as f64).sin();
        out.extend((0..count).map(|i| if on { wave(i) } else { 0.0 }));
    };
    for mark in code.chars() {
        match mark {
            '.' => tone(unit - slack, true),
            '-' => tone(unit * 3.0 - slack, true),
            ' ' => tone(unit * 2.0, false),
            _ => tone(unit * 6.0, false),
        }
        if matches!(mark, '.' | '-') {
            tone(unit + slack, false);
        }
    }
    out
}

/// Notes of uneven length that die away, which is what a tune looks like to a reader.
fn tune(count: usize, rate: usize, mut seed: u32) -> Vec<f64> {
    const NOTES: [f64; 6] = [262.0, 294.0, 330.0, 392.0, 440.0, 523.0];
    let mut out = Vec::new();
    while out.len() < count {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let pitch = NOTES[(seed >> 16) as usize % NOTES.len()];
        let length = rate / 8 * [1, 2, 4][(seed >> 24) as usize % 3];
        out.extend((0..length).map(|i| {
            let at = i as f64 / rate as f64;
            (core::f64::consts::TAU * pitch * at).sin() * (-at * 4.0).exp()
        }));
    }
    out.truncate(count);
    out
}

fn stored(signal: impl IntoIterator<Item = f64>) -> Vec<i32> {
    signal.into_iter().map(|v| (v * 8000.0) as i32).collect()
}

fn morse_in(samples: &[i32], rate: usize) -> Option<String> {
    detect_morse(samples, 1, rate as u32).map(|found| found.decoded)
}

#[test]
fn reads_morse_at_any_ordinary_speed_and_rate() {
    for rate in [8000, 11050, 22050, 48000] {
        for words_a_minute in [8.0, 20.0, 35.0] {
            let samples = stored(key(KEYED, rate, 700.0, 1.2 / words_a_minute, 0.0));
            assert_eq!(
                morse_in(&samples, rate).as_deref(),
                Some("THE FLAG IS SOS 73"),
                "{rate} Hz, {words_a_minute} words a minute"
            );
        }
    }
}

#[test]
fn reads_morse_whose_beeps_are_cut_short() {
    let samples = stored(key(KEYED, 11050, 1000.0, 0.06, 0.02));
    assert_eq!(morse_in(&samples, 11050).as_deref(), Some("THE FLAG IS SOS 73"));
}

#[test]
fn reads_punctuation_in_morse() {
    let samples = stored(key(".-- .... -.-- ..--.- -. --- - ..--..", 8000, 700.0, 0.06, 0.0));
    assert_eq!(morse_in(&samples, 8000).as_deref(), Some("WHY_NOT?"));

    let marks_alone = stored(key(".-.-.- --..-- ..--..", 8000, 700.0, 0.06, 0.0));
    assert_eq!(morse_in(&marks_alone, 8000), None);
}

#[test]
fn reads_morse_laid_over_a_tune() {
    let beeps = key(KEYED, 22050, 750.0, 0.07, 0.0);
    let tune = tune(beeps.len(), 22050, 7);
    let samples = stored(beeps.iter().zip(&tune).map(|(beep, note)| beep * 0.5 + note));
    assert_eq!(morse_in(&samples, 22050).as_deref(), Some("THE FLAG IS SOS 73"));
}

#[test]
fn reads_morse_that_starts_and_ends_on_a_beep() {
    for rate in [8000, 11050, 48000] {
        let beeps = key(KEYED, rate, 700.0, 0.04, 0.0);
        let first = beeps.iter().position(|v| *v != 0.0).unwrap();
        let last = beeps.iter().rposition(|v| *v != 0.0).unwrap();
        let samples = stored(beeps[first..=last].iter().copied());
        assert_eq!(morse_in(&samples, rate).as_deref(), Some("THE FLAG IS SOS 73"), "{rate} Hz");
    }
}

#[test]
fn a_last_quick_dot_under_a_tune_is_not_lost() {
    // Ends on R, which is an A without its last dot.
    let beeps = key(&format!("{KEYED} .-."), 8000, 750.0, 0.035, 0.0);
    let last = beeps.iter().rposition(|v| *v != 0.0).unwrap();
    let tune = tune(last + 1, 8000, 7);
    let samples = stored(beeps.iter().zip(&tune).map(|(beep, note)| beep + note * 0.5));
    assert_eq!(morse_in(&samples, 8000).as_deref(), Some("THE FLAG IS SOS 73R"));
}

#[test]
fn reads_morse_too_high_for_the_slowed_down_copy() {
    // Six samples at 48 kHz are one cycle of 8 kHz, which averages out to nothing.
    let samples = stored(key(KEYED, 48_000, 8000.0, 0.06, 0.0));
    assert_eq!(morse_in(&samples, 48_000).as_deref(), Some("THE FLAG IS SOS 73"));
}

#[test]
fn reads_morse_with_long_gaps_between_letters() {
    let slow = "... --- ...".replace(' ', "  ");
    let samples = stored(key(&slow, 8000, 700.0, 0.06, 0.0));
    assert_eq!(morse_in(&samples, 8000).as_deref().map(|s| s.replace(' ', "")), Some("SOS".into()));
}

#[test]
fn a_tune_or_noise_is_not_morse() {
    for seed in 0..100 {
        assert_eq!(morse_in(&stored(tune(8000 * 8, 8000, seed)), 8000), None, "tune {seed}");
    }
    let mut seed = 1u32;
    let noise = core::iter::repeat_with(|| {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        seed as f64 / u32::MAX as f64 - 0.5
    });
    assert_eq!(morse_in(&stored(noise.take(8000 * 8)), 8000), None);
}

#[test]
fn odd_rates_and_lengths_are_no_trouble_for_morse() {
    for rate in [0, 1, 124, 125, 200, 7999, u32::MAX] {
        for length in [0, 1, 31, 300, 5000] {
            detect_morse(&vec![9000; length], 1, rate);
            detect_morse(&vec![i32::MIN; length], 2, rate);
        }
    }
}

#[test]
fn finds_a_message_written_into_the_low_bit() {
    let samples = hide(b"flag{audio_lsb}", 1, None, 0, true);
    let found = sweep(&samples, 1, 4096);

    let hit = found
        .iter()
        .find(|c| c.preview.contains("flag{audio_lsb}"))
        .expect("the payload should have surfaced");

    assert_eq!(hit.params.bit, 0);
    assert!(hit.params.msb_first);
    assert_eq!(hit.params.label, "mono");
}

#[test]
fn finds_a_message_in_one_channel_of_a_stereo_file() {
    let samples = hide(b"flag{right_channel_only}", 2, Some(1), 0, true);
    let found = sweep(&samples, 2, 4096);

    let hit = found
        .iter()
        .find(|c| c.preview.contains("flag{right_channel_only}"))
        .expect("the payload should have surfaced");

    assert_eq!(hit.params.label, "right");
    assert_eq!(hit.params.channel, Some(1));
}

#[test]
fn finds_a_message_written_lsb_first() {
    let samples = hide(b"flag{reversed_bit_order}", 1, None, 0, false);
    let found = sweep(&samples, 1, 4096);

    let hit = found
        .iter()
        .find(|c| c.preview.contains("flag{reversed_bit_order}"))
        .expect("the payload should have surfaced");

    assert!(!hit.params.msb_first);
}

#[test]
fn finds_a_message_one_bit_up_from_the_bottom() {
    let samples = hide(b"flag{second_bit_plane}", 1, None, 1, true);
    let found = sweep(&samples, 1, 4096);

    assert!(found
        .iter()
        .any(|c| c.params.bit == 1 && c.preview.contains("flag{second_bit_plane}")));
}

#[test]
fn a_recording_with_nothing_hidden_in_it_reports_nothing() {
    // A quiet sine, which is what a clean clip looks like: the low bits move,
    // but they move with the waveform rather than carrying text.
    let samples: Vec<i32> = (0..40000)
        .map(|i| {
            let t = i as f64 / 44100.0;
            ((2.0 * core::f64::consts::PI * 440.0 * t).sin() * 12000.0) as i32
        })
        .collect();

    assert!(sweep(&samples, 1, 4096).is_empty());
}

#[test]
fn silence_reports_nothing() {
    assert!(sweep(&vec![0i32; 40000], 1, 4096).is_empty());
}

#[test]
fn white_noise_reports_nothing() {
    let mut state = 0x9e3779b9u32;
    let samples: Vec<i32> = (0..40000)
        .map(|_| {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            ((state >> 16) as i16) as i32
        })
        .collect();

    assert!(sweep(&samples, 1, 4096).is_empty());
}

#[test]
fn reads_the_low_bit_of_a_negative_sample_correctly() {
    // Two's complement: -1 is all ones, so every bit plane reads 1.
    let extracted = extract(&[-1; 8], 1, None, 0, true, 16);
    assert_eq!(extracted, vec![0xff]);

    let extracted = extract(&[-2; 8], 1, None, 0, true, 16);
    assert_eq!(extracted, vec![0x00]);
}

#[test]
fn stops_at_the_byte_limit() {
    assert_eq!(extract(&vec![1i32; 8000], 1, None, 0, true, 10).len(), 10);
}

#[test]
fn names_the_channels_of_a_stereo_file_the_way_a_person_would() {
    let names: Vec<String> = channel_sets(2).into_iter().map(|(_, n)| n).collect();
    assert_eq!(names, vec!["all channels", "left", "right"]);

    let names: Vec<String> = channel_sets(6).into_iter().map(|(_, n)| n).collect();
    assert_eq!(names[0], "all channels");
    assert_eq!(names[6], "channel 6");
}

#[test]
fn does_not_count_the_same_read_twice_on_a_mono_file() {
    // One channel means "all channels" and "channel 1" are the same pass.
    assert_eq!(channel_sets(1).len(), 1);
    assert_eq!(combination_count(1), 6);
    assert_eq!(combination_count(2), 18);
}

#[test]
fn reports_the_search_space_it_actually_swept() {
    let samples = hide(b"flag{counted}", 2, Some(0), 0, true);
    let json = sweep_json(&samples, 2, 44_100, 4096);

    assert!(json.contains("\"combinations\":18"));
    assert!(json.contains("\"channels\":\"left\""));
    assert!(json.contains("\"channelIndex\":0"));
}

#[test]
fn writes_null_for_a_read_that_covers_every_channel() {
    let samples = hide(b"flag{every_channel}", 2, None, 0, true);
    let json = sweep_json(&samples, 2, 44_100, 4096);
    assert!(json.contains("\"channelIndex\":null"));
}

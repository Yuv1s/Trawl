use super::*;

const MESSAGE: &str = "flag{nothing_to_see_here}";
const COVER: &str = "The committee met on Tuesday and agreed to meet again.\nNobody took notes.\n";

fn only(text: &str) -> (&'static str, String) {
    let found = read(text.as_bytes());
    assert_eq!(found.len(), 1, "{:?}", found.iter().map(|h| h.method).collect::<Vec<_>>());
    (found[0].method, String::from_utf8(found[0].bytes.clone()).unwrap())
}

fn digits(value: u32, radix: u32, width: usize) -> Vec<usize> {
    let mut out: Vec<usize> =
        (0..width as u32).map(|at| (value / radix.pow(at) % radix) as usize).collect();
    out.reverse();
    out
}

fn spelled(values: impl Iterator<Item = u32>, alphabet: &[char], width: usize) -> String {
    values
        .flat_map(|value| digits(value, alphabet.len() as u32, width))
        .map(|digit| alphabet[digit])
        .collect()
}

/// Symbols dropped into the cover a few at a time, the way the tools scatter them.
fn scattered(symbols: &str) -> String {
    let mut symbols = symbols.chars().peekable();
    let mut out = String::new();
    for c in COVER.chars() {
        out.push(c);
        out.extend(symbols.by_ref().take(5));
    }
    out.extend(symbols);
    out
}

#[test]
fn the_usual_tool_is_read_as_text_and_as_bytes() {
    let zero_width = |text: String| ("zero-width characters", text);
    let text = spelled(MESSAGE.encode_utf16().map(u32::from), &USUAL, 8);
    let binary = spelled(MESSAGE.bytes().map(u32::from), &USUAL, 4);
    assert_eq!(only(&scattered(&text)), zero_width(MESSAGE.into()));
    assert_eq!(only(&scattered(&binary)), zero_width(MESSAGE.into()));

    let marked = format!("\u{200e}An\u{200b}other{}", scattered(&text));
    assert_eq!(only(&marked), zero_width(MESSAGE.into()));
}

#[test]
fn a_message_too_short_to_use_the_whole_alphabet_is_still_read() {
    let text = spelled("HERE".encode_utf16().map(u32::from), &USUAL, 8);
    assert!(!text.contains('\u{feff}'));
    assert_eq!(only(&scattered(&text)).1, "HERE");
}

#[test]
fn two_symbols_are_bits_either_way_round() {
    for alphabet in [['\u{200b}', '\u{200c}'], ['\u{200c}', '\u{200b}'], ['\u{2060}', '\u{200d}']] {
        for width in [7, 8, 16] {
            let text = spelled(MESSAGE.bytes().map(u32::from), &alphabet, width);
            assert_eq!(only(&scattered(&text)).1, MESSAGE, "{alphabet:?} {width}");
        }
    }
}

#[test]
fn a_third_symbol_can_stand_between_the_letters() {
    let bits = ['\u{200b}', '\u{200c}'];
    let text: Vec<String> = MESSAGE
        .bytes()
        .map(|b| spelled([u32::from(b)].into_iter(), &bits, 32 - u32::from(b).leading_zeros() as usize))
        .collect();
    assert_eq!(only(&scattered(&text.join("\u{200d}"))).1, MESSAGE);
}

#[test]
fn a_byte_order_mark_is_not_part_of_the_message() {
    let text = spelled(MESSAGE.bytes().map(u32::from), &['\u{200b}', '\u{200c}'], 8);
    assert_eq!(only(&format!("\u{feff}{}", scattered(&text))).1, MESSAGE);
}

#[test]
fn tags_and_variation_selectors_are_read() {
    let tags: String =
        MESSAGE.bytes().map(|b| char::from_u32(0xe0000 + u32::from(b)).unwrap()).collect();
    assert_eq!(only(&format!("Hi{tags} there")), ("Unicode tag characters", MESSAGE.into()));

    let selectors: String = MESSAGE
        .bytes()
        .map(|b| {
            let b = u32::from(b);
            char::from_u32(if b < 16 { 0xfe00 + b } else { 0xe0100 + b - 16 }).unwrap()
        })
        .collect();
    assert_eq!(only(&format!("\u{1f600}{selectors}")), ("variation selectors", MESSAGE.into()));

    let doubled = format!("\u{2764}\u{fe0f}\u{fe0f} \u{1f600}{selectors}");
    assert_eq!(only(&doubled).1, MESSAGE);
}

/// What `stegsnow` writes, following its `encode.c` at its usual 80 columns.
fn snow(message: &str, cover: &str) -> String {
    let mut bits: Vec<u8> =
        message.bytes().flat_map(|b| (0..8).rev().map(move |at| b >> at & 1)).collect();
    while !bits.len().is_multiple_of(3) {
        bits.push(0);
    }
    let next_tab = |column: usize| (column + 8) & !7;
    let mut cover = cover.lines();
    let mut line = cover.next().unwrap_or("").to_string();
    let mut column = next_tab(line.len());
    line.push('\t');
    let mut needs_tab = false;
    let mut out = String::new();
    for group in bits.chunks(3) {
        let spaces = usize::from(group[0] | group[1] << 1 | group[2] << 2);
        loop {
            let from = if needs_tab { next_tab(column) } else { column };
            let to = if spaces == 0 { next_tab(from) } else { from + spaces };
            if to < 80 {
                if needs_tab {
                    line.push('\t');
                }
                line.push_str(if spaces == 0 { "\t" } else { &"       "[..spaces] });
                needs_tab = spaces > 0;
                column = to;
                break;
            }
            out.push_str(&line);
            out.push('\n');
            line = cover.next().unwrap_or("").to_string();
            column = line.len();
            needs_tab = false;
        }
    }
    out.push_str(&line);
    out.push('\n');
    for line in cover {
        out.push_str(line);
        out.push('\n');
    }
    out
}

#[test]
fn stegsnow_without_a_password_is_read() {
    let hidden = snow(MESSAGE, COVER);
    assert_eq!(only(&hidden), ("stegsnow whitespace", MESSAGE.into()));
    assert_eq!(only(&hidden.replace('\n', "\r\n")), ("stegsnow whitespace", MESSAGE.into()));

    let page_break = snow(MESSAGE, &COVER.replace("Nobody took notes.", "Nobody took notes.\u{c}"));
    assert!(page_break.contains('\u{c}'));
    assert_eq!(only(&page_break).1, MESSAGE);
}

#[test]
fn two_kinds_of_space_are_bits() {
    for alphabet in [['\u{2003}', ' '], [' ', '\u{2003}'], [' ', '\t']] {
        let text = spelled(MESSAGE.bytes().map(u32::from), &alphabet, 8);
        assert_eq!(only(&text), ("trailing whitespace", MESSAGE.into()), "{alphabet:?}");
    }

    let stray = spelled("k$~9".bytes().map(u32::from), &[' ', '\t'], 8);
    assert!(read(stray.as_bytes()).is_empty());
}

#[test]
fn a_space_at_the_end_of_a_line_is_a_bit() {
    for set in ['0', '1'] {
        let text: String = MESSAGE
            .bytes()
            .flat_map(|b| format!("{b:08b}").chars().collect::<Vec<_>>())
            .map(|bit| if bit == set { "a line \n" } else { "a line\n" })
            .collect();
        assert_eq!(only(&text), ("trailing whitespace", MESSAGE.into()));
    }
}

#[test]
fn ordinary_text_hides_nothing() {
    let family = "\u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467} \u{2764}\u{fe0f} ".repeat(40);
    let england = "\u{1f3f4}\u{e0067}\u{e0062}\u{e0065}\u{e006e}\u{e0067}\u{e007f} ".repeat(9);
    let persian = "\u{645}\u{6cc}\u{200c}\u{62e}\u{648}\u{627}\u{647}\u{645}\u{200f} ".repeat(60);
    let mixed = "\u{645}\u{6cc}\u{200c}\u{62e} \u{200f}\u{202b}\u{648}\u{200c}\u{202c} ".repeat(60);
    let hard_breaks = "A line with a break  \nand one without\n".repeat(60);
    let tabs = "\tfoo();\t\n\tbar();\t\t\n\n    \n".repeat(60);
    for text in ["", "\u{feff}", COVER, &family, &england, &persian, &mixed, &hard_breaks, &tabs] {
        let found = read(text.as_bytes());
        assert!(found.is_empty(), "{} in {:?}", found[0].method, text.chars().take(20).collect::<String>());
    }
    assert!(read(b"\x89PNG\r\n\x1a\n\0\0\0\r   \t  \t").is_empty());
}

/// Lines that end in a space at random, as an editor leaves them, thousands of files over.
#[test]
fn stray_trailing_spaces_are_not_a_message() {
    let mut state = 0x2545_f491_4f6c_dd1du64;
    let mut random = |below: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 11) % below
    };
    let mut seen = Vec::new();
    for _ in 0..5000 {
        let lines = 30 + random(300);
        let share = 2 + random(4);
        let text: String = (0..lines)
            .map(|_| ["code;\n", "code; \n", "code;\t\n"][random(share).min(2) as usize])
            .collect();
        seen.extend(read(text.as_bytes()));
    }
    let shown: Vec<_> =
        seen.iter().map(|h| (h.method, String::from_utf8_lossy(&h.bytes))).take(5).collect();
    assert!(seen.len() <= 5, "{} of 5000: {shown:?}", seen.len());
}

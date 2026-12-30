use super::*;
use crate::mantis::encodings::base64_of;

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

/// A program that writes `values` side by side, `width` bytes each, below the frame pointer.
fn program(values: &[u32], width: usize) -> Vec<u8> {
    let mut code = b"\x7fELF\0\0\0\0".to_vec();
    for (at, value) in values.iter().enumerate() {
        code.extend(match width {
            1 => &[0xc6, 0x85][..],
            2 => &[0x66, 0xc7, 0x85],
            4 => &[0xc7, 0x85],
            _ => &[0x48, 0xc7, 0x85],
        });
        code.extend((at as i32 * width as i32 - 0x400).to_le_bytes());
        code.extend(&value.to_le_bytes()[..width.min(4)]);
    }
    code.push(0xc3);
    code
}

fn built(code: &[u8]) -> Vec<(&'static str, String)> {
    read(code).into_iter().map(|h| (h.method, String::from_utf8(h.bytes).unwrap())).collect()
}

#[test]
fn text_a_program_builds_in_its_code_is_read() {
    let hex: String = MESSAGE.bytes().map(|b| format!("{b:02x} ")).collect();
    let unspaced = hex.replace(' ', "");
    for width in [1, 2, 4, 8] {
        let plain: Vec<u32> = MESSAGE.bytes().map(u32::from).collect();
        assert_eq!(built(&program(&plain, width)), [("program code", MESSAGE.into())]);
        for text in [MESSAGE, hex.trim_end(), &unspaced] {
            for key in [0x01, 0x11, 0x20, 0x5a, 0x5b, 0xff] {
                let masked: Vec<u32> = text.bytes().map(|b| u32::from(b ^ key)).collect();
                assert_eq!(
                    built(&program(&masked, width)),
                    [("program code under a one-byte XOR", text.into())],
                    "{width} bytes under {key:#x}"
                );
            }
        }
    }
}

#[test]
fn text_stored_four_letters_at_a_time_is_read() {
    for text in ["flag{four_letters_go_in_at_once}", "flag{in_fours!!}"] {
        let words: Vec<u32> =
            text.as_bytes().chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
        assert_eq!(built(&program(&words, 4)), [("program code", text.into())]);
    }
}

#[test]
fn stores_from_the_stack_pointer_are_read_in_the_order_of_their_places() {
    let mut code = b"MZ".to_vec();
    for (at, letter) in MESSAGE.bytes().enumerate().rev() {
        code.extend([0xc6, 0x44, 0x24, at as u8, letter]);
    }
    assert_eq!(built(&code), [("program code", MESSAGE.into())]);
}

#[test]
fn a_counter_beside_the_text_is_left_out() {
    let mut values: Vec<u32> = MESSAGE.bytes().map(u32::from).collect();
    values.insert(0, 0);
    values.push(0);
    assert_eq!(built(&program(&values, 4)), [("program code", MESSAGE.into())]);
}

#[test]
fn numbers_a_program_stores_are_not_text() {
    let counting: Vec<u32> = (0..64).collect();
    let squares: Vec<u32> = (0..64).map(|n| n * n).collect();
    let mixed: Vec<u32> = (0..64u32).map(|n| n.wrapping_mul(2_654_435_761) >> 24).collect();
    for values in [&counting, &squares, &mixed, &vec![7; 64], &vec![0; 64]] {
        for width in [1, 4, 8] {
            assert_eq!(built(&program(values, width)), []);
        }
    }
}

#[test]
fn a_masked_flag_that_looks_like_words_is_unmasked() {
    let masked: Vec<u32> = "flag{stackflag}".bytes().map(|b| u32::from(b ^ 0x20)).collect();
    let how = "program code under a one-byte XOR";
    assert_eq!(built(&program(&masked, 1)), [(how, "flag{stackflag}".into())]);

}

#[test]
fn a_masked_flag_with_a_tag_of_its_own_is_unmasked() {
    let how = "program code under a one-byte XOR";
    for text in ["sun{hidden}", "uiuc{made_in_code}"] {
        for key in [0x5a, 0x80, 0xff] {
            let masked: Vec<u32> = text.bytes().map(|b| u32::from(b ^ key)).collect();
            assert_eq!(built(&program(&masked, 1)), [(how, text.into())], "under {key:#x}");
        }
    }
}

#[test]
fn ordinary_text_in_a_program_is_not_made_into_a_flag() {
    for text in [
        "entries[index]",
        "entries[index]\0name",
        "des_menu",
        "usage: file [options]",
        "Could not open the file [%s]",
    ] {
        let words: Vec<u32> = text.bytes().map(u32::from).collect();
        let found = built(&program(&words, 1));
        assert!(found.iter().all(|(how, said)| *how == "program code" && said == text), "{found:?}");
    }
}

#[test]
fn a_text_that_opens_like_a_program_is_still_a_text() {
    let hidden = spelled(MESSAGE.bytes().map(u32::from), &USUAL, 4);
    assert_eq!(only(&format!("MZ{}", scattered(&hidden))).1, MESSAGE);
}

#[test]
fn a_program_full_of_texts_gives_up_a_few() {
    let (mut apart, mut together) = (b"MZ\0".to_vec(), b"MZ\0".to_vec());
    for n in 0..200 {
        for (at, letter) in format!("flag{{number_{n}}}").bytes().enumerate() {
            let place = (n * 32 + at as i32).to_le_bytes();
            for code in [&mut apart, &mut together] {
                code.extend([0xc6, 0x85]);
                code.extend(place);
                code.push(letter);
            }
        }
        apart.push(0xc3);
    }
    assert_eq!(read(&apart).len(), MAX_BUILT);
    assert_eq!(read(&together).len(), MAX_BUILT);
}

#[test]
fn a_program_cut_short_anywhere_is_read_to_its_end() {
    let values: Vec<u32> = MESSAGE.bytes().map(u32::from).collect();
    for width in [1, 2, 4, 8] {
        let whole = program(&values, width);
        for end in 0..whole.len() {
            read(&whole[..end]);
        }
    }
}

#[test]
fn a_program_of_nothing_but_stores_does_not_take_long() {
    let values: Vec<u32> = (0..500_000u32).map(|n| n.wrapping_mul(2_654_435_761) >> 24).collect();
    let started = std::time::Instant::now();
    assert!(built(&program(&values, 1)).is_empty());
    assert!(started.elapsed().as_secs() < 5, "{:?}", started.elapsed());
}

/// A 64-bit ELF file whose code compares each piece with what is at an offset in its input. The
/// second segment holds the pieces and is loaded 0x1000 further on than it lies in the file.
fn checker(functions: &[&[(u8, &str)]], input: &[u8]) -> Vec<u8> {
    const CODE: usize = 64 + 2 * 56;
    const TEXT: usize = 0x2000;
    let mut file = b"\x7fELF\x02\x01\x01".to_vec();
    file.resize(16, 0);
    for half in [3u16, 0x3e] {
        file.extend(half.to_le_bytes());
    }
    file.extend(1u32.to_le_bytes());
    for word in [CODE as u64, 64, 0] {
        file.extend(word.to_le_bytes());
    }
    file.extend(0u32.to_le_bytes());
    for half in [64u16, 56, 2, 64, 0, 0] {
        file.extend(half.to_le_bytes());
    }
    for (flags, offset, address) in [(5u32, 0u64, 0u64), (4, TEXT as u64, TEXT as u64 + 0x1000)] {
        file.extend(1u32.to_le_bytes());
        file.extend(flags.to_le_bytes());
        for word in [offset, address, address, 0x2000, 0x2000, 0x1000] {
            file.extend(word.to_le_bytes());
        }
    }
    let mut text = Vec::new();
    for function in functions {
        file.extend([0x55, 0x48, 0x89, 0xe5]);
        for (offset, piece) in *function {
            file.extend(input);
            match *offset {
                0 => {}
                near @ ..=0x7f => file.extend([0x48, 0x83, 0xc0, near]),
                far => file.extend([0x48, 0x05, far, 0, 0, 0]),
            }
            file.extend([0xba, piece.len() as u8, 0, 0, 0, 0x48, 0x8d, 0x0d]);
            let reach = TEXT + 0x1000 + text.len() - (file.len() + 4);
            file.extend((reach as i32).to_le_bytes());
            text.extend(piece.bytes().chain([0]));
        }
    }
    file.resize(TEXT, 0);
    file.extend(text);
    file.resize(TEXT + 0x2000, 0);
    file
}

const PIECES: [(u8, &str); 4] = [(8, "in_t"), (17, "ght_order}"), (0, "flag{put"), (12, "he_ri")];
const WHOLE: (&str, &str) = ("the pieces a program checks", "flag{putin_the_right_order}");

#[test]
fn a_flag_checked_in_pieces_is_put_in_order() {
    for input in [
        &[0x48, 0x8d, 0x45, 0xc0][..],
        &[0x48, 0x8b, 0x45, 0xf8],
        &[0x48, 0x8d, 0x85, 0x70, 0xff, 0xff, 0xff],
    ] {
        assert_eq!(built(&checker(&[&PIECES], input)), [(WHOLE.0, WHOLE.1.into())]);
    }
}

#[test]
fn a_piece_far_into_the_input_is_read() {
    let pieces = [(120, "flag{far"), (128, "_along}")];
    let found = built(&checker(&[&pieces], &[0x48, 0x8d, 0x45, 0xc0]));
    assert_eq!(found, [(WHOLE.0, "flag{far_along}".into())]);
}

#[test]
fn another_function_with_its_input_in_the_same_place_does_not_get_in_the_way() {
    let other = [(0, "help"), (4, "less")];
    let input = [0x48, 0x8d, 0x45, 0xc0];
    for functions in [[&other[..], &PIECES[..]], [&PIECES[..], &other[..]]] {
        assert_eq!(built(&checker(&functions, &input)), [(WHOLE.0, WHOLE.1.into())]);
    }
}

#[test]
fn pieces_that_do_not_meet_or_hold_no_flag_are_left() {
    let input = [0x48, 0x8d, 0x45, 0xc0];
    assert_eq!(built(&checker(&[&[(0, "flag{put"), (9, "in_order}")]], &input)), []);
    assert_eq!(built(&checker(&[&[(0, "--verbose"), (9, "=always")]], &input)), []);
    assert_eq!(built(&checker(&[&[(0, "flag{whole_already}")]], &input)), []);
}

#[test]
fn a_checker_cut_short_anywhere_is_read_safely() {
    let file = checker(&[&PIECES], &[0x48, 0x8d, 0x45, 0xc0]);
    for end in (0..0x200).chain(0x1ff0..0x2040) {
        read(&file[..end]);
    }
}

#[test]
fn a_program_of_nothing_but_comparisons_does_not_take_long() {
    let one = checker(&[&[(8, "flag")]], &[0x48, 0x8d, 0x45, 0xc0]);
    let code = &one[64 + 2 * 56..][..4 + 4 + 4 + 5 + 7];
    let mut file = one[..64].to_vec();
    file[56..58].copy_from_slice(&4096u16.to_le_bytes());
    for _ in 0..4096 {
        file.extend(&one[64..64 + 56]);
    }
    file.extend(code.repeat(200_000));
    // Only the last segment holds the code, so every one of them is asked for each address.
    let last = 64 + 4095 * 56;
    let size = (file.len() as u64).to_le_bytes();
    file[last + 32..last + 40].copy_from_slice(&size);
    file[last + 40..last + 48].copy_from_slice(&size);
    let started = std::time::Instant::now();
    assert!(built(&file).is_empty());
    assert!(started.elapsed().as_secs() < 5, "{:?}", started.elapsed());
}

/// A .NET program of these strings and this code. A string's token is its place in the table.
fn dotnet(texts: &[&str], code: impl Fn(&[u32]) -> Vec<u8>) -> Vec<u8> {
    let mut table = vec![0];
    let mut tokens = Vec::new();
    for text in texts {
        tokens.push(0x7000_0000 + table.len() as u32);
        let units: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let length = units.len() + 1;
        if length > 0x7f {
            table.push(0x80 | (length >> 8) as u8);
        }
        table.push(length as u8);
        table.extend(units);
        table.push(0);
    }
    let mut out = b"MZ\0\0".to_vec();
    out.extend(code(&tokens));
    out.extend(b"BSJB\x01\0\x01\0\0\0\0\0\x0c\0\0\0v4.0.30319\0\0\0\0\x02\0");
    out.extend([0u32.to_le_bytes(), 0u32.to_le_bytes()].concat());
    out.extend(b"#~\0\0");
    out.extend([56u32.to_le_bytes(), (table.len() as u32).to_le_bytes()].concat());
    out.extend(b"#US\0");
    out.extend(table);
    out
}

fn op(code: u8, token: u32) -> Vec<u8> {
    [&[code][..], &token.to_le_bytes()].concat()
}

/// `String.Concat` of an array of what these instructions load.
fn concat_array(loads: &[Vec<u8>]) -> Vec<u8> {
    let place = |n: usize| if n < 9 { vec![0x16 + n as u8] } else { vec![0x1f, n as u8] };
    let mut out = [place(loads.len()), op(0x8d, 0x0100_0001)].concat();
    for (index, load) in loads.iter().enumerate() {
        out.extend([&[0x25][..], &place(index), load, &[0xa2]].concat());
    }
    [out, op(0x28, 0x0a00_0001)].concat()
}

const FIELD: u32 = 0x0400_0001;

/// Pieces kept in fields in table order, then joined in `order`.
fn joined_from_fields(texts: &[&str], order: &[usize]) -> Vec<u8> {
    dotnet(texts, |tokens| {
        let mut code = Vec::new();
        for (field, token) in tokens.iter().enumerate() {
            code.extend([op(0x72, *token), op(0x80, FIELD + field as u32)].concat());
        }
        let loads: Vec<_> = order.iter().map(|&at| op(0x7e, FIELD + at as u32)).collect();
        [code, concat_array(&loads)].concat()
    })
}

fn joins(data: &[u8]) -> Vec<String> {
    let joined = read(data).into_iter().filter(|h| h.method.contains(".NET"));
    joined.map(|hidden| String::from_utf8(hidden.bytes).unwrap()).collect()
}

#[test]
fn a_dotnet_program_says_how_its_pieces_go() {
    let flag = "flag{put_back_together}";
    let twice = base64_of(&base64_of(flag.as_bytes()));
    let twice = String::from_utf8(twice).unwrap();
    let (a, b, c) = (&twice[..9], &twice[9..20], &twice[20..]);
    let program = joined_from_fields(&["decoy", c, a, "ZGVjb3k=", b], &[2, 4, 1]);
    assert_eq!(joins(&program), [twice]);

    let letters: Vec<String> = flag.chars().map(String::from).collect();
    let letters: Vec<&str> = letters.iter().map(String::as_str).collect();
    let order: Vec<usize> = (0..letters.len()).collect();
    assert_eq!(joins(&joined_from_fields(&letters, &order)), [flag]);
}

#[test]
fn a_few_dotnet_pieces_are_passed_without_an_array() {
    let program = dotnet(&["et}", "flag{a_secr"], |tokens| {
        let field = [op(0x72, tokens[0]), op(0x7d, FIELD)].concat();
        let loads = [op(0x72, tokens[1]), vec![0x02], op(0x7b, FIELD)].concat();
        [field, loads, op(0x28, 0x0a00_0001)].concat()
    });
    assert_eq!(joins(&program), ["flag{a_secret}"]);
}

#[test]
fn dotnet_pieces_that_are_unknown_or_hold_no_flag_are_left() {
    assert!(joins(&joined_from_fields(&["C:\\Users\\", "notes.txt"], &[0, 1])).is_empty());
    // A field nothing is known of, and one given two values.
    assert!(joins(&joined_from_fields(&["flag{a_secr", "et}"], &[0, 7, 1])).is_empty());
    let changed = dotnet(&["flag{a_secr", "et}", "ond}"], |tokens| {
        let set = |token: u32, field: u32| [op(0x72, token), op(0x80, FIELD + field)].concat();
        let sets = [set(tokens[0], 0), set(tokens[1], 1), set(tokens[2], 1)].concat();
        [sets, concat_array(&[op(0x7e, FIELD), op(0x7e, FIELD + 1)])].concat()
    });
    assert!(joins(&changed).is_empty());
}

#[test]
fn a_dotnet_program_cut_short_or_damaged_is_read_safely() {
    let program = joined_from_fields(&["flag{a_secr", "et}", &"long".repeat(40)], &[0, 1]);
    assert_eq!(joins(&program), ["flag{a_secret}"]);
    for end in 0..program.len() {
        joins(&program[..end]);
    }
    for at in 2..program.len() {
        let mut damaged = program.clone();
        damaged[at] = 0xff;
        joins(&damaged);
    }
}

#[test]
fn a_dotnet_join_is_found_after_the_arguments_of_another_call() {
    let code = |tokens: &[u32]| {
        let loads: Vec<u8> = tokens.iter().flat_map(|&token| op(0x72, token)).collect();
        [loads, op(0x28, 0x0a00_0001)].concat()
    };
    let program = dotnet(&["{0}", "ZmxhZ3", "thX3Nl", "Y3Jl", "dH0="], code);
    assert_eq!(joins(&program), ["ZmxhZ3thX3NlY3JldH0="]);
    let program = dotnet(&["key", "ZmxhZ3thX3Nl", "Y3JldH0="], code);
    assert_eq!(joins(&program), ["ZmxhZ3thX3NlY3JldH0="]);
}

#[test]
fn a_dotnet_program_made_to_be_slow_does_not_take_long() {
    let call = || op(0x28, 0x0a00_0001);
    let long = "QUFB".repeat(1000);
    let decoded = dotnet(&[&long], |tokens| {
        [op(0x72, tokens[0]).repeat(4), call()].concat().repeat(200_000)
    });
    // Its last character is cut in half, so it is read each time and never comes to a text.
    let mut broken = dotnet(&[&long], |tokens| op(0x72, tokens[0]).repeat(1_000_000));
    let last = broken.len() - 2;
    broken[last] = 0xd8;
    let tails: Vec<String> = (0..20_000).map(|n| format!("a_secret_{n}}}")).collect();
    let texts: Vec<&str> = ["flag{"].into_iter().chain(tails.iter().map(String::as_str)).collect();
    let flags = dotnet(&texts, |tokens| {
        let join = |&tail: &u32| [op(0x72, tokens[0]), op(0x72, tail), call()].concat();
        tokens[1..].iter().flat_map(join).collect()
    });
    // The two that join come after more fields than are remembered.
    let fields = dotnet(&["flag{a_secr", "et}"], |tokens| {
        let store = |token: u32, field: u32| [op(0x72, token), op(0x80, FIELD + field)].concat();
        let mut code: Vec<u8> = (0..200_000).flat_map(|field| store(tokens[0], field)).collect();
        code.extend(store(tokens[1], 200_000));
        code.extend([op(0x7e, FIELD), op(0x7e, FIELD + 200_000), call()].concat());
        code
    });
    let started = std::time::Instant::now();
    assert!(joins(&decoded).is_empty());
    assert!(joins(&broken).is_empty());
    assert_eq!(joins(&flags).len(), MAX_BUILT);
    assert!(joins(&fields).is_empty());
    assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
}

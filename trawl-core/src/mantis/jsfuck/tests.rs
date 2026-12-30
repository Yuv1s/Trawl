use super::decode;
use crate::mantis::peel;

/// JavaScript in a small dialect, written out in the six symbols: words, digits
/// and quoted text turn into the expressions that spell them.
fn written(script: &str) -> String {
    let mut out = String::new();
    let mut rest = script;
    while let Some(c) = rest.chars().next() {
        rest = &rest[c.len_utf8()..];
        match c {
            '"' => {
                let (text, after) = rest.split_once('"').unwrap();
                rest = after;
                let letters: Vec<String> = text.chars().map(letter).collect();
                out.push_str(&format!("({})", letters.join("+")));
            }
            '0'..='9' => {
                let more = rest.bytes().take_while(u8::is_ascii_digit).count();
                let number = format!("{c}{}", &rest[..more]);
                rest = &rest[more..];
                let digits: Vec<String> = number.chars().map(digit).collect();
                out.push_str(&match digits.as_slice() {
                    [one] => one.clone(),
                    many => format!("+([{}]+[])", many.join("]+[")),
                });
            }
            _ => out.push(c),
        }
    }
    out
}

fn digit(c: char) -> String {
    match c.to_digit(10).unwrap() {
        0 => "+[]".into(),
        1 => "+!+[]".into(),
        n => vec!["!+[]"; n as usize].join("+"),
    }
}

/// One letter, found where jsfuck.com finds it, or named by its code.
fn letter(c: char) -> String {
    let found = match c {
        '0'..='9' => return format!("[{}]", digit(c)),
        'a' => "(![]+[])[1]",
        'b' => r#"([]["entries"]()+[])[2]"#,
        'c' => r#"([]["flat"]+[])[3]"#,
        'd' => "([][[]]+[])[2]",
        'e' => "(!![]+[])[3]",
        'f' => "(![]+[])[0]",
        'g' => r#"(![]+[+[]]+([]+[])["constructor"])[20]"#,
        'h' => r#"(+([1]+[0]+[1]))["to"+([]+[])["constructor"]["name"]](21)[1]"#,
        'i' => "([![]]+[][[]])[10]",
        'j' => r#"([]["entries"]()+[])[3]"#,
        'l' => "(![]+[])[2]",
        'm' => r#"((+[])["constructor"]+[])[11]"#,
        'n' => "([][[]]+[])[1]",
        'o' => r#"(!![]+[]["flat"])[10]"#,
        'p' => r#"(+([2]+[1]+[1]))["to"+([]+[])["constructor"]["name"]](31)[1]"#,
        'r' => "(!![]+[])[1]",
        's' => "(![]+[])[3]",
        't' => "(!![]+[])[0]",
        'u' => "([][[]]+[])[0]",
        'v' => r#"([]["flat"]+[])[23]"#,
        'x' => r#"(+([1]+[0]+[1]))["to"+([]+[])["constructor"]["name"]](34)[1]"#,
        'y' => r#"(+[![]]+[+(1+(!+[]+[])[3]+[1]+[0]+[0]+[0])])[10]"#,
        'A' => r#"(+[![]]+[]["entries"]())[11]"#,
        'C' => r#"[]["flat"]["constructor"]("return escape")()(([]+[])["italics"]())[2]"#,
        'D' => r#"[]["flat"]["constructor"]("return escape")()([]["flat"])["slice"]("-1")"#,
        'E' => r#"([]["flat"]["constructor"]("return/"+![]+"/")()["constructor"]+[])[12]"#,
        'F' => r#"(+[]+[]["flat"]["constructor"])[10]"#,
        'G' => r#"(![]+[]["flat"]["constructor"]("return Date")()())[30]"#,
        'I' => "(+(1+(!+[]+[])[3]+[1]+[0]+[0]+[0])+[])[0]",
        'S' => r#"(+[]+([]+[])["constructor"])[10]"#,
        'U' => r#"(+[![]]+[]["flat"]["constructor"]("return Object")()()["to"+([]+[])["constructor"]["name"]]["call"]())[11]"#,
        ' ' => r#"([]["flat"]+[])[8]"#,
        '"' => r#"([]+[])["fontcolor"]()[12]"#,
        '%' => r#"[]["flat"]["constructor"]("return escape")()([]["flat"])[21]"#,
        '(' => r#"([]["flat"]+[])[13]"#,
        ')' => r#"([]["flat"]+[])[14]"#,
        '+' => r#"(+(1+(!+[]+[])[3]+[1]+[0]+[0])+[])[2]"#,
        ',' => r#"([[]]["concat"]([[]])+[])"#,
        '-' => r#"(+("."+[0]+[0]+[0]+[0]+[0]+[0]+[1])+[])[2]"#,
        '.' => r#"(+([1]+[1]+(!![]+[])[3]+[1]+[0]+[0])+[])[1]"#,
        '/' => r#"(![]+[+[]])["italics"]()[10]"#,
        '<' => r#"([]+[])["italics"]()[0]"#,
        '=' => r#"([]+[])["fontcolor"]()[11]"#,
        '\\' => r#"([]["flat"]["constructor"]("return/"+![]+"/")()["constructor"]("/")+[])[1]"#,
        '{' => r#"(!![]+[]["flat"])[20]"#,
        '}' => r#"([]["flat"]+[])["slice"]("-1")"#,
        other => {
            let code = format!("%{:02x}", other as u32);
            let call = r#"[]["flat"]["constructor"]("return unescape")()"#;
            return written(&format!(r#"{call}("{code}")"#));
        }
    };
    written(found)
}

fn read(program: &str) -> Option<String> {
    decode(program.as_bytes()).map(|text| String::from_utf8(text).unwrap())
}

const PRINTABLE: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 !#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";

#[test]
fn reads_every_letter() {
    for c in PRINTABLE.chars() {
        let program = format!("{}+[]", letter(c));
        assert_eq!(read(&program), Some(c.to_string()), "{c:?}");
    }
}

#[test]
fn reads_the_spellings_of_both_encoders() {
    // Where jsfuck.com 0.5 and 0.4 differ from the table above.
    let make = r#"[]["at"]["constructor"]"#;
    let quote = r#"([]+[])["fontcolor"]()[12]"#;
    let text = r#"["to"+([]+[])["constructor"]["name"]]"#;
    let regex = r#"[]["at"]["constructor"]("return/"+![]+"/")()["constructor"]"#;
    for (c, script) in [
        ('B', r#"(+[]+(![])["constructor"])[10]"#.to_string()),
        ('D', format!(r#"{make}("return escape")()([]["at"])["at"]("-1")"#)),
        ('J', format!(r#"({make}("return new Date(200000000)")()+[])[4]"#)),
        ('M', format!(r#"(!![]+{make}("return Date")()())[30]"#)),
        ('N', "(+[![]]+[])[0]".into()),
        ('O', format!(r#"({make}("return new Date(24000000000)")()+[])[4]"#)),
        ('R', format!("(+[]+{regex})[10]")),
        ('T', format!(r#"(+[![]]+{make}("return Date")()())[30]"#)),
        ('k', format!("(+([2]+[0])){text}(21)")),
        ('o', r#"(!![]+[]["at"])[10]"#.into()),
        ('q', format!(r#"([]+[])["fontcolor"]([0]+![]+{quote})[20]"#)),
        ('v', format!("(+([3]+[1])){text}(32)")),
        ('w', format!("(+([3]+[2])){text}(33)")),
        ('z', format!("(+([3]+[5])){text}(36)")),
        (' ', r#"(+[![]]+[]["at"])[11]"#.into()),
        ('%', format!(r#"{make}("return escape")()([]["at"])[22]"#)),
        ('&', format!(r#"([]+[])["fontcolor"]({quote})[13]"#)),
        ('(', r#"([]["at"]+[])[11]"#.into()),
        (')', r#"([]+[]+[]["at"])[12]"#.into()),
        (':', format!("({regex}()+[])[3]")),
        (';', format!(r#"([]+[])["fontcolor"](+[![]]+{quote})[21]"#)),
        ('>', r#"([]+[])["italics"]()[2]"#.into()),
        ('?', format!("({regex}()+[])[2]")),
        ('[', r#"([]["entries"]()+[])[0]"#.into()),
        ('[', format!(r#"({make}("return this")()+[])[0]"#)),
        (']', r#"([]["entries"]()+[])[22]"#.into()),
        ('{', r#"([0]+![]+[]["at"])[20]"#.into()),
        ('}', r#"([]["at"]+[])["at"]("-1")"#.into()),
    ] {
        let program = written(&script);
        assert_eq!(read(&program), Some(c.to_string()), "{c:?}");
        // A call made for one letter is not the script.
        let whole = format!(r#"{}({program})()"#, written(make));
        assert_eq!(read(&whole), Some(c.to_string()), "{c:?}");
    }
}

#[test]
fn hands_back_the_script_and_never_runs_it() {
    let script = r#"alert('trawl{Six_Symb0ls}')"#;
    let make = r#"[]["flat"]["constructor"]"#;
    let through_eval = written(&format!(r#"{make}("return eval")()("{script}")"#));
    let through_function = written(&format!(r#"{make}("{script}")()"#));
    let only_text = written(&format!(r#""{script}""#));
    for program in [&through_eval, &through_function, &only_text] {
        assert_eq!(read(program).as_deref(), Some(script));
        let peel = peel(program.as_bytes());
        assert_eq!(peel.steps[0].encoding, "JSFuck");
    }
    let spaced = through_eval.replace("+(", "\n + (") + ";";
    assert_eq!(read(&spaced).as_deref(), Some(script));
}

#[test]
fn reads_text_joined_by_its_codes() {
    // jsfuck.com's newer way: every letter it has no short form for is an escape in a literal.
    let make = r#"[]["flat"]["constructor"]"#;
    let quote = r#"([]+[])["fontcolor"]()[12]"#;
    let literal = r"\\164\\x72a\\u0077l\\173\\61\\1732\\175".replace(r"\\", "\\");
    let program = written(&format!(r#"{make}("return"+{quote}+"{literal}"+{quote})()"#));
    assert_eq!(read(&program).as_deref(), Some("trawl{1{2}"));
    let halves = r#"[]["flat"]["constructor"]("return unescape")()("%ud83d%ude00")"#;
    assert_eq!(read(&written(halves)).as_deref(), Some("\u{1f600}"));
    let backslash = r#"("return"+([]+[])["fontcolor"]()[12]+"\ud83d\ude00"+([]+[])["fontcolor"]()[12])()"#;
    let program = written(&format!("{make}{backslash}"));
    assert_eq!(read(&program).as_deref(), Some("\u{1f600}"));
    let split = r#""trxwl"["split"]("x")["join"]("a")"#;
    assert_eq!(read(&written(split)).as_deref(), Some("trawl"));
}

#[test]
fn declines_what_is_not_a_program() {
    for text in ["", "[]", "()", "++[]", "+++", "[[]", "![])", "[](", "[][[]][[]]", "[]()", "(![]+[])[0", "a+[]"] {
        assert_eq!(read(text), None, "{text:?}");
    }
}

#[test]
fn gives_up_on_a_program_built_to_exhaust_it() {
    let deep = "(".repeat(1 << 17) + "[]" + &")".repeat(1 << 17);
    assert_eq!(read(&deep), None);
    let long = "!".repeat(1 << 18) + "[]+[]";
    assert_eq!(read(&long).as_deref(), Some("true"));
    // Each join makes the text about nine times as long.
    let mut grown = written(r#""false""#);
    for _ in 0..12 {
        grown = format!(r#"{grown}{}"#, written(r#"["split"]("")["join"]("falsefalse")"#));
    }
    assert_eq!(read(&grown), None);
}

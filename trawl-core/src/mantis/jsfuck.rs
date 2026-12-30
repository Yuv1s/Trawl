//! JSFuck: JavaScript written with only `[ ] ( ) ! +`.
//!
//! The program spells out a second script one letter at a time, taking each
//! letter from the text of a value such as `![]+[]`, "false". This works out
//! those values as Chrome would and hands back the script they spell. That
//! script is never run.

const MAX_DEPTH: usize = 100;
/// Bytes of text one program may build.
const FUEL: usize = 1 << 24;
/// `Date()` gives up its G, M and T, which stand in the same place every day.
const DATE: &str = "Thu Jan 01 1970 00:00:00 GMT+0000 (Coordinated Universal Time)";
/// What older encoders call for a letter, and the text it gives.
const RETURNED: [(&str, &str); 3] = [
    ("this", "[object Window]"),
    ("new Date(200000000)", "Sat Jan 03 1970"),
    ("new Date(24000000000)", "Tue Oct 06 1970"),
];

enum Value {
    Undefined,
    Bool(bool),
    Number(f64),
    Text(String),
    List(Vec<Value>),
    Regex(String),
    Iterator,
    Object,
    /// A built-in function, and the value it was taken from.
    Native(&'static str, Box<Value>),
    /// What `Function(source)` makes.
    Made(String),
}

use Value::*;

const ON_LISTS: [&str; 14] = [
    "at", "concat", "copyWithin", "entries", "every", "fill", "filter", "find", "flat", "join",
    "map", "slice", "some", "sort",
];
const ON_TEXT: [&str; 13] = [
    "at", "big", "bold", "concat", "fontcolor", "italics", "link", "slice", "small", "split",
    "strike", "sub", "sup",
];
const GLOBALS: [&str; 10] = [
    "Array", "Boolean", "Date", "Function", "Number", "RegExp", "String", "escape", "eval",
    "unescape",
];

struct Program<'a> {
    code: &'a [u8],
    at: usize,
    depth: usize,
    fuel: usize,
    /// The script the program would have run.
    script: Option<String>,
}

/// The script a JSFuck program spells, or the text when it spells only that.
pub fn decode(data: &[u8]) -> Option<Vec<u8>> {
    let code: Vec<u8> = data.iter().copied().filter(|b| !b.is_ascii_whitespace()).collect();
    let code = code.strip_suffix(b";").unwrap_or(&code);
    if code.is_empty() || !code.iter().all(|b| b"[]()!+".contains(b)) {
        return None;
    }
    let mut program = Program { code, at: 0, depth: 0, fuel: FUEL, script: None };
    let result = program.sum();
    // What a script returns is unknown here, so a found script outlives a later failure.
    let text = match (program.script.take(), result) {
        (Some(script), _) => script,
        (None, Some(Text(text))) if program.at == code.len() => text,
        _ => return None,
    };
    (!text.is_empty()).then(|| text.into_bytes())
}

impl Program<'_> {
    fn peek(&self) -> Option<u8> {
        self.code.get(self.at).copied()
    }

    fn eat(&mut self, byte: u8) -> Option<()> {
        (self.peek()? == byte).then(|| self.at += 1)
    }

    fn spend(&mut self, bytes: usize) -> Option<()> {
        self.fuel = self.fuel.checked_sub(bytes)?;
        Some(())
    }

    fn sum(&mut self) -> Option<Value> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return None;
        }
        let mut left = self.signed()?;
        while self.peek() == Some(b'+') {
            self.at += 1;
            let right = self.signed()?;
            left = match (left, right) {
                (
                    a @ (Undefined | Bool(_) | Number(_)),
                    b @ (Undefined | Bool(_) | Number(_)),
                ) => Number(self.number(a)? + self.number(b)?),
                (a, b) => {
                    let mut text = self.text(a)?;
                    text.push_str(&self.text(b)?);
                    Text(text)
                }
            };
        }
        self.depth -= 1;
        Some(left)
    }

    fn signed(&mut self) -> Option<Value> {
        let start = self.at;
        while matches!(self.peek(), Some(b'!' | b'+')) {
            // `++` is an operator of its own, which has no place here.
            if self.code[self.at..].starts_with(b"++") {
                return None;
            }
            self.at += 1;
        }
        let end = self.at;
        let mut value = self.member()?;
        for at in (start..end).rev() {
            value = match self.code[at] {
                b'!' => Bool(match value {
                    Undefined => true,
                    Bool(truth) => !truth,
                    Number(n) => n == 0.0 || n.is_nan(),
                    Text(text) => text.is_empty(),
                    _ => false,
                }),
                _ => Number(self.number(value)?),
            };
        }
        Some(value)
    }

    fn member(&mut self) -> Option<Value> {
        let mut value = if self.eat(b'[').is_some() {
            let items = if self.peek()? == b']' { Vec::new() } else { vec![self.sum()?] };
            self.eat(b']')?;
            List(items)
        } else {
            self.eat(b'(')?;
            let inner = self.sum()?;
            self.eat(b')')?;
            inner
        };
        loop {
            if self.eat(b'[').is_some() {
                let key = self.sum()?;
                self.eat(b']')?;
                let key = self.text(key)?;
                value = property(value, &key)?;
            } else if self.eat(b'(').is_some() {
                let argument = if self.peek()? == b')' { None } else { Some(self.sum()?) };
                self.eat(b')')?;
                value = self.call(value, argument)?;
            } else {
                return Some(value);
            }
        }
    }

    fn number(&mut self, value: Value) -> Option<f64> {
        Some(match value {
            Undefined => f64::NAN,
            Bool(truth) => f64::from(u8::from(truth)),
            Number(n) => n,
            other => {
                let text = self.text(other)?;
                match text.trim() {
                    "" => 0.0,
                    "Infinity" => f64::INFINITY,
                    // Rust reads "inf" and "nan" as numbers too.
                    digits if digits.bytes().all(|b| b"0123456789.e+-".contains(&b)) => {
                        digits.parse().unwrap_or(f64::NAN)
                    }
                    _ => f64::NAN,
                }
            }
        })
    }

    /// The text JavaScript turns a value into.
    fn text(&mut self, value: Value) -> Option<String> {
        let text = match value {
            // Already paid for when it was made.
            Text(text) => return Some(text),
            Undefined => "undefined".into(),
            Bool(truth) => truth.to_string(),
            Number(n) => number_text(n),
            List(items) => {
                let mut texts = Vec::with_capacity(items.len());
                for item in items {
                    texts.push(if matches!(item, Undefined) { String::new() } else { self.text(item)? });
                }
                texts.join(",")
            }
            Regex(source) => format!("/{source}/"),
            Iterator => "[object Array Iterator]".into(),
            Object => "[object Object]".into(),
            Native(name, _) => format!("function {name}() {{ [native code] }}"),
            Made(source) => format!("function anonymous(\n) {{\n{source}\n}}"),
        };
        self.spend(text.len())?;
        Some(text)
    }

    fn call(&mut self, function: Value, argument: Option<Value>) -> Option<Value> {
        let (name, this) = match function {
            Native(name, this) => (name, *this),
            Made(source) => return Some(self.run(source)),
            _ => return None,
        };
        let (this, argument) = match (name, this, argument) {
            ("Object", ..) => return Some(Object),
            ("Date", ..) => return Some(Text(DATE.into())),
            ("entries", List(_), _) => return Some(Iterator),
            ("concat", List(mut items), argument) => {
                match argument {
                    Some(List(more)) => items.extend(more),
                    other => items.extend(other),
                }
                return Some(List(items));
            }
            ("call", Native("toString", _), None) => return Some(Text("[object Undefined]".into())),
            ("toString", Number(n), Some(radix)) => {
                let radix = self.number(radix)?;
                return in_radix(n, radix).map(Text);
            }
            ("join", List(items), argument) => {
                let between = argument.map_or(Some(",".into()), |value| self.text(value))?;
                self.spend(between.len().checked_mul(items.len())?)?;
                let texts: Option<Vec<_>> = items.into_iter().map(|item| self.text(item)).collect();
                return Some(Text(texts?.join(&between)));
            }
            (_, this, argument) => (this, argument),
        };
        let given = match argument {
            Some(value) => Some(self.text(value)?),
            None => None,
        };
        match name {
            "Function" => return Some(Made(given.unwrap_or_default())),
            "String" => return Some(Text(given.unwrap_or_default())),
            "RegExp" => {
                let source = given.filter(|text| !text.is_empty()).unwrap_or("(?:)".into());
                return Some(Regex(source.replace('/', "\\/")));
            }
            "eval" => return Some(self.found(given?)),
            _ => {}
        }
        let shown = given.clone().unwrap_or("undefined".into());
        // At most six bytes for each one escaped, and a list entry for each one split.
        self.spend(shown.len().checked_mul(6)?)?;
        match name {
            "escape" => return Some(Text(escape(&shown))),
            "unescape" => return Some(Text(unescape(&shown))),
            _ => {}
        }
        let text = self.text(this)?;
        self.spend(text.len().checked_mul(size_of::<Value>())?)?;
        let tag = match name {
            "toString" => return Some(Text(text)),
            "concat" => return Some(Text(text + &given.unwrap_or_default())),
            "at" | "slice" => {
                let length = text.chars().count();
                let from = self.number(Text(given.unwrap_or_default()))? as isize;
                let skip = if from < 0 { length.saturating_sub(from.unsigned_abs()) } else { from as usize };
                let take = if name == "at" { 1 } else { length };
                return Some(Text(text.chars().skip(skip).take(take).collect()));
            }
            "split" => {
                return Some(List(match given.as_deref() {
                    None => vec![Text(text)],
                    Some("") => text.chars().map(|c| Text(c.into())).collect(),
                    Some(between) => text.split(between).map(|part| Text(part.into())).collect(),
                }))
            }
            "fontcolor" | "link" => {
                let (tag, name) = if name == "link" { ("a", "href") } else { ("font", "color") };
                let shown = shown.replace('"', "&quot;");
                return Some(Text(format!("<{tag} {name}=\"{shown}\">{text}</{tag}>")));
            }
            "italics" => "i",
            "bold" => "b",
            "big" | "small" | "strike" | "sub" | "sup" => name,
            _ => return None,
        };
        Some(Text(format!("<{tag}>{text}</{tag}>")))
    }

    /// What calling `Function(source)` gives back.
    fn run(&mut self, source: String) -> Value {
        let Some(returned) = source.strip_prefix("return").map(str::trim) else {
            return self.found(source);
        };
        if let Some((_, text)) = RETURNED.iter().find(|(code, _)| *code == returned) {
            return Text((*text).into());
        }
        if returned == "Object" {
            return Native("Object", Box::new(Undefined));
        }
        if let Some(name) = GLOBALS.iter().find(|name| **name == returned) {
            return Native(name, Box::new(Undefined));
        }
        if let Some(regex) = returned.strip_prefix('/').and_then(|rest| rest.strip_suffix('/')) {
            return Regex(regex.into());
        }
        match unquote(returned) {
            Some(text) => Text(text),
            None => self.found(source),
        }
    }

    /// The outermost call comes last, so its script is the one kept.
    fn found(&mut self, source: String) -> Value {
        if !source.is_empty() {
            self.script = Some(source);
        }
        Undefined
    }
}

fn property(value: Value, key: &str) -> Option<Value> {
    let listed = |names: &[&'static str]| names.iter().copied().find(|name| *name == key);
    let index = key.parse::<usize>().ok();
    let made_by = match &value {
        Undefined => return None,
        Bool(_) => "Boolean",
        Number(_) => "Number",
        Text(_) => "String",
        List(_) => "Array",
        Regex(_) => "RegExp",
        Iterator | Object => "Object",
        Native(..) | Made(_) => "Function",
    };
    if key == "constructor" {
        return Some(Native(made_by, Box::new(Undefined)));
    }
    if key == "toString" {
        return Some(Native("toString", Box::new(value)));
    }
    let method = match (&value, index) {
        (Text(text), Some(index)) => {
            return Some(text.chars().nth(index).map_or(Undefined, |c| Text(c.into())));
        }
        (List(_), Some(index)) => {
            let List(items) = value else { return None };
            return Some(items.into_iter().nth(index).unwrap_or(Undefined));
        }
        (Native(name, _), _) if key == "name" => return Some(Text((*name).into())),
        (Native("toString", _), _) if key == "call" => Some("call"),
        (Text(_), _) => listed(&ON_TEXT),
        (List(_), _) => listed(&ON_LISTS),
        _ => None,
    };
    Some(method.map_or(Undefined, |name| Native(name, Box::new(value))))
}

fn number_text(n: f64) -> String {
    if n.is_nan() {
        return "NaN".into();
    }
    if n.is_infinite() {
        return if n > 0.0 { "Infinity" } else { "-Infinity" }.into();
    }
    if n == 0.0 || (1e-6..1e21).contains(&n.abs()) {
        return if n == 0.0 { "0".into() } else { n.to_string() };
    }
    let text = format!("{n:e}");
    if text.contains("e-") { text } else { text.replace('e', "e+") }
}

fn in_radix(n: f64, radix: f64) -> Option<String> {
    if !(2.0..=36.0).contains(&radix) || !(0.0..=9e15).contains(&n) || n.fract() != 0.0 {
        return None;
    }
    let (mut left, radix) = (n as u64, radix as u32);
    let mut digits = Vec::new();
    loop {
        digits.push(char::from_digit((left % u64::from(radix)) as u32, radix)?);
        left /= u64::from(radix);
        if left == 0 {
            return Some(digits.into_iter().rev().collect());
        }
    }
}

fn escape(text: &str) -> String {
    text.encode_utf16()
        .map(|unit| match u8::try_from(unit) {
            Ok(b) if b.is_ascii_alphanumeric() || b"@*_+-./".contains(&b) => char::from(b).into(),
            Ok(b) => format!("%{b:02X}"),
            Err(_) => format!("%u{unit:04X}"),
        })
        .collect()
}

/// The UTF-16 unit exactly `length` hex digits name, and what follows them.
fn hex(text: &str, length: usize) -> Option<(u16, &str)> {
    let digits = text.get(..length).filter(|d| d.bytes().all(|b| b.is_ascii_hexdigit()))?;
    Some((u16::from_str_radix(digits, 16).ok()?, &text[length..]))
}

fn unescape(text: &str) -> String {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        rest = &rest[c.len_utf8()..];
        let code = match (c, rest.strip_prefix('u')) {
            ('%', Some(wide)) => hex(wide, 4),
            ('%', None) => hex(rest, 2),
            _ => None,
        };
        if let Some((unit, after)) = code {
            out.push(unit);
            rest = after;
        } else {
            out.extend_from_slice(c.encode_utf16(&mut [0; 2]));
        }
    }
    String::from_utf16_lossy(&out)
}

/// What a string literal says, when that is all `text` is.
fn unquote(text: &str) -> Option<String> {
    let quote = text.chars().next().filter(|c| matches!(c, '"' | '\''))?;
    let mut rest = text[1..].strip_suffix(quote)?;
    let mut out = Vec::new();
    while let Some(c) = rest.chars().next() {
        rest = &rest[c.len_utf8()..];
        if c == quote {
            return None;
        }
        if c != '\\' {
            out.extend_from_slice(c.encode_utf16(&mut [0; 2]));
            continue;
        }
        let kind = rest.chars().next()?;
        let after = &rest[kind.len_utf8()..];
        let (unit, after) = match kind {
            'x' => hex(after, 2)?,
            'u' => hex(after, 4)?,
            '0'..='7' => {
                // Three digits only while they stay within one byte.
                let most = if kind < '4' { 3 } else { 2 };
                let length = rest.bytes().take(most).take_while(|b| matches!(b, b'0'..=b'7')).count();
                (u16::from_str_radix(&rest[..length], 8).ok()?, &rest[length..])
            }
            'n' => (0x0a, after),
            'r' => (0x0d, after),
            't' => (0x09, after),
            other => {
                out.extend_from_slice(other.encode_utf16(&mut [0; 2]));
                rest = after;
                continue;
            }
        };
        out.push(unit);
        rest = after;
    }
    Some(String::from_utf16_lossy(&out))
}

#[cfg(test)]
mod tests;

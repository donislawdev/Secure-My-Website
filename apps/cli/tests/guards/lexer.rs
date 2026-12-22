//! Splits source text into its code and its comments.
//!
//! Both halves are needed: a rule about code must not fire on a comment that explains
//! it, and a rule about prose must not fire on code. Literals belong to neither.
//!
//! It knows where comments and literals begin and end, and nothing else about a
//! language. A quote inside JSX text opens a string until the end of its line.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Syntax {
    Rust,
    /// TypeScript and JavaScript.
    Script,
    Python,
    /// YAML and TOML.
    Hash,
    Css,
    /// HTML, SVG and Hugo templates.
    Markup,
}

impl Syntax {
    pub fn of(path: &str) -> Option<Self> {
        let (_, extension) = path.rsplit_once('.')?;
        Some(match extension {
            "rs" => Self::Rust,
            "ts" | "tsx" | "mts" | "js" | "mjs" => Self::Script,
            "py" => Self::Python,
            "yml" | "yaml" | "toml" => Self::Hash,
            "css" => Self::Css,
            "html" | "svg" => Self::Markup,
            _ => return None,
        })
    }
}

pub struct Comment {
    /// The line it starts on, counted from 1.
    pub line: usize,
    /// As written, with its markers.
    pub text: String,
}

pub struct Parts {
    /// The text with every comment and literal blanked out. Lines keep their numbers.
    pub code: String,
    pub comments: Vec<Comment>,
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Code,
    Comment,
    Literal,
}

struct Lexer<'a> {
    chars: &'a [char],
    syntax: Syntax,
    /// Open braces inside each `${` of a template string that is still open.
    holes: Vec<usize>,
    /// The last character of code that is not a space.
    last: char,
    /// The last word of code.
    word: String,
}

pub fn split(text: &str, syntax: Syntax) -> Parts {
    let chars: Vec<char> = text.chars().collect();
    let mut lexer = Lexer {
        chars: &chars,
        syntax,
        holes: Vec::new(),
        last: '\n',
        word: String::new(),
    };
    let mut parts = Parts {
        code: String::with_capacity(text.len()),
        comments: Vec::new(),
    };
    let (mut at, mut line) = (0, 1);
    while at < chars.len() {
        let (kind, end) = lexer.token(at);
        let end = end.clamp(at + 1, chars.len());
        let token = &chars[at..end];
        if kind == Kind::Comment {
            parts.comments.push(Comment {
                line,
                text: token.iter().collect(),
            });
        }
        if kind == Kind::Code {
            parts.code.extend(token);
            lexer.remember(token);
        } else {
            let blank = |&c: &char| if c == '\n' { '\n' } else { ' ' };
            parts.code.extend(token.iter().map(blank));
        }
        if kind == Kind::Literal {
            lexer.last = '"';
        }
        line += token.iter().filter(|&&c| c == '\n').count();
        at = end;
    }
    parts
}

pub fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

impl Lexer<'_> {
    fn remember(&mut self, token: &[char]) {
        if let Some(&c) = token.iter().rfind(|c| !c.is_whitespace()) {
            self.last = c;
            if token.iter().all(|&c| is_word(c)) {
                self.word = token.iter().collect();
            }
        }
    }

    fn starts(&self, at: usize, text: &str) -> bool {
        text.chars()
            .enumerate()
            .all(|(i, c)| self.chars.get(at + i) == Some(&c))
    }

    /// The first position from `at` where `text` stands, or the end.
    fn find(&self, at: usize, text: &str) -> usize {
        (at..self.chars.len())
            .find(|&i| self.starts(i, text))
            .unwrap_or(self.chars.len())
    }

    fn after(&self, at: usize, text: &str) -> usize {
        self.find(at, text) + text.chars().count()
    }

    fn token(&mut self, at: usize) -> (Kind, usize) {
        if is_word(self.chars[at]) {
            let end = (at..self.chars.len())
                .find(|&i| !is_word(self.chars[i]))
                .unwrap_or(self.chars.len());
            return self.word_or_literal(at, end);
        }
        let found = match self.syntax {
            Syntax::Rust => self.rust(at),
            Syntax::Script => self.script(at),
            Syntax::Python => self.python(at),
            Syntax::Hash => self.hash(at),
            Syntax::Css => self.css(at),
            Syntax::Markup => self.markup(at),
        };
        found.unwrap_or((Kind::Code, at + 1))
    }

    /// A word, or the literal it is the prefix of: `r#"…"#`, `b'x'`, `c"…"`.
    fn word_or_literal(&self, at: usize, end: usize) -> (Kind, usize) {
        let word: String = self.chars[at..end].iter().collect();
        if self.syntax == Syntax::Rust {
            let hashes = self.chars[end..].iter().take_while(|&&c| c == '#').count();
            let quoted = self.chars.get(end + hashes) == Some(&'"');
            if quoted && matches!(word.as_str(), "r" | "br" | "cr") {
                let close = format!("\"{}", "#".repeat(hashes));
                return (Kind::Literal, self.after(end + hashes + 1, &close));
            }
            if matches!(word.as_str(), "b" | "c") && hashes == 0 && quoted {
                return (Kind::Literal, self.string(end, '"', true));
            }
            if word == "b" && self.chars.get(end) == Some(&'\'') {
                return (Kind::Literal, self.string(end, '\'', false));
            }
        }
        (Kind::Code, end)
    }

    /// The end of the string that opens at `at`. One that may not span lines ends with
    /// its line, so a stray quote cannot hide the rest of the file.
    fn string(&self, at: usize, quote: char, lines: bool) -> usize {
        let mut i = at + 1;
        while let Some(&c) = self.chars.get(i) {
            match c {
                '\\' => i += 1,
                '\n' if !lines => return i,
                _ if c == quote => return i + 1,
                _ => {}
            }
            i += 1;
        }
        i
    }

    fn line_end(&self, at: usize) -> usize {
        self.find(at, "\n")
    }

    fn rust(&self, at: usize) -> Option<(Kind, usize)> {
        if self.starts(at, "//") {
            return Some((Kind::Comment, self.line_end(at)));
        }
        if self.starts(at, "/*") {
            return Some((Kind::Comment, self.nested_comment(at)));
        }
        match self.chars[at] {
            '"' => Some((Kind::Literal, self.string(at, '"', true))),
            // A quote without a closing one is a lifetime.
            '\'' if self.chars.get(at + 1) == Some(&'\\')
                || self.chars.get(at + 2) == Some(&'\'') =>
            {
                Some((Kind::Literal, self.string(at, '\'', false)))
            }
            _ => None,
        }
    }

    fn nested_comment(&self, at: usize) -> usize {
        let (mut i, mut depth) = (at + 2, 1);
        while i < self.chars.len() && depth > 0 {
            if self.starts(i, "/*") {
                depth += 1;
                i += 1;
            } else if self.starts(i, "*/") {
                depth -= 1;
                i += 1;
            }
            i += 1;
        }
        i
    }

    fn script(&mut self, at: usize) -> Option<(Kind, usize)> {
        if self.starts(at, "//") {
            return Some((Kind::Comment, self.line_end(at)));
        }
        if self.starts(at, "/*") {
            return Some((Kind::Comment, self.after(at + 2, "*/")));
        }
        match self.chars[at] {
            quote @ ('"' | '\'') => Some((Kind::Literal, self.string(at, quote, false))),
            '`' => Some((Kind::Literal, self.template(at + 1))),
            '{' => {
                if let Some(open) = self.holes.last_mut() {
                    *open += 1;
                }
                None
            }
            '}' => match self.holes.last_mut() {
                Some(0) => {
                    self.holes.pop();
                    Some((Kind::Literal, self.template(at + 1)))
                }
                Some(open) => {
                    *open -= 1;
                    None
                }
                None => None,
            },
            '/' if self.expects_value() => Some((Kind::Literal, self.pattern(at))),
            _ => None,
        }
    }

    /// The end of a stretch of template text: its closing quote, or the `${` that opens
    /// code, which stays open in `holes`.
    fn template(&mut self, from: usize) -> usize {
        let mut i = from;
        while i < self.chars.len() {
            if self.chars[i] == '\\' {
                i += 1;
            } else if self.chars[i] == '`' {
                return i + 1;
            } else if self.starts(i, "${") {
                self.holes.push(0);
                return i + 2;
            }
            i += 1;
        }
        i
    }

    /// Whether a `/` here starts a regular expression rather than divides.
    fn expects_value(&self) -> bool {
        "(,=:[!&|?{};\n+~^".contains(self.last)
            || (is_word(self.last) && matches!(self.word.as_str(), "return" | "typeof" | "case"))
    }

    fn pattern(&self, at: usize) -> usize {
        let (mut i, mut class) = (at + 1, false);
        while let Some(&c) = self.chars.get(i) {
            match c {
                '\\' => i += 1,
                '[' => class = true,
                ']' => class = false,
                '\n' => return i,
                '/' if !class => return i + 1,
                _ => {}
            }
            i += 1;
        }
        i
    }

    fn python(&self, at: usize) -> Option<(Kind, usize)> {
        for quotes in ["\"\"\"", "'''"] {
            if self.starts(at, quotes) {
                // On a line of its own it is a docstring, which is prose.
                let before = self.chars[..at].iter().rev();
                let alone = before
                    .copied()
                    .find(|&c| c != ' ')
                    .is_none_or(|c| c == '\n');
                let kind = if alone { Kind::Comment } else { Kind::Literal };
                return Some((kind, self.after(at + 3, quotes)));
            }
        }
        match self.chars[at] {
            '#' => Some((Kind::Comment, self.line_end(at))),
            quote @ ('"' | '\'') => Some((Kind::Literal, self.string(at, quote, false))),
            _ => None,
        }
    }

    fn hash(&self, at: usize) -> Option<(Kind, usize)> {
        let before = at.checked_sub(1).map_or('\n', |i| self.chars[i]);
        match self.chars[at] {
            '#' if before.is_whitespace() => Some((Kind::Comment, self.line_end(at))),
            // An apostrophe inside a word of plain YAML opens nothing.
            quote @ ('"' | '\'') if !is_word(before) => {
                Some((Kind::Literal, self.string(at, quote, false)))
            }
            _ => None,
        }
    }

    fn css(&self, at: usize) -> Option<(Kind, usize)> {
        if self.starts(at, "/*") {
            return Some((Kind::Comment, self.after(at + 2, "*/")));
        }
        match self.chars[at] {
            quote @ ('"' | '\'') => Some((Kind::Literal, self.string(at, quote, false))),
            _ => None,
        }
    }

    fn markup(&self, at: usize) -> Option<(Kind, usize)> {
        for (open, close) in [("<!--", "-->"), ("{{/*", "*/"), ("{{- /*", "*/")] {
            if self.starts(at, open) {
                return Some((Kind::Comment, self.after(at + open.len(), close)));
            }
        }
        None
    }
}

/// What stands before an item that never gets into the programs: code of the tests, and
/// what the fuzzer runs, which the tests run as well.
const TEST_ONLY: &[&str] = &["#[cfg(test)]", "#[cfg(any(test, fuzzing))]"];

/// The next item compiled only for tests: where it starts, and where its text does.
pub fn next_test_item(code: &str) -> Option<(usize, usize)> {
    let found = TEST_ONLY
        .iter()
        .filter_map(|attribute| Some((code.find(attribute)?, attribute.len())));
    found.min().map(|(at, length)| (at, at + length))
}

/// The code without the items compiled only for tests. `code` comes from [`split`], so
/// no brace in it belongs to a literal.
pub fn without_test_items(path: &str, code: &str) -> String {
    let mut out = String::with_capacity(code.len());
    let mut rest = code;
    while let Some((at, text)) = next_test_item(rest) {
        out.push_str(&rest[..at]);
        let end = item_end(&rest[text..])
            .unwrap_or_else(|| panic!("{path}: an item compiled only for tests never ends"));
        let (item, after) = rest[at..].split_at(text - at + end);
        out.extend(item.chars().filter(|&c| c == '\n'));
        rest = after;
    }
    out + rest
}

/// Where the item at the start of `code` ends: at its `;`, or at the brace that closes
/// its body.
fn item_end(code: &str) -> Option<usize> {
    let mut depth = 0usize;
    for (i, c) in code.char_indices() {
        match c {
            '{' | '(' | '[' => depth += 1,
            '}' | ')' | ']' => {
                depth = depth.checked_sub(1)?;
                if c == '}' && depth == 0 {
                    return Some(i + 1);
                }
            }
            ';' if depth == 0 => return Some(i + 1),
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn halves(text: &str, syntax: Syntax) -> (String, Vec<String>) {
        let parts = split(text, syntax);
        assert_eq!(parts.code.lines().count(), text.lines().count(), "{text}");
        let words = parts.code.split_whitespace().collect::<Vec<_>>().join(" ");
        (words, parts.comments.into_iter().map(|c| c.text).collect())
    }

    #[test]
    fn code_and_comments_are_told_apart_in_each_language() {
        let cases: &[(Syntax, &str, &str, &[&str])] = &[
            (Syntax::Rust, "a(\"// no\") // yes", "a( )", &["// yes"]),
            (
                Syntax::Rust,
                "a /* x /* y */ z */ b",
                "a b",
                &["/* x /* y */ z */"],
            ),
            (Syntax::Rust, "r#\"a\" // no\"# + b", "+ b", &[]),
            (
                Syntax::Rust,
                "f::<'a>('\\'', b'\"', '\"') // c",
                "f::<'a>( , , )",
                &["// c"],
            ),
            (Syntax::Rust, "r#type = \"\\\"\"", "r#type =", &[]),
            (
                Syntax::Script,
                "f(`a ${g({b: 1})} // no`) // c",
                "f( g({b: 1}) )",
                &["// c"],
            ),
            (
                Syntax::Script,
                "x.match(/[/\"]\\//g); // c",
                "x.match( g);",
                &["// c"],
            ),
            (Syntax::Script, "a / b / c // d", "a / b / c", &["// d"]),
            (
                Syntax::Python,
                "\"\"\"Doc.\"\"\"\nx = \"# no\" # c",
                "x =",
                &["\"\"\"Doc.\"\"\"", "# c"],
            ),
            (Syntax::Hash, "a: it's a#b # c", "a: it's a#b", &["# c"]),
            (
                Syntax::Css,
                "a { b: \"/* no */\" } /* c */",
                "a { b: }",
                &["/* c */"],
            ),
            (
                Syntax::Markup,
                "<p>a</p>{{/* c */}}<!-- d -->",
                "<p>a</p> }}",
                &["{{/* c */", "<!-- d -->"],
            ),
        ];
        for (syntax, text, code, comments) in cases {
            let (found_code, found_comments) = halves(text, *syntax);
            assert_eq!(found_code, *code, "{syntax:?}: {text}");
            assert_eq!(found_comments, *comments, "{syntax:?}: {text}");
        }
    }

    #[test]
    fn a_comment_knows_its_line() {
        let parts = split("a\n\"b\nc\"\n// d", Syntax::Rust);
        assert_eq!(parts.comments[0].line, 4);
    }

    #[test]
    fn items_for_tests_are_cut_and_the_code_after_them_stays() {
        let code = "fn a() {}\n#[cfg(test)]\nmod t {\n fn b() { [1; 2]; }\n}\nfn c() {}\n#[cfg(any(test, fuzzing))]\nuse d;\nfn e() {}";
        let left = without_test_items("a.rs", code);
        assert_eq!(left.lines().count(), code.lines().count());
        let words: Vec<_> = left.split_whitespace().collect();
        assert_eq!(
            words,
            ["fn", "a()", "{}", "fn", "c()", "{}", "fn", "e()", "{}"]
        );
    }

    #[test]
    #[should_panic(expected = "never ends")]
    fn an_item_that_never_ends_stops_the_scan() {
        without_test_items("a.rs", "#[cfg(test)]\nmod t {");
    }
}

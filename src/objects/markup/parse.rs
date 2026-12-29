//! Reading markup into a tree, leniently: what is not allowed is dropped.

use super::attributes::{has_required, is_bot, read_attributes, valid_attributes};
use super::text::{command_of, progress_text};
use super::{Element, MAX_DEPTH, Node, TextFormat};
use crate::objects::Shareable;
use crate::protocol::constant as limits;

pub(super) const BASIC: &[&str] = &[
    "b", "i", "u", "s", "code", "spoiler", "a", "br", "command", "span", "time",
];

pub(super) const RICH: &[&str] = &[
    "b",
    "i",
    "u",
    "s",
    "code",
    "spoiler",
    "a",
    "br",
    "command",
    "p",
    "h1",
    "h2",
    "h3",
    "blockquote",
    "pre",
    "ul",
    "ol",
    "li",
    "hr",
    "table",
    "thead",
    "tbody",
    "tr",
    "th",
    "td",
    "img",
    "button",
    "span",
    "time",
    "details",
    "summary",
    "progress",
    "location",
];

const INLINE: &[&str] = &[
    "b", "i", "u", "s", "code", "spoiler", "a", "br", "command", "img", "button", "span", "time",
    "progress", "location",
];

const BLOCKS: &[&str] = &[
    "p",
    "h1",
    "h2",
    "h3",
    "blockquote",
    "pre",
    "ul",
    "ol",
    "hr",
    "table",
    "details",
];

const PHRASING: &[&str] = &[
    "p", "h1", "h2", "h3", "b", "i", "u", "s", "spoiler", "a", "button", "span", "summary",
];

const BUTTON_CHILDREN: &[&str] = &["b", "i", "u", "s", "code", "spoiler", "br", "span", "time"];
pub(super) const LITERAL: &[&str] = &["code", "pre", "command"];
const VOID: &[&str] = &["br", "hr", "img", "time", "progress", "location"];
pub(super) const COLORED: &[&str] = &[
    "span",
    "b",
    "i",
    "u",
    "s",
    "code",
    "h1",
    "h2",
    "h3",
    "blockquote",
    "hr",
    "table",
    "tr",
    "th",
    "td",
    "button",
    "progress",
    "location",
];

/// An element being parsed.
struct Open {
    pub(super) name: Option<String>,
    pub(super) attributes: Vec<(String, String)>,
    pub(super) children: Vec<Node>,
    pub(super) text: String,
}

impl Open {
    pub(super) fn new(name: Option<String>, attributes: Vec<(String, String)>) -> Self {
        Self {
            name,
            attributes,
            children: vec![],
            text: String::new(),
        }
    }

    pub(super) fn is(&self, name: &str) -> bool {
        self.name.as_deref() == Some(name)
    }

    fn build(self) -> Node {
        Node::Element(Element {
            name: self.name.unwrap_or_default(),
            attributes: self.attributes,
            children: self.children,
        })
    }
}

/// Lists and tables, which hold only their own elements and whitespace between them.
fn is_structure(name: &str) -> bool {
    matches!(name, "ul" | "ol" | "table" | "thead" | "tbody" | "tr")
}

/// The parents an element must have, if it may only appear in some.
fn parents(name: &str) -> Option<&'static [&'static str]> {
    match name {
        "li" => Some(&["ul", "ol"]),
        "thead" | "tbody" => Some(&["table"]),
        "tr" => Some(&["table", "thead", "tbody"]),
        "th" | "td" => Some(&["tr"]),
        "summary" => Some(&["details"]),
        _ => None,
    }
}

/// The keywords of an element's `style`.
pub(super) fn styles(name: &str) -> &'static [&'static str] {
    match name {
        "table" => &["invisible", "bold", "simple"],
        "hr" => &["dashed", "dotted", "bold"],
        "button" => &["filled", "outline", "plain"],
        "progress" => &["bar", "ring"],
        "time" => &["relative", "date", "time", "datetime"],
        _ => &[],
    }
}

pub(super) fn find(chars: &[char], from: usize, needle: &str) -> Option<usize> {
    let needle: Vec<char> = needle.chars().collect();
    (from..chars.len()).find(|&k| chars[k..].starts_with(&needle))
}

fn starts_with(chars: &[char], at: usize, prefix: &str) -> bool {
    let prefix: Vec<char> = prefix.chars().collect();
    chars
        .get(at..)
        .is_some_and(|rest| rest.starts_with(&prefix))
}

pub(super) fn parse_with(
    text: Option<&str>,
    format: TextFormat,
    items: &[Shareable],
    check_items: bool,
) -> Vec<Node> {
    let Some(text) = text else {
        return vec![];
    };
    if format == TextFormat::None {
        return if text.is_empty() {
            vec![]
        } else {
            vec![Node::Text(text.to_owned())]
        };
    }

    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut stack = vec![Open::new(None, vec![])];
    let mut elements = 0;
    let mut literal = false;
    let mut i = 0;
    while i < n {
        let c = chars[i];
        if c == '&' {
            i = reference(&chars, i, &mut stack.last_mut().unwrap().text);
            continue;
        }
        if c != '<' || literal || i + 1 >= n {
            if is_text_char(c) {
                stack.last_mut().unwrap().text.push(c);
            }
            i += 1;
            continue;
        }
        let next = chars[i + 1];
        if next == '!' || next == '?' {
            // comments, declarations and processing instructions are dropped whole
            let comment = starts_with(&chars, i, "<!--");
            let end = if comment {
                find(&chars, i + 4, "-->")
            } else {
                find(&chars, i + 2, ">")
            };
            match end {
                Some(end) => i = end + if comment { 3 } else { 1 },
                None => literal = true,
            }
            continue;
        }
        let end_tag = next == '/';
        let mut j = i + if end_tag { 2 } else { 1 };
        if j >= n || !chars[j].is_ascii_alphabetic() {
            stack.last_mut().unwrap().text.push(c);
            i += 1;
            continue;
        }
        let start = j;
        while j < n && chars[j].is_ascii_alphanumeric() {
            j += 1;
        }
        let name: String = chars[start..j]
            .iter()
            .collect::<String>()
            .to_ascii_lowercase();
        if end_tag {
            match find(&chars, j, ">") {
                Some(close) => {
                    close_to(&mut stack, &name);
                    i = close + 1;
                }
                None => literal = true,
            }
            continue;
        }

        let mut attributes = Vec::new();
        let Some((tag_end, self_closed)) = read_attributes(&chars, j, &mut attributes) else {
            literal = true;
            continue;
        };
        i = tag_end;
        let void = VOID.contains(&name.as_str());
        let kept = valid_attributes(&name, attributes, items, check_items);
        if !format.allows(&name)
            || !fits(&stack, &name)
            || elements >= limits::MARKUP_MAX_ELEMENTS
            || !has_required(&name, &kept)
            || (!void && (stack.len() > MAX_DEPTH || (self_closed && name == "command")))
        {
            continue;
        }
        elements += 1;
        flush(&mut stack);
        let open = Open::new(Some(name), kept);
        if void || self_closed {
            stack.last_mut().unwrap().children.push(open.build());
        } else {
            stack.push(open);
        }
    }
    while stack.len() > 1 {
        close(&mut stack);
    }
    flush(&mut stack);
    stack.pop().unwrap().children
}

/// Ends the pending text of the innermost element. Whitespace directly inside a list or table is dropped, and other
/// text moves out into the nearest element that holds text, before the list or table.
fn flush(stack: &mut [Open]) {
    let top = stack.last_mut().unwrap();
    if top.text.is_empty() {
        return;
    }
    let value = std::mem::take(&mut top.text);
    if !top.name.as_deref().is_some_and(is_structure) {
        add_text(&mut top.children, value);
        return;
    }
    if !value.trim().is_empty()
        && let Some(open) = stack
            .iter_mut()
            .rev()
            .find(|o| !o.name.as_deref().is_some_and(is_structure))
    {
        add_text(&mut open.children, value);
    }
}

fn add_text(children: &mut Vec<Node>, value: String) {
    if let Some(Node::Text(last)) = children.last_mut() {
        last.push_str(&value);
    } else {
        children.push(Node::Text(value));
    }
}

/// Closes the innermost open element of a name and every element opened after it; nothing when none is open.
fn close_to(stack: &mut Vec<Open>, name: &str) {
    if !stack.iter().any(|open| open.is(name)) {
        return;
    }
    loop {
        let last = stack.last().unwrap().is(name);
        close(stack);
        if last {
            return;
        }
    }
}

/// Closes the innermost element. A command that holds no command is dropped and its content stays in its place.
fn close(stack: &mut Vec<Open>) {
    flush(stack);
    let open = stack.pop().unwrap();
    let parent = stack.last_mut().unwrap();
    if open.is("command") && !closes(&open) {
        for child in open.children {
            match child {
                Node::Text(text) => add_text(&mut parent.children, text),
                element => parent.children.push(element),
            }
        }
        return;
    }
    parent.children.push(open.build());
}

/// Whether an element may open inside the elements open.
fn fits(stack: &[Open], name: &str) -> bool {
    let top = stack.last().unwrap();
    let parent = top.name.as_deref();
    if let Some(allowed) = parents(name) {
        if name == "summary" {
            // a summary is the first thing in its details, after blank text at most
            return top.is("details")
                && top.text.trim().is_empty()
                && top
                    .children
                    .iter()
                    .all(|c| matches!(c, Node::Text(t) if t.trim().is_empty()));
        }
        return parent.is_some_and(|p| allowed.contains(&p));
    }
    if parent.is_some_and(|p| is_structure(p) || LITERAL.contains(&p)) {
        return false;
    }
    if stack.iter().any(|open| open.is("button")) {
        return BUTTON_CHILDREN.contains(&name);
    }
    if (name == "a" || name == "button") && stack.iter().any(|open| open.is("a")) {
        return false;
    }
    match parent {
        Some(p) if PHRASING.contains(&p) => INLINE.contains(&name),
        // the top, quotes, list items, table cells and sections hold blocks and inline content alike
        _ => INLINE.contains(&name) || BLOCKS.contains(&name),
    }
}

/// Whether a closing element keeps its name: a command holds exactly a command, addressed to the same bot as its
/// `bot` attribute.
fn closes(open: &Open) -> bool {
    if !open.is("command") {
        return true;
    }
    let content = match open.children.first() {
        Some(Node::Text(text)) => text.as_str(),
        _ => "",
    };
    let Some((_, bot)) = command_of(content) else {
        return false;
    };
    let attribute = open
        .attributes
        .iter()
        .find(|(key, _)| key == "bot")
        .map(|(_, value)| value.as_str());
    bot.is_none_or(is_bot) && (attribute.is_none() || bot.is_none() || attribute == bot)
}

/// Decodes the reference at an index into a string, returning the index after it. An `&` that starts no reference
/// is a literal `&`, and a numeric reference to a surrogate, a control character or no code point is U+FFFD.
pub(super) fn reference(chars: &[char], at: usize, out: &mut String) -> usize {
    let Some(end) = (at + 1..chars.len().min(at + 11)).find(|&j| chars[j] == ';') else {
        out.push('&');
        return at + 1;
    };
    let name: String = chars[at + 1..end].iter().collect();
    let decoded = match name.as_str() {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        _ => {
            let hex = name.starts_with("#x") || name.starts_with("#X");
            let digits = if name.starts_with('#') {
                &name[if hex { 2 } else { 1 }..]
            } else {
                ""
            };
            let radix = if hex { 16 } else { 10 };
            if digits.is_empty()
                || digits.len() > if hex { 6 } else { 7 }
                || !digits.chars().all(|c| c.is_digit(radix))
            {
                out.push('&');
                return at + 1;
            }
            u32::from_str_radix(digits, radix)
                .ok()
                .and_then(char::from_u32)
                .filter(|&c| is_text_char(c))
                .unwrap_or('\u{FFFD}')
        }
    };
    out.push(decoded);
    end + 1
}

pub(super) fn is_text_char(c: char) -> bool {
    c == '\n' || c == '\t' || c == '\r' || !c.is_control()
}

pub(super) fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r')
}

/// Content by anyone but a bot or host: buttons become their label and progress bars their `value/max`.
pub(super) fn unwrap_automated(nodes: Vec<Node>) -> Vec<Node> {
    let mut out = Vec::new();
    for node in nodes {
        match node {
            Node::Text(text) => add_text(&mut out, text),
            Node::Element(element) if element.name == "progress" => {
                add_text(&mut out, progress_text(&element))
            }
            Node::Element(element) if element.name == "button" => {
                for child in unwrap_automated(element.children) {
                    match child {
                        Node::Text(text) => add_text(&mut out, text),
                        child => out.push(child),
                    }
                }
            }
            Node::Element(mut element) => {
                element.children = unwrap_automated(element.children);
                out.push(Node::Element(element));
            }
        }
    }
    out
}

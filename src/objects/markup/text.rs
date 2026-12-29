//! What a tree says without its markup: plain text, mentions, links and commands.

use super::attributes::{hotlink, is_bot_form, is_web_url};
use super::parse::LITERAL;
use super::{Command, Element, Node};
use crate::objects::{Address, Hotlink, HotlinkType, PeerAddress};

/// A progress bar's `max` when it names none.
pub(super) const PROGRESS_MAX: &str = "100";
const LINE_BREAKS: &[&str] = &[
    "p",
    "h1",
    "h2",
    "h3",
    "blockquote",
    "pre",
    "ul",
    "ol",
    "li",
    "table",
    "tr",
    "hr",
    "details",
    "summary",
];

pub(super) fn plain(nodes: &[Node], out: &mut String) {
    for node in nodes {
        let element = match node {
            Node::Text(text) => {
                out.push_str(text);
                continue;
            }
            Node::Element(element) => element,
        };
        let block = LINE_BREAKS.contains(&element.name.as_str());
        if block {
            new_line(out);
        }
        match element.name.as_str() {
            "br" => out.push('\n'),
            "img" => out.push_str(element.attribute("alt").unwrap_or_default()),
            "time" => out.push_str(&iso_instant(
                element
                    .attribute("value")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0),
            )),
            "progress" => out.push_str(&progress_text(element)),
            "location" => match element.attribute("label") {
                Some(label) => out.push_str(label),
                None => {
                    out.push_str(element.attribute("lat").unwrap_or_default());
                    out.push_str(", ");
                    out.push_str(element.attribute("lon").unwrap_or_default());
                }
            },
            "td" | "th" => {
                plain(&element.children, out);
                out.push('\t');
            }
            _ => plain(&element.children, out),
        }
        if block {
            new_line(out);
        }
    }
}

/// A moment in Unix milliseconds as ISO 8601 UTC, with milliseconds only when there are some.
pub(super) fn iso_instant(ms: u64) -> String {
    let (seconds, millis) = (ms / 1000, ms % 1000);
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    // civil from days (Howard Hinnant), for days since 1970-01-01, which are never negative here
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    let fraction = if millis == 0 {
        String::new()
    } else {
        format!(".{millis:03}")
    };
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}{fraction}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

pub(super) fn progress_text(progress: &Element) -> String {
    format!(
        "{}/{}",
        progress.attribute("value").unwrap_or_default(),
        progress.attribute("max").unwrap_or(PROGRESS_MAX)
    )
}

fn new_line(out: &mut String) {
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
}

pub(super) fn collect_mentions(nodes: &[Node], found: &mut Vec<PeerAddress>) {
    for node in nodes {
        match node {
            Node::Text(text) => {
                for link in Hotlink::scan(text) {
                    add_mention(&link.link, found);
                }
            }
            Node::Element(element) if element.name == "a" => {
                if let Some(link) = element.attribute("href").and_then(hotlink) {
                    add_mention(&link, found);
                }
            }
            Node::Element(element)
                if !LITERAL.contains(&element.name.as_str()) && element.name != "button" =>
            {
                collect_mentions(&element.children, found)
            }
            Node::Element(_) => {}
        }
    }
}

fn add_mention(link: &Hotlink, found: &mut Vec<PeerAddress>) {
    if let (HotlinkType::Account, Address::Peer(address)) = (link.kind(), link.target())
        && !address.is_host()
        && !found.contains(address)
    {
        found.push(address.clone());
    }
}

pub(super) fn collect_commands(nodes: &[Node], found: &mut Vec<Command>) {
    for node in nodes {
        match node {
            Node::Text(text) => found.extend(commands_in_text(text)),
            Node::Element(element) if element.name == "command" => {
                let content = match element.children.first() {
                    Some(Node::Text(text)) => text.as_str(),
                    _ => "",
                };
                if let Some((name, bot)) = command_of(content) {
                    let bot = element
                        .attribute("bot")
                        .or(bot)
                        .and_then(|b| PeerAddress::parse(b).ok().filter(PeerAddress::is_bot));
                    found.push(Command {
                        name: name.to_owned(),
                        bot,
                    });
                }
            }
            Node::Element(element)
                if element.name != "a"
                    && element.name != "button"
                    && !LITERAL.contains(&element.name.as_str()) =>
            {
                collect_commands(&element.children, found)
            }
            Node::Element(_) => {}
        }
    }
}

/// Splits exactly `/name` or `/name:bot@domain` (the bot's address only has the right shape).
pub(super) fn command_of(text: &str) -> Option<(&str, Option<&str>)> {
    let rest = text.strip_prefix('/')?;
    let (name, bot) = match rest.split_once(':') {
        Some((name, bot)) => (name, Some(bot)),
        None => (rest, None),
    };
    (is_command_name(name) && bot.is_none_or(is_bot_form)).then_some((name, bot))
}

fn is_command_name(name: &str) -> bool {
    (1..=32).contains(&name.len()) && name.bytes().all(is_command_byte)
}

fn is_command_byte(c: u8) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_'
}

/// Whether a character is of a word: `[A-Za-z0-9_]`.
fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Whether a command may end before a character (`(?![\w@/:-]|\.\w)`).
fn ends_before(chars: &[char], at: usize) -> bool {
    match chars.get(at) {
        None => true,
        Some(&c) if is_word(c) || "@/:-".contains(c) => false,
        Some('.') => !chars.get(at + 1).is_some_and(|&c| is_word(c)),
        Some(_) => true,
    }
}

/// The commands written as words of a text, matched as the pattern `(?<!\S)/(name)(?::(bot))?(?![\w@/:-]|\.\w)` would.
fn commands_in_text(text: &str) -> Vec<Command> {
    let chars: Vec<char> = text.chars().collect();
    let mut found = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] != '/'
            || (i > 0 && !matches!(chars[i - 1], ' ' | '\t' | '\n' | '\u{b}' | '\u{c}' | '\r'))
        {
            i += 1;
            continue;
        }
        // A shorter name always leaves a name character next, so only the whole run can match
        let mut end = i + 1;
        while end < chars.len() && chars[end].is_ascii() && is_command_byte(chars[end] as u8) {
            end += 1;
        }
        let name: String = chars[i + 1..end].iter().collect();
        if !is_command_name(&name) {
            i += 1;
            continue;
        }
        let mut matched = None;
        if chars.get(end) == Some(&':') {
            // The longest bot address that the command may end after
            let mut run = end + 1;
            while run < chars.len()
                && run - end <= 330
                && (chars[run].is_ascii_lowercase()
                    || chars[run].is_ascii_digit()
                    || "._@-".contains(chars[run]))
            {
                run += 1;
            }
            for stop in (end + 2..=run).rev() {
                let bot: String = chars[end + 1..stop].iter().collect();
                if is_bot_form(&bot) && ends_before(&chars, stop) {
                    matched = Some((stop, Some(bot)));
                    break;
                }
            }
        } else if ends_before(&chars, end) {
            matched = Some((end, None));
        }
        let Some((stop, bot)) = matched else {
            i += 1;
            continue;
        };
        match bot {
            None => found.push(Command { name, bot: None }),
            // A command naming an account that is no bot is no command
            Some(bot) => {
                if let Some(bot) = PeerAddress::parse(&bot).ok().filter(PeerAddress::is_bot) {
                    found.push(Command {
                        name,
                        bot: Some(bot),
                    });
                }
            }
        }
        i = stop;
    }
    found
}

pub(super) fn has_web_link(nodes: &[Node]) -> bool {
    nodes.iter().any(|node| match node {
        Node::Element(element) => {
            (element.name == "a" && element.attribute("href").is_some_and(is_web_url))
                || has_web_link(&element.children)
        }
        Node::Text(_) => false,
    })
}

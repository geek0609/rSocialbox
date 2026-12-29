//! SB markup, the subset of HTML that `basic` and `rich` text fields hold.
//!
//! Writers produce strict markup: names in lower case, attribute values in double quotes, every element but `br`, `hr`,
//! `img`, `time`, `progress` and `location` closed, and only a fixed set of elements and attributes. Readers accept
//! anything else by fixed recovery rules, so markup never fails: every reader builds the same tree from any text, and
//! nobody refuses content for its markup. Nothing in it runs, styles the client beyond its own looks or makes a client
//! contact anyone on its own.

mod attributes;
mod parse;
mod text;

use super::{AccentColor, PeerAddress, Shareable};
use crate::error::{Error, Result};
use parse::{BASIC, RICH, parse_with, unwrap_automated};
use text::{collect_commands, collect_mentions, has_web_link, plain};

/// The deepest nesting.
pub const MAX_DEPTH: usize = 32;

/// The longest web link.
pub const MAX_URL: usize = 8_192;

/// The longest `alt`, and the longest `label` of a location.
pub const MAX_ALT: usize = 500;

/// The longest `lang`.
pub const MAX_LANG: usize = 32;

/// The largest `colspan` and `rowspan`.
pub const MAX_SPAN: u32 = 64;

/// The largest `start`.
pub const MAX_START: u32 = 1_000_000;

/// The most `data-*` attributes of one element.
pub const MAX_DATA: usize = 8;

/// The longest `data-*` name, after `data-`.
pub const MAX_DATA_NAME: usize = 32;

/// The longest `data-*` value.
pub const MAX_DATA_VALUE: usize = 256;

/// The longest button `action`.
pub const MAX_ACTION: usize = 64;

/// The largest `value` and `max` of a progress bar.
pub const MAX_PROGRESS: u64 = 1_000_000_000;

/// The latest `time`, in Unix milliseconds (the end of the year 9999).
pub const MAX_TIME: u64 = 253_402_300_799_999;

/// The largest map `zoom` of a location.
pub const MAX_ZOOM: u64 = 20;

/// The most decimals of a coordinate.
pub const MAX_DECIMALS: usize = 7;

/// How a text field is read. The field's context fixes it and nothing on the wire names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TextFormat {
    /// Literal text, never parsed (titles, subjects, names, descriptions).
    None,
    /// Inline markup (notification text, notes).
    Basic,
    /// Inline markup with blocks, lists, tables, inline images, hotlink cards, locations, collapsible sections, and the
    /// buttons and progress bars of bots and hosts (mail, posts, chat messages).
    Rich,
}

impl TextFormat {
    /// Whether the format allows an element.
    #[must_use]
    pub fn allows(self, name: &str) -> bool {
        match self {
            TextFormat::None => false,
            TextFormat::Basic => BASIC.contains(&name),
            TextFormat::Rich => RICH.contains(&name),
        }
    }
}

/// A node of parsed markup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Node {
    /// Text, with its references decoded.
    Text(String),
    /// An element, with its attributes decoded.
    Element(Element),
}

/// An element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Element {
    /// The element's name.
    pub name: String,
    /// Its attributes, in order.
    pub attributes: Vec<(String, String)>,
    /// What it holds.
    pub children: Vec<Node>,
}

impl Element {
    /// An attribute's value.
    #[must_use]
    pub fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

/// A bot command of a text, `/name` or `/name:bot@domain`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    /// The command's name.
    pub name: String,
    /// The bot it is addressed to, none for every bot of the chat.
    pub bot: Option<PeerAddress>,
}

/// Parses markup of a format by the recovery rules, checking every image against the content's items. Absent text
/// is no nodes.
#[must_use]
pub fn parse(text: Option<&str>, format: TextFormat, items: &[Shareable]) -> Vec<Node> {
    parse_with(text, format, items, true)
}

/// The nodes a reader shows of content by `author`, its verified signer (never an alias), `None` if unknown.
///
/// Buttons and progress bars stay live only when the author is a bot or a host; in anyone else's content a button is
/// its label and a progress bar its `value/max`.
#[must_use]
pub fn render(
    text: Option<&str>,
    format: TextFormat,
    items: &[Shareable],
    author: Option<&PeerAddress>,
) -> Vec<Node> {
    let nodes = parse(text, format, items);
    if author.is_some_and(|a| a.is_bot() || a.is_host()) {
        nodes
    } else {
        unwrap_automated(nodes)
    }
}

/// The markup of a button: `action` escaped, an optional accent color, and `label` as given (basic markup).
///
/// # Errors
///
/// Fails when `action` is not 1 to [`MAX_ACTION`] visible characters.
pub fn button(action: &str, color: Option<AccentColor>, label: Option<&str>) -> Result<String> {
    if !super::validate::text(action, MAX_ACTION) {
        return Err(Error::invalid(format!(
            "A button's action is 1 to {MAX_ACTION} visible characters"
        )));
    }
    let color = color
        .map(|c| format!(" color=\"{}\"", c.name()))
        .unwrap_or_default();
    Ok(format!(
        "<button action=\"{}\"{color}>{}</button>",
        escape(action),
        label.unwrap_or_default()
    ))
}

/// The plain text of markup.
///
/// Line breaks, blocks, list items, sections and summaries end lines, table cells end with a tab, images give their
/// `alt`, buttons their label, times the moment in ISO 8601 UTC, progress bars `value/max` and locations their `label`
/// or else `lat, lon`.
#[must_use]
pub fn plain_text(text: Option<&str>, format: TextFormat) -> Option<String> {
    let text = text?;
    if format == TextFormat::None {
        return Some(text.to_owned());
    }
    let mut out = String::new();
    plain(&parse_with(Some(text), format, &[], false), &mut out);
    Some(out.trim().to_owned())
}

/// The accounts markup mentions, in order and each once: account hotlinks of its text outside links, code, commands
/// and buttons, and links to accounts. Hosts are never mentioned.
#[must_use]
pub fn mentions(text: Option<&str>, format: TextFormat) -> Vec<PeerAddress> {
    let mut found = Vec::new();
    collect_mentions(&parse_with(text, format, &[], false), &mut found);
    found
}

/// The bot commands of markup, in order: `command` elements, and words of its text outside links, code and buttons
/// that read `/name` or `/name:bot@domain`.
#[must_use]
pub fn commands(text: Option<&str>, format: TextFormat) -> Vec<Command> {
    let mut found = Vec::new();
    collect_commands(&parse_with(text, format, &[], false), &mut found);
    found
}

/// Whether markup holds a URL, a web link or `://` in its plain text.
#[must_use]
pub fn has_url(text: Option<&str>, format: TextFormat) -> bool {
    let Some(raw) = text else { return false };
    if format == TextFormat::None {
        return raw.contains("://");
    }
    let nodes = parse_with(text, format, &[], false);
    let mut out = String::new();
    plain(&nodes, &mut out);
    out.contains("://") || has_web_link(&nodes)
}

/// Escapes plain text so that markup of any format shows it literally.
#[must_use]
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests;

//! Finding mentioned accounts in message markup.
//!
//! A mention is an account hotlink of the text outside links, code and commands, or a link to an account, so a board,
//! chat, item or file hotlink is never one.

use crate::encoding::Received;
use crate::objects::{ChatContent, PeerAddress, TextFormat, markup};
use crate::protocol::constant as limits;

/// The accounts a message's markup mentions, first mention first.
#[must_use]
pub fn find(text: &str) -> Vec<PeerAddress> {
    markup::mentions(Some(text), TextFormat::Rich)
}

/// The content with the accounts its text mentions added to its mentions, within the protocol's limit.
#[must_use]
pub fn with_mentions(content: ChatContent) -> ChatContent {
    let Some(text) = content.text.as_deref().filter(|t| !t.is_empty()) else {
        return content;
    };
    let mut mentions = content.mentions.clone();
    for address in find(text) {
        if mentions.len() >= limits::CHATS_MAX_MENTIONS {
            break;
        }
        if !mentions.contains(&address) {
            mentions.push(address);
        }
    }
    ChatContent {
        mentions,
        received: Received::default(),
        ..content
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::{decode_content, encode_content};

    #[test]
    fn finds_mentions_outside_links() {
        let found = find(
            "hi @Alice@coffee.com and bob@teapot.com. see https://x.com/carol@coffee.com or me@x",
        );
        let names: Vec<String> = found.iter().map(ToString::to_string).collect();
        assert_eq!(names, ["alice@coffee.com", "bob@teapot.com"]);
        let content = with_mentions(ChatContent::text("😀 @alice@coffee.com"));
        assert_eq!(
            content.mentions,
            vec![PeerAddress::parse("alice@coffee.com").unwrap()]
        );
        let read: ChatContent =
            decode_content(&encode_content(&ChatContent::text("@bob@teapot.com")).unwrap())
                .unwrap();
        let sent = encode_content(&with_mentions(read)).unwrap();
        assert_eq!(
            decode_content::<ChatContent>(&sent).unwrap().mentions.len(),
            1
        );
        assert!(find("a.b@c.com").len() == 1 && find("x/a@c.com").is_empty());
    }

    #[test]
    fn spaces_items_and_files_are_not_mentions() {
        let item = "01a22772-9276-7ded-9c96-e180d30b1f88";
        let text = format!(
            "Hi @alice@coffee.com and bob@teapot.com, see !technology@coffee.com, #lounge@teapot.com#{item}, alice@coffee.com/{item}, \
             host@coffee.com and https://coffee.com/?to=carol@coffee.com"
        );
        let names: Vec<String> = find(&text).iter().map(ToString::to_string).collect();
        assert_eq!(names, ["alice@coffee.com", "bob@teapot.com"]);
    }
}

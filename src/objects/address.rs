//! Addresses: accounts `user@domain`, boards `!name@domain`, group chats `#name@domain`, and hotlinks.

use crate::error::{Error, Result, StandardError};
use crate::protocol::HOST_USERNAME;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;
use uuid::Uuid;

/// The longest domain, in characters.
pub const MAX_DOMAIN_LENGTH: usize = 253;
/// The longest username, in characters.
pub const MAX_USERNAME_LENGTH: usize = 32;
/// Longest address of any form.
pub const MAX_ADDRESS_LENGTH: usize = 320;

const RESERVED: [&str; 9] = [
    "host",
    "admin",
    "root",
    "system",
    "anonymous",
    "guest",
    "support",
    "abuse",
    "postmaster",
];

fn invalid(message: &str) -> Error {
    Error::protocol(StandardError::InvalidAddress, message)
}

/// Whether a (folded) username is well formed.
#[must_use]
pub fn is_valid_username(name: &str) -> bool {
    let bytes = name.as_bytes();
    let inner =
        |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-');
    !bytes.is_empty()
        && bytes.len() <= MAX_USERNAME_LENGTH
        && bytes.iter().all(inner)
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && !matches!(bytes[bytes.len() - 1], b'.' | b'-')
        && !name.contains("..")
}

/// Whether a (folded) domain is well formed.
#[must_use]
pub fn is_valid_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > MAX_DOMAIN_LENGTH {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    labels.len() >= 2
        && labels.iter().all(|l| {
            let b = l.as_bytes();
            !b.is_empty()
                && b.len() <= 63
                && b.iter()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
                && b[0] != b'-'
                && b[b.len() - 1] != b'-'
        })
}

fn is_private_name(name: &str) -> bool {
    name.len() == 64
        && name
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// An account address `username@domain`, folded to lower case.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PeerAddress {
    username: String,
    domain: String,
}

impl PeerAddress {
    /// An address of its parts.
    ///
    /// # Errors
    ///
    /// Fails when the username or domain is not valid.
    pub fn new(username: &str, domain: &str) -> Result<Self> {
        let (username, domain) = (username.to_lowercase(), domain.to_lowercase());
        if !is_valid_username(&username) {
            return Err(invalid("invalid username"));
        }
        if !is_valid_domain(&domain) {
            return Err(invalid("invalid domain"));
        }
        Ok(Self { username, domain })
    }

    /// Parses `username@domain`.
    ///
    /// # Errors
    ///
    /// Fails when the text is too long, has no `@`, or either part is not valid.
    pub fn parse(address: &str) -> Result<Self> {
        if address.len() > MAX_USERNAME_LENGTH + 1 + MAX_DOMAIN_LENGTH {
            return Err(invalid("invalid address"));
        }
        match address.split_once('@') {
            Some((user, domain)) if !user.is_empty() && !domain.contains('@') => {
                Self::new(user, domain)
            }
            _ => Err(invalid("addresses have the form username@domain")),
        }
    }

    /// `host@domain`.
    ///
    /// # Errors
    ///
    /// Fails when the domain is not valid.
    pub fn host(domain: &str) -> Result<Self> {
        Self::new(HOST_USERNAME, domain)
    }

    /// The username.
    #[must_use]
    pub fn username(&self) -> &str {
        &self.username
    }

    /// The domain.
    #[must_use]
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// Whether this is a server's host address.
    #[must_use]
    pub fn is_host(&self) -> bool {
        self.username == HOST_USERNAME
    }

    /// Whether the username is reserved.
    #[must_use]
    pub fn is_reserved(&self) -> bool {
        RESERVED.contains(&self.username.as_str()) || self.username.starts_with('_')
    }

    /// Whether the address belongs to a bot (its username ends in `bot`).
    #[must_use]
    pub fn is_bot(&self) -> bool {
        self.username.ends_with("bot")
    }
}

macro_rules! string_serde {
    ($ty:ty) => {
        impl fmt::Display for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.write(f)
            }
        }
        impl FromStr for $ty {
            type Err = Error;
            fn from_str(s: &str) -> Result<Self> {
                Self::parse(s)
            }
        }
        impl Serialize for $ty {
            fn serialize<S: Serializer>(
                &self,
                serializer: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                serializer.collect_str(self)
            }
        }
        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: Deserializer<'de>>(
                deserializer: D,
            ) -> std::result::Result<Self, D::Error> {
                Self::parse(&String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
            }
        }
    };
}

impl PeerAddress {
    fn write(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.username, self.domain)
    }
}
string_serde!(PeerAddress);

/// The kind of a space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SpaceType {
    /// A board, `!name@domain`.
    Board,
    /// A group chat, `#name@domain`.
    Chat,
}

impl SpaceType {
    fn prefix(self) -> char {
        match self {
            Self::Board => '!',
            Self::Chat => '#',
        }
    }
}

/// A board or group chat address. Private spaces have 64 hex digit names.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SpaceAddress {
    kind: SpaceType,
    name: String,
    domain: String,
}

impl SpaceAddress {
    /// A space address of its parts.
    ///
    /// # Errors
    ///
    /// Fails when the name or domain is not valid.
    pub fn new(kind: SpaceType, name: &str, domain: &str) -> Result<Self> {
        let (name, domain) = (name.to_lowercase(), domain.to_lowercase());
        if !(is_valid_username(&name) || is_private_name(&name)) {
            return Err(invalid("invalid space name"));
        }
        if !is_valid_domain(&domain) {
            return Err(invalid("invalid domain"));
        }
        Ok(Self { kind, name, domain })
    }

    /// Parses `!name@domain` or `#name@domain`.
    ///
    /// # Errors
    ///
    /// Fails when the text does not start with `!` or `#`, or its name or domain is not valid.
    pub fn parse(address: &str) -> Result<Self> {
        let kind = match address.chars().next() {
            Some('!') => SpaceType::Board,
            Some('#') => SpaceType::Chat,
            _ => {
                return Err(invalid(
                    "space addresses have the form !name@domain or #name@domain",
                ));
            }
        };
        let rest = &address[1..];
        match rest.split_once('@') {
            Some((name, domain))
                if address.len() >= 4
                    && address.len() <= MAX_ADDRESS_LENGTH
                    && !name.is_empty()
                    && !domain.contains('@') =>
            {
                Self::new(kind, name, domain)
            }
            _ => Err(invalid(
                "space addresses have the form !name@domain or #name@domain",
            )),
        }
    }

    /// A board address.
    ///
    /// # Errors
    ///
    /// Fails when the name or domain is not valid.
    pub fn board(name: &str, domain: &str) -> Result<Self> {
        Self::new(SpaceType::Board, name, domain)
    }

    /// A group chat address.
    ///
    /// # Errors
    ///
    /// Fails when the name or domain is not valid.
    pub fn chat(name: &str, domain: &str) -> Result<Self> {
        Self::new(SpaceType::Chat, name, domain)
    }

    /// The personal board of an account.
    #[must_use]
    pub fn personal_board(owner: &PeerAddress) -> Self {
        Self {
            kind: SpaceType::Board,
            name: owner.username.clone(),
            domain: owner.domain.clone(),
        }
    }

    /// Whether the space is a board or a chat.
    #[must_use]
    pub fn kind(&self) -> SpaceType {
        self.kind
    }

    /// The name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The domain (the space's origin).
    #[must_use]
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// The thread the space's device alerts share, whoever sends them, so one mute covers them all.
    #[must_use]
    #[allow(clippy::missing_panics_doc, reason = "a space's domain is valid")]
    pub fn alert_thread(&self) -> uuid::Uuid {
        super::NotificationContent::thread_uuid(
            &PeerAddress::host(&self.domain).expect("a space's domain is valid"),
            &format!("{self}#alerts"),
        )
    }

    /// Whether the space is private (its name is 64 hex digits).
    #[must_use]
    pub fn is_private(&self) -> bool {
        is_private_name(&self.name)
    }

    /// The owner of a personal board.
    #[must_use]
    pub fn owner_if_personal(&self) -> Option<PeerAddress> {
        (self.kind == SpaceType::Board && !self.is_private()).then(|| PeerAddress {
            username: self.name.clone(),
            domain: self.domain.clone(),
        })
    }

    fn write(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}@{}", self.kind.prefix(), self.name, self.domain)
    }
}
string_serde!(SpaceAddress);

/// An account or a space address.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Address {
    /// An account, `user@domain`.
    Peer(PeerAddress),
    /// A board or group chat, `!name@domain` or `#name@domain`.
    Space(SpaceAddress),
}

impl Address {
    /// Parses an address of any form, by its first character.
    ///
    /// # Errors
    ///
    /// Fails when the text is empty or not a valid address of the form its first character names.
    pub fn parse(value: &str) -> Result<Self> {
        match value.chars().next() {
            Some('!' | '#') => SpaceAddress::parse(value).map(Self::Space),
            Some(_) => PeerAddress::parse(value).map(Self::Peer),
            None => Err(invalid("the address is empty")),
        }
    }

    /// The domain the address lives in.
    #[must_use]
    pub fn domain(&self) -> &str {
        match self {
            Self::Peer(peer) => peer.domain(),
            Self::Space(space) => space.domain(),
        }
    }

    fn write(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Peer(peer) => peer.write(f),
            Self::Space(space) => space.write(f),
        }
    }
}
string_serde!(Address);

impl From<PeerAddress> for Address {
    fn from(peer: PeerAddress) -> Self {
        Self::Peer(peer)
    }
}

impl From<SpaceAddress> for Address {
    fn from(space: SpaceAddress) -> Self {
        Self::Space(space)
    }
}

/// What a hotlink names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HotlinkType {
    /// An account, `alice@coffee.com`.
    Account,
    /// A board, `!technology@coffee.com`.
    Board,
    /// A group chat, `#lounge@teapot.com`.
    Chat,
    /// A board's post or comment, or a group chat's message, `!technology@coffee.com#<uuid>`.
    Item,
    /// A file of an account or of a space's container, `alice@coffee.com/<uuid>`.
    File,
}

/// A hotlink names one thing of the protocol: an account, a board, a group chat, one item of a space, or a file of an
/// account or a space's container.
///
/// It proves nothing and carries no key; a client resolves it at the target's origin and verifies what it gets.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Hotlink {
    target: Address,
    item_uuid: Option<Uuid>,
    file_uuid: Option<Uuid>,
}

/// A hotlink found in a text, at UTF-16 offsets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundHotlink {
    /// Where it starts.
    pub offset: usize,
    /// How long it is, a leading `@` included.
    pub length: usize,
    /// The hotlink.
    pub link: Hotlink,
}

/// Longest hotlink: an address and a UUID.
pub const MAX_HOTLINK_LENGTH: usize = MAX_ADDRESS_LENGTH + 37;

impl Hotlink {
    /// A hotlink to an account or a space.
    pub fn of(target: impl Into<Address>) -> Self {
        Self {
            target: target.into(),
            item_uuid: None,
            file_uuid: None,
        }
    }

    /// A hotlink to a board's post or comment, or a group chat's message.
    #[must_use]
    pub fn item(space: SpaceAddress, item_uuid: Uuid) -> Self {
        Self {
            target: Address::Space(space),
            item_uuid: Some(item_uuid),
            file_uuid: None,
        }
    }

    /// A hotlink to a file of an account or of a space's container.
    pub fn file(location: impl Into<Address>, file_uuid: Uuid) -> Self {
        Self {
            target: location.into(),
            item_uuid: None,
            file_uuid: Some(file_uuid),
        }
    }

    /// The account or space.
    #[must_use]
    pub fn target(&self) -> &Address {
        &self.target
    }

    /// The item, if the hotlink names one.
    #[must_use]
    pub fn item_uuid(&self) -> Option<Uuid> {
        self.item_uuid
    }

    /// The file, if the hotlink names one.
    #[must_use]
    pub fn file_uuid(&self) -> Option<Uuid> {
        self.file_uuid
    }

    /// The space the hotlink names or lies in; none for an account and its files.
    #[must_use]
    pub fn space(&self) -> Option<&SpaceAddress> {
        match &self.target {
            Address::Space(space) => Some(space),
            Address::Peer(_) => None,
        }
    }

    /// What the hotlink names.
    #[must_use]
    pub fn kind(&self) -> HotlinkType {
        match (&self.target, self.item_uuid, self.file_uuid) {
            (_, _, Some(_)) => HotlinkType::File,
            (_, Some(_), _) => HotlinkType::Item,
            (Address::Peer(_), ..) => HotlinkType::Account,
            (Address::Space(space), ..) if space.kind() == SpaceType::Board => HotlinkType::Board,
            (Address::Space(_), ..) => HotlinkType::Chat,
        }
    }

    /// Parses a hotlink, folding it to lower case.
    ///
    /// # Errors
    ///
    /// Fails when the text is not a valid hotlink.
    pub fn parse(value: &str) -> Result<Self> {
        if value.len() < 3 || value.len() > MAX_HOTLINK_LENGTH {
            return Err(invalid("invalid hotlink"));
        }
        let value = value.to_lowercase();
        let at = value
            .find('@')
            .ok_or_else(|| invalid("hotlinks name an address"))?;
        // The domain holds no '#' or '/', so the first one after the '@' starts the item or the file
        let Some(separator) = value[at..].find(['#', '/']).map(|s| at + s) else {
            return Ok(Self::of(Address::parse(&value)?));
        };
        let target = Address::parse(&value[..separator])?;
        let rest = &value[separator + 1..];
        let uuid = Uuid::parse_str(rest)
            .ok()
            .filter(|u| u.hyphenated().to_string() == rest)
            .ok_or_else(|| invalid("a hotlink's item or file is a UUID"))?;
        match (value.as_bytes()[separator], target) {
            (b'#', Address::Space(space)) => Ok(Self::item(space, uuid)),
            (b'#', Address::Peer(_)) => Err(invalid("only spaces have items")),
            (_, target) => Ok(Self::file(target, uuid)),
        }
    }

    /// Finds the hotlinks of a text in order, outside URLs of other schemes. Each is only a candidate (a plain mail
    /// address has an account's shape) until it resolves.
    #[must_use]
    pub fn scan(text: &str) -> Vec<FoundHotlink> {
        let chars: Vec<char> = text.chars().collect();
        // UTF-16 offset of each char (and of the end)
        let mut at = Vec::with_capacity(chars.len() + 1);
        let mut units = 0;
        for c in &chars {
            at.push(units);
            units += c.len_utf16();
        }
        at.push(units);
        let urls = urls(&chars);

        let mut found = Vec::new();
        let mut i = 0;
        while i < chars.len() {
            let Some(end) = hotlink_at(&chars, i) else {
                i += 1;
                continue;
            };
            if !urls.iter().any(|&(s, e)| i < e && end > s) {
                let mention = chars[i] == '@';
                let value: String = chars[if mention { i + 1 } else { i }..end].iter().collect();
                // A leading '@' marks an account only
                match Self::parse(&value) {
                    Ok(link) if !mention || link.kind() == HotlinkType::Account => {
                        found.push(FoundHotlink {
                            offset: at[i],
                            length: at[end] - at[i],
                            link,
                        });
                    }
                    _ => {}
                }
            }
            i = end;
        }
        found
    }

    /// Finds the hotlinks of a text, in order, each once.
    #[must_use]
    pub fn find(text: &str) -> Vec<Hotlink> {
        let mut links: Vec<Hotlink> = Vec::new();
        for found in Self::scan(text) {
            if !links.contains(&found.link) {
                links.push(found.link);
            }
        }
        links
    }

    fn write(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.item_uuid, self.file_uuid) {
            (Some(item), _) => write!(f, "{}#{}", self.target, item),
            (_, Some(file)) => write!(f, "{}/{}", self.target, file),
            _ => self.target.write(f),
        }
    }
}
string_serde!(Hotlink);

fn word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// The end of a hotlink match starting at `i`, as the pattern
/// `(?<![\w.%+@!#/:-])[@!#]?[A-Za-z0-9._-]{1,64}@<domain>(?:[#/]<uuid>)?(?![\w@-]|[#/][0-9A-Za-z])` would match it,
/// trying the longest domain first and, for each, the suffix before none.
fn hotlink_at(chars: &[char], i: usize) -> Option<usize> {
    if i > 0 && (word(chars[i - 1]) || ".%+@!#/:-".contains(chars[i - 1])) {
        return None;
    }
    let name = if "@!#".contains(chars[i]) { i + 1 } else { i };
    let mut j = name;
    while j < chars.len() && (chars[j].is_ascii_alphanumeric() || "._-".contains(chars[j])) {
        j += 1;
    }
    if j == name || j - name > 64 || chars.get(j) != Some(&'@') {
        return None;
    }
    let domain = j + 1;
    let mut run = domain;
    while run < chars.len() && (chars[run].is_ascii_alphanumeric() || ".-".contains(chars[run])) {
        run += 1;
    }
    // Every end whose domain is well formed: labels non-empty, at least two, the last 2+ letters
    let mut ends = Vec::new();
    let (mut empty_label, mut last_dot, mut last_non_alpha) = (false, None, None);
    for k in domain..run {
        let c = chars[k];
        if c == '.' {
            empty_label |= k == domain || chars[k - 1] == '.';
            last_dot = Some(k);
        }
        if !c.is_ascii_alphabetic() {
            last_non_alpha = Some(k);
        }
        if !empty_label
            && c != '.'
            && last_dot.is_some_and(|d| last_non_alpha == Some(d) && k + 1 - d > 2)
        {
            ends.push(k + 1);
        }
    }
    let free = |end: usize| match chars.get(end) {
        None => true,
        Some(&c) if word(c) || c == '@' || c == '-' => false,
        Some('#' | '/') => !chars.get(end + 1).is_some_and(char::is_ascii_alphanumeric),
        Some(_) => true,
    };
    for &end in ends.iter().rev() {
        if matches!(chars.get(end), Some('#' | '/'))
            && is_uuid(chars.get(end + 1..end + 37))
            && free(end + 37)
        {
            return Some(end + 37);
        }
        if free(end) {
            return Some(end);
        }
    }
    None
}

fn is_uuid(chars: Option<&[char]>) -> bool {
    chars.is_some_and(|c| {
        c.iter().enumerate().all(|(k, ch)| {
            if matches!(k, 8 | 13 | 18 | 23) {
                *ch == '-'
            } else {
                ch.is_ascii_hexdigit()
            }
        })
    })
}

/// Char ranges of `scheme://rest` URLs, inside which no hotlink is found.
fn urls(chars: &[char]) -> Vec<(usize, usize)> {
    let mut found = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i].is_ascii_alphabetic() {
            let mut k = i + 1;
            while k < chars.len() && (chars[k].is_ascii_alphanumeric() || "+.-".contains(chars[k]))
            {
                k += 1;
            }
            if chars[k..].starts_with(&[':', '/', '/']) {
                let mut e = k + 3;
                while e < chars.len()
                    && !(matches!(
                        chars[e],
                        ' ' | '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | '<' | '>' | '"'
                    ))
                {
                    e += 1;
                }
                if e > k + 3 {
                    found.push((i, e));
                    i = e;
                    continue;
                }
            }
            // Every start inside this scheme run reaches the same end
            i = k;
            continue;
        }
        i += 1;
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        let a = PeerAddress::parse("NewsBot@Example.com").unwrap();
        assert_eq!(a.to_string(), "newsbot@example.com");
        assert!(a.is_bot());
        for bad in [
            "",
            "@x.com",
            "a@b",
            ".a@x.com",
            "a.@x.com",
            "a..b@x.com",
            "a@b@x.com",
            "_a@x.com",
        ] {
            assert!(PeerAddress::parse(bad).is_err(), "{bad}");
        }
        assert!(PeerAddress::parse("a_@x.com").is_ok());
        let board = SpaceAddress::parse("!Technology@coffee.com").unwrap();
        assert_eq!(board.to_string(), "!technology@coffee.com");
        assert_eq!(
            SpaceAddress::parse("#lounge@teapot.com").unwrap().kind(),
            SpaceType::Chat
        );
        assert!(
            SpaceAddress::parse(&format!("!{}@x.com", "a".repeat(64)))
                .unwrap()
                .is_private()
        );
    }

    const ITEM: &str = "01a22772-9276-7ded-9c96-e180d30b1f88";

    #[test]
    fn hotlinks() {
        let board =
            Hotlink::parse(&format!("!Technology@Coffee.COM#{}", ITEM.to_uppercase())).unwrap();
        assert_eq!(board.kind(), HotlinkType::Item);
        assert_eq!(board.to_string(), format!("!technology@coffee.com#{ITEM}"));
        assert_eq!(
            Hotlink::parse("Alice@Coffee.com").unwrap().kind(),
            HotlinkType::Account
        );
        assert_eq!(
            Hotlink::parse("!technology@coffee.com").unwrap().kind(),
            HotlinkType::Board
        );
        assert_eq!(
            Hotlink::parse("#lounge@teapot.com").unwrap().kind(),
            HotlinkType::Chat
        );
        let file = Hotlink::parse(&format!("alice@coffee.com/{ITEM}")).unwrap();
        assert_eq!(file.kind(), HotlinkType::File);
        assert!(file.space().is_none());
        assert_eq!(file.to_string(), format!("alice@coffee.com/{ITEM}"));
        let chat_file = Hotlink::parse(&format!("#lounge@teapot.com/{ITEM}")).unwrap();
        assert_eq!(chat_file.space().unwrap().kind(), SpaceType::Chat);
        let private = format!("#{}@teapot.com#{ITEM}", "ab".repeat(32));
        assert!(
            Hotlink::parse(&private)
                .unwrap()
                .space()
                .unwrap()
                .is_private()
        );
        for bad in [
            String::new(),
            "coffee.com".into(),
            format!("technology@coffee.com#{ITEM}"),
            format!("!tech@coffee.com/{ITEM}#{ITEM}"),
            "alice@coffee.com/not-a-uuid".into(),
            "!tech@coffee.com/".into(),
            format!("!technology#{ITEM}@coffee.com"),
            "!technology@coffee.com#1-2-3-4-5".into(),
            format!("!@coffee.com#{ITEM}"),
            format!("#lounge@tea_pot.com#{ITEM}"),
            format!("!tech@coffee.com#{ITEM}x"),
        ] {
            assert!(Hotlink::parse(&bad).is_err(), "{bad}");
        }
        let encoded = rmp_serde::to_vec(&file).unwrap();
        assert_eq!(rmp_serde::from_slice::<Hotlink>(&encoded).unwrap(), file);
    }

    #[test]
    fn finds_hotlinks() {
        let other = "01a22772-9276-7ded-9c96-e180d30b1f89";
        let text = format!(
            "See !technology@coffee.com#{ITEM}, and (#lounge@teapot.com#{other}) again !technology@coffee.com#{ITEM}. Ask @alice@coffee.com or \
             bob@teapot.com. Grab alice@coffee.com/{other} on !tech@coffee.com, not x!tech@coffee.com#{ITEM} nor !tech@coffee.com#{ITEM}abc nor \
             https://coffee.com/u/carol@coffee.com nor @!odd@coffee.com."
        );
        let found: Vec<String> = Hotlink::find(&text)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            found,
            [
                format!("!technology@coffee.com#{ITEM}"),
                format!("#lounge@teapot.com#{other}"),
                "alice@coffee.com".into(),
                "bob@teapot.com".into(),
                format!("alice@coffee.com/{other}"),
                "!tech@coffee.com".into()
            ]
        );
        let mention = &Hotlink::scan("😀 @alice@coffee.com!")[0];
        assert_eq!((mention.offset, mention.length), (3, 17));
        assert!(Hotlink::find("nothing here").is_empty());
    }
}

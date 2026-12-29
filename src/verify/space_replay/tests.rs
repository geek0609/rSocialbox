use super::*;
use crate::BoxFuture;
use crate::crypto::spaces::space_head;
use crate::crypto::{SigningKeyPair, TypedKey};
use crate::error::{Error, Result};
use crate::objects::{
    AccountSession, AuthorStatus, BoardContent, BoardEntry, BoardEntryType, BoardItem,
    BoardItemType, BoardRecord, BoardSettings, BoardState, BoardType, ChatContent, ChatEntry,
    ChatMessage, ChatMessageType, ChatMessageView, ChatRecord, ChatState, PeerAddress, Signed,
    SpaceAddress, SpaceLogHead, SpaceRole, Standing,
};
use crate::verify::SpaceState;
use std::collections::BTreeMap;
use std::sync::Arc;
use uuid::Uuid;

struct Everyone;
impl Signers for Everyone {
    fn is_genuine<'b>(
        &'b self,
        _: &'b PeerAddress,
        _: &'b TypedKey,
        _: i64,
        _: Option<&'b Standing>,
    ) -> BoxFuture<'b, Result<bool>> {
        Box::pin(async { Ok(true) })
    }
    fn status_of<'b>(
        &'b self,
        _: &'b PeerAddress,
        _: &'b TypedKey,
        _: i64,
        _: &'b [Standing],
    ) -> BoxFuture<'b, Result<Option<AuthorStatus>>> {
        Box::pin(async { Ok(Some(AuthorStatus::Verified)) })
    }
    fn compromised<'b>(
        &'b self,
        _: &'b PeerAddress,
        _: &'b TypedKey,
    ) -> BoxFuture<'b, Result<Option<AccountSession>>> {
        Box::pin(async { Ok(None) })
    }
}

#[test]
fn a_call_record_is_kept_like_a_message() {
    let content = ChatContent::for_call(crate::objects::ChatCall {
        call_uuid: Uuid::new_v4(),
        media: vec![],
        outcome: Some(crate::objects::P2pCallOutcome::Missed),
        duration: 0,
    });
    let record = ChatMessage::create(
        "direct:x",
        &PeerAddress::parse("alice@coffee.com").unwrap(),
        ChatMessageType::Call,
        None,
        None,
        Some(&content),
        &SigningKeyPair::generate(),
    )
    .unwrap();
    let mut cache = ChatCache::new(10);
    cache.apply(&record, Some(&content), 1, AuthorStatus::Verified);
    let views = cache.views(None);
    assert_eq!(views.len(), 1);
    assert!(views[0].content.as_ref().unwrap().call.is_some());
}

#[tokio::test]
async fn private_board_replays_log_and_folds_items() {
    let board = SpaceAddress::board(&"a".repeat(64), "coffee.com").unwrap();
    let (owner, member) = (
        PeerAddress::parse("alice@coffee.com").unwrap(),
        PeerAddress::parse("bob@teapot.com").unwrap(),
    );
    let (ko, km) = (SigningKeyPair::generate(), SigningKeyPair::generate());
    let mut state = BoardState::empty(&board, BoardType::Private);
    let mut records = Vec::new();
    let push = |r: BoardRecord, records: &mut Vec<Opened<BoardRecord>>| {
        let modseq = records.len() as i64 + 1;
        records.push(Opened {
            record: Arc::new(r),
            modseq,
            stored: 0,
        });
    };
    let settings = BoardSettings {
        posting: crate::objects::SpacePosting::Members,
        ..BoardSettings::community("Team", None)
    };
    for (kind, actor, key, target, role, settings) in [
        (
            BoardEntryType::Create,
            &owner,
            &ko,
            None,
            None,
            Some(settings),
        ),
        (
            BoardEntryType::Invite,
            &owner,
            &ko,
            Some(&member),
            Some(SpaceRole::Member),
            None,
        ),
        (BoardEntryType::Join, &member, &km, None, None, None),
    ] {
        // the create commits to the keys of epoch 1
        let keys = if kind == BoardEntryType::Create {
            crate::crypto::spaces::epoch_keys(1, ko.public_key(), km.public_key())
        } else {
            vec![]
        };
        let head = Some(&state).filter(|s| s.seq >= 0);
        let e = BoardEntry::create_committed(
            &board,
            head,
            kind,
            actor,
            target,
            role,
            vec![],
            settings,
            None,
            0,
            keys,
            key,
        );
        state = state.apply(&e).unwrap();
        push(
            BoardRecord {
                entry: Some(e),
                ..Default::default()
            },
            &mut records,
        );
    }
    let content = BoardContent::of(Some("Hello"), Some("first"), vec![])
        .with_log_head(Some(SpaceLogHead::EMPTY));
    let post = BoardItem::create(
        &board,
        BoardItemType::Post,
        None,
        None,
        &member,
        Some(&content),
        &km,
    )
    .unwrap();
    push(
        BoardRecord {
            item: Some(post.clone()),
            content: Some(content),
            ..Default::default()
        },
        &mut records,
    );

    let mut replay = BoardReplay::new(board);
    let context = ReplayContext {
        signers: &Everyone,
        heads: None,
        pinned: -1,
        now: crate::protocol::now_ms(),
    };
    replay.advance(1, &records, &context).await.unwrap();
    let state = replay.state().unwrap().clone();
    assert_eq!(state.role_of(Some(&member)), SpaceRole::Member);
    let views = replay.kind.views(&state);
    assert_eq!(views.len(), 1);
    assert_eq!(views[0].item, post);
}

#[test]
fn chat_cache_folds_edits_reactions_and_evicts() {
    let key = SigningKeyPair::generate();
    let alice = PeerAddress::parse("alice@coffee.com").unwrap();
    let mut cache = ChatCache::new(1);
    let msg = |kind, target, content: &ChatContent| {
        ChatMessage::create(
            "#x@coffee.com",
            &alice,
            kind,
            target,
            None,
            Some(content),
            &key,
        )
        .unwrap()
    };
    let first = msg(ChatMessageType::Message, None, &ChatContent::text("a"));
    cache.apply(
        &first,
        Some(&ChatContent::text("a")),
        1,
        AuthorStatus::Verified,
    );
    cache.apply(
        &msg(
            ChatMessageType::Edit,
            Some(first.message_uuid),
            &ChatContent::text("b"),
        ),
        Some(&ChatContent::text("b")),
        2,
        AuthorStatus::Verified,
    );
    cache.apply(
        &msg(
            ChatMessageType::Reaction,
            Some(first.message_uuid),
            &ChatContent::reaction("👍"),
        ),
        Some(&ChatContent::reaction("👍")),
        3,
        AuthorStatus::Verified,
    );
    let views = cache.views(None);
    assert_eq!(
        views[0].content.as_ref().unwrap().text.as_deref(),
        Some("b")
    );
    assert_eq!(views[0].reactions.get("👍"), Some(&1));
    cache.apply(
        &msg(ChatMessageType::Message, None, &ChatContent::text("c")),
        Some(&ChatContent::text("c")),
        4,
        AuthorStatus::Verified,
    );
    assert!(!cache.contains(&first.message_uuid));
    let mut restored = ChatCache::new(5);
    restored.restore(&cache.export());
    assert_eq!(restored.views(None).len(), 1);
}

const HEAD: [u8; 32] = [7; 32];

fn peer(address: &str) -> PeerAddress {
    PeerAddress::parse(address).unwrap()
}

fn chat() -> SpaceAddress {
    SpaceAddress::parse(&format!("#{}@coffee.com", "ab".repeat(32))).unwrap()
}

/// The accounts of a private chat, as the servers show them.
struct World {
    keys: BTreeMap<PeerAddress, SigningKeyPair>,
    /// Its account was deleted: only a standing proves its sessions.
    gone: Option<PeerAddress>,
    /// Its server does not answer.
    silent: Option<PeerAddress>,
    /// Its session was revoked at a time.
    revoked: Option<(PeerAddress, i64)>,
    asked: std::sync::atomic::AtomicUsize,
}

impl World {
    fn genuine(&self, account: &PeerAddress, signer: &TypedKey, time: i64) -> bool {
        let revoked = self.revoked.as_ref().filter(|(a, _)| a == account);
        self.keys.get(account).map(SigningKeyPair::public_key) == Some(signer)
            && revoked.is_none_or(|(_, at)| time < *at)
    }

    fn ask(&self, account: &PeerAddress) -> Result<()> {
        if self.silent.as_ref() != Some(account) {
            return Ok(());
        }
        self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Err(Error::Timeout)
    }
}

impl Signers for World {
    fn is_genuine<'b>(
        &'b self,
        account: &'b PeerAddress,
        signer: &'b TypedKey,
        time: i64,
        standing: Option<&'b Standing>,
    ) -> BoxFuture<'b, Result<bool>> {
        Box::pin(async move {
            self.ask(account)?;
            let stands = standing
                .is_some_and(|s| s.address == *account && s.session_key.as_ref() == Some(signer));
            let gone = self.gone.as_ref() == Some(account);
            Ok(stands || (!gone && self.genuine(account, signer, time)))
        })
    }
    fn status_of<'b>(
        &'b self,
        account: &'b PeerAddress,
        signer: &'b TypedKey,
        time: i64,
        standings: &'b [Standing],
    ) -> BoxFuture<'b, Result<Option<AuthorStatus>>> {
        Box::pin(async move {
            self.ask(account)?;
            if self.gone.as_ref() == Some(account) {
                return Ok(Some(if standings.is_empty() {
                    AuthorStatus::Unconfirmed
                } else {
                    AuthorStatus::Deleted
                }));
            }
            let genuine = self.genuine(account, signer, time);
            Ok(genuine.then_some(AuthorStatus::Verified))
        })
    }
    fn compromised<'b>(
        &'b self,
        _: &'b PeerAddress,
        _: &'b TypedKey,
    ) -> BoxFuture<'b, Result<Option<AccountSession>>> {
        Box::pin(async { Ok(None) })
    }
}

fn standing(account: &PeerAddress, key: &SigningKeyPair) -> Standing {
    Standing {
        address: account.clone(),
        session_key: Some(key.public_key().clone()),
        status: crate::objects::StandingStatus::Active,
        log_seq: 1,
        log_hash: crate::encoding::Bytes(vec![0; 32]),
        issued: 1,
        expires: 2,
        host_key: key.public_key().clone(),
        signature: crate::encoding::Bytes::default(),
    }
}

/// The records of a private chat as its origin serves them.
struct Stream {
    world: World,
    state: ChatState,
    records: Vec<Opened<ChatRecord>>,
    clock: i64,
}

impl Stream {
    fn new() -> Self {
        let names = ["alice@coffee.com", "bob@teapot.com", "carol@coffee.com"];
        let mut stream = Self {
            world: World {
                keys: names.map(|n| (peer(n), SigningKeyPair::generate())).into(),
                gone: None,
                silent: None,
                revoked: None,
                asked: 0.into(),
            },
            state: ChatState::empty(&chat()),
            records: vec![],
            clock: crate::protocol::now_ms(),
        };
        use crate::objects::ChatEntryType::{Create, Invite, Join};
        stream.entry(Create, names[0], None, None, 0);
        for member in &names[1..] {
            stream.entry(Invite, names[0], Some(member), None, 0);
            stream.entry(Join, member, None, None, 0);
        }
        stream
    }

    fn key(&self, account: &str) -> &SigningKeyPair {
        &self.world.keys[&peer(account)]
    }

    fn emit(&mut self, record: ChatRecord) {
        self.records.push(Opened {
            record: Arc::new(record),
            modseq: self.records.len() as i64 + 1,
            stored: self.clock,
        });
    }

    fn entry(
        &mut self,
        kind: crate::objects::ChatEntryType,
        actor: &str,
        target: Option<&str>,
        message: Option<Uuid>,
        until: i64,
    ) {
        let create = kind == crate::objects::ChatEntryType::Create;
        let key = self.key(actor);
        let keys = crate::crypto::spaces::epoch_keys(1, key.public_key(), key.public_key());
        let mut entry = ChatEntry::create_committed(
            &chat(),
            (!create).then_some(&self.state),
            kind,
            &peer(actor),
            target.map(peer).as_ref(),
            None,
            vec![],
            create.then(|| crate::objects::ChatSettings::private_group("Test", None)),
            message,
            until,
            if create { keys } else { vec![] },
            key,
        );
        entry.time = self.clock;
        entry.signature = crate::encoding::Bytes(key.sign(&entry.tbs()));
        // an entry the rules refuse is just noise
        if let Ok(next) = self.state.apply(&entry) {
            self.state = next;
        }
        self.emit(ChatRecord::of(entry));
    }

    fn sign(
        &self,
        author: &str,
        kind: ChatMessageType,
        target: Option<Uuid>,
        content: Option<&ChatContent>,
        time: i64,
        key: &SigningKeyPair,
    ) -> ChatMessage {
        let chat = chat().to_string();
        let mut message =
            ChatMessage::create(&chat, &peer(author), kind, target, None, content, key).unwrap();
        message.time = time;
        message.signature = crate::encoding::Bytes(key.sign(&message.tbs()));
        message
    }

    /// Sends a message written with the author's own key, or with `key`.
    fn send(
        &mut self,
        author: &str,
        kind: ChatMessageType,
        target: Option<Uuid>,
        content: Option<ChatContent>,
        key: Option<&SigningKeyPair>,
        standing: Option<Standing>,
    ) -> Uuid {
        let time = self.clock;
        let key = key.unwrap_or(self.key(author));
        let message = self.sign(author, kind, target, content.as_ref(), time, key);
        let uuid = message.message_uuid;
        self.emit(ChatRecord {
            message: Some(message),
            content,
            standing,
            ..Default::default()
        });
        uuid
    }

    async fn advance(
        &self,
        replay: &mut SpaceReplay<ChatReplay>,
        generation: i64,
        pinned: i64,
    ) -> Result<()> {
        let context = ReplayContext {
            signers: &self.world,
            heads: Some(&[HEAD]),
            pinned,
            now: self.clock,
        };
        replay.advance(generation, &self.records, &context).await
    }

    async fn view(&self, message: Uuid) -> Option<ChatMessageView> {
        let mut replay = ChatReplay::new(chat(), 10_000);
        self.advance(&mut replay, 1, self.state.seq).await.unwrap();
        let state = replay.state().unwrap().clone();
        let mut views = replay.kind.views(&state).into_iter();
        views.find(|v| {
            v.message
                .as_ref()
                .is_some_and(|m| m.message_uuid == message)
        })
    }
}

/// A text that names the served log.
fn said(text: &str) -> Option<ChatContent> {
    let head = SpaceLogHead {
        position: 0,
        hash: crate::encoding::Bytes(HEAD.to_vec()),
    };
    Some(ChatContent::text(text).with_log_head(Some(head)))
}

#[tokio::test]
async fn reading_step_by_step_shows_what_reading_at_once_does() {
    use crate::objects::ChatEntryType::{Mute, Pin, RemoveMessage, Unmute};
    let members = ["alice@coffee.com", "bob@teapot.com", "carol@coffee.com"];
    let mut incremental_steps = 0;
    for _ in 0..3 {
        let mut stream = Stream::new();
        stream.world.revoked = Some((peer(members[2]), stream.clock + 150_000));
        let forger = SigningKeyPair::generate();
        let mut sent = vec![];
        let mut replay = ChatReplay::new(chat(), 10_000);
        for step in 0..60 {
            let dice = crate::crypto::random_bytes(4);
            stream.clock += i64::from(dice[0]) * 20;
            let author = members[usize::from(dice[1]) % 3];
            let target = (!sent.is_empty()).then(|| sent[usize::from(dice[2]) % sent.len()]);
            let member = Some(members[1 + usize::from(dice[2]) % 2]);
            let until = stream.clock + 1_000 * i64::from(dice[3]);
            match dice[3] % 20 {
                0..10 => sent.push(stream.send(
                    author,
                    ChatMessageType::Message,
                    None,
                    said("m"),
                    None,
                    None,
                )),
                10 => {
                    let kind = ChatMessageType::Message;
                    stream.send(author, kind, None, said("no"), Some(&forger), None);
                }
                11 => {
                    // backdated or ahead of its time
                    let time = stream.clock + if dice[2] > 127 { 200_000 } else { -200_000 };
                    let content = said("late");
                    let key = stream.key(author);
                    let kind = ChatMessageType::Message;
                    let message = stream.sign(author, kind, None, content.as_ref(), time, key);
                    stream.emit(ChatRecord {
                        message: Some(message),
                        content,
                        ..Default::default()
                    });
                }
                12 | 13 if target.is_some() => {
                    stream.send(author, ChatMessageType::Edit, target, said("e"), None, None);
                }
                14 if target.is_some() => {
                    stream.send(author, ChatMessageType::Delete, target, None, None, None);
                }
                15 if target.is_some() => {
                    stream.entry(RemoveMessage, members[0], Some(author), target, 0);
                }
                16 if target.is_some() => stream.entry(Pin, members[0], None, target, 0),
                17 => stream.entry(Mute, members[0], member, None, until),
                18 => stream.entry(Unmute, members[0], member, None, 0),
                _ => {}
            }
            if dice[0].is_multiple_of(3) || step == 59 {
                let before = replay.full_replays();
                stream.advance(&mut replay, 1, -1).await.unwrap();
                incremental_steps += usize::from(replay.full_replays() == before);
                let mut full = ChatReplay::new(chat(), 10_000);
                stream.advance(&mut full, 1, -1).await.unwrap();
                let (a, b) = (replay.state().unwrap(), full.state().unwrap());
                assert_eq!((a.seq, &a.hash), (b.seq, &b.hash));
                assert_eq!(replay.kind.views(a), full.kind.views(b), "after {step}");
                assert_eq!(replay.kind.services(), full.kind.services());
            }
        }
        // new secrets have everything read again
        let before = replay.full_replays();
        stream.advance(&mut replay, 2, -1).await.unwrap();
        assert_eq!(replay.full_replays(), before + 1);
    }
    assert!(incremental_steps > 0, "no read was incremental");
}

#[tokio::test]
async fn entries_of_gone_and_silent_accounts_count_up_to_the_pin() {
    let mut stream = Stream::new();
    let head = stream.state.seq;
    stream.world.gone = Some(peer("bob@teapot.com"));
    let mut unpinned = ChatReplay::new(chat(), 100);
    stream.advance(&mut unpinned, 1, -1).await.unwrap();
    assert!(unpinned.state().unwrap().seq < head);
    let mut pinned = ChatReplay::new(chat(), 100);
    stream.advance(&mut pinned, 1, head).await.unwrap();
    assert_eq!(pinned.state().unwrap().seq, head);
    assert!(pinned.used_pinned_fallback());
    // past the pin its entries are checked again, and refused
    let leave = crate::objects::ChatEntryType::Leave;
    stream.entry(leave, "bob@teapot.com", None, None, 0);
    stream.advance(&mut pinned, 2, head).await.unwrap();
    assert_eq!(pinned.state().unwrap().seq, head);

    let mut stream = Stream::new();
    stream.world.silent = Some(peer("bob@teapot.com"));
    let mut unpinned = ChatReplay::new(chat(), 100);
    assert!(
        stream.advance(&mut unpinned, 1, -1).await.is_err(),
        "no verdict"
    );
    stream.world.asked = 0.into();
    let mut pinned = ChatReplay::new(chat(), 100);
    stream.advance(&mut pinned, 1, head).await.unwrap();
    assert_eq!(pinned.state().unwrap().seq, head);
    assert!(
        pinned.used_pinned_fallback(),
        "the caller must compare the pin"
    );
    assert_eq!(stream.world.asked.into_inner(), 1, "asked once");
    assert!(pinned.take_unreachable().is_some());
}

#[tokio::test]
async fn authors_of_deleted_accounts_are_labelled() {
    let gone = "bob@teapot.com";
    let mut stream = Stream::new();
    stream.world.gone = Some(peer(gone));
    let kind = ChatMessageType::Message;
    let mut content = said("Hello").unwrap();
    content.mentions = vec![peer("alice@coffee.com")];
    let content = Some(content);
    let first = stream.send(gone, kind, None, content.clone(), None, None);
    let view = stream.view(first).await.unwrap();
    assert_eq!(view.author, Some(AuthorStatus::Unconfirmed));
    // what nobody proves is its words alone
    let inert = view.content.unwrap();
    assert_eq!(inert.plain_text().as_deref(), Some("Hello"));
    assert!(inert.mentions.is_empty());

    // another member cannot vouch for the key, only the account's own records do
    let vouched = Some(standing(&peer(gone), stream.key(gone)));
    let other = "alice@coffee.com";
    stream.send(other, kind, None, content.clone(), None, vouched.clone());
    let view = stream.view(first).await.unwrap();
    assert_eq!(view.author, Some(AuthorStatus::Unconfirmed));
    stream.send(gone, kind, None, content.clone(), None, vouched);
    let view = stream.view(first).await.unwrap();
    assert_eq!(view.author, Some(AuthorStatus::Deleted));
    assert_eq!(view.content.unwrap().mentions.len(), 1);

    // a key nothing vouches for changes nothing
    let forger = SigningKeyPair::generate();
    let changes = [
        (ChatMessageType::Edit, said("Changed")),
        (ChatMessageType::Delete, None),
    ];
    for (kind, content) in changes {
        stream.send(gone, kind, Some(first), content, Some(&forger), None);
    }
    let view = stream.view(first).await.unwrap();
    assert!(!view.deleted);
    let text = view.content.unwrap().plain_text();
    assert_eq!(text.as_deref(), Some("Hello"));
}

#[tokio::test]
async fn two_members_naming_another_log_show_a_fork() {
    let mut stream = Stream::new();
    let kind = ChatMessageType::Message;
    let other = ChatContent::text("Other log").with_log_head(Some(SpaceLogHead {
        position: 0,
        hash: crate::encoding::Bytes(vec![9; 32]),
    }));
    let alice = "alice@coffee.com";
    let same = stream.send(alice, kind, None, said("Same log"), None, None);
    let differs = stream.send(alice, kind, None, Some(other.clone()), None, None);
    let silent = Some(ChatContent::text("No log"));
    let silent = stream.send(alice, kind, None, silent, None, None);
    let status = |view: Option<ChatMessageView>| view.unwrap().author;
    assert_eq!(
        status(stream.view(same).await),
        Some(AuthorStatus::Verified)
    );
    assert_eq!(
        status(stream.view(differs).await),
        Some(AuthorStatus::WitnessInvalid)
    );
    assert!(stream.view(silent).await.is_none());
    // one member alone may be the one that lies
    for (author, forked) in [(alice, false), ("bob@teapot.com", true)] {
        stream.send(author, kind, None, Some(other.clone()), None, None);
        let mut replay = ChatReplay::new(chat(), 100);
        stream.advance(&mut replay, 1, -1).await.unwrap();
        assert_eq!(replay.is_forked(), forked);
    }
}

#[test]
fn a_named_head_vouches_for_what_came_before() {
    let (space, owner) = (chat(), peer("alice@coffee.com"));
    let phone = SigningKeyPair::generate();
    let mut state = ChatState::empty(&space);
    let mut log = vec![];
    for i in 0..4 {
        let create = i == 0;
        let kind = if create {
            crate::objects::ChatEntryType::Create
        } else {
            crate::objects::ChatEntryType::Settings
        };
        let entry = ChatEntry::create_committed(
            &space,
            (!create).then_some(&state),
            kind,
            &owner,
            None,
            None,
            vec![],
            Some(crate::objects::ChatSettings::private_group(
                &format!("Title {i}"),
                None,
            )),
            None,
            0,
            if create {
                crate::crypto::spaces::epoch_keys(1, phone.public_key(), phone.public_key())
            } else {
                vec![]
            },
            &phone,
        );
        state = state.apply(&entry).unwrap();
        log.push(entry);
    }
    let session = |added: i64, head: [u8; 32], compromised: bool| AccountSession {
        signing_key: phone.public_key().clone(),
        kex_key: None,
        added,
        revoked: crate::protocol::now_ms(),
        status: crate::objects::SessionStatus::Revoked,
        blocks_head: None,
        revocations_head: None,
        compromised,
        space_heads: vec![crate::encoding::Bytes(head.to_vec())],
    };
    let covered = |log: &[ChatEntry], session: &AccountSession| -> Vec<bool> {
        let mut vouchers = SpaceVouchers::default();
        log.iter()
            .map(|e| vouchers.covers(&space, e, session, log.iter()))
            .collect()
    };
    let head = |at: usize, hash: usize| space_head(&space, log[at].seq, &log[hash].hash());
    assert_eq!(
        covered(&log, &session(1, head(2, 2), true)),
        [true, true, true, false]
    );
    assert_eq!(covered(&log, &session(1, head(2, 3), true)), [false; 4]);
    assert_eq!(covered(&log, &session(1, log[3].hash(), true)), [false; 4]);
    assert_eq!(covered(&log, &session(1, head(3, 3), false)), [false; 4]);
    let elsewhere = SpaceAddress::parse("#other@coffee.com").unwrap();
    let elsewhere = space_head(&elsewhere, log[3].seq, &log[3].hash());
    assert_eq!(covered(&log, &session(1, elsewhere, true)), [false; 4]);
    // a log with a hole is covered down to the hole
    let holed = [log[0].clone(), log[2].clone(), log[3].clone()];
    assert_eq!(
        covered(&holed, &session(1, head(3, 3), true)),
        [false, true, true]
    );
    // nothing before the session was added
    let later = log[3].time + 3_600_000;
    assert_eq!(covered(&log, &session(later, head(3, 3), true)), [false; 4]);
}

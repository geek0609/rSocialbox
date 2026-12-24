use crate::error::{Error, Result};

/// The protocol version (`major.minor`).
pub const VERSION: &str = "1.0";
/// The `v` value of the DNS record.
pub const DNS_VERSION: &str = "sb";
/// The DNS name prefix of the Socialbox TXT record.
pub const DNS_PREFIX: &str = "_socialbox.";
/// The preamble a raw TCP client sends after connecting.
pub const TCP_PREAMBLE: &[u8] = b"SBX";
/// The HTTP path of the WebSocket transport.
pub const WEBSOCKET_PATH: &str = "/ws";
/// The WebSocket subprotocol a client asks for.
pub const WEBSOCKET_SUBPROTOCOL: &str = "socialbox.sb";
/// The content type of sealed envelope bodies over HTTP.
pub const CONTENT_TYPE_SEALED: &str = "application/vnd.socialbox.sealed";
/// The content type of JSON bodies over HTTP.
pub const CONTENT_TYPE_JSON: &str = "application/json";
/// The username servers use when acting as clients.
pub const HOST_USERNAME: &str = "host";

/// Parses `major.minor` into two bytes.
///
/// # Errors
///
/// Fails when the text is not two numbers of one to three digits joined by a dot, or a number passes 255.
pub fn parse_version(version: &str) -> Result<(u8, u8)> {
    let (major, minor) = version
        .split_once('.')
        .ok_or_else(|| Error::invalid(format!("invalid version '{version}'")))?;
    let part = |p: &str| {
        if p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::invalid(format!("invalid version '{version}'")));
        }
        p.parse::<u8>()
            .map_err(|_| Error::invalid(format!("invalid version '{version}'")))
    };
    Ok((part(major)?, part(minor)?))
}

/// Whether another version interoperates with this one (same major).
#[must_use]
pub fn is_compatible(version: &str) -> bool {
    matches!((parse_version(version), parse_version(VERSION)), (Ok((a, _)), Ok((b, _))) if a == b)
}

/// Domain-separation labels, each prefixed with `SB `.
pub mod label {
    /// A standing statement signed by a host key.
    pub const STANDING: &str = "SB standing";
    /// A session's statement that it came to another domain.
    pub const VISIT: &str = "SB visit";
    /// A transparency tree head signed by a host key.
    pub const TRANSPARENCY_HEAD: &str = "SB transparency-head";
    /// An account's key in a domain's transparency map.
    pub const TRANSPARENCY_KEY: &str = "SB transparency-key";
    /// An account's value in a domain's transparency map, its account log head.
    pub const TRANSPARENCY_VALUE: &str = "SB transparency-value";
    /// A leaf of a domain's transparency history, one map root.
    pub const TRANSPARENCY_EPOCH: &str = "SB transparency-epoch";
    /// An entry of an account log, signed by the account key.
    pub const ACCOUNT_LOG_ENTRY: &str = "SB account-log-entry";
    /// What a compromised session's revocation names a space's log head by, which tells nothing without the space's
    /// address.
    pub const SPACE_HEAD: &str = "SB space-head";
    /// Chains what a member read of a private space's log.
    pub const SPACE_STREAM: &str = "SB space-stream";
    /// An account's identity, the hash of its genesis entry's hash, which never changes when the account moves.
    pub const ACCOUNT_ID: &str = "SB account-id";
    /// A host key endorsed by another host key.
    pub const HOST_KEY_ENDORSEMENT: &str = "SB host-key-endorsement";
    /// The signed server information.
    pub const SERVER_INFORMATION: &str = "SB server-information";
    /// A detached content signature.
    pub const CONTENT_SIGNATURE: &str = "SB content-signature";
    /// A proof of work answering a registration challenge.
    pub const PROOF_OF_WORK: &str = "SB proof-of-work";
    /// A proof of work that refills a spent budget.
    pub const REFILL: &str = "SB refill";
    /// A file key wrapped under a password or a secret key.
    pub const FILE_KEY: &str = "SB file-key";
    /// A sealed section of a Socialbox file.
    pub const FILE_SECTION: &str = "SB file-section";
    /// The owner prefix of a file identifier.
    pub const FILE_OWNER: &str = "SB file-owner";
    /// The key an account's archives are encrypted under, derived from its root secret.
    pub const ARCHIVE_KEY: &str = "SB archive-key";
    /// The key a server encrypts data with that only it reads back (stored session keys, OTP secrets), derived from
    /// its host key.
    pub const INTERNAL_KEY: &str = "SB internal-key";
    /// The key of the address validation tokens a server hands QUIC clients, derived from its internal key.
    pub const QUIC_TOKEN: &str = "SB quic-token";
    /// The additional data binding a stored OTP secret to its account.
    pub const OTP_SECRET: &str = "SB otp-secret";
    /// The additional data binding a stored reach key to its account.
    pub const REACH_KEY: &str = "SB reach-key";
    /// The additional data binding stored session keys to their session.
    pub const SESSION_KEYS: &str = "SB session-keys";
    /// The additional data binding a stored push endpoint to its device.
    pub const PUSH_ENDPOINT: &str = "SB push-endpoint";
    /// The handshake transcript.
    pub const TRANSCRIPT: &str = "SB transcript";
    /// The server's handshake signature.
    pub const SERVER_HELLO: &str = "SB server-hello";
    /// The client's handshake signature.
    pub const CLIENT_FINISH: &str = "SB client-finish";
    /// The account key's signature over a handshake transcript, which a session the account log does not list yet
    /// sends in its finish to show it holds the identity file.
    pub const ACCOUNT_PROOF: &str = "SB account-proof";
    /// The account kex key, derived from the account key's seed.
    pub const ACCOUNT_KEX: &str = "SB account-kex";
    /// The account encryption key of a generation, derived from its vault secret.
    pub const ENCRYPTION_KEY: &str = "SB encryption-key";
    /// The key that seals what a generation keeps only for a while, derived from its vault secret.
    pub const KEEP_KEY: &str = "SB keep-key";
    /// A sync value sealed a second time under a generation's keep key.
    pub const KEPT_VALUE: &str = "SB kept-value";
    /// The vault secret of a bot's generation, derived from its root secret.
    pub const CHAINED_VAULT: &str = "SB chained-vault";
    /// What shows a root secret to be the one a generation of the account log names.
    pub const ROOT_CHECK: &str = "SB root-check";
    /// The key that seals sync records of a generation, derived from its root secret.
    pub const SYNC_KEY: &str = "SB sync-key";
    /// The key that names the head records of the sync store, derived from the first root secret.
    pub const SYNC_INDEX: &str = "SB sync-index";
    /// A key box: the root secrets sealed to a session or to the account kex key.
    pub const ROOT_SECRET: &str = "SB root-secret";
    /// The key and context of a root chain link: the previous generation's root secret sealed under the next one.
    pub const ROOT_CHAIN: &str = "SB root-chain";
    /// The key and context of the sync heads that come with a generation, sealed under its root secret.
    pub const SYNC_HEADS: &str = "SB sync-heads";
    /// The key and context of an epoch chain link of a private space: the previous epoch's member secret sealed under
    /// the next epoch's content key.
    pub const EPOCH_CHAIN: &str = "SB epoch-chain";
    /// The sealed value of a sync record.
    pub const SYNC_RECORD: &str = "SB sync-record";
    /// A generation's key for the digests of collections, and a term of such a digest.
    pub const SYNC_DIGEST: &str = "SB sync-digest";
    /// A session heartbeat, signed by the session inside its sync record.
    pub const HEARTBEAT: &str = "SB heartbeat";
    /// The account key's approval of a change to a second factor.
    pub const FACTOR_CHANGE: &str = "SB factor-change";
    /// The salt and the signing key seed of a password.
    pub const PASSWORD: &str = "SB password";
    /// The key that goes into every password of an account, derived from its account key.
    pub const PASSWORD_KEY: &str = "SB password-key";
    /// An answer for a password, signed for one server, method and session.
    pub const PASSWORD_PROOF: &str = "SB password-proof";
    /// The identifier of a transfer or proxy ticket, which is never sent itself.
    pub const TICKET_ID: &str = "SB ticket-id";
    /// The proof that a request comes from the holder of a ticket, a MAC under the ticket.
    pub const TICKET_REQUEST: &str = "SB ticket-request";
    /// An entry of a server's management log, which names the hash of the one before.
    pub const MANAGEMENT_LOG: &str = "SB management-log";
    /// The client to server session key.
    pub const SESSION_CLIENT_TO_SERVER: &str = "SB session-c2s";
    /// The server to client session key.
    pub const SESSION_SERVER_TO_CLIENT: &str = "SB session-s2c";
    /// The key of a session direction for the next 4,096 sequence numbers, derived from the one before.
    pub const SESSION_EPOCH: &str = "SB session-epoch";
    /// A chunk of a file, sealed under the file's key and bound to the file, its index and whether it is the last.
    pub const FILE_CHUNK: &str = "SB file-chunk";
    /// A private space's display picture, sealed under its own key and bound to its identifier.
    pub const PICTURE: &str = "SB picture";
    /// The message key of one delivery, sealed to the recipient's encryption key.
    pub const INBOX_KEY: &str = "SB inbox-key";
    /// The sealed summary of one delivery.
    pub const INBOX_SUMMARY: &str = "SB inbox-summary";
    /// The sealed body of one delivery.
    pub const INBOX_BODY: &str = "SB inbox-body";
    /// The stamp a sender session signs for one delivery to one recipient.
    pub const INBOX_STAMP: &str = "SB inbox-stamp";
    /// A leaf of a tree of inbox receipts, one accepted delivery.
    pub const INBOX_RECEIPT: &str = "SB inbox-receipt";
    /// The root of a tree of inbox receipts, which a recipient's server signs with its host key once for the
    /// deliveries it accepted together.
    pub const INBOX_RECEIPTS: &str = "SB inbox-receipts";
    /// An entry of a board's log, signed by a member's session.
    pub const BOARD_ENTRY: &str = "SB board-entry";
    /// A post, comment, edit or deletion on a board, signed by its author's session.
    pub const BOARD_ITEM: &str = "SB board-item";
    /// A vote on a board item, signed by the voter's session.
    pub const BOARD_VOTE: &str = "SB board-vote";
    /// The derivation of a private board's name from its first keys.
    pub const BOARD_NAME: &str = "SB board-name";
    /// A private board's member access key, and the proofs made with it.
    pub const BOARD_ACCESS: &str = "SB board-access";
    /// A private board's administrator key.
    pub const BOARD_ADMIN: &str = "SB board-admin";
    /// A private board's owner key, which outlives epochs so the owner can always rekey.
    pub const BOARD_OWNER: &str = "SB board-owner";
    /// The key private board records are sealed under.
    pub const BOARD_CONTENT: &str = "SB board-content";
    /// The key one record of a private board is sealed under, derived from the content key.
    pub const BOARD_RECORD: &str = "SB board-record";
    /// The key typing and call signals of a private board are sealed under, which seals no content.
    pub const BOARD_SIGNAL_KEY: &str = "SB board-signal-key";
    /// The key the slots of a private board's rekey get their tags from, and those tags.
    pub const BOARD_SLOT: &str = "SB board-slot";
    /// Secrets of a private board sealed to one account, in a slot or beside a log entry.
    pub const BOARD_SEAL: &str = "SB board-seal";
    /// The thread id notifications about one topic of one sender stack under.
    pub const NOTIFICATION_THREAD: &str = "SB notification-thread";
    /// The fixed identifiers of the standard inbox folders.
    pub const INBOX_FOLDER: &str = "SB inbox-folder";
    /// A bot's account key, sealed under its server's internal key.
    pub const BOT_KEY: &str = "SB bot-key";
    /// An entry of a group chat's log, signed by a member's session.
    pub const CHAT_ENTRY: &str = "SB chat-entry";
    /// A chat message (or an edit, deletion, reaction or read marker), signed by its author's session.
    pub const CHAT_MESSAGE: &str = "SB chat-message";
    /// The derivation of a private group chat's name from its first keys.
    pub const CHAT_NAME: &str = "SB chat-name";
    /// A private group chat's member access key, and the proofs made with it.
    pub const CHAT_ACCESS: &str = "SB chat-access";
    /// A server's attestation that it forwards a request for one of its users.
    pub const PEER_ATTESTATION: &str = "SB peer-attestation";
    /// A private group chat's administrator key.
    pub const CHAT_ADMIN: &str = "SB chat-admin";
    /// A private group chat's owner key.
    pub const CHAT_OWNER: &str = "SB chat-owner";
    /// The key private group chat records are sealed under.
    pub const CHAT_CONTENT: &str = "SB chat-content";
    /// The key one record of a private group chat is sealed under, derived from the content key.
    pub const CHAT_RECORD: &str = "SB chat-record";
    /// The key typing and call signals of a private group chat are sealed under, which seals no content.
    pub const CHAT_SIGNAL_KEY: &str = "SB chat-signal-key";
    /// The key the slots of a private group chat's rekey get their tags from, and those tags.
    pub const CHAT_SLOT: &str = "SB chat-slot";
    /// Secrets of a private group chat sealed to one account, in a slot or beside a log entry.
    pub const CHAT_SEAL: &str = "SB chat-seal";
    /// An event of a direct chat, sealed under the chat's key.
    pub const CHAT_EVENT: &str = "SB chat-event";
    /// A typing signal of a private or direct chat, sealed under the chat's key.
    pub const CHAT_SIGNAL: &str = "SB chat-signal";
    /// The secret a direct chat's rekey seals to each account, and the next key derived from it and the current one.
    pub const CHAT_REKEY: &str = "SB chat-rekey";
    /// A typing signal of a private or direct chat, signed by a session of who types before it is sealed.
    pub const CHAT_TYPING: &str = "SB chat-typing";
    /// A signal of a device to the devices of a call, signed by the device's session.
    pub const P2P_SIGNAL: &str = "SB p2p-signal";
    /// A broadcast signal of a call, sealed under the scope's key.
    pub const P2P_SEAL: &str = "SB p2p-seal";
    /// A directed signal of a call, sealed to the receiving device's call key.
    pub const P2P_DIRECT: &str = "SB p2p-direct";
    /// A sender's list of the media frames it sealed in a call, signed by the device's session.
    pub const P2P_MEDIA: &str = "SB p2p-media";
    /// A public chat's roster event (someone joined or left), signed by its origin's host key.
    pub const CHAT_ROSTER: &str = "SB chat-roster";
    /// A join or leave of a public chat's roster, signed by the member.
    pub const CHAT_ROSTER_CHANGE: &str = "SB chat-roster-change";
    /// An entry of an account's block list or grant revocation list, signed by one of its sessions.
    pub const RELATIONSHIP_ENTRY: &str = "SB relationship-entry";
    /// A trust grant an account hands to a peer, signed by one of its sessions.
    pub const TRUST_GRANT: &str = "SB trust-grant";
    /// The per-account key a server derives to blind the addresses an account blocks.
    pub const BLOCK_SALT: &str = "SB block-salt";
    /// The token of a reach pass, a MAC under the account's reach key.
    pub const REACH_PASS: &str = "SB reach-pass";
    /// The scope of a pass that works in one thread only, which tells the server nothing of the thread.
    pub const REACH_SCOPE: &str = "SB reach-scope";
    /// The token of a scoped pass, a MAC under the token of the pass it was made from.
    pub const REACH_SHARE: &str = "SB reach-share";
    /// The expansion of a key encapsulation seed into its ML-KEM seed and X25519 private key.
    pub const KEM_SEED: &str = "SB kem-seed";
    /// The combination of the ML-KEM and X25519 shared secrets of a hybrid key encapsulation.
    pub const HYBRID_KEM: &str = "SB hybrid-kem";
    /// The hash of an invitation code, the only form a server stores it in.
    pub const INVITATION: &str = "SB invitation";
    /// Seals what a linking device answers a new install.
    pub const LINK: &str = "SB link";
}

/// Protocol constants, fixed for everyone. Times are in milliseconds and sizes in bytes.
pub mod constant {
    const HOUR_MS: i64 = 3_600_000;
    const DAY_MS: i64 = 24 * HOUR_MS;

    /// RPC messages one envelope carries.
    pub const MAX_MESSAGES: usize = 128;
    /// Calls one batch carries, leaving room for the acknowledgements sent beside them.
    pub const MAX_BATCH_SIZE: usize = MAX_MESSAGES / 2;
    /// How far two clocks may be apart.
    pub const MAX_CLOCK_SKEW_MS: i64 = 60_000;
    /// How long a standing statement may live.
    pub const MAX_STANDING_LIFETIME_MS: i64 = 600_000;
    /// How long the recovery key may still replace an entry the account key signed, after a server stored it.
    pub const OVERRIDE_WINDOW_MS: i64 = 14 * DAY_MS;
    /// How long a handshake may take.
    pub const HANDSHAKE_TIMEOUT_MS: i64 = 30_000;
    /// The age of transport keys at which a client renews its session.
    pub const SESSION_RENEWAL_MS: i64 = DAY_MS;
    /// How long a server keeps the transport keys of one handshake.
    pub const TRANSPORT_KEY_LIFETIME_MS: i64 = 7 * DAY_MS;
    /// How long a session's visit counts at its home server.
    pub const VISIT_LIFETIME_MS: i64 = 7 * DAY_MS;
    /// How far back a server takes envelopes and ticket numbers.
    pub const REPLAY_WINDOW: i64 = 1024;
    /// How far back the client accepts server envelopes behind the newest one, one epoch.
    pub const SERVER_WINDOW: i64 = 4_096;
    /// The plaintext size of a file chunk.
    pub const FILES_CHUNK_SIZE: i64 = 4 * 1024 * 1024;
    /// The smallest side of a display picture.
    pub const PICTURE_MIN_DIMENSION: i64 = 64;
    /// Aliases one message speaks for.
    pub const MAX_ALIASES: usize = 50;
    /// Deliveries one server sends another in one call.
    pub const INBOX_MAX_DELIVERIES: usize = 32;
    /// The largest sealed summary of a message.
    pub const INBOX_MAX_SUMMARY_SIZE: usize = 16 * 1024 + 28;
    /// Longest note of a contact request.
    pub const CONTACT_REQUEST_MAX_NOTE: usize = 500;
    /// Longest title of a space.
    pub const SPACE_MAX_TITLE: usize = 300;
    /// Longest description of a space.
    pub const SPACE_MAX_DESCRIPTION: usize = 10_000;
    /// The Auto Cleanup of a space that sets none.
    pub const SPACE_DEFAULT_CLEANUP_MS: i64 = 14 * DAY_MS;
    /// Longest title of a post.
    pub const BOARDS_MAX_TITLE: usize = 500;
    /// Longest text of a post or comment.
    pub const BOARDS_MAX_TEXT: usize = 200_000;
    /// Items a post or comment shares.
    pub const BOARDS_MAX_MEDIA: usize = 50;
    /// Changes one reader follows in one call.
    pub const BOARDS_MAX_CHANGES: usize = 64;
    /// Longest text of a chat message.
    pub const CHATS_MAX_TEXT: usize = 65_536;
    /// Items a chat message shares.
    pub const CHATS_MAX_FILES: usize = 50;
    /// Accounts a chat message mentions.
    pub const CHATS_MAX_MENTIONS: usize = 200;
    /// How long somebody shows as typing.
    pub const CHATS_TYPING_TTL_MS: i64 = 6_000;
    /// How long a server remembers a direct chat event to deliver it once.
    pub const CHATS_DEDUP_WINDOW_MS: i64 = DAY_MS;
    /// Elements of one marked up text.
    pub const MARKUP_MAX_ELEMENTS: usize = 2_000;
    /// Entries of one account log.
    pub const ACCOUNT_LOG_MAX_ENTRIES: i64 = 4_096;
    /// The last entries of an account log, which only the account key and the recovery key may sign.
    pub const ACCOUNT_LOG_RESERVED: i64 = 1_024;
    /// Active sessions of one account.
    pub const ACCOUNT_MAX_SESSIONS: usize = 64;
    /// Entries of one board's or chat's governance log.
    pub const SPACE_LOG_MAX_ENTRIES: i64 = 1_000_000;
    /// Key slots one call stores.
    pub const SPACE_KEYS_MAX_SLOTS: usize = 1_024;
    /// How long an origin keeps the key slots of an epoch.
    pub const SPACE_KEYS_RETENTION_MS: i64 = 90 * DAY_MS;
    /// Members of a private space.
    pub const MAX_PRIVATE_MEMBERS: usize = 5_000;
    /// Refills a client works for at one server in 12 hours.
    pub const MAX_REFILLS: usize = 4;
    /// How old signed server information may be.
    pub const SERVER_INFO_MAX_AGE_MS: i64 = 7 * DAY_MS;
    /// The largest frame, and so the largest envelope.
    pub const MAX_FRAME_SIZE: usize = 8 * 1024 * 1024;
    /// The largest sealed content of a message, record or item.
    pub const MAX_CONTENT_SIZE: usize = 2 * 1024 * 1024 + 28;
    /// Entries of one page.
    pub const MAX_PAGE: i64 = 500;
    /// Recipients of one message.
    pub const MAX_RECIPIENTS: usize = 500;
    /// Streams one session subscribes to.
    pub const UPDATES_MAX_STREAMS: usize = 128;
    /// Records one sync call writes or reads.
    pub const SYNC_MAX_BATCH: usize = 100;
    /// Threads one call mutes or lists.
    pub const NOTIFICATIONS_MAX_BATCH: usize = 100;
    /// The largest display picture.
    pub const MAX_PICTURE_SIZE: i64 = 256 * 1024;
    /// The largest side of a display picture.
    pub const MAX_PICTURE_DIMENSION: i64 = 1_024;
    /// Frames of an animated display picture.
    pub const MAX_PICTURE_FRAMES: i64 = 120;
    /// How long an animated display picture plays.
    pub const MAX_PICTURE_DURATION_MS: i64 = 10_000;
    /// Pixels of a display picture over all frames.
    pub const MAX_PICTURE_PIXELS: i64 = 16 * 1024 * 1024;
    /// The largest signal of a call, and the largest value of a provisioning mailbox.
    pub const P2P_MAX_SIGNAL: usize = 65_536;
    /// How long a call rings.
    pub const P2P_RING_TTL_MS: i64 = 45_000;
    /// How often a device in a group call says that it is there.
    pub const P2P_HEARTBEAT_MS: i64 = 15_000;
    /// How far the time of an approved action may be from the server's clock.
    pub const ACTION_TIME_WINDOW_MS: i64 = 300_000;
    /// How long servers try to deliver a message.
    pub const INBOX_DELIVERY_LIFETIME_MS: i64 = 5 * DAY_MS;
    /// The longest retention an account may choose for its inbox.
    pub const INBOX_MAX_RETENTION_MS: i64 = 3_650 * DAY_MS;
    /// How long a device alert is held.
    pub const ALERTS_LIFETIME_MS: i64 = DAY_MS;
    /// How long a device counts as active without connecting.
    pub const DEVICE_IDLE_MS: i64 = 7 * DAY_MS;
    /// The age a session needs to erase its account.
    pub const ERASE_SESSION_AGE_MS: i64 = 7 * DAY_MS;
    /// How long an erasure waits.
    pub const ERASE_GRACE_MS: i64 = 14 * DAY_MS;
    /// How long an erased account's name stays taken.
    pub const ERASE_NAME_HOLD_MS: i64 = 90 * DAY_MS;
    /// How long a transfer ticket lives.
    pub const TRANSFER_TICKET_LIFETIME_MS: i64 = HOUR_MS;
    /// How long a proxy ticket lives.
    pub const PROXY_TICKET_LIFETIME_MS: i64 = HOUR_MS;
    /// Hotlinks to other origins one piece of content resolves when the user taps them.
    pub const MAX_RESOLVES_PER_CONTENT: usize = 8;
    /// The highest proof-of-work difficulty a client answers.
    pub const MAX_PROOF_OF_WORK_BITS: u32 = 28;
}

/// A server property: its name, bounds and default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerProperty {
    /// The property's name on the wire.
    pub name: &'static str,
    /// The lowest value a server may set.
    pub min: i64,
    /// The highest value a server may set.
    pub max: i64,
    /// Default when not advertised.
    pub default: i64,
    /// Whether the property is a boolean.
    pub boolean: bool,
}

const fn prop(name: &'static str, min: i64, max: i64, default: i64) -> ServerProperty {
    ServerProperty {
        name,
        min,
        max,
        default,
        boolean: false,
    }
}

#[allow(missing_docs)]
impl ServerProperty {
    pub const MAX_FILE_SIZE: Self = prop("max_file_size", 1024 * 1024, 512 << 30, 16 << 30);
    pub const MAX_TRANSFERS: Self = prop("max_transfers", 1, 1_024, 16);
    pub const SESSION_LIFETIME: Self = prop(
        "session_lifetime",
        7 * 24 * 3_600_000,
        365 * 24 * 3_600_000,
        14 * 24 * 3_600_000,
    );
    pub const P2P_MAX_PARTICIPANTS: Self = prop("p2p_max_participants", 2, 10_000, 200);
    pub const P2P_THIRD_PARTY_RELAY: Self = ServerProperty {
        name: "p2p_third_party_relay",
        min: 0,
        max: 1,
        default: 0,
        boolean: true,
    };
    pub const IMPORTS: Self = ServerProperty {
        name: "imports",
        min: 0,
        max: 1,
        default: 1,
        boolean: true,
    };
    pub const REGISTRATION: Self = ServerProperty {
        name: "registration",
        min: 0,
        max: 1,
        default: 0,
        boolean: true,
    };
    pub const BOARDS_REMOTE_CREATE: Self = ServerProperty {
        name: "boards_remote_create",
        min: 0,
        max: 1,
        default: 0,
        boolean: true,
    };
    pub const CHATS_REMOTE_CREATE: Self = ServerProperty {
        name: "chats_remote_create",
        min: 0,
        max: 1,
        default: 0,
        boolean: true,
    };
    pub const REGISTRATION_INVITATION: Self = ServerProperty {
        name: "registration_invitation",
        min: 0,
        max: 1,
        default: 0,
        boolean: true,
    };
    pub const PRIVATE_SPACES: Self = ServerProperty {
        name: "private_spaces",
        min: 0,
        max: 1,
        default: 1,
        boolean: true,
    };
    /// Whether every account may create invitation codes while registration is off.
    pub const MEMBER_INVITATIONS: Self = ServerProperty {
        name: "member_invitations",
        min: 0,
        max: 1,
        default: 0,
        boolean: true,
    };

    /// Every property this version defines.
    pub const ALL: [Self; 12] = [
        Self::MAX_FILE_SIZE,
        Self::MAX_TRANSFERS,
        Self::SESSION_LIFETIME,
        Self::P2P_MAX_PARTICIPANTS,
        Self::P2P_THIRD_PARTY_RELAY,
        Self::REGISTRATION,
        Self::REGISTRATION_INVITATION,
        Self::IMPORTS,
        Self::BOARDS_REMOTE_CREATE,
        Self::CHATS_REMOTE_CREATE,
        Self::PRIVATE_SPACES,
        Self::MEMBER_INVITATIONS,
    ];

    /// A known property by name.
    #[must_use]
    pub fn by_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.name == name)
    }
}

/// Envelope types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EnvelopeType {
    /// RPC messages, either way.
    Messages = 1,
    /// The handshake's last step.
    Finish = 2,
}

impl EnvelopeType {
    /// The type of a header byte.
    #[must_use]
    pub fn from_u8(value: u8) -> Option<Self> {
        Some(match value {
            1 => Self::Messages,
            2 => Self::Finish,
            _ => return None,
        })
    }

    /// The lower-case name used in the `Socialbox-Envelope` HTTP header.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Messages => "messages",
            Self::Finish => "finish",
        }
    }

    /// The type of a `Socialbox-Envelope` header value.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        [Self::Messages, Self::Finish]
            .into_iter()
            .find(|t| t.name() == name)
    }
}

/// The RPC interfaces: the bootstrap `Session`, one per function set at `base | (index + 1)`, and the client's update
/// listener.
#[allow(missing_docs)]
pub mod interface {
    pub const CORE: u64 = 0xb5a0_c0de_0000_0001;
    pub const FILES: u64 = 0xb5a0_c0de_0000_0002;
    pub const INBOX: u64 = 0xb5a0_c0de_0000_0003;
    pub const BOARDS: u64 = 0xb5a0_c0de_0000_0004;
    pub const CHATS: u64 = 0xb5a0_c0de_0000_0005;
    pub const PROXY: u64 = 0xb5a0_c0de_0000_0006;
    pub const BOTS: u64 = 0xb5a0_c0de_0000_0007;
    pub const REPORTS: u64 = 0xb5a0_c0de_0000_0008;
    pub const MANAGEMENT: u64 = 0xb5a0_c0de_0000_0009;
    pub const P2P: u64 = 0xb5a0_c0de_0000_000a;
    pub const SESSION: u64 = 0xb5a0_c0de_0000_0100;
    pub const UPDATE_LISTENER: u64 = 0xb5a0_c0de_0000_0101;

    /// The function sets by name.
    pub const FUNCTION_SETS: [(&str, u64); 10] = [
        ("core", CORE),
        ("files", FILES),
        ("inbox", INBOX),
        ("boards", BOARDS),
        ("chats", CHATS),
        ("proxy", PROXY),
        ("bots", BOTS),
        ("reports", REPORTS),
        ("management", MANAGEMENT),
        ("p2p", P2P),
    ];

    /// The ordinal of a function set's capability on `Session` (its index).
    #[must_use]
    pub fn ordinal(interface: u64) -> u16 {
        (interface - CORE) as u16
    }
}

/// HTTP request modes (`Socialbox-Mode`).
#[allow(missing_docs)]
pub mod mode {
    pub const RPC: &str = "rpc";
    pub const DATA: &str = "data";
    pub const PROXY: &str = "proxy";
}

/// Frame types of the streaming transports.
#[allow(missing_docs)]
pub mod frame {
    pub const HELLO: u8 = 0x01;
    pub const HELLO_REPLY: u8 = 0x02;
    pub const ENVELOPE: u8 = 0x03;
    pub const ERROR: u8 = 0x04;
    pub const PING: u8 = 0x05;
    pub const PONG: u8 = 0x06;
    pub const INFO: u8 = 0x07;
    pub const INFO_REPLY: u8 = 0x08;
}

/// HTTP header names.
#[allow(missing_docs)]
pub mod header {
    pub const VERSION: &str = "Socialbox-Version";
    pub const ENVELOPE: &str = "Socialbox-Envelope";
    pub const SESSION: &str = "Socialbox-Session";
    pub const SEQUENCE: &str = "Socialbox-Sequence";
    pub const MODE: &str = "Socialbox-Mode";
    pub const WAIT: &str = "Socialbox-Wait";
    pub const PROXY_MODE: &str = "Socialbox-Proxy-Mode";
    pub const TIMESTAMP: &str = "Socialbox-Timestamp";
    pub const ERROR: &str = "Socialbox-Error";
    pub const RETRY_AFTER: &str = "Retry-After";
    pub const TICKET: &str = "Socialbox-Ticket";
    pub const REQUEST: &str = "Socialbox-Request";
    pub const BODY_HASH: &str = "Socialbox-Body-Hash";
    pub const PROOF: &str = "Socialbox-Proof";
    pub const CHUNK: &str = "Socialbox-Chunk";
    pub const PROXY_TICKET: &str = "Socialbox-Proxy-Ticket";
    pub const PROXY_REQUEST: &str = "Socialbox-Proxy-Request";
    pub const PROXY_BODY_HASH: &str = "Socialbox-Proxy-Body-Hash";
    pub const PROXY_PROOF: &str = "Socialbox-Proxy-Proof";
    pub const PROXY_PATH: &str = "Socialbox-Proxy-Path";
    pub const PEER: &str = "Socialbox-Peer";
}

/// The transports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum TransportType {
    /// Frames over raw TCP, after the `SBX` preamble.
    #[serde(rename = "tcp")]
    Tcp,
    /// One frame per binary WebSocket message.
    #[serde(rename = "ws")]
    WebSocket,
    /// One request per call, over HTTP/1.1 or HTTP/2.
    #[serde(rename = "http")]
    Http,
    /// HTTP/3 over QUIC: the same requests as HTTP, never falling back to TCP.
    #[serde(rename = "h3")]
    Http3,
}

impl TransportType {
    /// Whether the transport pushes events.
    #[must_use]
    pub fn is_streaming(self) -> bool {
        !matches!(self, Self::Http | Self::Http3)
    }

    /// The transport's name on the wire.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::WebSocket => "ws",
            Self::Http => "http",
            Self::Http3 => "h3",
        }
    }
}

/// The current time in milliseconds since the epoch.
#[must_use]
pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(parse_version("1.0").unwrap(), (1, 0));
        assert!(
            parse_version("1").is_err()
                && parse_version("256.0").is_err()
                && parse_version("1.x").is_err()
        );
        assert!(is_compatible("1.7") && !is_compatible("2.0"));
    }
}

/// RPC method names, of the core and the function sets.
pub mod method {
    #[allow(missing_docs)]
    pub const PING: &str = "ping";
    #[allow(missing_docs)]
    pub const SERVER_GET_INFO: &str = "serverGetInfo";
    #[allow(missing_docs)]
    pub const SESSIONS_LIST_METHODS: &str = "sessionsListMethods";
    #[allow(missing_docs)]
    pub const ACCOUNTS_GET_SELF: &str = "accountsGetSelf";
    #[allow(missing_docs)]
    pub const SESSIONS_GET_STATE: &str = "sessionsGetState";
    #[allow(missing_docs)]
    pub const SESSIONS_CLOSE: &str = "sessionsClose";
    #[allow(missing_docs)]
    pub const PEERS_RESOLVE: &str = "peersResolve";
    #[allow(missing_docs)]
    pub const PEERS_RESOLVE_MANY: &str = "peersResolveMany";
    #[allow(missing_docs)]
    pub const ACCOUNTS_GET_LOG: &str = "accountsGetLog";
    #[allow(missing_docs)]
    pub const SIGNATURES_VERIFY: &str = "signaturesVerify";
    #[allow(missing_docs)]
    pub const ACCOUNTS_GET_STANDING: &str = "accountsGetStanding";
    /// The method `transparencyGetProof`.
    pub const TRANSPARENCY_GET_PROOF: &str = "transparencyGetProof";
    /// The method `transparencyGetConsistency`.
    pub const TRANSPARENCY_GET_CONSISTENCY: &str = "transparencyGetConsistency";
    #[allow(missing_docs)]
    pub const BLOCKS_PUT: &str = "blocksPut";
    #[allow(missing_docs)]
    pub const BLOCKS_LIST: &str = "blocksList";
    #[allow(missing_docs)]
    pub const GRANTS_REVOKE: &str = "grantsRevoke";
    #[allow(missing_docs)]
    pub const GRANTS_LIST: &str = "grantsList";
    #[allow(missing_docs)]
    pub const RELATIONSHIPS_CHECK: &str = "relationshipsCheck";
    #[allow(missing_docs)]
    pub const DOCUMENTS_GET_TERMS_OF_SERVICE: &str = "documentsGetTermsOfService";
    #[allow(missing_docs)]
    pub const DOCUMENTS_GET_PRIVACY_POLICY: &str = "documentsGetPrivacyPolicy";
    #[allow(missing_docs)]
    pub const DOCUMENTS_GET_COMMUNITY_GUIDELINES: &str = "documentsGetCommunityGuidelines";
    #[allow(missing_docs)]
    pub const DOCUMENTS_ACCEPT_TERMS_OF_SERVICE: &str = "documentsAcceptTermsOfService";
    #[allow(missing_docs)]
    pub const DOCUMENTS_ACCEPT_PRIVACY_POLICY: &str = "documentsAcceptPrivacyPolicy";
    #[allow(missing_docs)]
    pub const DOCUMENTS_ACCEPT_COMMUNITY_GUIDELINES: &str = "documentsAcceptCommunityGuidelines";
    #[allow(missing_docs)]
    pub const SETTINGS_ADD_INFORMATION_FIELD: &str = "settingsAddInformationField";
    #[allow(missing_docs)]
    pub const SETTINGS_UPDATE_INFORMATION_FIELD: &str = "settingsUpdateInformationField";
    #[allow(missing_docs)]
    pub const SETTINGS_UPDATE_INFORMATION_PRIVACY: &str = "settingsUpdateInformationPrivacy";
    #[allow(missing_docs)]
    pub const SETTINGS_DELETE_INFORMATION_FIELD: &str = "settingsDeleteInformationField";
    #[allow(missing_docs)]
    pub const SETTINGS_SET_PICTURE: &str = "settingsSetPicture";
    #[allow(missing_docs)]
    pub const SETTINGS_DELETE_PICTURE: &str = "settingsDeletePicture";
    #[allow(missing_docs)]
    pub const PICTURES_GET: &str = "picturesGet";
    #[allow(missing_docs)]
    pub const SETTINGS_GET_INFORMATION_FIELD: &str = "settingsGetInformationField";
    #[allow(missing_docs)]
    pub const SETTINGS_LIST_INFORMATION_FIELDS: &str = "settingsListInformationFields";
    #[allow(missing_docs)]
    pub const SETTINGS_CHECK_INFORMATION_FIELD: &str = "settingsCheckInformationField";
    #[allow(missing_docs)]
    pub const SETTINGS_SET_PASSWORD: &str = "settingsSetPassword";
    #[allow(missing_docs)]
    pub const SETTINGS_UPDATE_PASSWORD: &str = "settingsUpdatePassword";
    #[allow(missing_docs)]
    pub const SETTINGS_DELETE_PASSWORD: &str = "settingsDeletePassword";
    #[allow(missing_docs)]
    pub const SETTINGS_SET_OTP: &str = "settingsSetOtp";
    #[allow(missing_docs)]
    pub const SETTINGS_DELETE_OTP: &str = "settingsDeleteOtp";
    #[allow(missing_docs)]
    pub const ACCOUNTS_APPEND_LOG: &str = "accountsAppendLog";
    #[allow(missing_docs)]
    pub const ACCOUNTS_IMPORT_LOG: &str = "accountsImportLog";
    #[allow(missing_docs)]
    pub const SETTINGS_GET_REACH: &str = "settingsGetReach";
    #[allow(missing_docs)]
    pub const SETTINGS_SET_REACH: &str = "settingsSetReach";
    #[allow(missing_docs)]
    pub const SETTINGS_LIST_SESSIONS: &str = "settingsListSessions";
    #[allow(missing_docs)]
    pub const VERIFICATION_AUTHENTICATE_PASSWORD: &str = "verificationAuthenticatePassword";
    #[allow(missing_docs)]
    pub const VERIFICATION_AUTHENTICATE_OTP: &str = "verificationAuthenticateOtp";
    #[allow(missing_docs)]
    pub const VERIFICATION_SOLVE_PROOF_OF_WORK: &str = "verificationSolveProofOfWork";
    #[allow(missing_docs)]
    pub const SYNC_PUT: &str = "syncPut";
    #[allow(missing_docs)]
    pub const SYNC_GET: &str = "syncGet";
    #[allow(missing_docs)]
    pub const SYNC_LIST: &str = "syncList";
    #[allow(missing_docs)]
    pub const SYNC_GET_KEY_BOX: &str = "syncGetKeyBox";
    #[allow(missing_docs)]
    pub const NOTIFICATIONS_MUTE: &str = "notificationsMute";
    #[allow(missing_docs)]
    pub const NOTIFICATIONS_LIST_MUTED: &str = "notificationsListMuted";
    #[allow(missing_docs)]
    pub const SPACES_CREATE: &str = "spacesCreate";
    #[allow(missing_docs)]
    pub const SPACES_PUT_RECORDS: &str = "spacesPutRecords";
    #[allow(missing_docs)]
    pub const SPACES_GET_RECORDS: &str = "spacesGetRecords";
    #[allow(missing_docs)]
    pub const SPACES_REKEY: &str = "spacesRekey";
    #[allow(missing_docs)]
    pub const SPACES_DELETE_RECORDS: &str = "spacesDeleteRecords";
    #[allow(missing_docs)]
    pub const SPACES_SET_OWNER_KEY: &str = "spacesSetOwnerKey";
    #[allow(missing_docs)]
    pub const SPACES_SET_POLICY: &str = "spacesSetPolicy";
    #[allow(missing_docs)]
    pub const SPACES_GET_USAGE: &str = "spacesGetUsage";
    #[allow(missing_docs)]
    pub const SPACES_DELETE: &str = "spacesDelete";
    #[allow(missing_docs)]
    pub const ACCOUNTS_GET_USAGE: &str = "accountsGetUsage";
    #[allow(missing_docs)]
    pub const ACCOUNTS_REQUEST_CLEANUP: &str = "accountsRequestCleanup";
    #[allow(missing_docs)]
    pub const UPDATES_POLL: &str = "updatesPoll";
    #[allow(missing_docs)]
    pub const UPDATES_SET: &str = "updatesSet";
    #[allow(missing_docs)]
    pub const UPDATES_SUBSCRIBE: &str = "updatesSubscribe";
    #[allow(missing_docs)]
    pub const UPDATES_UNSUBSCRIBE: &str = "updatesUnsubscribe";
    #[allow(missing_docs)]
    pub const SETTINGS_ERASE_ACCOUNT: &str = "settingsEraseAccount";
    #[allow(missing_docs)]
    pub const SETTINGS_CANCEL_ERASE: &str = "settingsCancelErase";
    #[allow(missing_docs)]
    pub const SETTINGS_GET_ERASE: &str = "settingsGetErase";
    #[allow(missing_docs)]
    pub const VERIFICATION_ANSWER_INVITATION: &str = "verificationAnswerInvitation";
    #[allow(missing_docs)]
    pub const INVITATIONS_CREATE: &str = "invitationsCreate";
    #[allow(missing_docs)]
    pub const INVITATIONS_LIST: &str = "invitationsList";
    #[allow(missing_docs)]
    pub const INVITATIONS_DELETE: &str = "invitationsDelete";
    #[allow(missing_docs)]
    pub const FILES_CREATE: &str = "filesCreate";
    #[allow(missing_docs)]
    pub const FILES_REHOST: &str = "filesRehost";
    #[allow(missing_docs)]
    pub const FILES_GET_UPLOAD: &str = "filesGetUpload";
    #[allow(missing_docs)]
    pub const FILES_COMPLETE: &str = "filesComplete";
    #[allow(missing_docs)]
    pub const FILES_OPEN: &str = "filesOpen";
    /// The method `filesGetInfo`.
    pub const FILES_GET_INFO: &str = "filesGetInfo";
    #[allow(missing_docs)]
    pub const FILES_DELETE: &str = "filesDelete";
    #[allow(missing_docs)]
    pub const FILES_LIST: &str = "filesList";
    #[allow(missing_docs)]
    pub const FILES_GRANT: &str = "filesGrant";
    #[allow(missing_docs)]
    pub const FILES_REVOKE: &str = "filesRevoke";
    #[allow(missing_docs)]
    pub const FILES_LIST_GRANTS: &str = "filesListGrants";
    #[allow(missing_docs)]
    pub const INBOX_SEND: &str = "inboxSend";
    #[allow(missing_docs)]
    pub const INBOX_REQUEST: &str = "inboxRequest";
    #[allow(missing_docs)]
    pub const INBOX_DELIVER: &str = "inboxDeliver";
    #[allow(missing_docs)]
    pub const INBOX_LIST: &str = "inboxList";
    #[allow(missing_docs)]
    pub const INBOX_GET: &str = "inboxGet";
    #[allow(missing_docs)]
    pub const INBOX_DELETE: &str = "inboxDelete";
    #[allow(missing_docs)]
    pub const INBOX_ACK: &str = "inboxAck";
    #[allow(missing_docs)]
    pub const INBOX_LIST_DELIVERIES: &str = "inboxListDeliveries";
    #[allow(missing_docs)]
    pub const INBOX_GET_SETTINGS: &str = "inboxGetSettings";
    #[allow(missing_docs)]
    pub const INBOX_SET_SETTINGS: &str = "inboxSetSettings";
    #[allow(missing_docs)]
    pub const BOARDS_RESOLVE: &str = "boardsResolve";
    #[allow(missing_docs)]
    pub const BOARDS_GET_LOG: &str = "boardsGetLog";
    #[allow(missing_docs)]
    pub const BOARDS_LIST_POSTS: &str = "boardsListPosts";
    #[allow(missing_docs)]
    pub const BOARDS_LIST_COMMENTS: &str = "boardsListComments";
    #[allow(missing_docs)]
    pub const BOARDS_GET_ITEMS: &str = "boardsGetItems";
    #[allow(missing_docs)]
    pub const BOARDS_GET_MY_VOTES: &str = "boardsGetMyVotes";
    #[allow(missing_docs)]
    pub const BOARDS_LIST_DIRECTORY: &str = "boardsListDirectory";
    #[allow(missing_docs)]
    pub const BOARDS_LIST_CHANGES: &str = "boardsListChanges";
    #[allow(missing_docs)]
    pub const BOARDS_CREATE: &str = "boardsCreate";
    #[allow(missing_docs)]
    pub const BOARDS_APPEND: &str = "boardsAppend";
    #[allow(missing_docs)]
    pub const BOARDS_SEND: &str = "boardsSend";
    #[allow(missing_docs)]
    pub const BOARDS_VOTE: &str = "boardsVote";
    #[allow(missing_docs)]
    pub const BOARDS_LIST_FILES: &str = "boardsListFiles";
    #[allow(missing_docs)]
    pub const CHATS_CREATE: &str = "chatsCreate";
    #[allow(missing_docs)]
    pub const CHATS_APPEND: &str = "chatsAppend";
    #[allow(missing_docs)]
    pub const CHATS_JOIN: &str = "chatsJoin";
    #[allow(missing_docs)]
    pub const CHATS_REQUEST_JOIN: &str = "chatsRequestJoin";
    #[allow(missing_docs)]
    pub const CHATS_LIST_REQUESTS: &str = "chatsListRequests";
    #[allow(missing_docs)]
    pub const CHATS_DELETE_REQUEST: &str = "chatsDeleteRequest";
    #[allow(missing_docs)]
    pub const CHATS_LEAVE: &str = "chatsLeave";
    #[allow(missing_docs)]
    pub const CHATS_SEND: &str = "chatsSend";
    #[allow(missing_docs)]
    pub const CHATS_LIST_HISTORY: &str = "chatsListHistory";
    #[allow(missing_docs)]
    pub const CHATS_GET_MESSAGES: &str = "chatsGetMessages";
    #[allow(missing_docs)]
    pub const CHATS_LIST_CHANGES: &str = "chatsListChanges";
    #[allow(missing_docs)]
    pub const CHATS_RESOLVE: &str = "chatsResolve";
    #[allow(missing_docs)]
    pub const CHATS_GET_LOG: &str = "chatsGetLog";
    #[allow(missing_docs)]
    pub const CHATS_LIST_DIRECTORY: &str = "chatsListDirectory";
    #[allow(missing_docs)]
    pub const CHATS_LIST_MEMBERS: &str = "chatsListMembers";
    #[allow(missing_docs)]
    pub const CHATS_LIST_FILES: &str = "chatsListFiles";
    #[allow(missing_docs)]
    pub const CHATS_SIGNAL: &str = "chatsSignal";
    #[allow(missing_docs)]
    pub const CHATS_OPEN_DIRECT: &str = "chatsOpenDirect";
    #[allow(missing_docs)]
    pub const CHATS_CLOSE_DIRECT: &str = "chatsCloseDirect";
    #[allow(missing_docs)]
    pub const CHATS_LIST_DIRECT: &str = "chatsListDirect";
    #[allow(missing_docs)]
    pub const CHATS_SEND_DIRECT: &str = "chatsSendDirect";
    #[allow(missing_docs)]
    pub const CHATS_DELIVER: &str = "chatsDeliver";
    #[allow(missing_docs)]
    pub const CHATS_DELIVER_SIGNAL: &str = "chatsDeliverSignal";
    #[allow(missing_docs)]
    pub const CHATS_ADMIT_DIRECT: &str = "chatsAdmitDirect";
    #[allow(missing_docs)]
    pub const CHATS_ACK: &str = "chatsAck";
    #[allow(missing_docs)]
    pub const PROXY_OPEN: &str = "proxyOpen";
    #[allow(missing_docs)]
    pub const BOTS_CREATE: &str = "botsCreate";
    #[allow(missing_docs)]
    pub const BOTS_LIST: &str = "botsList";
    #[allow(missing_docs)]
    pub const BOTS_GET: &str = "botsGet";
    #[allow(missing_docs)]
    pub const BOTS_UPDATE: &str = "botsUpdate";
    #[allow(missing_docs)]
    pub const BOTS_SET_COMMANDS: &str = "botsSetCommands";
    #[allow(missing_docs)]
    pub const BOTS_ISSUE_KEY: &str = "botsIssueKey";
    #[allow(missing_docs)]
    pub const BOTS_REVOKE_KEY: &str = "botsRevokeKey";
    #[allow(missing_docs)]
    pub const BOTS_DELETE: &str = "botsDelete";
    #[allow(missing_docs)]
    pub const BOTS_PRESS: &str = "botsPress";
    #[allow(missing_docs)]
    pub const SESSIONS_REFILL: &str = "sessionsRefill";
    #[allow(missing_docs)]
    pub const SESSIONS_SET_PUSH: &str = "sessionsSetPush";
    #[allow(missing_docs)]
    pub const REPORTS_CREATE: &str = "reportsCreate";
    #[allow(missing_docs)]
    pub const MANAGEMENT_GET_SERVER: &str = "managementGetServer";
    #[allow(missing_docs)]
    pub const MANAGEMENT_LIST_ACCOUNTS: &str = "managementListAccounts";
    #[allow(missing_docs)]
    pub const MANAGEMENT_GET_ACCOUNT: &str = "managementGetAccount";
    #[allow(missing_docs)]
    pub const MANAGEMENT_LIST_SESSIONS: &str = "managementListSessions";
    #[allow(missing_docs)]
    pub const MANAGEMENT_CLOSE_SESSIONS: &str = "managementCloseSessions";
    #[allow(missing_docs)]
    pub const MANAGEMENT_SET_ACCOUNT_STATUS: &str = "managementSetAccountStatus";
    #[allow(missing_docs)]
    pub const MANAGEMENT_DELETE_ACCOUNT: &str = "managementDeleteAccount";
    #[allow(missing_docs)]
    pub const MANAGEMENT_SET_VERIFIED: &str = "managementSetVerified";
    #[allow(missing_docs)]
    pub const MANAGEMENT_DELETE_INFORMATION_FIELD: &str = "managementDeleteInformationField";
    #[allow(missing_docs)]
    pub const MANAGEMENT_DELETE_PICTURE: &str = "managementDeletePicture";
    #[allow(missing_docs)]
    pub const MANAGEMENT_TRANSFER_BOT: &str = "managementTransferBot";
    #[allow(missing_docs)]
    pub const MANAGEMENT_LIST_SPACES: &str = "managementListSpaces";
    #[allow(missing_docs)]
    pub const MANAGEMENT_WITHHOLD_SPACE: &str = "managementWithholdSpace";
    #[allow(missing_docs)]
    pub const MANAGEMENT_WITHHOLD_ITEM: &str = "managementWithholdItem";
    #[allow(missing_docs)]
    pub const MANAGEMENT_LIST_REPORTS: &str = "managementListReports";
    #[allow(missing_docs)]
    pub const MANAGEMENT_GET_REPORTS: &str = "managementGetReports";
    #[allow(missing_docs)]
    pub const MANAGEMENT_DELETE_REPORTS: &str = "managementDeleteReports";
    #[allow(missing_docs)]
    pub const MANAGEMENT_LIST_LOG: &str = "managementListLog";
    #[allow(missing_docs)]
    pub const MANAGEMENT_BLOCK: &str = "managementBlock";
    #[allow(missing_docs)]
    pub const MANAGEMENT_UNBLOCK: &str = "managementUnblock";
    #[allow(missing_docs)]
    pub const MANAGEMENT_LIST_BLOCKS: &str = "managementListBlocks";
    #[allow(missing_docs)]
    pub const P2P_SIGNAL: &str = "p2pSignal";
    #[allow(missing_docs)]
    pub const P2P_DELIVER_SIGNALS: &str = "p2pDeliverSignals";
    #[allow(missing_docs)]
    pub const P2P_GET_CALL: &str = "p2pGetCall";
    #[allow(missing_docs)]
    pub const P2P_GET_ICE_SERVERS: &str = "p2pGetIceServers";
    /// The method `spacesPutKeys`.
    pub const SPACES_PUT_KEYS: &str = "spacesPutKeys";
    /// The method `spacesGetKeys`.
    pub const SPACES_GET_KEYS: &str = "spacesGetKeys";
    /// The method `verificationAnswerChallenge`.
    pub const VERIFICATION_ANSWER_CHALLENGE: &str = "verificationAnswerChallenge";
    /// The method `spacesGetStandings`.
    pub const SPACES_GET_STANDINGS: &str = "spacesGetStandings";
    /// The method `transparencyGetHead`.
    pub const TRANSPARENCY_GET_HEAD: &str = "transparencyGetHead";
    /// The method `relationshipsImport`.
    pub const RELATIONSHIPS_IMPORT: &str = "relationshipsImport";
    /// The method `invitationsGetAllowance`.
    pub const INVITATIONS_GET_ALLOWANCE: &str = "invitationsGetAllowance";
    /// The method `provisioningPut`.
    pub const PROVISIONING_PUT: &str = "provisioningPut";
    /// The method `provisioningGet`.
    pub const PROVISIONING_GET: &str = "provisioningGet";
    /// The method `inboxDismissAlerts`.
    pub const INBOX_DISMISS_ALERTS: &str = "inboxDismissAlerts";
    /// The method `inboxSendAlert`.
    pub const INBOX_SEND_ALERT: &str = "inboxSendAlert";
    /// The method `managementPromote`.
    pub const MANAGEMENT_PROMOTE: &str = "managementPromote";
    /// The method `managementDemote`.
    pub const MANAGEMENT_DEMOTE: &str = "managementDemote";
    /// The method `managementListAdministrators`.
    pub const MANAGEMENT_LIST_ADMINISTRATORS: &str = "managementListAdministrators";
    /// The method `managementSetRegistration`.
    pub const MANAGEMENT_SET_REGISTRATION: &str = "managementSetRegistration";
    /// The method `managementListInvitations`.
    pub const MANAGEMENT_LIST_INVITATIONS: &str = "managementListInvitations";
    /// The method `managementDeleteInvitation`.
    pub const MANAGEMENT_DELETE_INVITATION: &str = "managementDeleteInvitation";
    /// The method `managementDeleteFactors`.
    pub const MANAGEMENT_DELETE_FACTORS: &str = "managementDeleteFactors";
    /// The method `managementGetStatus`.
    pub const MANAGEMENT_GET_STATUS: &str = "managementGetStatus";
    /// The method `managementGetHostKeys`.
    pub const MANAGEMENT_GET_HOST_KEYS: &str = "managementGetHostKeys";
    /// The method `managementAcceptHostKeys`.
    pub const MANAGEMENT_ACCEPT_HOST_KEYS: &str = "managementAcceptHostKeys";
    /// The method `managementAnnounce`.
    pub const MANAGEMENT_ANNOUNCE: &str = "managementAnnounce";
}

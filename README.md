# rsocialbox

Socialbox in Rust: the federated, end-to-end encrypted messaging protocol, in one async (tokio) crate. It holds a full
client and everything a server implementation needs of the protocol, so a server project depends on this crate alone.
Servers federate, so they use the client too.

It implements the Socialbox protocol and works with any server that does. It covers the protocol's formats byte for byte; 
the Cap'n Proto RPC envelopes and records, the msgpack sync values, the signatures, the `.sbkey`/`.sbx`/`.sba` files and
the local history layout.

## Layout

| Module | What it holds |
|------------------------------------|--------------------------------------------------------------------------------------------------------------------------|
| `protocol` | the version, constants, server properties, method names and wire enums |
| `encoding` | length-prefixed signing bytes, JSON, msgpack, and the Cap'n Proto codec (`encoding::schema`) |
| `crypto` | typed keys, ML-DSA-65 signatures, the `x25519-mlkem768` KEM, seals, one-time codes, the transparency log and map |
| `objects` | every protocol object, with its signing and checks |
| `verify` | replaying and checking account, space and relationship logs |
| `files` | sealed `SBOX` files (identity, session and bot keys), archives (`files::archive`) and portable files (`files::portable`) |
| `session`, `rpc`, `transport`, `resolver` | envelopes and their keys, the Cap'n Proto RPC they carry, TCP/WebSocket frames and HTTP, DNS records and host key pins |
| `client` | the client, its function sets, the outbox, the local history (`client::history`) and bots (`client::bot`) |
| `server` | the server side of the handshake, sessions and method dispatch, without I/O or policy |
| `engine` | The front that owns clients and keeps them in one data directory |

`cargo doc --open` shows the documentation of each part, with examples.

# Client

The client covers:
- accounts, sessions and key generations, over TCP, WebSocket, HTTP/1.1 or HTTP/3
- sync store, contacts, update streams and notifications
- files and pictures
- end-to-end encrypted mail
- public and private boards
- group, private and direct chats with live updates
- links
- calls (signalling for direct chat and group calls; the media is the app's job)
- invitations, reports, and management for a server's local administrators
- bots and the bot runtime
- archives, local history and portable (self-checking) files

## Connecting

```rust
use rsocialbox::{SocialboxClient, client::RecoveryCode, files::IdentityFile, objects::PeerAddress};

// A new account: the identity file holds the account key; keep it safe
let identity = IdentityFile::generate(PeerAddress::parse("alice@coffee.com")?);
identity.save("alice.sbkey".as_ref(), Some("passphrase"))?;
// Every account has a recovery key; the user writes its code down
let code = RecoveryCode::generate();
println!("{code}");
let client = SocialboxClient::builder()
    .identity(identity.clone())
    .recovery_key(code.public_key())
    .connect()
    .await?;

// An anonymous session
let anonymous = SocialboxClient::builder().server("coffee.com").connect().await?;
```

The client uses the first transport the server offers and that connects: TCP, HTTP/3, WebSocket, then HTTP.
`Builder::transport` keeps to one.

Before signing in, `probe` asks the address's server whether the account exists and whether it registers new accounts,
and returns what the server says about itself (`host`: its name, description, accent color and picture).
`AuthKey::from_bytes_with` opens any key file and says whether it signs in an account, a bot (`Builder::bot`) or a
server's operator (`Builder::host`). Key files can be sealed under any `FileKey` (`export_with` / `from_bytes_with`), 
for example a device key from the system keychain:

```rust
let probe = SocialboxClient::builder().probe(&PeerAddress::parse("alice@coffee.com")?).await?;
if probe.peer.is_none() && probe.registration_open { /* offer registration */ }
```

Sessions export to a `SessionFile` and resume without the account key: `SocialboxClient::restore` waits for the server,
and `SocialboxClient::open` takes the session's history directory and reads what is kept at once, with or without a
server. `SocialboxClient::open_kept` does that with the identity file alone. While the server is away, `is_offline`
says so and changes fail with `SERVER_UNAVAILABLE`. The client renews its session with new keys by itself.

A second device needs no identity file: it shows the code of a `DeviceLink`, and the first device answers it.

```rust
// the new device
let link = DeviceLink::new("coffee.com", None).await?;
println!("{} {}", link.code(), link.safety_code());

// the device that is signed in
let code = LinkCode::parse(&typed)?;
let request = client.read_link(&code).await?;
// go on once the user says that both devices show the same safety code
println!("{}", rsocialbox::crypto::safety_code(&request.identity_key.to_string()));
client.link_device(&identity, &code, &request).await?;

// the new device again, until there is an answer
if let Some(account) = link.poll().await? {
    let client = SocialboxClient::builder().linked(account).connect().await?;
}
```

With the recovery code, `moving().recover_here` takes an account back where it is, and `moving().recover` takes it to
another server. `moving().move_to` moves it with the account key.

Every method group hangs off the client:
`sync()`, `contacts()`, `files()`, `pictures()`, `inbox()`, `boards()`, `chats()`, `links()`, `p2p()`, `bots()`,
`archive()`, `notifications()`, `moving()`, `transparency()`, `invitations()`, `reports()`, `management()` and `host()`.

## Mail

```rust
use rsocialbox::{client::inbox::MailDraft, objects::PeerAddress};

client.inbox().send(&MailDraft::mail(vec![PeerAddress::parse("bob@teapot.com")?], "Hello", "Hi Bob")).await?;
for entry in client.inbox().sync().await? {
    let opened = client.inbox().open(&entry).await?;
    println!("{:?}: {:?}", opened.message.subject, opened.mail);
}
```

## Boards and chats

```rust
use rsocialbox::objects::{BoardSettings, ChatContent, SpacePosting};

let settings = BoardSettings::new("News", None, SpacePosting::Owners, true, true, true, false, true);
let board = client.boards().create("news", settings).await?;
client.boards().post(&board.board, "First post", Some("Hello"), vec![]).await?;

let direct = client.chats().start_direct(&PeerAddress::parse("bob@teapot.com")?, None).await?;
client.chats().send_direct(&direct.chat_uuid, ChatContent::text("hi"), None).await?;

let mut live = client.chats().subscribe_live(&[], true).await?;
while let Some(event) = live.next().await {
    println!("{event:?}");
}
```

A space's title, description, topic, rules and contact details are properties of its settings: read them with
`settings.property(..)` and change one with `set_property`.

A public group's history holds service messages (roles, joins, settings) among the messages. An origin only gives them
their place, so `read_service_messages` checks each against the group's verified log and returns what they say:

```rust
let page = client.chats().list_history(&chat, None, 50).await?;
let says = client.chats().read_service_messages(&chat, &page).await?; // by the view's seq
for view in page.iter().rev() {
    match &view.message {
        Some(message) => println!("{}: {:?}", message.author, view.content),
        None => println!("{:?}", says.get(&view.seq)),
    }
}
```

## Local history and portable files

`open_history` keeps the account's own streams on disk. They are sealed under the account's archive keys so a device
catches up after being offline:

```rust
let history = client.open_history("history".as_ref()).await?;
let mut stream = history.follow().await;   // pages are archived before they are handed on
history.keep_mail(true).await?;            // mail and attachments kept after the server lets them go

// A message, post or chat exported as a file anyone can check without a server
let bytes = client.inbox().export_message(&entry, true, Some("passphrase")).await?;
let file = rsocialbox::files::portable::PortableFile::read(&bytes, Some("passphrase"))?;
// and whether its authors' servers still confirm it, or a session was revoked since
let status = client.archive().check(&file).await?;
```

## Bots

```rust
use rsocialbox::{BotHandler, BoxFuture, SocialboxBot, client::bot::BotCommandCall};

struct Echo;
impl BotHandler for Echo {
    fn on_command(&self, command: BotCommandCall) -> BoxFuture<'_, rsocialbox::Result<()>> {
        Box::pin(async move { command.reply(&format!("you said {}", command.arguments)).await })
    }
}

let key = rsocialbox::client::Bots::load(&std::fs::read("bot.sbkey")?, None)?;
let bot = SocialboxBot::builder(key, Echo).history("bot-history").start().await?;
```

`SocialboxBot::builder(..).on_update(..)` hands everything to one handler instead (mail, chats, boards and presses),
each at least once and again until the handler takes it. With a history this goes on after a restart where it stopped.

A bot takes part in public chats and boards only as an administrator. The runtime accepts an invitation as one by itself,
unless `BotHandler::accept_space` declines it. `bots().set_requirements` declares the permissions and trust scopes a bot
asks for, and `access_to_space` and `access_to_peer` say which of them it was not given.

A bot can speak for an identity of another network with an `Alias`, whose address is literal text and never a Socialbox
address. `bots().put_picture` keeps a picture for one (`Pictures::prepare_alias` makes it from any image) and
`pictures().of_alias` shows it. Always show the bot with the alias.

# Server

`rsocialbox::server` does the protocol's half of a server without any I/O. Bytes go in, method calls come out. A server
brings its own listeners and storage, one handler per method, and the rules on who may call what.
[`tests/server.rs`](tests/server.rs) is a complete small server over TCP and HTTP.

```rust
use rsocialbox::server::{Methods, Request, ServerIdentity};

let identity = ServerIdentity::new("coffee.com", host_key);
// the context is whatever handlers need to know of a request
let methods = Methods::<Context>::new()
    .on("ping", |_| async { Ok(true) })?
    .on("updatesSubscribe", |r: Request<Context>| async move {
        r.session.listen(r.call.id); // pushes go to this client from now on
        Ok(())
    })?;

// HELLO: keep the pending handshake until its FINISH
let (answer, pending) = identity.hello(hello)?;

// FINISH: who signs in travels sealed, and so does a refusal
let finished = match pending.finish(&sealed)? {
    Ok(finished) => finished,
    Err(refusal) => return send(refusal),
};
if !may_sign_in(finished.finish()) {
    return send(finished.refuse(Error::protocol(StandardError::Forbidden, "not here"))?);
}
let (session, answer) = finished.accept(&session_info)?;
session.offer(methods.function_sets());
send(answer);

// every later envelope; spawn this, so that a slow method holds up nothing else
let calls = session.receive(&sealed)?;
methods.dispatch(&session, &context, calls).await;

// one task per connection sends whatever is queued: answers in any order, and pushes
loop {
    session.queued().await;
    while let Some(sealed) = session.flush()? { send(sealed); }
}
```

- **Carriers.** `transport::Frame` reads and writes TCP frames, and encodes the same frames for WebSocket messages.
  For HTTP, `SealedEnvelope::from_http` reads a request, `HttpResponse` builds the answers, and `ServerSession::wait`
  holds a request for as long as `transport::wait_of` says the client allows.
- **Errors.** An error from `hello`, `finish` or `receive` refuses the whole request. `TransportError::new` or
  `HttpResponse::error` turns it into what the client expects. An error from a handler fails only its call.
- **Restarts.** `ServerSession::state` is what to store of a session, and `ServerSession::restore` takes it up again.
  The counters in it may be stored ahead of their real values, never behind.
- **Renewals.** A finish whose `renews` names a session continues it with new keys. The server checks that both have the
  same identity key, and drops the old session once the new one is used.
- **Files and proxied requests.** They carry a proof made with their ticket and a number used once. `TicketedRequest::data`
  and `TicketedRequest::proxy` read them, `take` checks the proof before the body is read and `check_body` the body after.
  `HttpResponse::data_error` answers a failed one.
- **Pushes.** `ServerSession::push` takes a page while `can_push` says so. A client that falls behind reads the rest by itself.
- **Signed objects.** `ServerInfo::create`, `Standing::create`, `InboxReceipt::create`, `HostKeyEndorsement::create`,
  `TransparencyHead::create`, `PeerAttestation::create` and `ChatRosterBatch::create` sign them. `crypto::transparency`
  has the log and map to prove from, and `crypto::totp` checks one-time codes.
- **Methods.** `encoding::schema::methods()` lists every method with its function set and number.

# Building

The Cap'n Proto schemas come from the `capnp` git submodule (the `Socialbox-CapnProto` repository), and `build.rs`
compiles them with the `capnp` tool. Check out the submodule and install the compiler first:

```sh
git submodule update --init
sudo apt install capnproto libcapnp-dev
```

To build against another checkout of the schemas, name its folder in `SOCIALBOX_SCHEMAS`.

# Tests

`cargo test` runs the unit tests with the protocol's test vectors, `tests/server.rs`, where the client talks to a small
server in the same process, and `tests/engine.rs`. The integration tests in `tests/integration/` run against four
Socialbox servers (coffee.com, teapot.com, milk.com and sugar.com on localhost), which `tests/servers/docker-compose.yml`
starts from the published image `ghcr.io/nosial/socialbox:master`. `make docker-up` fetches the newest image and starts
them empty, and `make docker-down` removes them. Only `docker` is needed, not the Socialbox repository. Without
`SOCIALBOX_DNS_MOCKS`, which `make integration` sets, the tests are skipped:

```sh
make docker-up
make integration
```

# License

GPL-2.0-only, see [`LICENSE`](LICENSE).

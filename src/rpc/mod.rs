//! The session's Cap'n Proto RPC, one state for both ends: questions and pipelined calls going out, calls coming in and
//! their answers, the capabilities each side passed the other, and the messages queued for the next envelope. A client
//! calls the server's methods and answers pushes to its listener; a server answers the calls and pushes.

mod answers;
mod capabilities;
mod questions;
mod write;

use crate::encoding::schema::dynamic::{CAPABILITY, RawPointer, RawPointerReader};
use crate::encoding::schema::rpc_capnp::{exception, message};
use crate::encoding::schema::{self, Method, rpc_capnp};
use crate::encoding::{Value, map};
use crate::error::{Error, Result, StandardError};
use crate::locks::Lock;
use crate::protocol::{constant, interface};
use capnp::message::{Builder, HeapAllocator};
use capnp::private::layout::StructSize;
use capnp::struct_list;
use capnp::traits::{FromPointerBuilder, FromPointerReader};
use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, MutexGuard};
use tokio::sync::{oneshot, watch};

const MAX_QUESTIONS: usize = 256;
const MAX_OUTBOX: usize = 1024;
/// Calls of the peer running or holding results.
const MAX_ANSWERS: usize = 64;
const MAX_IMPORTS: usize = 64;
/// Failed calls remembered, so a call pipelined on one fails with its error.
const MAX_BROKEN: usize = 64;
/// The longest pipelined path of a promised answer.
const MAX_PATH: u32 = 4;
/// Pushes a client may leave unanswered.
const PUSH_WINDOW: usize = 8;

/// What a side exports. The protocol has no other capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Capability {
    /// The server's bootstrap capability: the session itself.
    Session,
    /// A function set, by its interface.
    FunctionSet(u64),
    /// The client's update listener.
    Listener,
}

/// What a call going out is made on.
#[derive(Debug, Clone)]
enum Target {
    /// A question's answer (pipelined) at a pointer path.
    Answer { question: u32, path: Vec<u16> },
    /// A capability the peer passed.
    Import(u32),
}

enum Params {
    None,
    Method(&'static Method, Value),
    Written(Written),
}

/// A value written ahead of its envelope, with its size.
struct Written {
    message: Builder<HeapAllocator>,
    bytes: usize,
}

impl Written {
    fn new(write: impl FnOnce(capnp::any_pointer::Builder<'_>) -> Result<()>) -> Result<Self> {
        let mut message = Builder::new_default();
        write(message.get_root::<capnp::any_pointer::Builder>()?)?;
        let bytes = message.size_in_words() * 8;
        Ok(Self { message, bytes })
    }

    fn copy_to(&self, mut content: capnp::any_pointer::Builder<'_>) -> Result<()> {
        Ok(content.set_as(
            self.message
                .get_root_as_reader::<capnp::any_pointer::Reader>()?,
        )?)
    }
}

enum Results {
    /// An empty struct (`StreamResult`).
    Empty,
    Capability(Capability),
    Written(Written),
}

enum Out {
    Bootstrap(u32),
    Call {
        question: u32,
        target: Target,
        interface: u64,
        method: u16,
        params: Params,
    },
    Finish {
        question: u32,
        release: bool,
    },
    Release {
        import: u32,
        count: u32,
    },
    Return {
        answer: u32,
        release_params: bool,
        results: Results,
    },
    Exception {
        answer: u32,
        error: Error,
    },
    Unimplemented(Builder<HeapAllocator>),
}

impl Out {
    /// The question a call waits on before it may be sent.
    fn after(&self) -> Option<u32> {
        match self {
            Out::Call {
                target: Target::Answer { question, .. },
                ..
            } => Some(*question),
            _ => None,
        }
    }

    /// The bytes it takes of an envelope, where they may matter.
    fn bytes(&self) -> usize {
        match self {
            Out::Return {
                results: Results::Written(w),
                ..
            } => w.bytes,
            Out::Unimplemented(echo) => echo.size_in_words() * 8,
            _ => 0,
        }
    }
}

/// What a question asked, and who waits for it.
enum Asked {
    /// A capability calls are pipelined on, kept unfinished for the life of the state.
    Capability,
    Method(&'static Method, oneshot::Sender<Result<Value>>),
    /// A push to the listener of this import.
    Push(u32),
}

struct Question {
    asked: Asked,
    /// The envelope it went in (0 while queued).
    envelope: u64,
    /// The exports its parameters passed.
    exports: Vec<u32>,
    done: watch::Sender<bool>,
}

/// A call of the peer, until its Return is written and, when that holds a capability, finished.
#[derive(Default)]
struct Answer {
    /// What its results hold, for the calls pipelined on it: a capability and the length of the path to it.
    capability: Option<(Capability, usize)>,
    /// The exports its written results passed.
    exports: Vec<u32>,
    /// The imports its parameters passed, and whether the first was kept as the listener.
    imports: Vec<u32>,
    retained: bool,
    returned: bool,
    /// Finished before it returned, and whether the results' capabilities are released.
    finished: Option<bool>,
}

struct Export {
    capability: Capability,
    references: i64,
}

#[derive(Default)]
struct Inner {
    /// Whether this is the server's end, with a session to bootstrap.
    serves: bool,
    /// The function sets the session hands out.
    offered: Vec<u64>,
    /// Counts the times the state started over, so late answers of an earlier one go nowhere.
    generation: u64,
    next_question: u32,
    next_export: u32,
    questions: HashMap<u32, Question>,
    answers: HashMap<u32, Answer>,
    broken: VecDeque<(u32, Error)>,
    exports: HashMap<u32, Export>,
    /// The peer's capabilities with how often it passed each.
    imports: HashMap<u32, u32>,
    replies: VecDeque<Out>,
    calls: VecDeque<Out>,
    envelopes: u64,
    /// Most bytes of results in one envelope.
    budget: usize,
    aborted: bool,
    function_sets: HashMap<u64, u32>,
    bootstrap: u32,
    /// The import pushes go to, and how many it has not answered.
    listener: Option<u32>,
    pushes: usize,
}

/// A call waiting for its result.
#[derive(Debug)]
pub struct Pending {
    question: u32,
    result: oneshot::Receiver<Result<Value>>,
}

impl Pending {
    /// Waits for the result.
    ///
    /// # Errors
    ///
    /// Fails with the error the call failed with, or `SERVER_UNAVAILABLE` when the state is gone.
    pub async fn result(self) -> Result<Value> {
        self.result.await.unwrap_or_else(|_| {
            Err(Error::protocol(
                StandardError::ServerUnavailable,
                "the RPC started over",
            ))
        })
    }

    /// The question id.
    #[must_use]
    pub fn question(&self) -> u32 {
        self.question
    }
}

/// Names one call of a client, to answer it.
#[derive(Debug, Clone, Copy)]
pub struct CallId {
    generation: u64,
    answer: u32,
    method: &'static Method,
}

/// A method call a client sent. Every call must be answered, in any order.
#[derive(Debug, Clone)]
pub struct Call {
    /// What to answer it by.
    pub id: CallId,
    /// The method called.
    pub method: &'static Method,
    /// Its parameters, a map with `page` and `limit` beside the others.
    pub params: Value,
}

/// What an envelope carried for its receiver.
#[derive(Debug, Default)]
pub struct Received {
    /// Update pages pushed to the listener.
    pub pages: Vec<Value>,
    /// Method calls to answer.
    pub calls: Vec<Call>,
    /// Whether replies were queued (a client acknowledges with its next envelope or after a second).
    pub queued: bool,
}

/// One end's RPC state. A client's lasts from its Bootstrap until it fails; a server's starts over in place.
pub struct RpcState {
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for RpcState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RpcState").finish_non_exhaustive()
    }
}

fn bad_request(message: impl Into<String>) -> Error {
    Error::protocol(StandardError::RpcBadRequest, message)
}

fn not_found(message: &str) -> Error {
    Error::protocol(StandardError::RpcMethodNotFound, message)
}

fn rpc_error(e: capnp::Error) -> Error {
    bad_request(format!("malformed RPC message: {e}"))
}

type Messages<'a> = struct_list::Reader<'a, rpc_capnp::message::Owned>;

/// Runs `f` on the messages of an envelope's body.
fn read_messages<T>(
    body: &[u8],
    max_bytes: usize,
    f: impl FnOnce(Option<Messages<'_>>) -> Result<T>,
) -> Result<T> {
    let reader = schema::unpack(body, max_bytes)?;
    let root = reader.get_root::<RawPointerReader>()?.0;
    if root.is_null() {
        return f(None);
    }
    f(Some(Messages::get_from_pointer(
        &root.get_struct(None)?.get_pointer_field(0),
        None,
    )?))
}

impl RpcState {
    /// A client's new state, its Bootstrap queued.
    #[must_use]
    pub fn client() -> Self {
        let mut inner = Inner {
            budget: usize::MAX,
            ..Default::default()
        };
        inner.bootstrap = inner.question(Asked::Capability);
        inner.calls.push_back(Out::Bootstrap(inner.bootstrap));
        Self {
            inner: Mutex::new(inner),
        }
    }

    /// A server's state, filling its envelopes with at most `budget` bytes of results.
    #[must_use]
    pub fn server(budget: usize) -> Self {
        Self {
            inner: Mutex::new(Inner {
                serves: true,
                budget,
                ..Default::default()
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.locked()
    }

    /// The function sets a server's session hands out; any other is answered as unknown.
    pub fn offer(&self, function_sets: Vec<u64>) {
        self.lock().offered = function_sets;
    }

    /// How many calls wait for their results.
    #[must_use]
    pub fn pending_calls(&self) -> usize {
        let inner = self.lock();
        let calls = |q: &&Question| matches!(q.asked, Asked::Method(..));
        inner.questions.values().filter(calls).count()
    }

    /// Whether the state failed and a new one must be started.
    #[must_use]
    pub fn is_aborted(&self) -> bool {
        self.lock().aborted
    }

    /// Queues a call of a method on its function set, pipelined on the set's capability (asked for once, and kept
    /// for the life of the state).
    ///
    /// # Errors
    ///
    /// Fails when the state was aborted, or too many calls wait.
    pub fn call(&self, method: &'static Method, params: Value) -> Result<Pending> {
        let mut inner = self.lock();
        if inner.aborted {
            return Err(Error::protocol(
                StandardError::SessionNotFound,
                "the session's RPC was aborted",
            ));
        }
        if inner.questions.len() + 2 > MAX_QUESTIONS || inner.calls.len() + 2 > MAX_OUTBOX {
            return Err(Error::protocol(
                StandardError::TooManyRequests,
                "too many calls waiting",
            ));
        }
        let set = match inner.function_sets.get(&method.interface) {
            Some(q) => *q,
            None => {
                let q = inner.question(Asked::Capability);
                let target = Target::Answer {
                    question: inner.bootstrap,
                    path: vec![],
                };
                inner.calls.push_back(Out::Call {
                    question: q,
                    target,
                    interface: interface::SESSION,
                    method: interface::ordinal(method.interface),
                    params: Params::None,
                });
                inner.function_sets.insert(method.interface, q);
                q
            }
        };
        let (tx, result) = oneshot::channel();
        let question = inner.question(Asked::Method(method, tx));
        inner.calls.push_back(Out::Call {
            question,
            target: Target::Answer {
                question: set,
                path: vec![0],
            },
            interface: method.interface,
            method: method.ordinal,
            params: Params::Method(method, params),
        });
        Ok(Pending { question, result })
    }

    /// Gives up on a call; a late Return is finished then.
    pub fn cancel(&self, question: u32) {
        self.lock().questions.remove(&question);
    }

    /// Fails every question; the state is unusable afterwards.
    pub fn fail(&self, reason: &Error) {
        self.lock().fail(reason);
    }

    /// Answers a call. Results that cannot be written, or would not fit an envelope, become the call's error. A call
    /// of a state that started over since is not answered any more.
    #[allow(
        clippy::missing_panics_doc,
        reason = "an error without data can always be written"
    )]
    pub fn answer(&self, id: CallId, result: Result<Value>) {
        // Written before the lock is taken, as results may be large
        let results = match &result {
            Err(e) if e.is(StandardError::RpcMethodNotFound) => None,
            result => {
                let budget = self.lock().budget;
                let write = |result: Result<&Value, &Error>| {
                    Written::new(|content| schema::write_results(id.method, content, result))
                };
                let written = match write(result.as_ref()) {
                    // What packs into the budget fits all the same
                    Ok(w) if w.bytes > budget && schema::pack(&w.message).len() > budget => {
                        Err(Error::Protocol {
                            error: StandardError::LimitExceeded,
                            code: StandardError::LimitExceeded.code(),
                            message: "the result is larger than an envelope".into(),
                            data: Some(map([
                                ("limit", Value::from(budget)),
                                ("value", Value::from(w.bytes)),
                            ])),
                            authenticated: false,
                        })
                    }
                    Ok(w) => Ok(w),
                    Err(_) => Err(Error::protocol(
                        StandardError::InternalServerError,
                        "the result could not be written",
                    )),
                };
                Some(
                    written
                        .or_else(|e| write(Err(&e)))
                        .expect("an error without data can be written"),
                )
            }
        };
        let mut inner = self.lock();
        if inner.generation != id.generation || inner.aborted {
            return;
        }
        match (results, result) {
            (Some(written), _) => {
                let release_params = inner.release_params(id.answer);
                inner.replies.push_back(Out::Return {
                    answer: id.answer,
                    release_params,
                    results: Results::Written(written),
                });
            }
            (None, Err(error)) => inner.break_answer(id.answer, error),
            (None, Ok(_)) => unreachable!("every result is written"),
        }
    }

    /// Makes the listener a call passed the one pushes go to, instead of the last. Before the call is answered, which
    /// releases what was not kept. `false` when it passed none.
    pub fn listen(&self, id: CallId) -> bool {
        let mut inner = self.lock();
        if inner.generation != id.generation {
            return false;
        }
        let Some(answer) = inner.answers.get_mut(&id.answer) else {
            return false;
        };
        let Some(import) = answer.imports.first().copied() else {
            return false;
        };
        answer.retained = true;
        if inner.listener != Some(import) {
            inner.stop_listening();
            inner.listener = Some(import);
        }
        true
    }

    /// Releases the listener.
    pub fn stop_listening(&self) {
        self.lock().stop_listening();
    }

    /// Whether the client listens for pushes.
    #[must_use]
    pub fn is_listening(&self) -> bool {
        self.lock().listener.is_some()
    }

    /// Whether a push would go now: the client listens, and has answered enough of the last ones.
    #[must_use]
    pub fn can_push(&self) -> bool {
        let inner = self.lock();
        inner.listener.is_some() && inner.pushes < PUSH_WINDOW
    }

    /// Queues a page for the listener; `false` when it cannot take one now ([`Self::can_push`]).
    ///
    /// # Errors
    ///
    /// Fails when the page cannot be written or is larger than an envelope.
    pub fn push(&self, page: Value) -> Result<bool> {
        let push = Written::new(|content| {
            schema::write_struct_at(
                "objects/updates.capnp:UpdatePush",
                content,
                &map([("page", page)]),
            )
        })?;
        let mut inner = self.lock();
        let Some(listener) = inner.listener.filter(|_| inner.pushes < PUSH_WINDOW) else {
            return Ok(false);
        };
        if push.bytes > inner.budget {
            return Err(Error::protocol(
                StandardError::LimitExceeded,
                "the page is larger than an envelope",
            ));
        }
        inner.pushes += 1;
        let question = inner.question(Asked::Push(listener));
        inner.calls.push_back(Out::Call {
            question,
            target: Target::Import(listener),
            interface: interface::UPDATE_LISTENER,
            method: 0,
            params: Params::Written(push),
        });
        Ok(true)
    }

    /// Whether anything is queued.
    #[must_use]
    pub fn has_queued(&self) -> bool {
        let inner = self.lock();
        !inner.replies.is_empty() || !inner.calls.is_empty()
    }

    /// The packed `Messages` of the next envelope: queued replies first, then the calls that may go now. `None` when
    /// nothing can be sent.
    #[must_use]
    #[allow(
        clippy::missing_panics_doc,
        reason = "no more messages are taken than are queued"
    )]
    pub fn flush(&self) -> Option<Vec<u8>> {
        let mut inner = self.lock();
        if inner.replies.is_empty() && inner.calls.is_empty() {
            return None;
        }
        inner.envelopes += 1;
        let sendable = inner
            .calls
            .iter()
            .take_while(|c| inner.waiting_on(c).is_none())
            .count();
        let count =
            inner.within_budget((inner.replies.len() + sendable).min(constant::MAX_MESSAGES));
        if count == 0 {
            return None;
        }
        let mut message = Builder::new_default();
        let mut list = message_list(&mut message, count as u32);
        for i in 0..count {
            let out = match inner.replies.pop_front() {
                Some(out) => out,
                None => inner.calls.pop_front().unwrap(),
            };
            inner.write(list.reborrow().get(i as u32), out);
        }
        Some(schema::pack(&message))
    }

    /// The question the first queued call waits on, when it was sent in an earlier envelope and has not returned.
    #[must_use]
    pub fn blocker(&self) -> Option<watch::Receiver<bool>> {
        let inner = self.lock();
        inner.calls.front().and_then(|c| inner.waiting_on(c))
    }

    /// Handles the messages of one envelope. When it fails, the peer broke the protocol: a client's state is done for,
    /// and a server's started over. A Bootstrap starts a server's state over first, as its client lost its own.
    ///
    /// # Errors
    ///
    /// Fails when the messages are malformed, break the protocol, or the state was aborted.
    pub fn receive(&self, body: &[u8], max_bytes: usize) -> Result<Received> {
        let mut inner = self.lock();
        let received = read_messages(body, max_bytes, |list| {
            let mut received = Received::default();
            let Some(list) = list else {
                return Ok(received);
            };
            if list.len() as usize > constant::MAX_MESSAGES {
                return Err(bad_request("too many messages in one envelope"));
            }
            if inner.serves
                && list
                    .iter()
                    .any(|m| matches!(m.which(), Ok(message::Which::Bootstrap(_))))
            {
                inner.start_over(&bad_request("the session's RPC started over"));
            }
            if inner.aborted {
                return Err(Error::protocol(
                    StandardError::SessionNotFound,
                    "the session's RPC was aborted",
                ));
            }
            let waiting = inner.calls.len();
            for m in list.iter() {
                inner.on_message(m, &mut received)?;
                if inner.replies.len() > MAX_OUTBOX {
                    return Err(bad_request("too many messages waiting"));
                }
            }
            // a Finish waits behind this side's calls
            received.queued |= inner.calls.len() > waiting;
            Ok(received)
        });
        if let Err(e) = &received {
            if inner.serves {
                inner.start_over(e)
            } else {
                inner.fail(e)
            }
        }
        received
    }
}

/// The messages that refuse every Call and Bootstrap of an envelope with one error, `None` when it holds neither. Calls
/// of known methods get it in their results, with its data.
///
/// # Errors
///
/// Fails when the messages are malformed.
pub fn refuse_all(body: &[u8], max_bytes: usize, error: &Error) -> Result<Option<Vec<u8>>> {
    let state = RpcState::server(usize::MAX);
    read_messages(body, max_bytes, |list| {
        let mut inner = state.lock();
        for m in list.iter().flat_map(|l| l.iter()) {
            let refusal = match m.which() {
                Ok(message::Which::Call(c)) => {
                    let c = c.map_err(rpc_error)?;
                    let answer = c.get_question_id();
                    match schema::method_at(c.get_interface_id(), c.get_method_id()) {
                        Some(method) => {
                            let written = Written::new(|content| {
                                schema::write_results(method, content, Err(error))
                            })?;
                            Out::Return {
                                answer,
                                release_params: true,
                                results: Results::Written(written),
                            }
                        }
                        None => Out::Exception {
                            answer,
                            error: error.clone_error(),
                        },
                    }
                }
                Ok(message::Which::Bootstrap(b)) => Out::Exception {
                    answer: b.map_err(rpc_error)?.get_question_id(),
                    error: error.clone_error(),
                },
                _ => continue,
            };
            inner.replies.push_back(refusal);
        }
        Ok(())
    })?;
    Ok(state.flush())
}

fn holds_capability(value: &Value) -> bool {
    match value {
        Value::Ext(CAPABILITY, _) => true,
        Value::Map(m) => m.iter().any(|(_, v)| holds_capability(v)),
        Value::Array(a) => a.iter().any(holds_capability),
        _ => false,
    }
}

/// The error an RPC exception stands for, by its type.
fn exception_error(e: Option<exception::Reader<'_>>) -> Error {
    let reason = e
        .and_then(|e| e.get_reason().ok())
        .and_then(|r| r.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let error = match e.map(|e| e.get_type()) {
        Some(Ok(exception::Type::Unimplemented)) => StandardError::RpcMethodNotFound,
        Some(Ok(exception::Type::Overloaded)) => StandardError::ServerUnavailable,
        Some(Ok(exception::Type::Disconnected)) => StandardError::SessionNotFound,
        _ => StandardError::RpcBadRequest,
    };
    Error::Protocol {
        error,
        code: error.code(),
        message: reason,
        data: None,
        authenticated: true,
    }
}

/// The parameter value that passes the client's update listener.
#[must_use]
pub fn listener() -> Value {
    Value::Ext(CAPABILITY, vec![])
}

fn message_list(
    message: &mut Builder<HeapAllocator>,
    count: u32,
) -> struct_list::Builder<'_, rpc_capnp::message::Owned> {
    let root = message.init_root::<RawPointer>().0.init_struct(StructSize {
        data: 0,
        pointers: 1,
    });
    struct_list::Builder::init_pointer(root.get_pointer_field(0), count)
}

/// An envelope body without messages, sent to wait for pushes over HTTP.
#[must_use]
pub fn empty_messages() -> Vec<u8> {
    let mut message = Builder::new_default();
    message_list(&mut message, 0);
    schema::pack(&message)
}

#[cfg(test)]
mod tests;

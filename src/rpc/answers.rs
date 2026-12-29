//! The answering side: the peer's calls, their targets and their answers.

use super::{
    Answer, Call, CallId, Capability, Inner, MAX_ANSWERS, MAX_BROKEN, MAX_PATH, Out, Received,
    Results, Written, bad_request, exception_error, not_found, rpc_error,
};
use crate::encoding::map_get;
use crate::encoding::schema::rpc_capnp::{call, message, message_target, promised_answer};
use crate::encoding::schema::{self};
use crate::error::{Error, Result, StandardError};
use crate::protocol::interface;
use capnp::message::Builder;

impl Inner {
    pub(super) fn on_message(
        &mut self,
        m: message::Reader<'_>,
        received: &mut Received,
    ) -> Result<()> {
        match m.which() {
            Ok(message::Which::Return(r)) => return self.on_return(r.map_err(rpc_error)?),
            Ok(message::Which::Finish(f)) => {
                let f = f.map_err(rpc_error)?;
                self.on_finish(f.get_question_id(), f.get_release_result_caps());
                return Ok(());
            }
            Ok(message::Which::Release(r)) => {
                let r = r.map_err(rpc_error)?;
                self.release_export(r.get_id(), r.get_reference_count());
                return Ok(());
            }
            Ok(message::Which::Abort(e)) => return Err(exception_error(e.ok())),
            Ok(message::Which::Unimplemented(u)) => {
                // Only a call of this side can come back in a way that matters
                if let Ok(Ok(message::Which::Call(Ok(call)))) = u.map(|u| u.which()) {
                    self.settle(
                        call.get_question_id(),
                        Err(not_found("the peer does not implement the call")),
                    );
                }
                return Ok(());
            }
            Ok(message::Which::Call(c)) => self.on_call(c.map_err(rpc_error)?, received)?,
            Ok(message::Which::Bootstrap(b)) => {
                let id = b.map_err(rpc_error)?.get_question_id();
                if !self.serves {
                    self.replies.push_back(Out::Exception {
                        answer: id,
                        error: not_found("a client offers no bootstrap capability"),
                    });
                } else if self.new_answer(id, vec![])? {
                    self.answer_capability(id, Capability::Session, 0);
                }
            }
            _ => {
                let mut echo = Builder::new_default();
                echo.set_root(m)?;
                self.replies.push_back(Out::Unimplemented(echo));
            }
        }
        received.queued = true;
        Ok(())
    }

    fn on_call(&mut self, c: call::Reader<'_>, received: &mut Received) -> Result<()> {
        let id = c.get_question_id();
        if !matches!(
            c.get_send_results_to().which(),
            Ok(call::send_results_to::Which::Caller(()))
        ) {
            self.replies.push_back(Out::Exception {
                answer: id,
                error: bad_request("results go to the caller only"),
            });
            return Ok(());
        }
        let payload = c.get_params().map_err(rpc_error)?;
        let imports = self.import_all(payload)?;
        if !self.new_answer(id, imports)? {
            return Ok(());
        }
        let (interface, number) = (c.get_interface_id(), c.get_method_id());
        match self.resolve(c.get_target().map_err(rpc_error)?)? {
            Ok(Capability::Session) => match interface::FUNCTION_SETS
                .iter()
                .find(|(_, i)| interface::ordinal(*i) == number)
            {
                Some((_, set)) if interface == interface::SESSION && self.offered.contains(set) => {
                    self.release_params(id);
                    self.answer_capability(id, Capability::FunctionSet(*set), 1);
                }
                _ => self.break_answer(id, not_found("this server does not run that function set")),
            },
            Ok(Capability::FunctionSet(set)) => {
                match schema::method_at(interface, number).filter(|_| interface == set) {
                    Some(method) => {
                        let call = CallId {
                            generation: self.generation,
                            answer: id,
                            method,
                        };
                        match schema::read_params(method, payload.get_content()) {
                            Ok(params) => received.calls.push(Call {
                                id: call,
                                method,
                                params,
                            }),
                            Err(_) => {
                                let error = Error::protocol(
                                    StandardError::RpcInvalidArguments,
                                    "the parameters could not be read",
                                );
                                let written = Written::new(|content| {
                                    schema::write_results(method, content, Err(&error))
                                })?;
                                let release_params = self.release_params(id);
                                self.replies.push_back(Out::Return {
                                    answer: id,
                                    release_params,
                                    results: Results::Written(written),
                                });
                            }
                        }
                    }
                    None => self.break_answer(id, not_found("unknown method")),
                }
            }
            Ok(Capability::Listener) if interface == interface::UPDATE_LISTENER && number == 0 => {
                let push = schema::read_struct_at(
                    "objects/updates.capnp:UpdatePush",
                    payload.get_content(),
                )?;
                received.pages.extend(map_get(&push, "page").cloned());
                let release_params = self.release_params(id);
                self.replies.push_back(Out::Return {
                    answer: id,
                    release_params,
                    results: Results::Empty,
                });
            }
            Ok(Capability::Listener) => self.break_answer(id, not_found("unknown method")),
            Err(error) => self.break_answer(id, error),
        }
        Ok(())
    }

    /// Takes a question of the peer; `false` when it was refused as one too many.
    fn new_answer(&mut self, id: u32, imports: Vec<u32>) -> Result<bool> {
        if self.answers.contains_key(&id) {
            return Err(bad_request("question id reused while its answer is held"));
        }
        if self.answers.len() >= MAX_ANSWERS {
            self.release_imports(&imports);
            self.replies.push_back(Out::Exception {
                answer: id,
                error: Error::protocol(StandardError::TooManyRequests, "too many calls in flight"),
            });
            return Ok(false);
        }
        self.broken.retain(|(broken, _)| *broken != id);
        self.answers.insert(
            id,
            Answer {
                imports,
                ..Default::default()
            },
        );
        Ok(true)
    }

    fn answer_capability(&mut self, id: u32, capability: Capability, depth: usize) {
        if let Some(answer) = self.answers.get_mut(&id) {
            answer.capability = Some((capability, depth));
        }
        self.replies.push_back(Out::Return {
            answer: id,
            release_params: true,
            results: Results::Capability(capability),
        });
    }

    /// Answers a call with an exception, which the calls pipelined on it get too.
    pub(super) fn break_answer(&mut self, id: u32, error: Error) {
        self.release_params(id);
        if self.broken.len() >= MAX_BROKEN {
            self.broken.pop_front();
        }
        self.broken.push_back((id, error.clone_error()));
        self.replies.push_back(Out::Exception { answer: id, error });
    }

    /// The capability a call is made on: an error of the call, or (outside) one that breaks the protocol.
    fn resolve(&self, target: message_target::Reader<'_>) -> Result<Result<Capability>> {
        let promised: promised_answer::Reader<'_> = match target.which() {
            Ok(message_target::Which::ImportedCap(id)) => {
                return Ok(self
                    .exports
                    .get(&id)
                    .map(|e| e.capability)
                    .ok_or_else(|| bad_request("unknown capability")));
            }
            Ok(message_target::Which::PromisedAnswer(p)) => p.map_err(rpc_error)?,
            _ => return Err(bad_request("unsupported call target")),
        };
        let transform = promised.get_transform().map_err(rpc_error)?;
        if transform.len() > MAX_PATH {
            return Err(bad_request("the pipeline path is too long"));
        }
        let mut path = Vec::new();
        for op in transform.iter() {
            match op.which() {
                Ok(promised_answer::op::Which::GetPointerField(field)) => path.push(field),
                Ok(promised_answer::op::Which::Noop(())) => {}
                Err(_) => return Err(bad_request("unsupported pipeline path")),
            }
        }
        let id = promised.get_question_id();
        if let Some((_, error)) = self.broken.iter().find(|(broken, _)| *broken == id) {
            return Ok(Err(error.clone_error()));
        }
        Ok(match self.answers.get(&id) {
            None => Err(bad_request("unknown answer")),
            // Only the session hands out capabilities, and it answers at once, so a method still running holds none
            Some(answer) => match answer.capability {
                Some((capability, depth))
                    if path.len() == depth && path.iter().all(|field| *field == 0) =>
                {
                    Ok(capability)
                }
                _ => Err(bad_request("no capability at that path")),
            },
        })
    }

    fn on_finish(&mut self, id: u32, release: bool) {
        let Some(answer) = self.answers.get_mut(&id) else {
            return;
        };
        if !answer.returned {
            // It counts against the limit until its Return goes out
            answer.finished = Some(release);
            return;
        }
        let exports = self
            .answers
            .remove(&id)
            .map(|a| a.exports)
            .unwrap_or_default();
        if release {
            self.release_exports(&exports);
        }
    }

    /// Notes that an answer's Return is written, keeping it only for the capability it holds.
    pub(super) fn returned(&mut self, id: u32, exports: Vec<u32>) {
        let Some(answer) = self.answers.get_mut(&id) else {
            return;
        };
        if exports.is_empty() {
            self.answers.remove(&id);
            return;
        }
        answer.returned = true;
        answer.exports = exports;
        if let Some(release) = answer.finished {
            self.on_finish(id, release);
        }
    }
}

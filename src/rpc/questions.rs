//! The calling side: this side's questions, their lifetime and the returns that settle them.

use super::{Asked, Inner, Out, Question, bad_request, exception_error, rpc_error};
use crate::encoding::Value;
use crate::encoding::schema::rpc_capnp::return_;
use crate::encoding::schema::{self};
use crate::error::{Error, Result, StandardError};
use tokio::sync::watch;

impl Inner {
    pub(super) fn fail(&mut self, reason: &Error) {
        self.aborted = true;
        for (_, q) in std::mem::take(&mut self.questions) {
            if let Asked::Method(_, tx) = q.asked {
                let _ = tx.send(Err(reason.clone_error()));
            }
            let _ = q.done.send_replace(true);
        }
        self.answers.clear();
        self.broken.clear();
        self.exports.clear();
        self.imports.clear();
        self.replies.clear();
        self.calls.clear();
        self.listener = None;
        self.pushes = 0;
    }

    pub(super) fn start_over(&mut self, reason: &Error) {
        self.fail(reason);
        let offered = std::mem::take(&mut self.offered);
        *self = Inner {
            serves: true,
            offered,
            generation: self.generation + 1,
            budget: self.budget,
            ..Default::default()
        };
    }

    pub(super) fn question(&mut self, asked: Asked) -> u32 {
        let id = self.next_question;
        self.next_question += 1;
        self.questions.insert(
            id,
            Question {
                asked,
                envelope: 0,
                exports: vec![],
                done: watch::channel(false).0,
            },
        );
        id
    }

    pub(super) fn waiting_on(&self, call: &Out) -> Option<watch::Receiver<bool>> {
        let q = self.questions.get(&call.after()?)?;
        (q.envelope != 0 && q.envelope != self.envelopes && !*q.done.borrow())
            .then(|| q.done.subscribe())
    }

    pub(super) fn within_budget(&self, count: usize) -> usize {
        let mut total = 0usize;
        for (i, reply) in self.replies.iter().take(count).enumerate() {
            total = total.saturating_add(reply.bytes());
            if i > 0 && total > self.budget {
                return i;
            }
        }
        count
    }

    /// Settles a question with its outcome.
    pub(super) fn settle(&mut self, id: u32, result: Result<Value>) {
        let Some(mut q) = self.questions.remove(&id) else {
            return;
        };
        let _ = q.done.send_replace(true);
        match q.asked {
            // A function set's capability (or the session's) stays, as its calls are pipelined on it; a failure is
            // what its calls get when they return
            Asked::Capability => {
                if result.is_ok() {
                    q.asked = Asked::Capability;
                    self.questions.insert(id, q);
                }
            }
            Asked::Method(_, tx) => {
                let _ = tx.send(result);
            }
            Asked::Push(listener) => {
                self.pushes = self.pushes.saturating_sub(1);
                // A listener that fails is gone (released, or its client broken); the client subscribes again
                if result.is_err() && self.listener == Some(listener) {
                    self.listener = None;
                }
            }
        }
    }

    pub(super) fn on_return(&mut self, r: return_::Reader<'_>) -> Result<()> {
        let id = r.get_answer_id();
        let which = r.which().map_err(|_| bad_request("unsupported return"))?;
        let Some(question) = self.questions.get_mut(&id) else {
            if matches!(which, return_::Which::Results(_)) && !r.get_no_finish_needed() {
                // A call given up on; the peer holds its answer until told to drop it
                self.calls.push_back(Out::Finish {
                    question: id,
                    release: true,
                });
            }
            return Ok(());
        };
        let method = match &question.asked {
            Asked::Method(method, _) => Some(*method),
            _ => None,
        };
        let held = matches!(question.asked, Asked::Capability);
        if r.get_release_param_caps() {
            let exports = std::mem::take(&mut question.exports);
            self.release_exports(&exports);
        }
        let result = match which {
            return_::Which::Results(payload) => {
                let payload = payload.map_err(rpc_error)?;
                self.import_all(payload)?;
                if !r.get_no_finish_needed() && !held {
                    // Behind this side's calls, so calls already pipelined on the answer reach the peer before it
                    self.calls.push_back(Out::Finish {
                        question: id,
                        release: false,
                    });
                }
                match method {
                    Some(method) => schema::read_results(method, payload.get_content()),
                    None => Ok(Value::Nil),
                }
            }
            return_::Which::Exception(e) => Err(exception_error(e.ok())),
            return_::Which::Canceled(()) => Err(Error::protocol(
                StandardError::ServerUnavailable,
                "the call was canceled",
            )),
            _ => return Err(bad_request("unsupported return")),
        };
        self.settle(id, result);
        Ok(())
    }
}

//! Writing the outgoing messages of an envelope.

use super::{Capability, Inner, Out, Params, Results, Target, holds_capability};
use crate::encoding::schema::dynamic::{RawPointer, write_capability};
use crate::encoding::schema::rpc_capnp::{exception, message};
use crate::encoding::schema::{self};
use crate::error::{Error, StandardError};
use capnp::private::layout::StructSize;

impl Inner {
    pub(super) fn write(&mut self, mut m: message::Builder<'_>, out: Out) {
        match out {
            Out::Bootstrap(question) => {
                self.sent(question, vec![]);
                m.init_bootstrap().set_question_id(question);
            }
            Out::Call {
                question,
                target,
                interface,
                method,
                params,
            } => {
                let mut call = m.reborrow().init_call();
                call.set_question_id(question);
                call.set_interface_id(interface);
                call.set_method_id(method);
                match target {
                    Target::Import(id) => call.reborrow().init_target().set_imported_cap(id),
                    Target::Answer { question, path } => {
                        let mut promised = call.reborrow().init_target().init_promised_answer();
                        promised.set_question_id(question);
                        let mut transform = promised.init_transform(path.len() as u32);
                        for (i, field) in path.iter().enumerate() {
                            transform
                                .reborrow()
                                .get(i as u32)
                                .set_get_pointer_field(*field);
                        }
                    }
                }
                let mut payload = call.init_params();
                let written = match &params {
                    Params::None => Ok(()),
                    Params::Method(method, params) => {
                        schema::write_params(method, payload.reborrow().init_content(), params)
                    }
                    Params::Written(params) => params.copy_to(payload.reborrow().init_content()),
                };
                if let Err(e) = written {
                    // Parameters that cannot be written fail this call alone; its place becomes a Finish the peer
                    // ignores
                    self.settle(question, Err(e));
                    m.init_finish().set_question_id(question);
                    return;
                }
                let mut exports = vec![];
                if matches!(&params, Params::Method(_, p) if holds_capability(p)) {
                    let id = self.export(Capability::Listener);
                    payload.init_cap_table(1).get(0).set_sender_hosted(id);
                    exports.push(id);
                }
                self.sent(question, exports);
            }
            Out::Finish { question, release } => {
                let mut finish = m.init_finish();
                finish.set_question_id(question);
                finish.set_release_result_caps(release);
            }
            Out::Release { import, count } => {
                let mut release = m.init_release();
                release.set_id(import);
                release.set_reference_count(count);
            }
            Out::Return {
                answer,
                release_params,
                results,
            } => {
                let mut r = m.init_return();
                r.set_answer_id(answer);
                r.set_release_param_caps(release_params);
                r.set_no_finish_needed(!matches!(results, Results::Capability(_)));
                let mut payload = r.init_results();
                let mut exports = vec![];
                match results {
                    Results::Empty => {
                        payload
                            .init_content()
                            .init_as::<RawPointer>()
                            .0
                            .init_struct(StructSize {
                                data: 0,
                                pointers: 0,
                            });
                    }
                    Results::Capability(capability) => {
                        let content = payload.reborrow().init_content().init_as::<RawPointer>().0;
                        match capability {
                            // A bootstrap's results are the capability itself, the others' are a struct holding it
                            Capability::Session => write_capability(content),
                            _ => write_capability(
                                content
                                    .init_struct(StructSize {
                                        data: 0,
                                        pointers: 1,
                                    })
                                    .get_pointer_field(0),
                            ),
                        }
                        let id = self.export(capability);
                        payload.init_cap_table(1).get(0).set_sender_hosted(id);
                        exports.push(id);
                    }
                    Results::Written(written) => written
                        .copy_to(payload.init_content())
                        .expect("a message written before is copied whole"),
                }
                self.returned(answer, exports);
            }
            Out::Exception { answer, error } => {
                let mut r = m.init_return();
                r.set_answer_id(answer);
                r.set_no_finish_needed(true);
                let mut e = r.init_exception();
                e.set_reason(match &error {
                    Error::Protocol { message, .. } => message.as_str(),
                    _ => "internal error",
                });
                e.set_type(match error.standard() {
                    Some(StandardError::RpcMethodNotFound) => exception::Type::Unimplemented,
                    Some(
                        StandardError::ServerUnavailable
                        | StandardError::TooManyRequests
                        | StandardError::RateLimited,
                    ) => exception::Type::Overloaded,
                    Some(StandardError::SessionNotFound) => exception::Type::Disconnected,
                    _ => exception::Type::Failed,
                });
                self.returned(answer, vec![]);
            }
            Out::Unimplemented(echo) => {
                if let Ok(original) = echo.get_root_as_reader::<message::Reader>() {
                    let _ = m.set_unimplemented(original);
                }
            }
        }
    }

    fn sent(&mut self, question: u32, exports: Vec<u32>) {
        let envelope = self.envelopes;
        if let Some(q) = self.questions.get_mut(&question) {
            q.envelope = envelope;
            q.exports = exports;
        }
    }
}

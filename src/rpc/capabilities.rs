//! Capability tables: the peer's capabilities this side imports and its own it exports.

use super::{Capability, Export, Inner, MAX_IMPORTS, Out, bad_request, rpc_error};
use crate::encoding::schema::rpc_capnp::{cap_descriptor, payload};
use crate::error::Result;

impl Inner {
    pub(super) fn import_all(&mut self, payload: payload::Reader<'_>) -> Result<Vec<u32>> {
        let mut ids = Vec::new();
        for descriptor in payload.get_cap_table().map_err(rpc_error)?.iter() {
            // Peers export only hosted capabilities; promises and third parties are not used
            let Ok(cap_descriptor::Which::SenderHosted(id)) = descriptor.which() else {
                return Err(bad_request("unsupported capability descriptor"));
            };
            if !self.imports.contains_key(&id) && self.imports.len() >= MAX_IMPORTS {
                return Err(bad_request("too many capabilities"));
            }
            *self.imports.entry(id).or_default() += 1;
            ids.push(id);
        }
        Ok(ids)
    }

    /// Drops the references a call's parameters passed and were not kept, which its Return tells the peer.
    pub(super) fn release_imports(&mut self, ids: &[u32]) {
        for id in ids {
            if let Some(count) = self.imports.get_mut(id) {
                *count -= 1;
                if *count == 0 {
                    self.imports.remove(id);
                }
            }
        }
    }

    /// Releases what an answered call's parameters passed; whether its Return says so for all of them.
    pub(super) fn release_params(&mut self, answer: u32) -> bool {
        let Some(answer) = self.answers.get_mut(&answer) else {
            return true;
        };
        let imports = std::mem::take(&mut answer.imports);
        if !answer.retained {
            self.release_imports(&imports);
            return true;
        }
        self.release_imports(&imports[1..]);
        self.replies
            .extend(imports[1..].iter().map(|id| Out::Release {
                import: *id,
                count: 1,
            }));
        false
    }

    pub(super) fn stop_listening(&mut self) {
        let Some(import) = self.listener.take() else {
            return;
        };
        if let Some(count) = self.imports.remove(&import) {
            self.replies.push_back(Out::Release { import, count });
        }
    }

    pub(super) fn export(&mut self, capability: Capability) -> u32 {
        if let Some((id, export)) = self
            .exports
            .iter_mut()
            .find(|(_, e)| e.capability == capability)
        {
            export.references += 1;
            return *id;
        }
        let id = self.next_export;
        self.next_export += 1;
        self.exports.insert(
            id,
            Export {
                capability,
                references: 1,
            },
        );
        id
    }

    pub(super) fn release_export(&mut self, id: u32, count: u32) {
        if let Some(export) = self.exports.get_mut(&id) {
            export.references -= count as i64;
            if export.references <= 0 {
                self.exports.remove(&id);
            }
        }
    }

    pub(super) fn release_exports(&mut self, ids: &[u32]) {
        ids.iter().for_each(|id| self.release_export(*id, 1));
    }
}

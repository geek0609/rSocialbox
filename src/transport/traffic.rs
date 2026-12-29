//! What a client moves over the network: the bytes of its frames, requests and answers, split by server and transport.
//! TLS, TCP and QUIC add their own on top, which nothing here can see.

use crate::locks::Lock;
use crate::protocol::TransportType;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// The bytes one or more connections moved.
#[derive(Debug, Default)]
pub(crate) struct Counter {
    sent: AtomicU64,
    received: AtomicU64,
}

impl Counter {
    pub(crate) fn sent(&self, bytes: usize) {
        self.sent.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub(crate) fn received(&self, bytes: usize) {
        self.received.fetch_add(bytes as u64, Ordering::Relaxed);
    }
}

/// What was moved to and from one server over one transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrafficPart {
    /// The server's domain, also when its connection goes through the home server's proxy.
    pub domain: String,
    /// The transport the bytes travelled over.
    pub transport: TransportType,
    /// Bytes sent.
    pub sent: u64,
    /// Bytes received.
    pub received: u64,
}

/// The bytes a client moved since it was made, its connections to other servers and its file transfers included.
#[derive(Debug, Default)]
pub struct Traffic(Mutex<Vec<(String, TransportType, Arc<Counter>)>>);

impl Traffic {
    /// The counter of a server's connections over a transport.
    pub(crate) fn counter(&self, domain: &str, transport: TransportType) -> Arc<Counter> {
        let mut parts = self.0.locked();
        if let Some((.., counter)) = parts
            .iter()
            .find(|(d, t, _)| d == domain && *t == transport)
        {
            return counter.clone();
        }
        let counter = Arc::<Counter>::default();
        parts.push((domain.to_owned(), transport, counter.clone()));
        counter
    }

    /// The bytes by server and transport.
    #[must_use]
    pub fn parts(&self) -> Vec<TrafficPart> {
        self.0
            .locked()
            .iter()
            .map(|(domain, transport, counter)| TrafficPart {
                domain: domain.clone(),
                transport: *transport,
                sent: counter.sent.load(Ordering::Relaxed),
                received: counter.received.load(Ordering::Relaxed),
            })
            .collect()
    }
}

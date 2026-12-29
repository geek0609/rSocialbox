//! Call signal envelopes.
//!
//! Public signals go in the clear, a private space's broadcast signals are sealed under its space key, and a directed
//! signal is sealed to its device's call key.

use super::{
    Algorithm, KEY_LENGTH, KexKeyPair, SealedKey, SigningKeyPair, TypedKey, ct_eq, hash, pad,
    random_bytes, seal, unpad, unseal,
};
use crate::encoding::{Bytes, LpWriter};
use crate::error::{Error, Result};
use crate::objects::{P2pEnvelope, P2pMediaSeal, P2pSignal, Signed};
use crate::protocol::{constant, label};

/// Unpacked, a signal is larger than what travels.
const MAX_PLAINTEXT: usize = 4 * constant::P2P_MAX_SIGNAL;
use uuid::Uuid;

/// A public broadcast signal, carried in the clear.
///
/// # Errors
///
/// Fails when the signal is not of a broadcast type.
pub fn clear(signal: &P2pSignal) -> Result<P2pEnvelope> {
    require_broadcast(signal)?;
    Ok(envelope(
        signal,
        0,
        None,
        None,
        None,
        Some(signal.clone()),
        None,
    ))
}

/// A private space's broadcast signal, sealed under the space key of an epoch.
///
/// # Errors
///
/// Fails when the signal is not of a broadcast type, or does not encode.
pub fn broadcast(key: &[u8], epoch: i64, signal: &P2pSignal) -> Result<P2pEnvelope> {
    require_broadcast(signal)?;
    let sealed = seal(
        key,
        &pad(&encode(signal)?),
        &broadcast_aad(&signal.scope, &signal.call_uuid, epoch),
    )?;
    Ok(envelope(
        signal,
        epoch,
        None,
        None,
        Some(sealed),
        None,
        None,
    ))
}

/// A directed signal, sealed to the receiving device's call key and sent through `route` when a peer forwards it.
///
/// # Errors
///
/// Fails when the signal names no receiving account and device, is not of a directed type, or the call key is not a key
/// exchange key.
pub fn directed(
    call_key: &TypedKey,
    route: Option<Uuid>,
    signal: &P2pSignal,
) -> Result<P2pEnvelope> {
    let (Some(to), Some(to_key)) = (&signal.to, &signal.to_key) else {
        return Err(Error::crypto(
            "A directed signal names its receiving account and device",
        ));
    };
    if !signal.kind.is_some_and(|k| k.is_directed()) {
        return Err(Error::crypto(
            "A directed signal names its receiving account and device",
        ));
    }
    let message_key = random_bytes(KEY_LENGTH);
    let context = directed_context(&signal.scope, &signal.call_uuid, to_key);
    let sealed_key = SealedKey::seal(label::P2P_DIRECT, &context, to, call_key, &message_key)?;
    let sealed = seal(&message_key, &pad(&encode(signal)?), &context)?;
    Ok(envelope(
        signal,
        0,
        route,
        Some(to_key.clone()),
        Some(sealed),
        None,
        Some(sealed_key),
    ))
}

/// Opens a sealed broadcast envelope with the space key of its epoch.
///
/// # Errors
///
/// Fails when the envelope is not a sealed broadcast, or does not open with this key into a signal that matches the
/// envelope.
pub fn open_broadcast(key: &[u8], envelope: &P2pEnvelope) -> Result<P2pSignal> {
    let Some(sealed) = envelope.sealed.as_ref().filter(|_| !envelope.is_directed()) else {
        return Err(Error::crypto("Not a sealed broadcast envelope"));
    };
    let plaintext = unpad(&unseal(
        key,
        sealed,
        &broadcast_aad(&envelope.scope, &envelope.call_uuid, envelope.epoch),
    )?)?;
    require_matches(decode(&plaintext)?, envelope)
}

/// Opens a directed envelope with this device's call key pair.
///
/// # Errors
///
/// Fails when the envelope is not directed, or does not open with this key pair into a signal that matches the
/// envelope.
pub fn open_directed(call_key_pair: &KexKeyPair, envelope: &P2pEnvelope) -> Result<P2pSignal> {
    let (Some(to_key), Some(sealed_key), Some(sealed)) =
        (&envelope.to_key, &envelope.seal, &envelope.sealed)
    else {
        return Err(Error::crypto("Not a directed envelope"));
    };
    let context = directed_context(&envelope.scope, &envelope.call_uuid, to_key);
    let message_key = sealed_key.unseal(label::P2P_DIRECT, &context, call_key_pair)?;
    let signal = require_matches(
        decode(&unpad(&unseal(&message_key, sealed, &context)?)?)?,
        envelope,
    )?;
    if signal.to_key.as_ref() != Some(to_key) || signal.to.as_ref() != Some(&sealed_key.recipient) {
        return Err(Error::crypto(
            "A directed signal names another device than its envelope",
        ));
    }
    Ok(signal)
}

/// Takes the signal of a clear broadcast envelope.
///
/// # Errors
///
/// Fails when the envelope is not a clear broadcast, or its signal does not match it.
pub fn open_clear(envelope: &P2pEnvelope) -> Result<P2pSignal> {
    match &envelope.signal {
        Some(signal) if !envelope.is_directed() => require_matches(signal.clone(), envelope),
        _ => Err(Error::crypto("Not a clear broadcast envelope")),
    }
}

/// What a media seal signs.
fn media_tbs(scope: &str, call_uuid: &Uuid, seal: &P2pMediaSeal, sender: &TypedKey) -> Vec<u8> {
    LpWriter::label(label::P2P_MEDIA)
        .str(scope)
        .uuid(Some(call_uuid))
        .int(seal.key_id)
        .int(seal.first)
        .lp(&seal.digests)
        .key(Some(sender))
        .finish()
}

/// Signs the media frames sent under one `SFrame` key, starting at a counter.
#[must_use]
pub fn seal_media(
    scope: &str,
    call_uuid: &Uuid,
    key_id: i64,
    first: i64,
    frames: &[impl AsRef<[u8]>],
    session: &SigningKeyPair,
) -> P2pMediaSeal {
    let digests: Vec<_> = frames.iter().map(|f| media_digest(f.as_ref())).collect();
    seal_digests(scope, call_uuid, key_id, first, &digests, session)
}

/// Signs media frames as [`seal_media`] does, from the digests a sender kept of them.
#[must_use]
pub fn seal_digests(
    scope: &str,
    call_uuid: &Uuid,
    key_id: i64,
    first: i64,
    digests: &[[u8; P2pMediaSeal::DIGEST_LENGTH]],
    session: &SigningKeyPair,
) -> P2pMediaSeal {
    let mut seal = P2pMediaSeal {
        key_id,
        first,
        digests: Bytes(digests.concat()),
        signature: Bytes::default(),
    };
    let tbs = media_tbs(scope, call_uuid, &seal, session.public_key());
    seal.signature = Bytes(session.sign(&tbs));
    seal
}

/// Whether a participant's session signed a media seal for this call.
#[must_use]
pub fn verify_media(scope: &str, call_uuid: &Uuid, sender: &TypedKey, seal: &P2pMediaSeal) -> bool {
    seal.is_well_formed()
        && sender.algorithm() == Algorithm::MlDsa65
        && sender.verify(&media_tbs(scope, call_uuid, seal, sender), &seal.signature)
}

/// Whether a verified seal lists this frame at this counter.
#[must_use]
pub fn is_listed(seal: &P2pMediaSeal, counter: i64, frame: &[u8]) -> bool {
    is_digest_listed(seal, counter, &media_digest(frame))
}

/// Whether a verified seal lists the frame with this digest at this counter.
#[must_use]
pub fn is_digest_listed(
    seal: &P2pMediaSeal,
    counter: i64,
    digest: &[u8; P2pMediaSeal::DIGEST_LENGTH],
) -> bool {
    (seal.first..seal.next()).contains(&counter) && {
        let at = (counter - seal.first) as usize * P2pMediaSeal::DIGEST_LENGTH;
        ct_eq(&seal.digests[at..at + P2pMediaSeal::DIGEST_LENGTH], digest)
    }
}

/// What a seal lists of a frame: the first bytes of its hash.
#[must_use]
pub fn media_digest(frame: &[u8]) -> [u8; P2pMediaSeal::DIGEST_LENGTH] {
    std::array::from_fn({
        let hash = hash(frame);
        move |i| hash[i]
    })
}

fn envelope(
    signal: &P2pSignal,
    epoch: i64,
    route: Option<Uuid>,
    to_key: Option<TypedKey>,
    sealed: Option<Vec<u8>>,
    clear: Option<P2pSignal>,
    seal: Option<SealedKey>,
) -> P2pEnvelope {
    P2pEnvelope {
        scope: signal.scope.clone(),
        call_uuid: signal.call_uuid,
        kind: signal.kind.map(|k| k.envelope_type()),
        sender: None,
        route,
        to_key,
        epoch,
        seal,
        sealed: sealed.map(Bytes),
        signal: clear,
        position: 0,
        time: 0,
    }
}

fn require_matches(signal: P2pSignal, envelope: &P2pEnvelope) -> Result<P2pSignal> {
    let matches = signal.is_well_formed()
        && envelope.scope == signal.scope
        && envelope.call_uuid == signal.call_uuid
        && signal.kind.is_some_and(|k| {
            Some(k.envelope_type()) == envelope.kind && k.is_directed() == envelope.is_directed()
        });
    if !matches {
        return Err(Error::crypto(
            "A signal names another scope, call or type than its envelope",
        ));
    }
    Ok(signal)
}

fn require_broadcast(signal: &P2pSignal) -> Result<()> {
    if signal.kind.is_none_or(|k| k.is_directed()) {
        return Err(Error::crypto("A broadcast signal is not directed"));
    }
    Ok(())
}

fn encode(signal: &P2pSignal) -> Result<Vec<u8>> {
    crate::encoding::schema::encode_typed("objects/p2p.capnp:P2pSignal", signal)
}

fn decode(plaintext: &[u8]) -> Result<P2pSignal> {
    crate::encoding::schema::decode_typed("objects/p2p.capnp:P2pSignal", plaintext, MAX_PLAINTEXT)
        .map_err(|_| Error::crypto("Malformed call signal"))
}

fn broadcast_aad(scope: &str, call_uuid: &Uuid, epoch: i64) -> Vec<u8> {
    LpWriter::label(label::P2P_SEAL)
        .str(scope)
        .uuid(Some(call_uuid))
        .int(epoch)
        .finish()
}

fn directed_context(scope: &str, call_uuid: &Uuid, to_key: &TypedKey) -> Vec<u8> {
    LpWriter::label(label::P2P_DIRECT)
        .str(scope)
        .uuid(Some(call_uuid))
        .key(Some(to_key))
        .finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::objects::{
        P2pEnvelopeType, P2pMediaType, P2pPayload, P2pSignalType, PeerAddress, direct_chat,
    };

    const SDP: &str = "v=0\r\na=fingerprint:sha-256 AA:BB:CC\r\n";

    fn alice() -> PeerAddress {
        PeerAddress::parse("alice@coffee.com").unwrap()
    }

    fn bob() -> PeerAddress {
        PeerAddress::parse("bob@teapot.com").unwrap()
    }

    fn ring(call_key: &KexKeyPair) -> P2pPayload {
        P2pPayload {
            media: vec![P2pMediaType::Audio],
            call_key: Some(call_key.public_key().clone()),
            ..Default::default()
        }
    }

    fn offer(sdp: &str) -> P2pPayload {
        P2pPayload {
            sdp: Some(sdp.to_owned()),
            ..Default::default()
        }
    }

    fn assert_crypto<T: std::fmt::Debug>(result: Result<T>) {
        assert!(
            matches!(result, Err(Error::Cryptography(_))),
            "expected a cryptography error, got {result:?}"
        );
    }

    #[test]
    fn media_seals_list_what_their_sender_sent() {
        let (alice, bob) = (SigningKeyPair::generate(), SigningKeyPair::generate());
        let call = crate::crypto::uuid_v7();
        let seal = seal_media("direct:x", &call, 1, 7, &[b"one", b"two"], &alice);
        assert!(verify_media("direct:x", &call, alice.public_key(), &seal));
        assert!(!verify_media("direct:x", &call, bob.public_key(), &seal));
        assert!(!verify_media("direct:y", &call, alice.public_key(), &seal));
        assert!(is_listed(&seal, 7, b"one") && is_listed(&seal, 8, b"two"));
        assert!(!is_listed(&seal, 8, b"one") && !is_listed(&seal, 9, b"two"));
        assert!(!is_listed(&seal, 6, b"one"));
    }

    #[test]
    fn broadcast_opens_only_for_its_scope_call_and_epoch() {
        let scope = direct_chat(&crate::crypto::uuid_v7());
        let alice_key = SigningKeyPair::generate();
        let call = crate::crypto::uuid_v7();
        let key = random_bytes(KEY_LENGTH);
        let signal = P2pSignal::create(
            &scope,
            call,
            P2pSignalType::Ring,
            &alice(),
            None,
            None,
            1,
            Some(ring(&KexKeyPair::generate())),
            &alice_key,
        );
        let envelope = broadcast(&key, 3, &signal).unwrap();
        assert_eq!(envelope.kind, Some(P2pEnvelopeType::Ring));
        let opened = open_broadcast(&key, &envelope).unwrap();
        assert!(opened.verify_signature());
        assert_eq!(opened.call_uuid, call);
        // A server that moves the envelope to another scope, call, epoch or type breaks the seal or the binding
        assert_crypto(open_broadcast(
            &key,
            &P2pEnvelope {
                scope: direct_chat(&crate::crypto::uuid_v7()),
                ..envelope.clone()
            },
        ));
        assert_crypto(open_broadcast(
            &key,
            &P2pEnvelope {
                call_uuid: crate::crypto::uuid_v7(),
                ..envelope.clone()
            },
        ));
        assert_crypto(open_broadcast(
            &key,
            &P2pEnvelope {
                epoch: 2,
                ..envelope.clone()
            },
        ));
        assert_crypto(open_broadcast(
            &key,
            &P2pEnvelope {
                kind: Some(P2pEnvelopeType::Join),
                ..envelope.clone()
            },
        ));
        assert_crypto(open_broadcast(&random_bytes(KEY_LENGTH), &envelope));
    }

    #[test]
    fn directed_opens_only_for_its_device() {
        let scope = direct_chat(&crate::crypto::uuid_v7());
        let (alice_key, bob_device, bob_call) = (
            SigningKeyPair::generate(),
            SigningKeyPair::generate(),
            KexKeyPair::generate(),
        );
        let call = crate::crypto::uuid_v7();
        let signal = P2pSignal::create(
            &scope,
            call,
            P2pSignalType::Offer,
            &alice(),
            Some(&bob()),
            Some(bob_device.public_key()),
            2,
            Some(offer(SDP)),
            &alice_key,
        );
        let envelope = directed(bob_call.public_key(), None, &signal).unwrap();
        assert!(envelope.is_directed());
        assert_eq!(envelope.kind, Some(P2pEnvelopeType::Signal));
        assert_eq!(
            open_directed(&bob_call, &envelope)
                .unwrap()
                .payload
                .sdp
                .as_deref(),
            Some(SDP)
        );
        // Another device's call key opens nothing, and the envelope cannot be readdressed to another device
        assert_crypto(open_directed(&KexKeyPair::generate(), &envelope));
        assert_crypto(open_directed(
            &bob_call,
            &P2pEnvelope {
                to_key: Some(SigningKeyPair::generate().public_key().clone()),
                ..envelope.clone()
            },
        ));
    }

    #[test]
    fn a_swapped_fingerprint_breaks_the_signature() {
        let scope = direct_chat(&crate::crypto::uuid_v7());
        let alice_key = SigningKeyPair::generate();
        let device = SigningKeyPair::generate();
        let signal = P2pSignal::create(
            &scope,
            crate::crypto::uuid_v7(),
            P2pSignalType::Offer,
            &alice(),
            Some(&bob()),
            Some(device.public_key()),
            1,
            Some(offer(SDP)),
            &alice_key,
        );
        assert!(signal.verify_signature());
        assert!(
            !P2pSignal {
                payload: offer(&SDP.replace("AA:BB:CC", "DD:EE:FF")),
                ..signal.clone()
            }
            .verify_signature()
        );
        assert!(
            !P2pSignal {
                scope: direct_chat(&crate::crypto::uuid_v7()),
                ..signal
            }
            .verify_signature()
        );
    }

    #[test]
    fn shapes_are_checked() {
        let scope = direct_chat(&crate::crypto::uuid_v7());
        let alice_key = SigningKeyPair::generate();
        let me = alice_key.public_key().clone();
        let call = crate::crypto::uuid_v7();
        let create = |kind, to: Option<&PeerAddress>, to_key: Option<&TypedKey>, seq, payload| {
            P2pSignal::create(
                &scope,
                call,
                kind,
                &alice(),
                to,
                to_key,
                seq,
                payload,
                &alice_key,
            )
        };
        // Session descriptions are protocol text whose lines end in CRLF, never a label
        assert!(
            create(
                P2pSignalType::Offer,
                Some(&bob()),
                Some(&me),
                1,
                Some(offer(SDP))
            )
            .is_well_formed()
        );
        // A directed type names its device, a broadcast type names none, and a ring carries a call key
        assert!(!create(P2pSignalType::Offer, None, None, 1, Some(offer(SDP))).is_well_formed());
        assert!(!create(P2pSignalType::Hangup, Some(&bob()), Some(&me), 1, None).is_well_formed());
        assert!(!create(P2pSignalType::Ring, None, None, 1, None).is_well_formed());
        assert!(!create(P2pSignalType::Hangup, None, None, 0, None).is_well_formed());
        assert_crypto(clear(&create(
            P2pSignalType::Offer,
            Some(&bob()),
            Some(&me),
            1,
            Some(offer(SDP)),
        )));

        let heartbeat = P2pSignal::create(
            "#lounge@coffee.com",
            call,
            P2pSignalType::Heartbeat,
            &alice(),
            None,
            None,
            1,
            None,
            &alice_key,
        );
        let envelope = clear(&heartbeat).unwrap();
        assert!(envelope.is_well_formed(65_536));
        assert!(
            !P2pEnvelope {
                kind: Some(P2pEnvelopeType::Leave),
                ..envelope.clone()
            }
            .is_well_formed(65_536),
            "the clear signal's type matches its envelope"
        );
        assert!(
            !P2pEnvelope {
                scope: "#other@coffee.com".into(),
                ..envelope
            }
            .is_well_formed(65_536),
            "the clear signal's scope matches its envelope"
        );
    }
}

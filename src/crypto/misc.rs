//! Small primitives: password authenticators, proof of work, TOTP and UUIDs.

use super::{SigningKeyPair, TypedKey, derive_key, hash, hmac as mac, password_hash, random_bytes};
use crate::encoding::LpWriter;
use crate::error::{Error, Result};
use crate::objects::PeerAddress;
use crate::protocol::{constant, label};
use hmac::{Hmac, KeyInit, Mac};
use uuid::Uuid;

/// The key every password of an account is mixed with, from the account key's seed.
#[must_use]
pub fn password_key(origin: &PeerAddress, account_seed: &[u8]) -> [u8; 32] {
    derive_key(
        label::PASSWORD_KEY,
        &LpWriter::new().str(&origin.to_string()).finish(),
        account_seed,
    )
}

fn password_seed(
    origin: &PeerAddress,
    password_key: &[u8],
    domain: &str,
    password: &str,
) -> Result<[u8; 32]> {
    let origin = origin.to_string();
    let salt = hash(&LpWriter::label(label::PASSWORD).str(&origin).finish());
    let stretched = password_hash(password, &salt[..16])?;
    let input = LpWriter::label(label::PASSWORD).str(domain).lp(&stretched);
    Ok(mac(password_key, &input.finish()))
}

/// The signing key pair a password makes at the server of `domain`. The server holds its public key and never learns
/// the password. Slow on purpose, so run it off the async threads.
///
/// # Errors
///
/// Fails when the password is empty.
pub fn password_key_pair(
    origin: &PeerAddress,
    password_key: &[u8],
    domain: &str,
    password: &str,
) -> Result<SigningKeyPair> {
    let seed = password_seed(origin, password_key, domain, password)?;
    Ok(SigningKeyPair::from_seed(&seed))
}

/// The bytes a password proof signs: one method, in one session, at one server.
#[must_use]
pub fn password_proof_input(
    domain: &str,
    method: &str,
    session: &Uuid,
    session_key: &TypedKey,
) -> Vec<u8> {
    LpWriter::label(label::PASSWORD_PROOF)
        .str(domain)
        .str(method)
        .uuid(Some(session))
        .key(Some(session_key))
        .finish()
}

/// The name a ticket goes by in a request, so the ticket itself is never sent.
#[must_use]
pub fn ticket_id(ticket: &[u8]) -> [u8; 16] {
    let digest = hash(&LpWriter::label(label::TICKET_ID).lp(ticket).finish());
    std::array::from_fn(|i| digest[i])
}

/// One request made with a ticket, everything its proof covers.
#[derive(Debug, Clone, Copy)]
pub struct TicketRequest<'a> {
    /// The HTTP method.
    pub method: &'a str,
    /// The `Socialbox-Mode` value, empty without one.
    pub mode: &'a str,
    /// The path and query.
    pub path: &'a str,
    /// The number of this request, used once per ticket.
    pub number: i64,
    /// The chunk, 0 without one.
    pub chunk: i64,
    /// The `Range` value, empty without one.
    pub range: &'a str,
    /// The length of the body.
    pub length: i64,
    /// The hash of the body.
    pub body_hash: &'a [u8],
}

impl TicketRequest<'_> {
    /// The proof that whoever makes the request holds `ticket`.
    #[must_use]
    pub fn proof(&self, ticket: &[u8]) -> [u8; 32] {
        let input = LpWriter::label(label::TICKET_REQUEST)
            .str(self.method)
            .str(self.mode)
            .str(self.path)
            .int(self.number)
            .int(self.chunk)
            .str(self.range)
            .int(self.length)
            .lp(self.body_hash);
        mac(ticket, &input.finish())
    }
}

/// The proof-of-work challenge of a session: `H(label || str(domain) || uuid(session))`.
#[must_use]
pub fn proof_of_work_challenge(domain: &str, session: &Uuid) -> [u8; 32] {
    hash(
        &LpWriter::label(label::PROOF_OF_WORK)
            .str(domain)
            .uuid(Some(session))
            .finish(),
    )
}

/// A refill's challenge: `H(label("SB refill") || str(domain) || uuid(session) || int(n))`.
///
/// `n` is the refills the session used, so each solution works once and a client can check what a server asks.
#[must_use]
pub fn refill_challenge(domain: &str, session: &Uuid, used: i64) -> [u8; 32] {
    hash(
        &LpWriter::label(label::REFILL)
            .str(domain)
            .uuid(Some(session))
            .int(used)
            .finish(),
    )
}

/// Whether a solution's hash starts with `bits` zero bits.
#[must_use]
pub fn proof_of_work_check(challenge: &[u8], solution: i64, bits: u32) -> bool {
    let digest = hash(
        &LpWriter::label(label::PROOF_OF_WORK)
            .lp(challenge)
            .int(solution)
            .finish(),
    );
    let mut remaining = bits;
    for byte in digest {
        if remaining == 0 {
            break;
        }
        let mask = if remaining >= 8 {
            0xff
        } else {
            0xffu8 << (8 - remaining)
        };
        if byte & mask != 0 {
            return false;
        }
        remaining = remaining.saturating_sub(8);
    }
    true
}

/// Finds a proof-of-work solution, refusing more than 28 bits.
///
/// # Errors
///
/// Fails when more than [`constant::MAX_PROOF_OF_WORK_BITS`] bits are asked for.
pub fn proof_of_work_solve(challenge: &[u8], bits: u32) -> Result<i64> {
    if bits > constant::MAX_PROOF_OF_WORK_BITS {
        return Err(Error::invalid(format!(
            "the server asks for more work than a client does ({bits} bits)"
        )));
    }
    (0..)
        .find(|s| proof_of_work_check(challenge, *s, bits))
        .ok_or_else(|| Error::invalid("no proof of work exists"))
}

/// RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30 second step).
pub mod totp {
    use super::*;

    /// How many digits a code has.
    pub const DIGITS: usize = 6;
    /// How long a code is valid, in seconds.
    pub const PERIOD: i64 = 30;

    /// The code of a secret at a time (seconds since the epoch).
    #[must_use]
    #[allow(clippy::missing_panics_doc, reason = "HMAC takes keys of any length")]
    pub fn generate(secret: &[u8], epoch_seconds: i64) -> String {
        let counter = epoch_seconds.div_euclid(PERIOD);
        let mut mac = <Hmac<sha1::Sha1> as KeyInit>::new_from_slice(secret)
            .expect("HMAC takes any key length");
        mac.update(&counter.to_be_bytes());
        let digest = mac.finalize().into_bytes();
        let offset = (digest[19] & 0x0f) as usize;
        let binary =
            u32::from_be_bytes(digest[offset..offset + 4].try_into().unwrap()) & 0x7fff_ffff;
        format!("{:06}", binary % 1_000_000)
    }

    /// Secret length in bytes.
    pub const SECRET_LENGTH: usize = 20;

    /// A random 20-byte secret for a new authenticator.
    #[must_use]
    pub fn generate_secret() -> Vec<u8> {
        random_bytes(SECRET_LENGTH)
    }

    /// Checks a code against the current time step and one either side, in constant time. Returns the step it matched,
    /// which a server stores so that a code works once.
    #[must_use]
    pub fn verify(secret: &[u8], code: &str, epoch_seconds: i64) -> Option<i64> {
        if code.len() != DIGITS {
            return None;
        }
        let mut matched = None;
        for step in -1..=1 {
            let counter = epoch_seconds.div_euclid(PERIOD) + step;
            let expected = generate(secret, counter * PERIOD);
            if expected
                .bytes()
                .zip(code.bytes())
                .fold(0, |d, (a, b)| d | (a ^ b))
                == 0
            {
                matched = Some(counter);
            }
        }
        matched
    }

    /// The `otpauth://` link an authenticator app reads, usually as a QR code.
    #[must_use]
    pub fn setup_uri(secret: &[u8], account: &str, issuer: &str) -> String {
        let escape = |text: &str| {
            text.bytes()
                .map(|b| {
                    if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                        (b as char).to_string()
                    } else {
                        format!("%{b:02X}")
                    }
                })
                .collect::<String>()
        };
        let (account, issuer) = (escape(account), escape(issuer));
        format!(
            "otpauth://totp/{issuer}:{account}?secret={}&issuer={issuer}&algorithm=SHA1&digits={DIGITS}&period={PERIOD}",
            base32_encode(secret)
        )
    }

    /// Decodes an RFC 4648 base32 secret (padding, spaces and case ignored).
    ///
    /// # Errors
    ///
    /// Fails on a character outside the base32 alphabet.
    pub fn base32_decode(data: &str) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let (mut buffer, mut bits) = (0u32, 0);
        for c in data.chars().filter(|c| *c != '=' && *c != ' ') {
            let c = c.to_ascii_uppercase();
            let value = match c {
                'A'..='Z' => c as u32 - 'A' as u32,
                '2'..='7' => c as u32 - '2' as u32 + 26,
                _ => return Err(Error::invalid("invalid base32 character")),
            };
            buffer = (buffer << 5) | value;
            bits += 5;
            if bits >= 8 {
                out.push((buffer >> (bits - 8)) as u8);
                bits -= 8;
            }
        }
        Ok(out)
    }

    /// Encodes base32 without padding.
    #[must_use]
    pub fn base32_encode(data: &[u8]) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let mut out = String::new();
        let (mut buffer, mut bits) = (0u32, 0);
        for b in data {
            buffer = (buffer << 8) | *b as u32;
            bits += 8;
            while bits >= 5 {
                out.push(ALPHABET[((buffer >> (bits - 5)) & 0x1f) as usize] as char);
                bits -= 5;
            }
        }
        if bits > 0 {
            out.push(ALPHABET[((buffer << (5 - bits)) & 0x1f) as usize] as char);
        }
        out
    }
}

/// A version 7 (time-ordered) UUID.
///
/// # Panics
///
/// Panics when the operating system's random source fails.
#[must_use]
pub fn uuid_v7() -> Uuid {
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&random_bytes(16));
    let millis = crate::protocol::now_ms() as u64;
    bytes[..6].copy_from_slice(&millis.to_be_bytes()[2..]);
    bytes[6] = (bytes[6] & 0x0f) | 0x70;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

/// The first eight bytes of the ids of an account's own files, which only a server knowing `block_salt` tells apart
/// from another account's.
#[must_use]
pub fn file_owner(account_id: &[u8], block_salt: &[u8]) -> [u8; 8] {
    let owner = LpWriter::label(label::FILE_OWNER)
        .str("account")
        .lp(account_id)
        .finish();
    file_prefix(&super::hmac(block_salt, &owner))
}

/// The first eight bytes of the ids of a container's files.
#[must_use]
pub fn container_file_owner(container: &str) -> [u8; 8] {
    let owner = LpWriter::label(label::FILE_OWNER)
        .str("container")
        .str(container)
        .finish();
    file_prefix(&super::hash(&owner))
}

fn file_prefix(hash: &[u8; 32]) -> [u8; 8] {
    let mut prefix = [0; 8];
    prefix.copy_from_slice(&hash[..8]);
    prefix[6] = (prefix[6] & 0x0f) | 0x80;
    prefix
}

/// A new id for a file of `owner`.
///
/// # Panics
///
/// Panics when the operating system's random source fails.
#[must_use]
pub fn file_uuid(owner: &[u8; 8]) -> Uuid {
    loop {
        let mut bytes = [0; 16];
        bytes[..8].copy_from_slice(owner);
        bytes[8..].copy_from_slice(&random_bytes(8));
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        // 0x80 there marks ids no owner made
        if bytes[8] != 0x80 {
            return Uuid::from_bytes(bytes);
        }
    }
}

/// A version 8 UUID of a hash's first 16 bytes.
///
/// # Panics
///
/// Panics when the hash is shorter than 16 bytes.
#[must_use]
pub fn uuid_from_hash(hash: &[u8]) -> Uuid {
    let mut bytes: [u8; 16] = hash[..16]
        .try_into()
        .expect("hashes have at least 16 bytes");
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords_and_tickets_follow_the_spec() {
        // Specification test vectors
        let seq = |from: u8| -> [u8; 32] { std::array::from_fn(|i| from + i as u8) };
        let alice = PeerAddress::parse("alice@example.com").unwrap();
        let session = Uuid::from_bytes(std::array::from_fn(|i| i as u8));
        assert_eq!(
            hex::encode(password_hash("password", session.as_bytes()).unwrap()),
            "def6fd068289b9a0cf1114f8e978a2c4dab6faef377d895b9c2d59fc93fc5653"
        );
        let key = password_key(&alice, &seq(0));
        assert_eq!(
            hex::encode(key),
            "898e7265feb6c8943711b694d17bed8ccb27f573b38c8a4153f2b8372c7255c1"
        );
        assert_eq!(
            hex::encode(password_seed(&alice, &key, "example.com", "password").unwrap()),
            "19cb68ba0dc840e81d22064f4c6d1358b792a4d338375188c2d8d6dd1a815431"
        );
        let pair = password_key_pair(&alice, &key, "example.com", "password").unwrap();
        assert_eq!(
            hex::encode(hash(pair.public_key().raw())),
            "6456a6e7de2687480987f3cbc433562fb00bf68fbcb4cf8dfec962f30b9d6c58"
        );
        let signer = TypedKey::new(crate::crypto::Algorithm::MlDsa65, vec![0; 1952]).unwrap();
        let method = crate::protocol::method::VERIFICATION_AUTHENTICATE_PASSWORD;
        assert_eq!(
            hex::encode(hash(&password_proof_input(
                "example.com",
                method,
                &session,
                &signer
            ))),
            "e1680426d4577b4ad6c5bab7768aa80c91399408469f234a73f2ae0b93ab1b51"
        );
        assert_eq!(
            hex::encode(ticket_id(&seq(0))),
            "93c3de5a82e27e11ecc0931cba0f8bf5"
        );
        let get = TicketRequest {
            method: "GET",
            mode: "data",
            path: "/",
            number: 1,
            chunk: 0,
            range: "",
            length: 0,
            body_hash: &hash(&[]),
        };
        assert_eq!(
            hex::encode(get.proof(&seq(0))),
            "9ece2652a3e5773eb6d628d283d57a166cc887e5911d5b336c014095e033799e"
        );
        let put = TicketRequest {
            method: "PUT",
            number: 2,
            chunk: 3,
            length: 5,
            body_hash: &hash(b"hello"),
            ..get
        };
        assert_eq!(
            hex::encode(put.proof(&seq(0))),
            "924ac25699f718d36a748475c4a78e7d52c731dcf4a4ffb910c49196ffb97928"
        );
    }

    #[test]
    fn rfc6238_sha1() {
        let secret = b"12345678901234567890";
        // RFC 6238 appendix B, truncated to 6 digits
        assert_eq!(totp::generate(secret, 59), "287082");
        assert_eq!(totp::generate(secret, 1111111109), "081804");
        assert_eq!(totp::generate(secret, 20000000000), "353130");
        assert_eq!(
            totp::base32_decode(&totp::base32_encode(secret)).unwrap(),
            secret
        );
    }

    #[test]
    fn codes_match_one_step_either_side() {
        let secret = b"12345678901234567890";
        for (now, step) in [
            (59, Some(1)),
            (30, Some(1)),
            (29, Some(1)),
            (89, Some(1)),
            (90, None),
        ] {
            assert_eq!(totp::verify(secret, "287082", now), step, "{now}");
        }
        assert_eq!(totp::verify(secret, "287083", 59), None);
        assert_eq!(totp::verify(secret, "28708", 59), None);
        assert_eq!(totp::verify(secret, "", 59), None);
        assert_eq!(totp::generate_secret().len(), totp::SECRET_LENGTH);
        let uri = totp::setup_uri(b"12345", "john@coffee.com", "Coffee Shop");
        assert_eq!(
            uri,
            "otpauth://totp/Coffee%20Shop:john%40coffee.com?secret=GEZDGNBV&issuer=Coffee%20Shop&algorithm=SHA1&digits=6&period=30"
        );
    }

    #[test]
    fn proof_of_work() {
        let challenge = proof_of_work_challenge("example.com", &Uuid::nil());
        let solution = proof_of_work_solve(&challenge, 8).unwrap();
        assert!(proof_of_work_check(&challenge, solution, 8));
        assert!(proof_of_work_solve(&challenge, 29).is_err());
    }

    #[test]
    fn challenges_are_bound() {
        // clients recompute these, so a server cannot have them work for a challenge of its choosing
        let session = uuid_v7();
        assert_eq!(
            refill_challenge("coffee.com", &session, 2),
            refill_challenge("coffee.com", &session, 2)
        );
        assert_ne!(
            refill_challenge("coffee.com", &session, 2),
            refill_challenge("coffee.com", &session, 3)
        );
        assert_ne!(
            refill_challenge("coffee.com", &session, 2),
            refill_challenge("teapot.com", &session, 2)
        );
        assert_ne!(
            refill_challenge("coffee.com", &session, 0),
            proof_of_work_challenge("coffee.com", &session)
        );
    }

    #[test]
    fn uuids() {
        assert_eq!(uuid_v7().get_version_num(), 7);
        assert_eq!(uuid_from_hash(&[0xff; 32]).get_version_num(), 8);
        // Specification test vectors
        let seq = |from: u8| -> [u8; 32] { std::array::from_fn(|i| from + i as u8) };
        let owner = file_owner(&seq(0), &seq(32));
        assert_eq!(hex::encode(owner), "3b6d6f2100368662");
        assert_eq!(file_uuid(&owner).as_bytes()[..8], owner);
    }
}

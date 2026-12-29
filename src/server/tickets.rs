//! Requests made with a ticket: file chunks and proxied requests, which travel outside any session.

use super::refuse;
use crate::crypto::{TicketRequest, ct_eq, hash};
use crate::encoding::unb64;
use crate::error::{Result, StandardError};
use crate::protocol::{header, mode};
use crate::session::ReplayWindow;
use http::{HeaderMap, Method};

fn malformed<T>(message: &str) -> Result<T> {
    refuse(StandardError::RpcBadRequest, message)
}

/// What a request made with a ticket says. Read it from the headers, look up its ticket by [`id`](Self::id) and
/// [`take`](Self::take) it, all before any of the body is read; then [check the body](Self::check_body).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TicketedRequest {
    /// The name the ticket goes by ([`ticket_id`](crate::crypto::ticket_id)).
    pub id: [u8; 16],
    /// The number of the request, taken once per ticket.
    pub number: i64,
    /// The HTTP method.
    pub method: Method,
    /// The mode: `data`, or the one a proxied request has at its target, empty without one.
    pub mode: String,
    /// The path and query: `/`, or the target's for a proxied request.
    pub path: String,
    /// The chunk, 0 for a proxied request.
    pub chunk: i64,
    /// The `Range` as sent, empty without one. Its end counts from the start of the chunk.
    pub range: String,
    /// The length of the body.
    pub length: i64,
    /// Whether it is of the data plane, not proxied.
    is_data: bool,
    proof: [u8; 32],
    body_hash: [u8; 32],
}

impl TicketedRequest {
    /// Reads a request of the data plane.
    ///
    /// # Errors
    ///
    /// Fails with the refusal to send back when the request is not written in its one canonical form.
    pub fn data(method: &Method, target: &str, headers: &HeaderMap) -> Result<Self> {
        if target != "/" || required(headers, header::MODE)? != mode::DATA {
            return malformed("a data request goes to / in data mode");
        }
        if *method != Method::GET && *method != Method::PUT {
            return malformed("a data request is a GET or a PUT");
        }
        let length = length(method, headers)?;
        let range = single(headers, "Range")?.unwrap_or_default();
        if !range.is_empty() && !is_range(range)
            || range.is_empty() && headers.contains_key("Range")
        {
            return malformed("the range is malformed");
        }
        Ok(Self {
            id: bytes(headers, header::TICKET)?,
            number: number(required(headers, header::REQUEST)?)?,
            method: method.clone(),
            mode: mode::DATA.into(),
            path: "/".into(),
            chunk: number(required(headers, header::CHUNK)?)?,
            range: range.into(),
            length,
            is_data: true,
            proof: bytes(headers, header::PROOF)?,
            body_hash: body_hash(headers, header::BODY_HASH, length)?,
        })
    }

    /// Reads a request to be passed on to another server (the `proxy` function set).
    ///
    /// # Errors
    ///
    /// Fails with the refusal to send back when the request is malformed.
    pub fn proxy(method: &Method, headers: &HeaderMap) -> Result<Self> {
        if required(headers, header::MODE)? != mode::PROXY {
            return malformed("not a proxied request");
        }
        let length = length(method, headers)?;
        Ok(Self {
            id: bytes(headers, header::PROXY_TICKET)?,
            number: number(required(headers, header::PROXY_REQUEST)?)?,
            method: method.clone(),
            mode: single(headers, header::PROXY_MODE)?
                .unwrap_or_default()
                .into(),
            path: required(headers, header::PROXY_PATH)?.into(),
            chunk: 0,
            range: String::new(),
            length,
            is_data: false,
            proof: bytes(headers, header::PROXY_PROOF)?,
            body_hash: body_hash(headers, header::PROXY_BODY_HASH, length)?,
        })
    }

    /// Checks that the request proves the ticket its [`id`](Self::id) names, and takes its number, which stays taken
    /// whatever happens next. A server with several instances keeps `numbers` in one place they share. Whether the
    /// ticket is still valid for this mode, session and resource is the caller's to check.
    ///
    /// # Errors
    ///
    /// Fails with `TRANSFER_INVALID` (`PROXY_TICKET_INVALID` for a proxied request) when the proof does not hold, which
    /// takes no number, or the number was used before or is too old.
    pub fn take(&self, ticket: &[u8], numbers: &mut ReplayWindow) -> Result<()> {
        let proof = TicketRequest {
            method: self.method.as_str(),
            mode: &self.mode,
            path: &self.path,
            number: self.number,
            chunk: self.chunk,
            range: &self.range,
            length: self.length,
            body_hash: &self.body_hash,
        }
        .proof(ticket);
        if ct_eq(&proof, &self.proof) && numbers.accept(self.number) {
            return Ok(());
        }
        refuse(
            if self.is_data {
                StandardError::TransferInvalid
            } else {
                StandardError::ProxyTicketInvalid
            },
            "the ticket is unknown, or the request does not prove it",
        )
    }

    /// Checks the received body against the proof. Nothing is stored before this holds.
    ///
    /// # Errors
    ///
    /// Fails with `RPC_BAD_REQUEST` when the body is another one.
    pub fn check_body(&self, body: &[u8]) -> Result<()> {
        if body.len() as i64 != self.length || hash(body) != self.body_hash {
            return malformed("the body is not the one the request names");
        }
        Ok(())
    }
}

fn single<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>> {
    let mut values = headers.get_all(name).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    match (value.to_str(), values.next()) {
        (Ok(value), None) => Ok(Some(value)),
        _ => malformed("a header is malformed or appears twice"),
    }
}

fn required<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str> {
    match single(headers, name)? {
        Some(value) => Ok(value),
        None => malformed(&format!("{name} is missing")),
    }
}

/// A number as it is written in the one way allowed: digits without a sign or leading zeros.
fn plain_number(value: &str) -> Option<i64> {
    let digits = value.bytes().all(|b| b.is_ascii_digit());
    if !digits || (value.len() > 1 && value.starts_with('0')) {
        return None;
    }
    value.parse().ok()
}

fn number(value: &str) -> Result<i64> {
    plain_number(value).map_or_else(|| malformed("a number is malformed"), Ok)
}

fn bytes<const N: usize>(headers: &HeaderMap, name: &str) -> Result<[u8; N]> {
    let decoded = unb64(required(headers, name)?).ok();
    decoded
        .and_then(|d| d.try_into().ok())
        .map_or_else(|| malformed("a ticket header is malformed"), Ok)
}

fn is_range(range: &str) -> bool {
    range
        .strip_prefix("bytes=")
        .and_then(|r| r.split_once('-'))
        .is_some_and(|(first, last)| {
            plain_number(first).is_some() && (last.is_empty() || plain_number(last).is_some())
        })
}

fn length(method: &Method, headers: &HeaderMap) -> Result<i64> {
    let coded = ["Transfer-Encoding", "Content-Encoding", "Trailer"];
    if coded.iter().any(|name| headers.contains_key(*name)) {
        return malformed("the body travels without any coding or trailers");
    }
    let declared = single(headers, "Content-Length")?.map(number).transpose()?;
    match declared {
        None if *method != Method::GET => malformed("Content-Length is missing"),
        Some(length) if *method == Method::GET && length > 0 => malformed("a GET has no body"),
        declared => Ok(declared.unwrap_or(0)),
    }
}

fn body_hash(headers: &HeaderMap, name: &str, length: i64) -> Result<[u8; 32]> {
    if length == 0 && single(headers, name)?.is_none() {
        return Ok(hash(b""));
    }
    bytes(headers, name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::ticket_id;
    use crate::encoding::b64;
    use crate::protocol::constant;

    const TICKET: [u8; 32] = [7; 32];

    fn request(body: &[u8], number: i64) -> HeaderMap {
        let body_hash = hash(body);
        let proof = TicketRequest {
            method: "PUT",
            mode: "data",
            path: "/",
            number,
            chunk: 3,
            range: "",
            length: body.len() as i64,
            body_hash: &body_hash,
        }
        .proof(&TICKET);
        [
            (header::MODE, "data".to_owned()),
            (header::TICKET, b64(&ticket_id(&TICKET))),
            (header::REQUEST, number.to_string()),
            (header::PROOF, b64(&proof)),
            (header::CHUNK, "3".into()),
            (header::BODY_HASH, b64(&body_hash)),
            ("Content-Length", body.len().to_string()),
        ]
        .into_iter()
        .map(|(n, v)| (n.parse::<http::HeaderName>().unwrap(), v.parse().unwrap()))
        .collect()
    }

    #[test]
    fn a_ticket_request_is_taken_once() {
        let mut numbers = ReplayWindow::new(0, constant::REPLAY_WINDOW);
        let read = |h: &HeaderMap| TicketedRequest::data(&Method::PUT, "/", h).unwrap();
        let first = read(&request(b"chunk", 1));
        assert_eq!(first.id, ticket_id(&TICKET));
        first.take(&TICKET, &mut numbers).unwrap();
        let again = first.take(&TICKET, &mut numbers).unwrap_err();
        assert!(again.is(StandardError::TransferInvalid));
        first.check_body(b"chunk").unwrap();
        assert!(
            first
                .check_body(b"chunK")
                .unwrap_err()
                .is(StandardError::RpcBadRequest)
        );

        // another ticket, and every changed part: refused without taking the number
        let fresh = read(&request(b"chunk", 2));
        assert!(fresh.take(&[8; 32], &mut numbers).is_err());
        let changes: [fn(&mut TicketedRequest); 7] = [
            |r| r.method = Method::GET,
            |r| r.path = "/x".into(),
            |r| r.number = 3,
            |r| r.chunk = 4,
            |r| r.range = "bytes=0-1".into(),
            |r| r.length = 6,
            |r| r.body_hash[0] ^= 1,
        ];
        for change in changes {
            let mut changed = fresh.clone();
            change(&mut changed);
            assert!(changed.take(&TICKET, &mut numbers).is_err());
        }
        fresh.take(&TICKET, &mut numbers).unwrap();
        assert!(
            read(&request(b"chunk", 0))
                .take(&TICKET, &mut numbers)
                .is_err()
        );
    }

    #[test]
    fn a_request_is_written_one_way() {
        let refused = |change: fn(&mut HeaderMap)| {
            let mut headers = request(b"chunk", 1);
            change(&mut headers);
            TicketedRequest::data(&Method::PUT, "/", &headers)
                .unwrap_err()
                .is(StandardError::RpcBadRequest)
        };
        assert!(refused(|h| {
            h.append(header::CHUNK, "3".parse().unwrap());
        }));
        assert!(refused(|h| {
            h.remove(header::PROOF);
        }));
        assert!(refused(|h| {
            h.remove("Content-Length");
        }));
        assert!(refused(|h| {
            h.insert(header::REQUEST, "01".parse().unwrap());
        }));
        assert!(refused(|h| {
            h.insert(header::REQUEST, "+1".parse().unwrap());
        }));
        assert!(refused(|h| {
            h.insert(header::REQUEST, "9223372036854775808".parse().unwrap());
        }));
        assert!(refused(|h| {
            h.insert("Transfer-Encoding", "chunked".parse().unwrap());
        }));
        assert!(refused(|h| {
            h.insert("Range", "bytes=0-1,3-4".parse().unwrap());
        }));
        let headers = request(b"chunk", 1);
        assert!(TicketedRequest::data(&Method::PUT, "/?a", &headers).is_err());
        assert!(TicketedRequest::data(&Method::GET, "/", &headers).is_err());
        assert!(is_range("bytes=5-") && is_range("bytes=0-10") && !is_range("bytes=-5"));
    }
}

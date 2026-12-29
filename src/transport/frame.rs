//! The frames of the streaming transports, in both directions.

use super::TransportError;
use crate::encoding::{Encoding, decode_typed, encode_typed};
use crate::error::{Error, Result, StandardError};
use crate::objects::{ClientHello, ServerHello, ServerInfo};
use crate::protocol::{TCP_PREAMBLE, frame};
use crate::session::SealedEnvelope;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// How much memory a frame is given before its bytes arrive.
const CHUNK: usize = 64 * 1024;

/// A frame: one WebSocket binary message, or one length-prefixed block on TCP.
#[derive(Debug, Clone)]
#[allow(
    clippy::large_enum_variant,
    reason = "a frame lives only while it is encoded or handled"
)]
pub enum Frame {
    /// The client's `HELLO`.
    Hello(ClientHello),
    /// The server's answer to `HELLO`.
    HelloReply(ServerHello),
    /// A sealed envelope, in either direction.
    Envelope(SealedEnvelope),
    /// A refusal, of a frame or of the connection.
    Error(TransportError),
    /// Asks for a [`Frame::Pong`].
    Ping,
    /// Answers a [`Frame::Ping`].
    Pong,
    /// Asks for the server's information.
    Info,
    /// The server's answer to `INFO`.
    InfoReply(ServerInfo),
}

impl Frame {
    /// Encodes the frame, without TCP's length.
    ///
    /// # Errors
    ///
    /// Fails when the frame's content does not encode.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let typed = |kind: u8, body: Vec<u8>| raw(kind, &body);
        Ok(match self {
            Self::Hello(hello) => typed(frame::HELLO, encode_typed(Encoding::Msgpack, hello)?),
            Self::HelloReply(hello) => {
                typed(frame::HELLO_REPLY, encode_typed(Encoding::Msgpack, hello)?)
            }
            Self::Envelope(envelope) => typed(frame::ENVELOPE, envelope.to_bytes()),
            Self::Error(error) => typed(frame::ERROR, encode_typed(Encoding::Msgpack, error)?),
            Self::Ping => vec![frame::PING],
            Self::Pong => vec![frame::PONG],
            Self::Info => vec![frame::INFO],
            Self::InfoReply(info) => {
                typed(frame::INFO_REPLY, encode_typed(Encoding::Msgpack, info)?)
            }
        })
    }

    /// Decodes a frame. Any error, an unknown type too, ends the connection.
    ///
    /// # Errors
    ///
    /// Fails when the frame is empty, its type is unknown, or its payload is malformed for its type.
    pub fn decode(data: &[u8]) -> Result<Self> {
        let (&kind, payload) = data
            .split_first()
            .ok_or_else(|| Error::encoding("empty frame"))?;
        Ok(match kind {
            frame::HELLO => Self::Hello(decode_typed(Encoding::Msgpack, payload)?),
            frame::HELLO_REPLY => Self::HelloReply(decode_typed(Encoding::Msgpack, payload)?),
            frame::ENVELOPE => Self::Envelope(SealedEnvelope::from_bytes(payload)?),
            frame::ERROR => Self::Error(decode_typed(Encoding::Msgpack, payload)?),
            frame::PING => Self::Ping,
            frame::PONG => Self::Pong,
            frame::INFO => Self::Info,
            frame::INFO_REPLY => Self::InfoReply(decode_typed(Encoding::Msgpack, payload)?),
            other => return Err(Error::encoding(format!("unknown frame 0x{other:02x}"))),
        })
    }

    /// Reads a frame from a TCP connection, refusing payloads over `max_payload` bytes. `None` when the connection ends
    /// between frames.
    ///
    /// # Errors
    ///
    /// Fails when the connection fails, ends inside a frame, or sends a frame over `max_payload` bytes or one that does
    /// not decode.
    pub async fn read<R: AsyncRead + Unpin>(
        reader: &mut R,
        max_payload: usize,
    ) -> Result<Option<Self>> {
        read_raw(reader, max_payload, || ())
            .await?
            .map(|data| Self::decode(&data))
            .transpose()
    }

    /// Writes the frame to a TCP connection.
    ///
    /// # Errors
    ///
    /// Fails when the frame does not encode or the write fails.
    pub async fn write<W: AsyncWrite + Unpin>(&self, writer: &mut W) -> Result<()> {
        Ok(write_raw(writer, &self.encode()?).await?)
    }
}

/// Reads the bytes a raw TCP client opens with, which tell it from HTTP on a shared port.
///
/// # Errors
///
/// Fails when the read fails or the bytes are not the Socialbox preamble.
pub async fn read_preamble<R: AsyncRead + Unpin>(reader: &mut R) -> Result<()> {
    let mut preamble = [0; TCP_PREAMBLE.len()];
    reader.read_exact(&mut preamble).await?;
    if preamble != TCP_PREAMBLE {
        Err(Error::encoding("not a Socialbox connection"))
    } else {
        Ok(())
    }
}

pub(super) fn raw(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(payload.len() + 1);
    frame.push(kind);
    frame.extend_from_slice(payload);
    frame
}

/// "HTTP" read as a frame's length: a web proxy in front of the server, which passes on the other transports only.
const HTTP_ANSWER: usize = 0x4854_5450;

/// Reads a frame's bytes; `on_data` runs each time some arrive. Memory grows with what arrives, not with the length a
/// peer claims.
///
/// # Limitations
///
/// A connection cut inside the length prefix reads as an ordinary end of stream.
pub(super) async fn read_raw<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_payload: usize,
    on_data: impl Fn(),
) -> Result<Option<Vec<u8>>> {
    let length = match reader.read_u32().await {
        Ok(length) => length as usize,
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if length == HTTP_ANSWER {
        return Err(Error::protocol(
            StandardError::TransportDisabled,
            "the server answered TCP with HTTP",
        ));
    }
    if length == 0 || length > max_payload + 1 {
        return Err(Error::encoding("the frame's length is out of bounds"));
    }
    let mut data = Vec::with_capacity(length.min(CHUNK));
    while data.len() < length {
        let left = length - data.len();
        data.reserve(left.min(CHUNK));
        if (&mut *reader).take(left as u64).read_buf(&mut data).await? == 0 {
            return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
        }
        on_data();
    }
    Ok(Some(data))
}

pub(super) async fn write_raw<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &[u8],
) -> std::io::Result<()> {
    // In one write: a length sent by itself has the frame wait for the peer's delayed acknowledgement
    let mut block = Vec::with_capacity(frame.len() + 4);
    block.extend_from_slice(&(frame.len() as u32).to_be_bytes());
    block.extend_from_slice(frame);
    writer.write_all(&block).await?;
    writer.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn frames_round_trip_and_stay_bounded() {
        let (mut a, mut b) = tokio::io::duplex(1 << 20);
        let error = TransportError {
            code: -1001,
            message: "x".repeat(200_000),
            reference: 7,
            data: None,
        };
        for frame in [Frame::Ping, Frame::Error(error), Frame::Info] {
            frame.write(&mut a).await.unwrap();
        }
        assert!(matches!(
            Frame::read(&mut b, 1 << 20).await.unwrap(),
            Some(Frame::Ping)
        ));
        assert!(
            matches!(Frame::read(&mut b, 1 << 20).await.unwrap(), Some(Frame::Error(e)) if e.reference == 7 && e.message.len() == 200_000)
        );
        assert!(matches!(
            Frame::read(&mut b, 1 << 20).await.unwrap(),
            Some(Frame::Info)
        ));
        drop(a);
        assert!(Frame::read(&mut b, 1 << 20).await.unwrap().is_none());
        assert!(Frame::read(&mut &[0u8, 0, 0, 0][..], 10).await.is_err());
        assert!(
            Frame::read(&mut &[0u8, 0, 0, 12, 5][..], 10).await.is_err(),
            "over the limit"
        );
        assert!(
            Frame::read(&mut &[0u8, 0, 0, 9, 5][..], 10).await.is_err(),
            "cut short"
        );
        assert!(Frame::decode(&[0x10]).is_err() && Frame::decode(&[]).is_err());
        assert!(
            read_preamble(&mut &b"SBX"[..]).await.is_ok()
                && read_preamble(&mut &b"GET"[..]).await.is_err()
        );
    }
}

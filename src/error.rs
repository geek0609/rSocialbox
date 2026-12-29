//! Errors: protocol error codes and the library's own failures.

use crate::encoding::Value;

macro_rules! standard_errors {
    ($($name:ident = $code:literal),* $(,)?) => {
        /// A protocol error code. Unknown codes decode as [`StandardError::Unknown`].
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[allow(missing_docs)]
        pub enum StandardError { $($name),* }

        impl StandardError {
            /// The numeric wire code.
            pub fn code(self) -> i64 {
                match self { $(Self::$name => $code),* }
            }

            /// The error of a wire code; unknown codes are [`StandardError::Unknown`].
            pub fn from_code(code: i64) -> Self {
                match code { $($code => Self::$name,)* _ => Self::Unknown }
            }
        }
    };
}

standard_errors! {
    Unknown = -1, InternalServerError = -100, BadRequest = -102, Forbidden = -103, Unauthorized = -104,
    NotFound = -105, ResolutionFailed = -106, Conflict = -107, Expired = -108, CryptographicError = -109,
    RateLimited = -110, LimitExceeded = -111, QuotaExceeded = -112, NameTaken = -113, FeatureDisabled = -114,
    AccessInvalid = -115, SpaceLogInvalid = -116, InvalidSignature = -117, SpaceWithheld = -118, RpcMethodNotFound = -120,
    RpcInvalidArguments = -121, MethodNotSupportedOnTransport = -122,
    MethodNotAllowed = -3001, AlreadyAuthenticated = -3002, AuthenticationRequired = -3003,
    RegistrationDisabled = -3004, IncorrectAnswer = -3005, UnsupportedChallenge = -3006,
    AccountLogInvalid = -4000, SessionNotActive = -4001, StandingInvalid = -4002, SessionLimitReached = -4003,
    PeerNotFound = -5000, InvalidAddress = -5001, UsernameReserved = -5003, NotRegistered = -5004,
    SyncConflict = -6000,
    FileNotComplete = -10001, FileImmutable = -10002, TransferInvalid = -10003, ChunkInvalid = -10004,
    PictureInvalid = -119,
    RecipientNotFound = -20001, RecipientRejected = -20002, DeliveryExpired = -20003,
    ChatSlowMode = -40007, ChatNotReady = -40009,
    ProxyRefused = -50000, ProxyTicketInvalid = -50001,
    BotLimitReached = -60001, BotsDisabled = -60002, BotRefused = -60003,
    P2pCallActive = -90000, P2pCallFull = -90001, P2pCallNotFound = -90002,
    ServerUnavailable = -1000, RpcBadRequest = -1001, TransportDisabled = -1002, UnsupportedVersion = -1003,
    UnsupportedAlgorithm = -1004, HandshakeFailed = -1005, ReplayDetected = -1006, SessionNotFound = -1007,
    SessionExpired = -1008, WrongDomain = -1009, RequestTooLarge = -1010, TooManyRequests = -1011,
    ClockSkew = -1012, HandshakeRefused = -1013, ServerError = -1014,
}

/// How a failed request may be retried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Retry {
    /// Final: do not send it again unchanged.
    Never,
    /// Send the same request again after `retry_after`.
    After,
    /// Send the same request again with growing, jittered waits.
    Transient,
}

impl StandardError {
    /// Whether this is a transport error (-1000 to -1999).
    #[must_use]
    pub fn is_transport(self) -> bool {
        (-1999..=-1000).contains(&self.code())
    }

    /// The retry class of the error.
    #[must_use]
    pub fn retry(self) -> Retry {
        use StandardError::*;
        match self {
            RateLimited | TooManyRequests | ServerUnavailable | ChatSlowMode => Retry::After,
            InternalServerError | ServerError | ResolutionFailed | SessionNotFound
            | SessionExpired | ReplayDetected | ChatNotReady => Retry::Transient,
            _ => Retry::Never,
        }
    }

    /// The HTTP status of a transport error, 500 for any other.
    #[must_use]
    pub fn http_status(self) -> u16 {
        use StandardError::*;
        match self {
            ServerUnavailable => 503,
            TransportDisabled => 404,
            SessionNotFound | SessionExpired => 401,
            RequestTooLarge => 413,
            TooManyRequests => 429,
            HandshakeRefused => 403,
            ServerError => 500,
            error if error.is_transport() => 400,
            _ => 500,
        }
    }

    /// The HTTP status a failed data plane or proxied request is answered with.
    #[must_use]
    pub fn data_plane_status(self) -> u16 {
        use StandardError::*;
        match self {
            TransferInvalid | NotFound | AccessInvalid | ProxyTicketInvalid => 404,
            Forbidden | Unauthorized | SpaceWithheld | ProxyRefused => 403,
            FileNotComplete | FileImmutable | Conflict => 409,
            LimitExceeded | QuotaExceeded => 413,
            RateLimited => 429,
            InternalServerError | Unknown => 500,
            error if error.is_transport() => error.http_status(),
            _ => 400,
        }
    }

    /// The transport error an HTTP status stands for when no `Socialbox-Error` header names one.
    #[must_use]
    pub fn from_http_status(status: u16) -> Self {
        use StandardError::*;
        match status {
            400 => RpcBadRequest,
            401 => SessionNotFound,
            403 => HandshakeRefused,
            404 => TransportDisabled,
            413 => RequestTooLarge,
            429 => TooManyRequests,
            500 => ServerError,
            _ => ServerUnavailable,
        }
    }
}

/// Why a check of the library's own failed (never a wire code).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum VerificationReason {
    KeyChanged,
    /// Another account (another account id) holds an address whose account was pinned: that one was deleted, not moved.
    AccountReplaced,
    LogForked,
    LogInvalid,
    SpaceLogInvalid,
    BadSignature,
    StandingInvalid,
    Integrity,
    SessionExcluded,
    DnsMismatch,
    NotGenuine,
    Transparency,
    /// A domain publishes host keys no pinned key endorsed; the user decides.
    HostKeyChanged,
    /// A copy of this session's file is in use elsewhere.
    SessionCopied,
    /// The server hides messages another device of the account received.
    InboxWithheld,
    /// The server hides direct chat events another device of the account received.
    ChatsWithheld,
}

/// Every failure of the library.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// An RPC error answered by the server inside a sealed response, or a transport error.
    #[error("{error:?} ({code}): {message}")]
    Protocol {
        /// The protocol error code the server answered with.
        error: StandardError,
        /// The raw code, kept for unknown codes.
        code: i64,
        /// The server's message, for people to read.
        message: String,
        /// The error's `data`, if any.
        data: Option<Value>,
        /// Whether the error came authenticated (inside a sealed response).
        authenticated: bool,
    },
    /// A signature, log, pin or seal check of the library's own failed.
    #[error("verification failed ({reason:?}): {message}")]
    Verification {
        /// Which check failed.
        reason: VerificationReason,
        /// What failed the check, for people to read.
        message: String,
    },
    /// A cryptographic operation failed (a seal that does not open, a malformed key).
    #[error("cryptography: {0}")]
    Cryptography(String),
    /// Malformed data on the wire or in a file.
    #[error("encoding: {0}")]
    Encoding(String),
    /// A caller passed an invalid argument.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    /// The connection failed or timed out.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    /// The operation timed out.
    #[error("timed out")]
    Timeout,
    /// The client is closed.
    #[error("closed")]
    Closed,
}

impl Error {
    /// Whether reading a file failed, rather than what it holds being cut short or damaged.
    pub(crate) fn is_read_failure(&self) -> bool {
        matches!(self, Self::Io(e) if e.kind() != std::io::ErrorKind::UnexpectedEof)
    }

    /// A protocol error built locally (unauthenticated).
    pub fn protocol(error: StandardError, message: impl Into<String>) -> Self {
        Error::Protocol {
            error,
            code: error.code(),
            message: message.into(),
            data: None,
            authenticated: false,
        }
    }

    /// A verification failure with its reason.
    pub fn verification(reason: VerificationReason, message: impl Into<String>) -> Self {
        Error::Verification {
            reason,
            message: message.into(),
        }
    }

    /// A failure to seal, open, sign or verify.
    pub fn crypto(message: impl Into<String>) -> Self {
        Error::Cryptography(message.into())
    }

    /// A failure to encode or decode.
    pub fn encoding(message: impl Into<String>) -> Self {
        Error::Encoding(message.into())
    }

    /// An argument the protocol does not allow.
    pub fn invalid(message: impl Into<String>) -> Self {
        Error::InvalidArgument(message.into())
    }

    /// The server or a space's rules do not allow it.
    pub(crate) fn forbidden(message: impl Into<String>) -> Self {
        Self::protocol(StandardError::Forbidden, message)
    }

    /// What was asked for does not exist.
    pub(crate) fn not_found(message: impl Into<String>) -> Self {
        Self::protocol(StandardError::NotFound, message)
    }

    /// Kept data was changed, cut short or moved.
    pub(crate) fn integrity(message: impl Into<String>) -> Self {
        Self::verification(VerificationReason::Integrity, message)
    }

    /// Whether the server could not be reached (rather than refusing).
    pub(crate) fn is_transport_failure(&self) -> bool {
        matches!(self, Self::Protocol { error, authenticated: false, .. } if error.is_transport())
            || matches!(self, Self::Timeout | Self::Io(_) | Self::Closed)
    }

    /// A copy of the error, for failing several waiters with one cause (I/O errors keep their kind and text).
    #[must_use]
    pub fn clone_error(&self) -> Self {
        match self {
            Error::Protocol {
                error,
                code,
                message,
                data,
                authenticated,
            } => Error::Protocol {
                error: *error,
                code: *code,
                message: message.clone(),
                data: data.clone(),
                authenticated: *authenticated,
            },
            Error::Verification { reason, message } => Error::Verification {
                reason: *reason,
                message: message.clone(),
            },
            Error::Cryptography(m) => Error::Cryptography(m.clone()),
            Error::Encoding(m) => Error::Encoding(m.clone()),
            Error::InvalidArgument(m) => Error::InvalidArgument(m.clone()),
            Error::Io(e) => Error::Io(std::io::Error::new(e.kind(), e.to_string())),
            Error::Timeout => Error::Timeout,
            Error::Closed => Error::Closed,
        }
    }

    /// The protocol error code, if this is one.
    #[must_use]
    pub fn standard(&self) -> Option<StandardError> {
        match self {
            Error::Protocol { error, .. } => Some(*error),
            _ => None,
        }
    }

    /// A field of a protocol error's `data`.
    #[must_use]
    pub fn data(&self, key: &str) -> Option<&Value> {
        match self {
            Error::Protocol {
                data: Some(data), ..
            } => crate::encoding::map_get(data, key),
            _ => None,
        }
    }

    /// Whether the error is a protocol error of this kind.
    #[must_use]
    pub fn is(&self, error: StandardError) -> bool {
        self.standard() == Some(error)
    }

    /// `data.retry_after` of a protocol error, in seconds.
    #[must_use]
    pub fn retry_after(&self) -> Option<u64> {
        match self {
            Error::Protocol {
                data: Some(data), ..
            } => crate::encoding::map_get(data, "retry_after").and_then(|v| v.as_u64()),
            _ => None,
        }
    }
}

/// The library's result type.
pub type Result<T, E = Error> = std::result::Result<T, E>;

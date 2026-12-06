// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! One error enum per operation, `Display` by hand (no `thiserror`: the
//! crate has no dependencies).
//!
//! Failures of the far end (timeouts, dead transports, a 500) arrive as
//! events. These are only for requests the caller made that cannot be done.

use core::fmt;

use crate::dialog::DialogError;
use crate::msg::{BuildError, HeaderError, ParseError};

/// Why bytes handed to the endpoint could not be taken. On a public port a
/// malformed datagram is normal: drop it and carry on.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReceiveError {
    /// Bytes arrived on a transport the endpoint was never told about.
    UnknownTransport,
    /// Stream bytes arrived on a transport that is not a byte stream, or a
    /// datagram on one that is.
    WrongKindOfTransport,
    /// The bytes are not a SIP message the parser would take.
    ///
    /// A datagram request is still answered 400 or 513 when possible
    /// ([`super::Endpoint::unreadable`] counts both). On a stream this is
    /// returned only when framing is lost: the endpoint forgets the transport
    /// and the caller should close it.
    Malformed(ParseError),
}

impl fmt::Display for ReceiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::UnknownTransport => f.write_str("no such transport"),
            Self::WrongKindOfTransport => f.write_str("wrong kind of transport"),
            Self::Malformed(ref error) => write!(f, "malformed message: {error}"),
        }
    }
}

impl core::error::Error for ReceiveError {}

impl From<ParseError> for ReceiveError {
    fn from(error: ParseError) -> Self {
        Self::Malformed(error)
    }
}

/// Why a request could not be sent.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SendError {
    /// A field the request cannot go out without was not set.
    MissingField(&'static str),
    /// The request names a transport the endpoint was never told about.
    UnknownTransport,
    /// The message could not be assembled from what was given.
    Build(BuildError),
    /// The message has no `Via` branch, so it cannot become a transaction.
    NotKeyable(HeaderError),
    /// Too large for a datagram (RFC 3261 §18.1.1) and no stream transport is
    /// open. An `Event::TransportWanted` says what to open.
    ///
    /// Nothing was started: the caller sends the request again once the
    /// transport is bound. From `retry_with_credentials` the endpoint keeps the
    /// challenge, and the caller retries with the same handle.
    NeedsStreamTransport,
    /// The handle names a dialog that has ended, or never existed.
    NoSuchDialog,
    /// The dialog refused: a method it does not send, or `CSeq` ran out.
    Dialog(DialogError),
    /// The method does not go out through this call. An in-dialog INVITE goes
    /// through [`super::Endpoint::reinvite`].
    WrongMethod,
    /// An INVITE is already running in this dialog, either way. §14.1 forbids a
    /// second one; the far end would answer 491.
    InviteInProgress,
    /// A new call would pass [`super::EndpointConfig::max_dialogs`] (dialogs,
    /// pending incoming and pending outgoing calls). Nothing went out.
    LimitReached {
        /// The ceiling in force.
        limit: usize,
    },
    /// A `sips:` URI (Request-URI, first `Route`, `Contact`, or REGISTER AOR)
    /// on a transport that is not TLS or secure WebSocket. RFC 3261 §26.2.2.
    /// Nothing went out.
    SipsNeedsTls,
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::MissingField(name) => write!(f, "no {name}"),
            Self::UnknownTransport => f.write_str("no such transport"),
            Self::Build(ref error) => write!(f, "cannot build the request: {error}"),
            Self::NotKeyable(ref error) => write!(f, "cannot key the transaction: {error}"),
            Self::NeedsStreamTransport => {
                f.write_str("too large for a datagram and no stream transport is open")
            }
            Self::NoSuchDialog => f.write_str("no such dialog"),
            Self::Dialog(ref error) => write!(f, "the dialog refused it: {error}"),
            Self::WrongMethod => f.write_str("that method does not go out on this call"),
            Self::InviteInProgress => {
                f.write_str("an INVITE is already in progress in this dialog")
            }
            Self::LimitReached { limit } => {
                write!(
                    f,
                    "this end is at its limit on calls held at once ({limit})"
                )
            }
            Self::SipsNeedsTls => f.write_str(
                "a sips: request goes over TLS only, and the transport it was given is not TLS",
            ),
        }
    }
}

impl core::error::Error for SendError {}

impl From<BuildError> for SendError {
    fn from(error: BuildError) -> Self {
        Self::Build(error)
    }
}

impl From<HeaderError> for SendError {
    fn from(error: HeaderError) -> Self {
        Self::NotKeyable(error)
    }
}

/// Why a response could not be sent.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RespondError {
    /// The handle names a transaction that has ended, or never existed.
    NoSuchTransaction,
    /// The response could not be assembled from what was given.
    Build(BuildError),
    /// Past the point where this response could go out (§17.2.2 discards a
    /// second final response).
    TooLate,
    /// The INVITE required `100rel`, so this provisional response must be
    /// reliable (RFC 3262 §3). Use [`super::Endpoint::respond_reliable`].
    MustBeReliable,
    /// Only 101 to 199 may be sent reliably; 100 is hop by hop.
    NotProvisional,
    /// The INVITE did not offer `100rel` in `Supported` or `Require`.
    NotOffered,
    /// A reliable provisional response is still unacknowledged (§3).
    StillUnacknowledged,
}

impl fmt::Display for RespondError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::NoSuchTransaction => f.write_str("no such transaction"),
            Self::Build(ref error) => write!(f, "cannot build the response: {error}"),
            Self::TooLate => f.write_str("the transaction has already answered"),
            Self::MustBeReliable => f.write_str("this INVITE requires 100rel"),
            Self::NotProvisional => f.write_str("only 101 to 199 may be sent reliably"),
            Self::NotOffered => f.write_str("the far end did not offer 100rel"),
            Self::StillUnacknowledged => {
                f.write_str("the previous reliable response is unacknowledged")
            }
        }
    }
}

impl core::error::Error for RespondError {}

impl From<BuildError> for RespondError {
    fn from(error: BuildError) -> Self {
        Self::Build(error)
    }
}

/// Why a call could not be given up on. Asking too early is fine: the
/// CANCEL waits for the first provisional response (§9.1).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CancelError {
    /// The handle names a transaction that has ended, or never existed.
    NoSuchTransaction,
    /// A final response already arrived; CANCEL has no effect (§9.1).
    AlreadyAnswered,
    /// The CANCEL could not be assembled from the INVITE.
    Build(BuildError),
}

impl fmt::Display for CancelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::NoSuchTransaction => f.write_str("no such transaction"),
            Self::AlreadyAnswered => f.write_str("the call has already been answered"),
            Self::Build(ref error) => write!(f, "cannot build the CANCEL: {error}"),
        }
    }
}

impl core::error::Error for CancelError {}

impl From<BuildError> for CancelError {
    fn from(error: BuildError) -> Self {
        Self::Build(error)
    }
}

/// Why a 2xx could not be acknowledged.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AckError {
    /// The handle names a dialog that has ended, or never existed.
    NoSuchDialog,
    /// The dialog was opened by an incoming call; its ACK is not ours to send.
    NotOurCall,
    /// No 2xx has arrived on this dialog yet.
    NotAnswered,
    /// Already acknowledged. 2xx retransmissions are answered from the stored
    /// bytes (§13.2.2.4).
    AlreadyAcknowledged,
    /// The ACK could not be assembled or sent, for example
    /// [`SendError::NeedsStreamTransport`].
    Build(SendError),
}

impl fmt::Display for AckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::NoSuchDialog => f.write_str("no such dialog"),
            Self::NotOurCall => f.write_str("this end did not place the call"),
            Self::NotAnswered => f.write_str("nothing to acknowledge yet"),
            Self::AlreadyAcknowledged => f.write_str("already acknowledged"),
            Self::Build(ref error) => write!(f, "cannot build the ACK: {error}"),
        }
    }
}

impl core::error::Error for AckError {}

impl From<SendError> for AckError {
    fn from(error: SendError) -> Self {
        Self::Build(error)
    }
}

/// Why a reliable provisional response could not be acknowledged.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PrackError {
    /// The response is no longer outstanding: final response or already acked.
    NoSuchResponse,
    /// The dialog it belonged to has ended.
    NoSuchDialog,
    /// The PRACK could not be assembled or sent.
    Send(SendError),
}

impl fmt::Display for PrackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::NoSuchResponse => f.write_str("no such provisional response"),
            Self::NoSuchDialog => f.write_str("no such dialog"),
            Self::Send(ref error) => write!(f, "cannot send the PRACK: {error}"),
        }
    }
}

impl core::error::Error for PrackError {}

impl From<SendError> for PrackError {
    fn from(error: SendError) -> Self {
        Self::Send(error)
    }
}

/// Why a challenged request could not be sent again.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthRetryError {
    /// No challenge is held under this handle. Also returned when the same
    /// nonce comes back: retrying refused credentials only locks the account
    /// (§22.1).
    NoChallenge,
    /// The credentials produced nothing to send.
    NothingToAnswer,
    /// The request was inside a dialog that has since ended.
    NoSuchDialog,
    /// The retry could not be assembled or sent.
    Unsendable(SendError),
}

impl fmt::Display for AuthRetryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::NoChallenge => f.write_str("no challenge to answer"),
            Self::NothingToAnswer => f.write_str("nothing in the challenge can be answered"),
            Self::NoSuchDialog => f.write_str("no such dialog"),
            Self::Unsendable(ref error) => write!(f, "cannot send the retry: {error}"),
        }
    }
}

impl core::error::Error for AuthRetryError {}

#[cfg(test)]
mod tests {
    use super::{ReceiveError, RespondError, SendError};
    use crate::msg::{BuildError, ParseError};

    #[test]
    fn every_error_reads_as_a_sentence() {
        assert_eq!(
            ReceiveError::UnknownTransport.to_string(),
            "no such transport"
        );
        assert_eq!(SendError::MissingField("To").to_string(), "no To");
        assert_eq!(
            SendError::NeedsStreamTransport.to_string(),
            "too large for a datagram and no stream transport is open"
        );
        assert_eq!(
            RespondError::TooLate.to_string(),
            "the transaction has already answered"
        );
    }

    #[test]
    fn the_error_underneath_is_carried_rather_than_flattened() {
        let error = ReceiveError::from(ParseError::Empty);
        assert_eq!(error, ReceiveError::Malformed(ParseError::Empty));
        assert!(error.to_string().starts_with("malformed message: "));

        let error = SendError::from(BuildError::MissingField("Via"));
        assert_eq!(error, SendError::Build(BuildError::MissingField("Via")));
    }
}

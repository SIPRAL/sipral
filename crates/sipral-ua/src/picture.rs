// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! A whole picture asked for by SIP INFO (RFC 5168), for a far end that
//! agreed no RTCP message to ask with.
//!
//! The body is `application/media_control+xml` with a `picture_fast_update`
//! element. Both ways need a call this end describes with a live `m=video`:
//! without one the INFO gets the 415 of any body this agent does not read.

use std::sync::Arc;
use std::time::Instant;

use sipral_core::endpoint::{Event, OutgoingInDialogRequest, OutgoingResponse};
use sipral_core::msg::{HeaderName, MediaTypeRef, Method, StatusCode};
use sipral_core::transaction::AnyTransactionId;

use crate::agent::UserAgent;
use crate::call::CallHandle;
use crate::error::UaError;
use crate::event::UaEvent;

/// RFC 5168 §7.
const MEDIA_CONTROL: &[u8] = b"application/media_control+xml";

/// RFC 5168 §6's example, for the call's one picture.
const FAST_UPDATE: &[u8] = b"<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n\
<media_control><vc_primitive><to_encoder><picture_fast_update/></to_encoder></vc_primitive>\
</media_control>\r\n";

/// What one call has asked the far end this way.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Asking {
    in_flight: Option<AnyTransactionId>,
    /// The far end does not take the body: asking again would only cost it an
    /// answer for every picture lost.
    refused: bool,
}

impl UserAgent {
    /// Ask the far end for a whole picture: an INFO with RFC 5168's
    /// `picture_fast_update`. Whether one was sent: not while the last is
    /// unanswered, and not to a far end that has refused one.
    ///
    /// # Errors
    /// [`UaError::NoSuchCall`]; [`UaError::WrongState`] for a call with no
    /// dialog yet, or whose description of this end has no live video;
    /// [`UaError::Send`].
    pub fn request_picture(&mut self, call: CallHandle, now: Instant) -> Result<bool, UaError> {
        let held = self.calls.get(&call).ok_or(UaError::NoSuchCall)?;
        let dialog = held
            .dialog
            .filter(|_| held.session.has_video())
            .ok_or(UaError::WrongState(held.state))?;
        if held.picture.refused || held.picture.in_flight.is_some() {
            return Ok(false);
        }
        let request =
            OutgoingInDialogRequest::new(Method::Info).body(MEDIA_CONTROL, Arc::from(FAST_UPDATE));
        let transaction = self.endpoint.request_in_dialog(dialog, &request, now)?;
        let id = AnyTransactionId::NonInviteClient(transaction);
        self.remember_request(call, id, Method::Info);
        if let Some(held) = self.calls.get_mut(&call) {
            held.picture.in_flight = Some(id);
        }
        self.drain(now);
        Ok(true)
    }

    /// The INFO was answered, or never will be.
    pub(crate) fn picture_info_over(
        &mut self,
        id: AnyTransactionId,
        call: CallHandle,
        status: StatusCode,
    ) {
        if let Some(held) = self.calls.get_mut(&call)
            && held.picture.in_flight == Some(id)
        {
            held.picture.in_flight = None;
            // a 4xx or a 501 is about the request, not the moment, except for
            // the ones that say to try again (RFC 3261 §21.4.9, §21.4.18)
            let passing = [408, 480, 491].contains(&status.get());
            held.picture.refused = !passing && matches!(status.get(), 400..=499 | 501);
        }
    }

    /// The challenged INFO went again under credentials.
    pub(crate) fn picture_retried(
        &mut self,
        call: CallHandle,
        refused: AnyTransactionId,
        retried: AnyTransactionId,
    ) {
        if let Some(held) = self.calls.get_mut(&call)
            && held.picture.in_flight == Some(refused)
        {
            held.picture.in_flight = Some(retried);
        }
    }

    /// `None` when this answered an INFO about a picture; the event back
    /// otherwise.
    pub(crate) fn on_picture_event(&mut self, event: Event, now: Instant) -> Option<Event> {
        let Event::IncomingInDialog {
            transaction,
            dialog,
            ref request,
        } = event
        else {
            return Some(event);
        };
        let raw = request.as_raw();
        if raw.method() != Some(Method::Info)
            || !is_media_control(raw.header(HeaderName::ContentType))
        {
            return Some(event);
        }
        let Some(call) = self.by_dialog.get(&dialog).copied().filter(|call| {
            self.calls
                .get(call)
                .is_some_and(|held| held.session.has_video())
        }) else {
            return Some(event);
        };
        let asks = asks_for_a_picture(raw.body());
        self.endpoint
            .respond(transaction, &OutgoingResponse::new(StatusCode::OK), now)
            .ok();
        // a `general_error` about a request of ours, or a primitive no
        // encoder here has, is taken and left at that
        if asks {
            self.events.push_back(UaEvent::PictureRequested { call });
        }
        None
    }
}

fn is_media_control(content_type: Option<&[u8]>) -> bool {
    content_type
        .and_then(|value| MediaTypeRef::parse(value).ok())
        .is_some_and(|media| {
            media.kind().eq_ignore_ascii_case(b"application")
                && media.subtype().eq_ignore_ascii_case(b"media_control+xml")
        })
}

/// Whether the document has a `picture_fast_update` element, under any
/// namespace prefix. Nothing else in the schema changes what is done, so the
/// document is not otherwise read.
fn asks_for_a_picture(body: &[u8]) -> bool {
    const ELEMENT: &[u8] = b"picture_fast_update";
    body.split(|byte| *byte == b'<').skip(1).any(|tag| {
        let end = tag
            .iter()
            .position(|byte| matches!(byte, b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n'))
            .unwrap_or(0);
        let name = tag.get(..end).unwrap_or_default();
        let local = name.rsplit(|byte| *byte == b':').next().unwrap_or(name);
        local == ELEMENT
    })
}

#[cfg(test)]
mod tests {
    use super::{FAST_UPDATE, asks_for_a_picture, is_media_control};

    #[test]
    fn a_fast_update_is_found_however_the_element_is_written() {
        assert!(asks_for_a_picture(FAST_UPDATE));
        for body in [
            &b"<media_control><vc_primitive><to_encoder><picture_fast_update>\r\n\
               </picture_fast_update></to_encoder></vc_primitive></media_control>"[..],
            b"<mc:media_control><mc:picture_fast_update /></mc:media_control>",
        ] {
            assert!(asks_for_a_picture(body), "{body:?}");
        }
        for body in [
            &b""[..],
            b"<",
            b"picture_fast_update",
            b"<media_control><general_error>picture_fast_update</general_error></media_control>",
            b"<media_control><picture_fast_update_gob/></media_control>",
        ] {
            assert!(!asks_for_a_picture(body), "{body:?}");
        }
    }

    #[test]
    fn the_media_type_is_read_without_case_or_parameters() {
        assert!(is_media_control(Some(
            b"Application/Media_Control+XML; charset=utf-8"
        )));
        assert!(!is_media_control(Some(b"application/dtmf-relay")));
        assert!(!is_media_control(None));
    }
}

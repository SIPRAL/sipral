// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! The video of a call that moves ([`super::super::moves`]) when it runs ICE: it stays where it is
//! until the offer that describes its next socket has gone.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use sipral_core::sdp::{Connection, SessionDescription};
use sipral_ua::CallHandle;

use super::super::{Handed, describe_stream_ice, withdraw_stream_ice};
use super::{CallsVideo, MediaEngine, free_tag, managed_video};
use crate::error::MediaError;
use crate::ice::{LocalIce, moves::Path};
use crate::relay::Kept;
use crate::video;

/// The socket a call's video moves to with the next offer of its call.
#[derive(Debug)]
pub(in super::super) struct NextSocket {
    pub(super) address: SocketAddr,
    pub(super) public: Option<SocketAddr>,
    /// Alive for as long as the offer takes to come: after a move that crossed another change of
    /// the call, that is until it is made again.
    pub(super) relay: Option<Kept>,
}

/// Write on `offer` what becomes of its video's ICE.
pub(in super::super) fn describe_path(offer: &mut SessionDescription, path: Option<&Path>) {
    let Some(index) = video::position(offer) else {
        return;
    };
    let tag = free_tag(offer);
    let Some(line) = offer.media.get_mut(index) else {
        return;
    };
    if matches!(path, Some(Path::Kept)) {
        return;
    }
    withdraw_stream_ice(line);
    if let Some(local) = path.and_then(Path::local) {
        describe_stream_ice(line, local, None, &tag);
    }
}

impl MediaEngine {
    /// Keep `next` for the offer to come. The relay of one that never came to that goes back.
    pub(super) fn move_video_next(&mut self, call: CallHandle, next: NextSocket) {
        let before = self.video_moves.insert(call, next);
        self.return_relay(before.and_then(|before| before.relay?.take()));
    }

    /// The call's video is over, and goes nowhere.
    pub(super) fn forget_video_move(&mut self, call: CallHandle) {
        let next = self.video_moves.remove(&call);
        self.return_relay(next.and_then(|next| next.relay?.take()));
    }

    pub(super) fn return_relay(&mut self, relay: Option<crate::Relay>) {
        self.hand_back(Handed {
            relay,
            ..Handed::nothing()
        });
    }

    /// What the call's offer does to the ICE of its video, as `audio_path` for the audio's.
    ///
    /// # Errors
    ///
    /// As [`crate::ice::Ice::path`].
    pub(in super::super) fn video_path(
        &mut self,
        call: CallHandle,
        restart: bool,
        now: Instant,
    ) -> Result<Option<Path>, MediaError> {
        let line = self
            .calls
            .get(&call)
            .and_then(|managed| Some((managed.video.ice.as_ref()?, managed.video.given.as_ref()?)));
        let (Some((agreed, given)), Some(held)) = (line, self.videos.get(&call)) else {
            return Ok(None);
        };
        let slot = video::lock(held);
        let Some(running) = slot.stream.agent() else {
            return Ok(None);
        };
        let keys = &mut self.keys;
        let next = self.video_moves.get_mut(&call);
        let mut relay = next.and_then(|next| next.relay.take()?.take());
        let next = self.video_moves.get_mut(&call);
        let at = next
            .as_ref()
            .map_or((given.video.address, given.video.public), |next| {
                (next.address, next.public)
            });
        let path = running.path(agreed, at, &mut relay, restart, keys, now);
        if let Some(next) = next {
            next.relay = relay.map(|relay| Kept::new(relay, keys));
        }
        path.map(Some)
    }

    /// The offer did not go: the video waits to be moved with the next one.
    pub(in super::super) fn video_stays(&mut self, call: CallHandle, path: Option<Path>) {
        let relay = path.and_then(Path::into_relay);
        match self.video_moves.get_mut(&call) {
            Some(next) if relay.is_some() => {
                next.relay = relay.map(|relay| Kept::new(relay, &mut self.keys));
            }
            _ => self.return_relay(relay),
        }
    }

    /// The offer that names the video's next socket has gone, and the video goes there.
    pub(in super::super) fn video_has_moved(&mut self, call: CallHandle) {
        let Some(next) = self.video_moves.remove(&call) else {
            return;
        };
        managed_video(&mut self.calls, call, |video| {
            if let Some(video) = video.video_mut() {
                video.address = next.address;
                video.public = next.public;
            }
        });
        if let Some(held) = self.videos.get(&call) {
            video::lock(held).stream.set_local(next.address);
        }
        self.return_relay(next.relay.and_then(Kept::take));
    }

    /// The relays of the sockets videos are to move to, each with its call.
    pub(in super::super) fn moving_relays(
        &mut self,
    ) -> impl Iterator<Item = (CallHandle, &mut Kept)> {
        self.video_moves
            .iter_mut()
            .filter_map(|(call, next)| Some((*call, next.relay.as_mut()?)))
    }

    pub(in super::super) fn moving_deadline(&self) -> Option<Instant> {
        let relays = self
            .video_moves
            .values()
            .filter_map(|next| next.relay.as_ref());
        relays.filter_map(Kept::deadline).min()
    }

    /// Take up what the offer said of the video's ICE, as `take_up` for the audio's.
    pub(in super::super) fn take_up_video(
        &mut self,
        call: CallHandle,
        path: Option<Path>,
        now: Instant,
    ) {
        let held = self.videos.get(&call).map(Arc::clone);
        let (Some(path), Some(held)) = (path, held) else {
            managed_video(&mut self.calls, call, CallsVideo::withdraw_ice);
            return;
        };
        let restarting = match path {
            Path::Kept => return,
            Path::Restarted(local) => {
                video::lock(&held).stream.expect_ice_restart(Some(&local));
                local
            }
            Path::Moved(local, next) => {
                let beside = next.allocations();
                let left = video::lock(&held).stream.move_ice(*next);
                if let Some(left) = left {
                    self.leave_video_fork_relay(call);
                    self.see_off(left, &beside, now);
                }
                local
            }
        };
        managed_video(&mut self.calls, call, |video| {
            video.restarting = Some(restarting);
        });
    }

    /// Where an answer that says `ice` of the video has it: `None` for where it is, unless the far
    /// end has not agreed to that yet, as `answers_at` for the audio.
    pub(super) fn video_answers_at(
        &self,
        call: CallHandle,
        ice: Option<&LocalIce>,
    ) -> Option<SocketAddr> {
        let slot = video::lock(self.videos.get(&call)?);
        let ahead = slot.stream.agent()?.is_ahead_of(ice?);
        let local = self.calls.get(&call)?.local.as_ref().filter(|_| ahead)?;
        let line = local.media.get(video::position(local)?)?;
        let host = local.connection_of(line).and_then(Connection::ip)?;
        Some(SocketAddr::new(host, line.port))
    }
}

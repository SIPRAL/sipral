// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! The session inside a call, and which way it is held.
//!
//! Hold is only SDP direction (RFC 3264 §8.4): `sendrecv` becomes
//! `sendonly`, `recvonly` becomes `inactive`. Each end's last description is
//! kept, plus each stream's direction before any hold, so a stream that
//! started `recvonly` resumes as `recvonly`, not `sendrecv`.

use sipral_core::sdp::{
    AcceptedStream, Attribute, Connection, Direction, MediaDescription, SessionDescription,
    StreamAnswer,
};

/// Which way a call is held (RFC 3264 §8.4).
///
/// Two flags because each direction is held separately: music plays for
/// whoever was put on hold, not for whoever pressed the button.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Hold {
    /// This end asked the far end to stop sending.
    pub local: bool,
    /// The far end asked this one to.
    pub remote: bool,
}

impl Hold {
    /// Which ends hold the call.
    #[must_use]
    pub const fn new(local: bool, remote: bool) -> Self {
        Self { local, remote }
    }
}

impl Hold {
    /// Whether media is stopped in either direction.
    #[must_use]
    pub const fn is_held(self) -> bool {
        self.local || self.remote
    }
}

impl core::fmt::Display for Hold {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match (self.local, self.remote) {
            (false, false) => "not held",
            (true, false) => "held here",
            (false, true) => "held there",
            (true, true) => "held at both ends",
        })
    }
}

/// What the two ends of one call have described to each other.
#[derive(Clone, Debug, Default)]
pub(crate) struct Session {
    /// The description this end last had accepted.
    local: Option<SessionDescription>,
    /// The one the far end last sent.
    remote: Option<SessionDescription>,
    /// Each stream's direction when nothing is held, from this end's first
    /// description that carried it ([`Session::unheld_in`]), or as
    /// [`Session::give`] left it.
    base: Vec<Direction>,
    /// What the application said each stream is when nothing is held, where
    /// it said: read ahead of `base` when a stream joins.
    given: Vec<Option<Direction>>,
    /// The next `o=` version. It climbs across a refused offer too (§8).
    pub(crate) version: u64,
    pub(crate) hold: Hold,
    /// This end offered and awaits the answer; after a 2xx it comes in the
    /// ACK (§13.2.2.4).
    pub(crate) answer_owed: bool,
    /// Whether this end will answer with ICE, for a far end's offer read
    /// before this end has described anything ([`holds_us`]).
    pub(crate) answers_with_ice: bool,
}

impl Session {
    /// For an outgoing call: whether the INVITE carried an offer.
    pub(crate) const fn has_local(&self) -> bool {
        self.local.is_some()
    }

    /// Decides whether what this end writes next is an offer or an answer.
    pub(crate) const fn has_remote(&self) -> bool {
        self.remote.is_some()
    }

    /// The description the far end last sent.
    pub(crate) const fn remote(&self) -> Option<&SessionDescription> {
        self.remote.as_ref()
    }

    /// Where the far end has its video, for a call whose two descriptions have
    /// a video stream neither end refused.
    pub(crate) fn video_there(&self) -> Option<(String, u16)> {
        let (ours, theirs) = (self.local.as_ref()?, self.remote.as_ref()?);
        let (_, stream) = ours
            .media
            .iter()
            .zip(&theirs.media)
            .find(|(ours, theirs)| {
                ours.media == "video" && !ours.is_rejected() && !theirs.is_rejected()
            })?;
        let address = theirs
            .connection_of(stream)
            .map(|connection| connection.address.clone());
        Some((address.unwrap_or_default(), stream.port))
    }

    pub(crate) fn set_local(&mut self, description: SessionDescription) {
        let first = self.base.is_empty();
        for (index, media) in description.media.iter().enumerate() {
            let carried = self
                .local
                .as_ref()
                .and_then(|local| local.media.get(index))
                .is_some_and(|before| !before.is_rejected());
            // one taken out says nothing of the next in its place
            if media.is_rejected()
                && let Some(given) = self.given.get_mut(index)
            {
                *given = None;
            }
            if !first && (carried || media.is_rejected()) {
                continue;
            }
            let given = self.given.get(index).copied().flatten();
            let unheld = given.unwrap_or_else(|| self.unheld_in(&description, index, first));
            self.redirect(index, unheld);
        }
        self.version = self.version.max(description.origin.version);
        self.local = Some(description);
        self.judge_remote_hold();
    }

    /// What a stream that joins in `description` is when nothing is held, as
    /// far as the description tells.
    ///
    /// One that joins a held call is written narrowed by the hold. An answer
    /// is narrowed by its offer too (RFC 3264 §6.1), and one that takes all
    /// its offer allowed asked for nothing less: a call that arrives held,
    /// `sendonly`, is answered `recvonly` and goes both ways once the far end
    /// resumes it. Video is taken at its word instead, since the way it would
    /// widen is a camera turned on.
    fn unheld_in(&self, description: &SessionDescription, index: usize, first: bool) -> Direction {
        let Some(media) = description.media.get(index) else {
            return Direction::SendRecv;
        };
        if !first && self.hold.local {
            return Direction::SendRecv;
        }
        let written = description.direction_of(media);
        let offered = self.remote.as_ref().and_then(|remote| {
            let stream = remote.media.get(index)?;
            (!stream.is_rejected()).then(|| remote.direction_of(stream))
        });
        let all = |offered| Direction::answer_to(offered, Direction::SendRecv);
        if media.media != "video" && offered.is_some_and(|offered| all(offered) == written) {
            Direction::SendRecv
        } else {
            written
        }
    }

    /// The application's own word on what the stream at `index` is when
    /// nothing is held, for one described already or about to be.
    pub(crate) fn give(&mut self, index: usize, direction: Direction) {
        if self.given.len() <= index {
            self.given.resize(index + 1, None);
        }
        if let Some(given) = self.given.get_mut(index) {
            *given = Some(direction);
        }
        if index < self.base.len() {
            self.redirect(index, direction);
        }
    }

    /// Make `direction` what the stream at `index` is when nothing is held.
    fn redirect(&mut self, index: usize, direction: Direction) {
        if self.base.len() <= index {
            self.base.resize(index + 1, Direction::SendRecv);
        }
        if let Some(base) = self.base.get_mut(index) {
            *base = direction;
        }
    }

    /// Also reads whether the far end is holding us.
    pub(crate) fn set_remote(&mut self, description: SessionDescription) {
        self.remote = Some(description);
        self.judge_remote_hold();
    }

    /// From both ends: whether `0.0.0.0` holds a stream depends on whether
    /// this end runs ICE on it, as [`SessionDescription::media_plan`] reads it.
    fn judge_remote_hold(&mut self) {
        let Some(remote) = self.remote.as_ref() else {
            return;
        };
        let local = self.local.as_ref();
        let unanswered = self.answers_with_ice;
        // a stream this end refused runs no way at all, whatever theirs says of it
        let refused = |index: usize| {
            local
                .and_then(|ours| ours.media.get(index))
                .is_some_and(MediaDescription::is_rejected)
        };
        self.hold.remote = holds_us(remote, refused, |index| {
            local.map_or(unanswered, |ours| {
                ours.media
                    .get(index)
                    .is_some_and(|media| ours.carries_ice(media))
            })
        });
    }

    /// Bump the `o=` version of an offer (RFC 3264 §8), unless the caller
    /// already numbered it past ours. An unchanged version promises
    /// unchanged bytes, so the application cannot be trusted with it.
    pub(crate) fn stamp(&mut self, description: &mut SessionDescription) {
        if description.origin.version > self.version {
            self.version = description.origin.version;
            return;
        }
        self.version = self.version.saturating_add(1);
        description.origin.version = self.version;
    }

    /// The description already agreed, byte for byte.
    ///
    /// For a session-timer refresh (RFC 4028 §7.4): the version stays, which
    /// is how RFC 3264 §8 says "unchanged".
    pub(crate) fn repeat(&self) -> Option<SessionDescription> {
        self.local.clone()
    }

    /// The description this end would offer, held or not (RFC 3264 §8.4).
    ///
    /// DTLS streams are offered `actpass` (RFC 8842 §5.5) even if the last
    /// local description was an answer with a fixed role; the answerer keeps
    /// the roles in force (§5.3).
    ///
    /// A stream the far end refused is not asked for again
    /// ([`SessionDescription::leave_refused`]).
    pub(crate) fn offer(&mut self, held: bool) -> Option<SessionDescription> {
        self.offer_without(held, |_| true)
    }

    /// The same for a far end that asks what this end has, with a re-INVITE
    /// that offers nothing: the answer is what a new call would offer (RFC
    /// 3261 §14.2), since a PBX that connects the call to somebody else asks
    /// this way, and what the last party refused the next may take. Video
    /// stays out: a camera taken out of the call does not come back unasked.
    pub(crate) fn offer_afresh(&mut self, held: bool) -> Option<SessionDescription> {
        self.offer_without(held, |media| media.media == "video")
    }

    /// `left_out` picks, of the streams the far end refused, those not to be
    /// asked for again.
    fn offer_without(
        &mut self,
        held: bool,
        left_out: impl Fn(&MediaDescription) -> bool,
    ) -> Option<SessionDescription> {
        let mut offer = self.local.clone()?;
        if let Some(theirs) = self.remote.as_ref() {
            offer.leave_refused(theirs, left_out);
            offer.leave_ice_out(theirs);
        }
        self.version = self.version.saturating_add(1);
        offer.origin.version = self.version;
        self.direct(&mut offer, held);
        for media in &mut offer.media {
            media.offer_roles_again();
            // an answer's word on the offer before it (RFC 8839 §5.3)
            media.attributes.retain(|line| line.name != "ice-mismatch");
        }
        Some(offer)
    }

    pub(crate) fn direct(&self, description: &mut SessionDescription, held: bool) {
        for (index, media) in description.media.iter_mut().enumerate() {
            if !media.is_rejected() {
                set_direction(media, self.wanted(index, held));
            }
        }
    }

    /// [`Session::direct`] with the stream at `index` taking `unheld` as the
    /// direction it has when nothing is held, which it keeps only once the
    /// offer is accepted ([`Session::redirect`]).
    pub(crate) fn direct_with(
        &self,
        description: &mut SessionDescription,
        held: bool,
        (index, unheld): (usize, Direction),
    ) {
        self.direct(description, held);
        if let Some(media) = description.media.get_mut(index) {
            set_direction(media, if held { holding(unheld) } else { unheld });
        }
    }

    /// Whether a description this end is about to offer asks the far end to
    /// stop sending. Measured against each stream's unheld direction: one
    /// that started `sendonly` or `inactive` cannot be held and is skipped.
    pub(crate) fn holds_them(&self, description: &SessionDescription) -> bool {
        let mut any = false;
        for (index, media) in description.media.iter().enumerate() {
            let unheld = self.wanted(index, false);
            if media.is_rejected() || holding(unheld) == unheld {
                continue;
            }
            any = true;
            if matches!(
                description.direction_of(media),
                Direction::SendRecv | Direction::RecvOnly
            ) {
                return false;
            }
        }
        any
    }

    /// The answer to an offer, when this end can write one: our own ports
    /// and formats, direction per §6.1.
    pub(crate) fn answer(
        &mut self,
        offer: &SessionDescription,
        held: bool,
    ) -> Option<SessionDescription> {
        let ours = self.local.as_ref()?;
        let connection = ours
            .connection
            .clone()
            .or_else(|| ours.media.iter().find_map(|media| media.connection.clone()))?;
        let streams: Vec<StreamAnswer> = offer
            .media
            .iter()
            .enumerate()
            .map(|(index, offered)| self.take(index, offered, held))
            .collect();
        self.version = self.version.saturating_add(1);
        let mut origin = self.local.as_ref()?.origin.clone();
        origin.version = self.version;
        let mut answer = offer.answer(origin, connection, &streams).ok()?;
        for (index, stream) in answer.media.iter_mut().enumerate() {
            if let Some(ours) = self.local.as_ref()?.media.get(index)
                && ours.media == "video"
                && !stream.is_rejected()
            {
                own_formats(stream, ours);
            }
        }
        answer.leave_ice_out(offer);
        // RFC 8839 §5.3 and §5.5: what this end's ICE says for the session
        if answer
            .media
            .iter()
            .any(|media| media.attribute("ice-ufrag").is_some())
        {
            let ours = &self.local.as_ref()?.attributes;
            let said = |line: &&Attribute| matches!(line.name.as_str(), "ice-lite" | "ice-pacing");
            answer.attributes.extend(ours.iter().filter(said).cloned());
        }
        Some(answer)
    }

    /// Whether this layer can answer an offer itself instead of handing it
    /// to the application.
    ///
    /// Yes for hold, resume, a moved media address, or a stream taken out.
    /// No for a codec or stream change, which needs the device, a stream that
    /// comes back at the place it was refused or taken out of among them. No
    /// for a changed transport profile or an `a=crypto` that came or went:
    /// that may be a downgrade, and only `crates/sipral` knows whether
    /// encryption was required.
    ///
    /// No for video this end takes whose formats are described another way
    /// ([`same_video`]): what it can encode and decode is the codec's to say,
    /// not this layer's.
    ///
    /// No for any stream on a secure profile, even a hold: the answer needs
    /// this end's own key (RFC 4568 §5.1.2) or fingerprint and role
    /// (RFC 8842 §5.3), which this layer does not hold.
    ///
    /// No for an ICE restart (RFC 8839 §4.4.1.1.1): the answer needs fresh
    /// credentials (§4.4.2.1).
    pub(crate) fn is_same_media(&self, offer: &SessionDescription) -> bool {
        let Some(previous) = self.remote.as_ref() else {
            return false;
        };
        let credentials = |description: &SessionDescription, media: &MediaDescription| {
            ["ice-ufrag", "ice-pwd"].map(|name| {
                media
                    .attribute(name)
                    .or_else(|| description.attribute(name))
                    .and_then(|attribute| attribute.value.clone())
            })
        };
        let taken = |index: usize| {
            self.local
                .as_ref()
                .and_then(|ours| ours.media.get(index))
                .is_some_and(|ours| !ours.is_rejected())
        };
        previous.media.len() == offer.media.len()
            && previous
                .media
                .iter()
                .zip(&offer.media)
                .all(|(before, now)| credentials(previous, before) == credentials(offer, now))
            && previous
                .media
                .iter()
                .zip(&offer.media)
                .enumerate()
                .all(|(index, (before, now))| {
                    now.media != "video"
                        || now.is_rejected()
                        || !taken(index)
                        || same_video(before, now)
                })
            && previous
                .media
                .iter()
                .zip(&offer.media)
                .all(|(before, now)| {
                    before.media == now.media
                        && (now.is_rejected()
                            || (!before.is_rejected() && before.formats == now.formats))
                        // case-insensitive, like `keying::is_secure`
                        && before.proto.eq_ignore_ascii_case(&now.proto)
                        && !now.is_secured()
                        && before.attribute("crypto").is_some()
                            == now.attribute("crypto").is_some()
                })
    }

    /// Keep the hold this end asked for in an answer somebody else wrote.
    ///
    /// The application answers re-offers `sendrecv`, which would silently
    /// unhold a call held here. Each stream is narrowed to what the hold
    /// allows; narrowing still honours the offer (§6.1). Returns `false`
    /// when nothing changed.
    pub(crate) fn keep_hold(&self, answer: &mut SessionDescription) -> bool {
        if !self.hold.local {
            return false;
        }
        let written: Vec<Direction> = answer
            .media
            .iter()
            .map(|media| answer.direction_of(media))
            .collect();
        let mut rewritten = false;
        for (index, (media, now)) in answer.media.iter_mut().zip(written).enumerate() {
            if media.is_rejected() {
                continue;
            }
            let kept = narrowed(now, self.wanted(index, true));
            if kept != now {
                set_direction(media, kept);
                rewritten = true;
            }
        }
        rewritten
    }

    /// Local and remote, as bytes.
    pub(crate) fn described(&self) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
        (
            self.local.as_ref().map(SessionDescription::to_bytes),
            self.remote.as_ref().map(SessionDescription::to_bytes),
        )
    }

    fn wanted(&self, index: usize, held: bool) -> Direction {
        let base = self.base.get(index).copied().unwrap_or(Direction::SendRecv);
        if held { holding(base) } else { base }
    }

    /// Rejected when this end has no matching stream or no common format.
    fn take(&self, index: usize, offered: &MediaDescription, held: bool) -> StreamAnswer {
        let Some(ours) = self.local.as_ref().and_then(|local| local.media.get(index)) else {
            return StreamAnswer::Reject;
        };
        // §6: a stream offered at port zero is answered at port zero
        if ours.media != offered.media || ours.is_rejected() || offered.is_rejected() {
            return StreamAnswer::Reject;
        }
        let supported: Vec<&str> = ours.formats.iter().map(String::as_str).collect();
        let mut accepted = AcceptedStream::in_offer_order(ours.port, offered, &supported);
        if accepted.formats.is_empty() {
            return StreamAnswer::Reject;
        }
        accepted.connection.clone_from(&ours.connection);
        accepted.attributes = carried(ours, offered);
        StreamAnswer::Accept(accepted.with_direction(self.wanted(index, held)))
    }
}

/// Attributes an answer must repeat from this end's last description;
/// leaving one out withdraws it (e.g. a hold would silently drop
/// `rtcp-mux` and move RTCP to a dead port).
///
/// `rtcp-mux` (RFC 5761 §5.1.1) and `rtcp-xr` (RFC 3611 §5.2, our request
/// for the far end's reports) only while the offer still carries them.
/// `ptime`, `maxptime` and ICE (RFC 8839 §4.4: on every description) are
/// ours regardless; there can be several `candidate` lines, and
/// `end-of-candidates` after them (RFC 8840 §4.4). [`Session::answer`] takes
/// the ICE out again where the offer has none.
///
/// `mid`, where this end has one, is the offer's (RFC 5888 §9.1).
///
/// `rtcp-rsize` (RFC 5506 §5) and `rtcp-fb` (RFC 4585 §4.2): what the offer
/// still has, since an answer may not add one or alter it, and one left out
/// is feedback withdrawn. A line for every format (`*`) covers one for a
/// single format, and the narrower of the two is written.
///
/// `crypto`, `fingerprint` and `setup` are never copied: secure streams are
/// not answered here ([`Session::is_same_media`]).
fn carried(ours: &MediaDescription, offered: &MediaDescription) -> Vec<Attribute> {
    let mutual = ["rtcp-mux", "rtcp-xr"]
        .iter()
        .filter(|name| offered.attribute(name).is_some());
    let ours_alone = ["ptime", "maxptime", "ice-ufrag", "ice-pwd", "ice-options"].iter();
    let single = mutual
        .chain(ours_alone)
        .filter_map(|name| ours.attribute(name).cloned());
    let tag = offered
        .attribute("mid")
        .filter(|_| ours.attribute("mid").is_some());
    let candidates = lines(ours, "candidate").chain(lines(ours, "end-of-candidates"));
    let mut carried: Vec<Attribute> = tag
        .cloned()
        .into_iter()
        .chain(single)
        .chain(candidates.cloned())
        .collect();
    for asked in lines(offered, "rtcp-fb") {
        for line in lines(ours, "rtcp-fb").filter_map(|line| feedback(line, asked)) {
            if !carried.contains(line) {
                carried.push(line.clone());
            }
        }
    }
    if offered.attribute("rtcp-rsize").is_some() {
        carried.extend(ours.attribute("rtcp-rsize").cloned());
    }
    carried
}

/// The `a=<name>` lines of a stream, in the order written.
fn lines<'a>(media: &'a MediaDescription, name: &'a str) -> impl Iterator<Item = &'a Attribute> {
    media
        .attributes
        .iter()
        .filter(move |attribute| attribute.name == name)
}

/// The narrower of two `a=rtcp-fb` lines that ask for the same feedback.
fn feedback<'a>(ours: &'a Attribute, theirs: &'a Attribute) -> Option<&'a Attribute> {
    let (our_format, what) = ours.value.as_deref()?.split_once(' ')?;
    let (their_format, asked) = theirs.value.as_deref()?.split_once(' ')?;
    if what != asked {
        None
    } else if our_format == their_format || their_format == "*" {
        Some(ours)
    } else {
        (our_format == "*").then_some(theirs)
    }
}

/// Whether two descriptions of a video stream say the same of its formats
/// and its feedback.
fn same_video(before: &MediaDescription, now: &MediaDescription) -> bool {
    ["rtpmap", "fmtp", "rtcp-fb", "rtcp-rsize", "rtcp-mux"]
        .iter()
        .all(|name| lines(before, name).eq(lines(now, name)))
}

/// Give an answered video stream this end's own `a=fmtp`: a video codec's
/// parameters are what one end can decode, its H.264 level or the parameter
/// sets of its own encoder (RFC 6184 §8.2.2), not the offer's said back.
fn own_formats(answer: &mut MediaDescription, ours: &MediaDescription) {
    let kept: Vec<Attribute> = lines(ours, "fmtp")
        .filter(|line| {
            let format = line.value.as_deref().and_then(|v| v.split(' ').next());
            format.is_some_and(|format| answer.formats.iter().any(|kept| kept == format))
        })
        .cloned()
        .collect();
    answer.attributes.retain(|line| line.name != "fmtp");
    answer.attributes.extend(kept);
}

/// §8.4: `sendrecv` holds as `sendonly`, `recvonly` as `inactive`.
const fn holding(base: Direction) -> Direction {
    match base {
        Direction::SendRecv | Direction::SendOnly => Direction::SendOnly,
        Direction::RecvOnly | Direction::Inactive => Direction::Inactive,
    }
}

/// The intersection of two directions.
const fn narrowed(now: Direction, most: Direction) -> Direction {
    match (sends(now) && sends(most), receives(now) && receives(most)) {
        (true, true) => Direction::SendRecv,
        (true, false) => Direction::SendOnly,
        (false, true) => Direction::RecvOnly,
        (false, false) => Direction::Inactive,
    }
}

const fn sends(direction: Direction) -> bool {
    matches!(direction, Direction::SendRecv | Direction::SendOnly)
}

const fn receives(direction: Direction) -> bool {
    matches!(direction, Direction::SendRecv | Direction::RecvOnly)
}

/// Whether a description the far end wrote refuses what this end sends.
///
/// `sendonly`, `inactive`, or the old RFC 2543 `0.0.0.0` address, which
/// §8.4 still requires us to accept -- but not on a stream ICE carries at
/// both ends, where `0.0.0.0` is a trickling description with no candidate
/// yet (`SessionDescription::holds_by_address`). `ice_here` says, by stream
/// index, whether this end runs ICE on it. Every live stream must say it:
/// that is §8.4's "held SDP". Per-stream hold waits for video.
fn holds_us(
    description: &SessionDescription,
    refused_here: impl Fn(usize) -> bool,
    ice_here: impl Fn(usize) -> bool,
) -> bool {
    let mut any = false;
    for (index, media) in description
        .media
        .iter()
        .enumerate()
        .filter(|(index, media)| !media.is_rejected() && !refused_here(*index))
    {
        any = true;
        let black_hole = if ice_here(index) {
            description.holds_by_address(media)
        } else {
            description
                .connection_of(media)
                .is_some_and(Connection::is_black_hole)
        };
        let refused = black_hole
            || matches!(
                description.direction_of(media),
                Direction::SendOnly | Direction::Inactive
            );
        if !refused {
            return false;
        }
    }
    any
}

fn set_direction(media: &mut MediaDescription, direction: Direction) {
    media
        .attributes
        .retain(|attribute| Direction::from_name(&attribute.name).is_none());
    media.attributes.push(Attribute::flag(direction.as_str()));
}

#[cfg(test)]
mod tests {
    use super::{Session, set_direction};
    use sipral_core::sdp::{
        Attribute, Connection, Direction, MediaDescription, Origin, SessionDescription,
    };
    use std::net::{IpAddr, Ipv4Addr};

    fn address() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))
    }

    /// One audio stream carrying PCMU, plus whatever the caller adds.
    fn description(port: u16, attributes: Vec<Attribute>) -> SessionDescription {
        secured(port, "RTP/AVP", attributes)
    }

    fn secured(port: u16, proto: &str, attributes: Vec<Attribute>) -> SessionDescription {
        let mut description =
            SessionDescription::new(Origin::new(1, 1, address()), Connection::new(address()));
        let mut media = MediaDescription::new("audio", port, proto, vec!["0".to_owned()]);
        media.attributes = attributes;
        set_direction(&mut media, Direction::SendRecv);
        description.media.push(media);
        description
    }

    /// RFC 3264 §8.4's old hold is `0.0.0.0` on a stream without ICE; the
    /// same address on a stream with ICE is a browser's trickling description
    /// that has no candidate in it yet (RFC 8840 §4.1.1), and holds nobody
    /// that runs ICE too. To an end that does not, it is the old hold.
    #[test]
    fn zero_address_holds_unless_ice_runs_at_both_ends() {
        let unspecified = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let mut old = description(9, Vec::new());
        old.connection = Some(Connection::new(unspecified));
        let taken = |_| false;
        assert!(super::holds_us(&old, taken, |_| true));
        assert!(super::holds_us(&old, taken, |_| false));
        let mut trickling = description(
            9,
            vec![
                Attribute::with_value("ice-ufrag", "P18v"),
                Attribute::with_value("ice-pwd", "VHdx75N2HQdyDdLVVH2YQWMG"),
                Attribute::with_value("ice-options", "trickle"),
            ],
        );
        trickling.connection = Some(Connection::new(unspecified));
        assert!(!super::holds_us(&trickling, taken, |_| true));
        assert!(super::holds_us(&trickling, taken, |_| false));
    }

    /// Judged again once this end describes its own side.
    #[test]
    fn the_answer_this_end_writes_settles_whether_the_placeholder_holds() {
        let mut placeholder = description(
            9,
            vec![
                Attribute::with_value("ice-ufrag", "P18v"),
                Attribute::with_value("ice-pwd", "VHdx75N2HQdyDdLVVH2YQWMG"),
            ],
        );
        placeholder.connection = Some(Connection::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
        let ice = vec![
            Attribute::with_value("ice-ufrag", "8hhY"),
            Attribute::with_value("ice-pwd", "asd88fgpdd777uzjYhagZg"),
        ];

        let mut session = Session {
            answers_with_ice: true,
            ..Session::default()
        };
        session.set_remote(placeholder.clone());
        assert!(!session.hold.remote, "this end is to answer with ICE");
        session.set_local(description(40_000, Vec::new()));
        assert!(session.hold.remote, "it answered without");

        let mut session = Session::default();
        session.set_remote(placeholder);
        assert!(session.hold.remote, "this end is to answer without ICE");
        session.set_local(description(40_000, ice));
        assert!(!session.hold.remote, "it answered with");
    }

    fn crypto() -> Vec<Attribute> {
        vec![Attribute::with_value(
            "crypto",
            "1 AES_CM_128_HMAC_SHA1_80 inline:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        )]
    }

    fn answered(ours: Vec<Attribute>, offered: Vec<Attribute>) -> MediaDescription {
        let mut session = Session::default();
        session.set_local(description(40_000, ours));
        let offer = description(40_002, offered);
        session.set_remote(offer.clone());
        let answer = session.answer(&offer, false).expect("this end can answer");
        answer
            .media
            .first()
            .cloned()
            .expect("the answer has the stream")
    }

    /// RFC 8839 §4.4: ICE goes on every description of the session.
    #[test]
    fn an_answer_this_layer_writes_does_not_withdraw_ice() {
        let ours = vec![
            Attribute::with_value("ice-ufrag", "8hhY"),
            Attribute::with_value("ice-pwd", "asd88fgpdd777uzjYhagZg"),
            Attribute::with_value("ice-options", "ice2"),
            Attribute::with_value("candidate", "1 1 UDP 2130706431 192.0.2.1 40000 typ host"),
            Attribute::with_value("candidate", "2 1 UDP 2130706430 192.0.2.9 40004 typ host"),
        ];
        let theirs = vec![
            Attribute::with_value("ice-ufrag", "9uB6"),
            Attribute::with_value("ice-pwd", "YH75Fviy6338Vbrhrlp8Yh"),
        ];
        let answer = answered(ours, theirs);
        assert_eq!(
            answer
                .attribute("ice-ufrag")
                .and_then(|line| line.value.as_deref()),
            Some("8hhY"),
            "this end's own fragment, not the peer's"
        );
        assert_eq!(
            answer
                .attribute("ice-pwd")
                .and_then(|line| line.value.as_deref()),
            Some("asd88fgpdd777uzjYhagZg")
        );
        assert_eq!(
            answer
                .attribute("ice-options")
                .and_then(|line| line.value.as_deref()),
            Some("ice2")
        );
        // both, not one per name
        assert_eq!(
            answer
                .attributes
                .iter()
                .filter(|attribute| attribute.name == "candidate")
                .count(),
            2
        );
    }

    /// RFC 8840 §4.4: the end of candidates stays said, and the tag of a
    /// stream is the offer's (RFC 5888 §9.1), only while the offer has one.
    #[test]
    fn an_answer_this_layer_writes_keeps_the_end_of_candidates_and_the_tag() {
        let ice = |mut more: Vec<Attribute>| {
            more.push(Attribute::with_value("ice-ufrag", "8hhY"));
            more.push(Attribute::with_value("ice-pwd", "asd88fgpdd777uzjYhagZg"));
            more
        };
        let tag = |mid: &str| Attribute::with_value("mid", mid);
        let ours = ice(vec![tag("0"), Attribute::flag("end-of-candidates")]);
        let answer = answered(ours.clone(), ice(vec![tag("0")]));
        assert!(answer.has_flag("end-of-candidates"));
        assert_eq!(answer.mid(), Some("0"));
        assert_eq!(answered(ours, ice(Vec::new())).mid(), None);
        // ours is not said on the far end's word
        let theirs = ice(vec![tag("0"), Attribute::flag("end-of-candidates")]);
        let answer = answered(ice(Vec::new()), theirs);
        assert!(!answer.has_flag("end-of-candidates"));
    }

    /// RFC 8839 §5.3: without the line the far end takes a lite end for a
    /// full one.
    #[test]
    fn an_answer_this_layer_writes_still_says_the_end_is_lite() {
        let ice = vec![
            Attribute::with_value("ice-ufrag", "8hhY"),
            Attribute::with_value("ice-pwd", "asd88fgpdd777uzjYhagZg"),
        ];
        let mut ours = description(40_000, ice.clone());
        ours.attributes.push(Attribute::flag("ice-lite"));
        let mut session = Session::default();
        session.set_local(ours);
        let offer = description(40_002, ice);
        session.set_remote(offer.clone());
        let answer = session.answer(&offer, false).expect("an answer");
        assert!(answer.attribute("ice-lite").is_some(), "{answer}");
        assert_eq!(answer.attributes.len(), 1, "{answer}");
    }

    #[test]
    fn an_answer_does_not_invent_ice_a_call_never_had() {
        let answer = answered(Vec::new(), Vec::new());
        assert!(answer.attribute("ice-ufrag").is_none());
        assert!(answer.attribute("ice-pwd").is_none());
        assert!(answer.attribute("candidate").is_none());
    }

    fn negotiated(remote: SessionDescription) -> Session {
        let mut session = Session::default();
        session.set_remote(remote);
        session
    }

    /// The `a=crypto` line stays on the offer so only the profile differs.
    #[test]
    fn a_re_offer_that_takes_the_transport_profile_down_is_not_the_same_media() {
        let session = negotiated(secured(40_000, "RTP/SAVP", crypto()));
        assert!(!session.is_same_media(&secured(40_000, "RTP/AVP", crypto())));
    }

    /// What a profile check alone would miss (RFC 4568 §5.1.2).
    #[test]
    fn a_re_offer_that_keeps_the_profile_and_drops_the_key_is_not_the_same_media() {
        let session = negotiated(secured(40_000, "RTP/SAVP", crypto()));
        assert!(!session.is_same_media(&secured(40_000, "RTP/SAVP", Vec::new())));
    }

    /// Its answer needs this end's own key or fingerprint and role.
    #[test]
    fn a_re_offer_on_a_secure_profile_goes_up_even_when_nothing_moved() {
        let session = negotiated(secured(40_000, "RTP/SAVP", crypto()));
        assert!(!session.is_same_media(&secured(40_000, "RTP/SAVP", crypto())));

        let dtls = || {
            vec![
                Attribute::with_value("fingerprint", "sha-256 AB:CD"),
                Attribute::with_value("setup", "actpass"),
            ]
        };
        let session = negotiated(secured(40_000, "UDP/TLS/RTP/SAVP", dtls()));
        assert!(!session.is_same_media(&secured(40_000, "UDP/TLS/RTP/SAVP", dtls())));
    }

    /// RFC 8839 §4.4.2.1. The same credentials again stay here.
    #[test]
    fn an_ice_restart_is_not_the_same_media() {
        let ice = |ufrag: &str, pwd: &str| {
            vec![
                Attribute::with_value("ice-ufrag", ufrag),
                Attribute::with_value("ice-pwd", pwd),
            ]
        };
        let session = negotiated(secured(
            40_000,
            "RTP/AVP",
            ice("abcd", "abcdefghijklmnopqrstuv"),
        ));
        assert!(session.is_same_media(&secured(
            40_000,
            "RTP/AVP",
            ice("abcd", "abcdefghijklmnopqrstuv")
        )));
        assert!(!session.is_same_media(&secured(
            40_000,
            "RTP/AVP",
            ice("wxyz", "zyxwvutsrqponmlkjihgfe")
        )));
    }

    #[test]
    fn the_transport_profile_is_compared_without_regard_to_case() {
        let session = negotiated(secured(40_000, "RTP/AVP", Vec::new()));
        assert!(session.is_same_media(&secured(40_000, "rtp/avp", Vec::new())));
    }

    /// RFC 8842 §5.5.
    #[test]
    fn a_hold_written_from_an_answer_offers_the_dtls_roles_back() {
        let mut session = Session::default();
        session.set_local(secured(
            40_000,
            "UDP/TLS/RTP/SAVP",
            vec![
                Attribute::with_value("fingerprint", "sha-256 AB:CD"),
                Attribute::with_value("setup", "active"),
            ],
        ));
        let offer = session.offer(true).expect("an offer");
        let media = offer.media.first().expect("the stream");
        assert_eq!(
            media.attribute("setup").and_then(|a| a.value.as_deref()),
            Some("actpass")
        );
        assert_eq!(
            media
                .attribute("fingerprint")
                .and_then(|a| a.value.as_deref()),
            Some("sha-256 AB:CD"),
            "the certificate moved"
        );
        assert_eq!(offer.direction_of(media), Direction::SendOnly);
    }

    #[test]
    fn an_answer_written_elsewhere_keeps_the_hold_this_end_asked_for() {
        let mut session = Session::default();
        session.set_local(description(40_000, Vec::new()));

        let mut answer = description(40_000, Vec::new());
        let before = answer.clone();
        assert!(!session.keep_hold(&mut answer), "nothing is held here");
        assert_eq!(answer, before);

        session.hold.local = true;
        assert!(session.keep_hold(&mut answer));
        let media = answer.media.first().expect("the stream");
        assert_eq!(answer.direction_of(media), Direction::SendOnly);

        assert!(!session.keep_hold(&mut answer));

        let mut listening = description(40_000, Vec::new());
        set_direction(
            listening.media.first_mut().expect("the stream"),
            Direction::RecvOnly,
        );
        assert!(session.keep_hold(&mut listening));
        let media = listening.media.first().expect("the stream");
        assert_eq!(listening.direction_of(media), Direction::Inactive);
    }

    /// Dropping it would move RTCP back to a port nobody listens on.
    #[test]
    fn an_answer_repeats_the_multiplexing_the_first_negotiation_settled() {
        let mut session = Session::default();
        session.set_local(description(40_000, vec![Attribute::flag("rtcp-mux")]));
        let offer = description(40_002, vec![Attribute::flag("rtcp-mux")]);
        session.set_remote(offer.clone());

        let answer = session.answer(&offer, true).expect("an answer");
        let media = answer.media.first().expect("the stream");
        assert!(
            media.attribute("rtcp-mux").is_some(),
            "the hold took multiplexing away: {media:?}"
        );
    }

    /// RFC 4585 §4.2: a line left out of the answer is feedback withdrawn,
    /// and an answer adds none the offer does not have.
    #[test]
    fn an_answer_repeats_the_feedback_the_offer_still_asks_for() {
        let nack = || Attribute::with_value("rtcp-fb", "0 nack");
        let pli = || Attribute::with_value("rtcp-fb", "0 nack pli");
        let reduced = || Attribute::flag("rtcp-rsize");
        let kept = answered(vec![nack(), pli(), reduced()], vec![nack(), reduced()]);
        let lines: Vec<&Attribute> = kept
            .attributes
            .iter()
            .filter(|attribute| attribute.name.starts_with("rtcp-"))
            .collect();
        assert_eq!(lines, [&nack(), &reduced()]);
        let none = answered(Vec::new(), vec![nack(), reduced()]);
        assert!(
            !none
                .attributes
                .iter()
                .any(|attribute| attribute.name.starts_with("rtcp-")),
            "{none:?}"
        );
    }

    /// A camera turned off stays off through a hold and a resume, and a
    /// stream that joins or comes back takes the direction it joins with.
    #[test]
    fn a_stream_keeps_the_direction_it_was_given_through_a_hold() {
        let video = |port: u16, direction: Direction| {
            let mut media = MediaDescription::new("video", port, "RTP/AVP", vec!["96".to_owned()]);
            set_direction(&mut media, direction);
            media
        };
        let directions = |description: &SessionDescription| {
            description
                .media
                .iter()
                .map(|media| description.direction_of(media))
                .collect::<Vec<_>>()
        };
        let mut session = Session::default();
        session.set_local(description(40_000, Vec::new()));

        // a stream that joins as recvonly is recvonly once resumed
        let mut joined = description(40_000, Vec::new());
        joined.media.push(video(40_010, Direction::RecvOnly));
        session.set_local(joined.clone());
        let held = session.offer(true).expect("an offer");
        assert_eq!(
            directions(&held),
            [Direction::SendOnly, Direction::Inactive]
        );
        session.set_local(held);
        let resumed = session.offer(false).expect("an offer");
        assert_eq!(
            directions(&resumed),
            [Direction::SendRecv, Direction::RecvOnly]
        );

        // redirected: written now, and what a resume goes back to
        let mut camera = joined.clone();
        session.direct_with(&mut camera, false, (1, Direction::SendRecv));
        assert_eq!(
            directions(&camera),
            [Direction::SendRecv, Direction::SendRecv]
        );
        session.direct_with(&mut camera, true, (1, Direction::SendRecv));
        assert_eq!(
            directions(&camera),
            [Direction::SendOnly, Direction::SendOnly],
            "a held call stays held"
        );
        session.redirect(1, Direction::SendRecv);
        let offer = session.offer(false).expect("an offer");
        assert_eq!(
            directions(&offer),
            [Direction::SendRecv, Direction::SendRecv]
        );

        // removed, then back under another direction
        let mut removed = joined.clone();
        removed.media[1] = video(0, Direction::Inactive);
        session.set_local(removed);
        session.set_local(joined);
        let offer = session.offer(false).expect("an offer");
        assert_eq!(
            directions(&offer),
            [Direction::SendRecv, Direction::RecvOnly]
        );
    }

    /// A hold must not ask the far end once more for a stream it refused, and
    /// a stream that comes back is the application's to answer.
    #[test]
    fn a_refused_stream_is_not_asked_for_again_and_one_that_comes_back_is_not_answered_here() {
        let with_video = |port: u16| {
            let mut described = description(40_000, Vec::new());
            described.media.push(MediaDescription::new(
                "video",
                port,
                "RTP/AVP",
                vec!["96".to_owned()],
            ));
            described
        };
        let mut session = Session::default();
        session.set_local(with_video(40_010));
        session.set_remote(with_video(0));
        let held = session.offer(true).expect("an offer");
        assert!(!held.media[0].is_rejected());
        assert!(held.media[1].is_rejected(), "{held:?}");
        assert!(held.media[1].attributes.is_empty(), "{held:?}");

        assert!(!session.is_same_media(&with_video(50_010)), "it comes back");
        session.set_remote(with_video(50_010));
        assert!(session.is_same_media(&with_video(50_010)));
        assert!(session.is_same_media(&with_video(0)), "taken out");
        assert!(
            session
                .offer(false)
                .is_some_and(|offer| !offer.media[1].is_rejected())
        );
    }

    /// A video stream, plus the attributes the caller adds.
    fn video(port: u16, format: &str, attributes: Vec<Attribute>) -> MediaDescription {
        let mut media = MediaDescription::new("video", port, "RTP/AVP", vec![format.to_owned()]);
        media.attributes = attributes;
        media
    }

    fn with_video(port: u16, attributes: Vec<Attribute>) -> SessionDescription {
        let mut described = description(40_000, Vec::new());
        described.media.push(video(port, "96", attributes));
        described
    }

    /// A PBX that puts somebody else on the call asks for this end's offer
    /// (RFC 3261 §14.2), and what the last party refused is in it, except a
    /// camera nobody turned on.
    #[test]
    fn an_offer_the_far_end_asks_for_has_what_the_last_party_refused_but_no_camera() {
        let call = |text: u16, camera: u16| {
            let mut described = with_video(camera, Vec::new());
            described.media.push(MediaDescription::new(
                "text",
                text,
                "RTP/AVP",
                vec!["98".to_owned()],
            ));
            described
        };
        let mut session = Session::default();
        session.set_local(call(40_020, 40_010));
        session.set_remote(call(0, 0));
        let ports = |offer: SessionDescription| {
            let ports = offer.media.iter().map(|media| media.port);
            ports.collect::<Vec<_>>()
        };
        let hold = session.offer(true).expect("an offer");
        assert_eq!(ports(hold), [40_000, 0, 0]);
        let asked = session.offer_afresh(false).expect("an offer");
        assert_eq!(ports(asked), [40_000, 0, 40_020]);
    }

    /// A call that arrives on hold is answered `recvonly`, which is what the
    /// hold leaves and not what this end is once it is over; a camera is
    /// never turned on by the same reading.
    #[test]
    fn a_call_that_arrives_held_goes_both_ways_once_resumed_and_its_camera_stays_off() {
        let way = |mut described: SessionDescription, direction: Direction| {
            for media in &mut described.media {
                set_direction(media, direction);
            }
            described
        };
        let held = way(with_video(50_010, Vec::new()), Direction::SendOnly);
        let resumed = way(with_video(50_010, Vec::new()), Direction::SendRecv);
        let answer = way(with_video(40_010, Vec::new()), Direction::RecvOnly);
        let directions = |answer: &SessionDescription| {
            let media = answer.media.iter();
            media
                .map(|media| answer.direction_of(media))
                .collect::<Vec<_>>()
        };

        let mut session = Session::default();
        session.set_remote(held.clone());
        session.set_local(answer.clone());
        assert!(session.is_same_media(&resumed));
        let written = session.answer(&resumed, false).expect("an answer");
        assert_eq!(
            directions(&written),
            [Direction::SendRecv, Direction::RecvOnly]
        );

        // unless the application says what it allows
        let mut session = Session::default();
        session.give(1, Direction::SendRecv);
        session.set_remote(held);
        session.set_local(answer);
        let written = session.answer(&resumed, false).expect("an answer");
        assert_eq!(
            directions(&written),
            [Direction::SendRecv, Direction::SendRecv]
        );
        let written = session.offer(true).expect("an offer");
        assert_eq!(
            directions(&written),
            [Direction::SendOnly, Direction::SendOnly]
        );

        // and one that asked for less than it was offered meant it
        let mut session = Session::default();
        session.set_remote(resumed.clone());
        session.set_local(way(description(40_000, Vec::new()), Direction::RecvOnly));
        let written = session.answer(&resumed, false).expect("an answer");
        assert_eq!(directions(&written)[0], Direction::RecvOnly);
    }

    #[test]
    fn a_stream_that_joins_a_held_call_resumes_as_the_application_said() {
        let mut session = Session::default();
        session.set_local(description(40_000, Vec::new()));
        session.set_remote(description(50_000, Vec::new()));
        session.hold.local = true;
        let mut joined = with_video(40_010, Vec::new());
        set_direction(&mut joined.media[1], Direction::Inactive);
        session.give(1, Direction::RecvOnly);
        session.set_remote(with_video(50_010, Vec::new()));
        session.set_local(joined);
        session.hold.local = false;
        let offer = session.offer(false).expect("an offer");
        assert_eq!(offer.direction_of(&offer.media[1]), Direction::RecvOnly);
    }

    /// RFC 3264 §6: a stream offered at port zero is answered at port zero.
    #[test]
    fn a_stream_taken_out_is_answered_at_port_zero_and_one_elsewhere_keeps_its_address() {
        let elsewhere = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
        let mut ours = with_video(40_010, Vec::new());
        ours.media[1].connection = Some(Connection::new(elsewhere));
        let mut session = Session::default();
        session.set_local(ours);
        session.set_remote(with_video(50_010, Vec::new()));

        let answer = session
            .answer(&with_video(50_010, Vec::new()), false)
            .expect("an answer");
        assert_eq!(
            answer
                .connection_of(&answer.media[1])
                .and_then(Connection::ip),
            Some(elsewhere)
        );
        assert!(session.is_same_media(&with_video(0, Vec::new())));
        let answer = session
            .answer(&with_video(0, Vec::new()), false)
            .expect("an answer");
        assert!(answer.media[1].is_rejected(), "{answer:?}");
        assert!(!answer.media[0].is_rejected());
    }

    /// The far end holds the call with its own H.264 level in the offer, as in
    /// every one before: the answer has this end's, and the feedback both
    /// lines cover. Another level is for the application, which has the codec.
    #[test]
    fn a_held_picture_is_answered_with_this_ends_own_parameters() {
        let lines = |fmtp: &str, feedback: &str| {
            vec![
                Attribute::with_value("rtpmap", "96 H264/90000"),
                Attribute::with_value("fmtp", fmtp),
                Attribute::with_value("rtcp-fb", feedback),
            ]
        };
        let ours = lines("96 profile-level-id=42e01f", "* nack pli");
        let theirs = lines("96 profile-level-id=42e00a", "96 nack pli");
        let mut session = Session::default();
        session.set_local(with_video(40_010, ours));
        session.set_remote(with_video(50_010, theirs.clone()));

        let mut hold = with_video(50_010, theirs);
        set_direction(&mut hold.media[1], Direction::SendOnly);
        assert!(session.is_same_media(&hold));
        let answer = session.answer(&hold, false).expect("an answer");
        assert_eq!(answer.media[1].fmtp(96), Some("profile-level-id=42e01f"));
        assert_eq!(super::lines(&answer.media[1], "fmtp").count(), 1);
        assert_eq!(
            super::lines(&answer.media[1], "rtcp-fb")
                .filter_map(|line| line.value.as_deref())
                .collect::<Vec<_>>(),
            ["96 nack pli"]
        );

        let other = lines("96 profile-level-id=640028", "96 nack pli");
        assert!(!session.is_same_media(&with_video(50_010, other.clone())));
        // not one this end refused: there is no codec to ask
        session.set_local(with_video(0, Vec::new()));
        assert!(session.is_same_media(&with_video(50_010, other)));
    }

    /// RFC 5761 §5.1.1: mutual.
    #[test]
    fn an_offer_that_no_longer_asks_to_multiplex_is_not_answered_as_if_it_did() {
        let mut session = Session::default();
        session.set_local(description(40_000, vec![Attribute::flag("rtcp-mux")]));
        let offer = description(40_002, Vec::new());
        session.set_remote(offer.clone());

        let answer = session.answer(&offer, false).expect("an answer");
        let media = answer.media.first().expect("the stream");
        assert!(media.attribute("rtcp-mux").is_none());
    }

    /// This end's own line is repeated: it asks the far end for XR
    /// (RFC 3611 §5.2).
    #[test]
    fn an_answer_repeats_this_ends_own_request_for_voip_metrics_xr() {
        let mut session = Session::default();
        session.set_local(description(
            40_000,
            vec![Attribute::with_value("rtcp-xr", "voip-metrics")],
        ));
        let offer = description(
            40_002,
            vec![Attribute::with_value("rtcp-xr", "voip-metrics")],
        );
        session.set_remote(offer.clone());

        let answer = session.answer(&offer, true).expect("an answer");
        let media = answer.media.first().expect("the stream");
        assert_eq!(
            media.attribute("rtcp-xr").and_then(|a| a.value.as_deref()),
            Some("voip-metrics")
        );
    }

    #[test]
    fn an_offer_that_does_not_ask_for_voip_metrics_xr_is_not_answered_with_it() {
        let mut session = Session::default();
        session.set_local(description(
            40_000,
            vec![Attribute::with_value("rtcp-xr", "voip-metrics")],
        ));
        let offer = description(40_002, Vec::new());
        session.set_remote(offer.clone());

        let answer = session.answer(&offer, false).expect("an answer");
        let media = answer.media.first().expect("the stream");
        assert!(media.attribute("rtcp-xr").is_none());
    }

    #[test]
    fn the_packet_length_this_end_asked_for_survives_a_re_offer() {
        let mut session = Session::default();
        session.set_local(description(
            40_000,
            vec![Attribute::with_value("ptime", "30")],
        ));
        let offer = description(40_002, Vec::new());
        session.set_remote(offer.clone());

        let answer = session.answer(&offer, false).expect("an answer");
        let media = answer.media.first().expect("the stream");
        assert_eq!(
            media.attribute("ptime").and_then(|a| a.value.as_deref()),
            Some("30")
        );
    }

    /// RFC 4568 §5.1.2 wants this end's own key, which this layer lacks.
    #[test]
    fn a_crypto_line_is_not_repeated_by_a_layer_that_never_read_one() {
        let mut session = Session::default();
        session.set_local(description(
            40_000,
            vec![Attribute::with_value(
                "crypto",
                "1 AES_CM_128_HMAC_SHA1_80 inline:x",
            )],
        ));
        let offer = description(
            40_002,
            vec![Attribute::with_value(
                "crypto",
                "1 AES_CM_128_HMAC_SHA1_80 inline:y",
            )],
        );
        session.set_remote(offer.clone());

        let answer = session.answer(&offer, false).expect("an answer");
        let media = answer.media.first().expect("the stream");
        assert!(
            media.attribute("crypto").is_none(),
            "a key was copied forward rather than negotiated"
        );
    }
}

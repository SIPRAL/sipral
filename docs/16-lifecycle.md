<!--
SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
Copyright (c) 2026 Sipral
-->

# 16 — A lifecycle model for a machine that suspends

A laptop that wakes after a night, or a phone that walks from Wi-Fi to mobile
data, comes back to a stack that knows what it still has to prove. It registers
again on its own, takes the calls in progress to the new address, ICE ones
included, never shows a line as registered from memory, and costs one wake an
hour per account when idle. **No failure of a network operation terminates the
process.**

- **Every state has a name.** `lifecycle()` and the registration's own
  `Unverified` say what is proven and what is not yet.
- **Recovery is a bounded ladder**, one per kind of loss: a wake, a network
  change, no interface, no name resolution. Each ends proven or reported, with
  a reason code.
- **Recovery is paced**, five requests a second at most, so a phone with many
  lamps passes under a PBX's flood guard.
- **All of it is unit tests on a fake clock**: a day of a phone's life runs in
  microseconds.

The RFCs leave open what a user agent should believe after eight hours of being
switched off. This document is Sipral's answer; it covers
`docs/13-client-requirements.md` D4, and the general form of A7, B3 and C4.

## The clock cannot tell you that you slept

A monotonic clock does not advance while the machine is suspended. That is what
monotonic means on every platform this stack runs on, and it is normally the
property you want: nothing this stack schedules can be moved by somebody
changing the time zone.

So by its own clock, a stack that slept for eight hours comes back
with eight milliseconds passed. The binding granted an hour ago has
fifty minutes to run. The refresh is scheduled for forty-two minutes from now.
The subscription is `active` and its table still says the colleague is on a
call. Every one of those is wrong, and none of them is *detectably* wrong —
there is no measurement the stack can take that contradicts any of it.

So the operating system has to say so, and these entry points are how. They are
the application's to call, on the notification the platform already delivers.
In the Swift, Kotlin and .NET MAUI packages `SipralAppLifecycle` makes the
calls (`docs/15-mobile.md`).

## The states

One machine, on `UserAgent`, read with `lifecycle()`.

```
                    suspending()
       Running ─────────────────────► Suspending
          ▲                                │
          │                                │ resumed()
          │  a registrar answered          ▼
          ├──────────────────────────  Recovering ◄──── network_changed()
          │                                │                  │
          │                                │ ladder ran out   │ to.link == Down
          │                                ▼                  ▼
          │                             GaveUp          InterfaceLost
          │                                                   │
          └───────────────────────  ResolutionLost ◄──────────┘
                                    name_resolution_lost()      network_changed()
```

`Running` is the ordinary state and the only one in which what this stack
believes is what it last proved. Every other state is a claim that something
believed is no longer evidence, and every one of them is left the same way: a
registrar answered a REGISTER, which proves the path.

**One account is enough to prove it.** The ladder is about whether anything can
leave this machine and come back, not about whether every account is happy. An
account that still fails against a working path is a registrar problem and it
has its own RFC 5626 §4.5 schedule for that — which is the reason the two
back-offs are in different layers and neither doubles the other's wait.

**An account without a registrar takes no part in it.** A trunk
(`Account::unregistered`) has no binding, so `Distrust` has nothing of its to
demote and `Reregister` nothing of its to send, and it is never counted as
unverified; its subscriptions are not a binding, and are demoted and sent again
like anybody's. It cannot prove the path either. A stack whose every account is
one of these climbs a ladder the way a stack with no accounts does: it still
asks for a transport or an address, which its calls need as much as any
registration would, and when the rungs run out it reports `RecoveryGaveUp` with
nothing unverified, because nothing it holds is something a registrar can
answer.

## The state a wake produces

`RegistrationState::Unverified`: a binding the registrar really did grant, over
a transport this process has since suspended or lost, that nothing has proved
since.

It is not `Registered`, because it is not evidence. It is not `Failed`, because
nothing refused it. It is not `Idle`, because a REGISTER really did go out and
a `Call-ID` and a sequence number really are in use. After a wake, "are we
registered?" answers *unverified*, and the application can show exactly that.

It is said, not only readable. The moment a binding becomes unverified,
`UaEvent::Unverified` names its account — `SIPRAL_EVENT_KIND_REGISTRATION_CHANGED`
with the state `SIPRAL_REGISTRATION_STATE_UNVERIFIED` across the C ABI — so a
line whose resolver died after it registered goes grey on the next poll.

The FFI enum carries it as `SIPRAL_REGISTRATION_STATE_UNVERIFIED`, beside
`SIPRAL_REGISTRATION_STATE_RESTORED`. `crates/sipral-ffi/src/lifecycle.rs` is
where both become producible from C: `sipral_stack_suspending`,
`sipral_stack_resumed`, `sipral_stack_network_changed`,
`sipral_stack_interface_lost`, `sipral_stack_name_resolution_lost` and
`sipral_account_rebind` are their counterparts in `sipral.h`, and
`SIPRAL_EVENT_KIND_RECOVERY` is the event that says a ladder ended — by
proving the path again or by giving up.

## suspending — a hard deadline, and what fits inside it

Entered from an operating-system notification. The process is stopped shortly
afterwards and **nothing waits for us**, so everything reachable from
`UserAgent::suspending` is synchronous, bounded by the number of accounts and
subscriptions, allocates nothing that grows, and cannot fail. It returns a
fixed-size `Suspending` report rather than a list, for that reason.

**It keeps the binding, so a push can still wake the phone.** A REGISTER with
`Expires: 0` here would make the device unreachable until somebody unlocks it:
a de-registered device cannot be woken by a push notification (`docs/13`, C2).
And a datagram handed to a socket the operating system is about to stop
servicing may never leave. So `suspending` sends nothing.

An application that wants a de-registration on the way out, a desktop client
being quit, calls `unregister` and drains `poll_transmit`.

**Calls that are up are left exactly as they are.** A lid closing and opening
again is seconds, and the call is still there. If it is not, RFC 4028's session
timer and the media stall watchdog of `docs/13` B5 say so.

| | |
|---|---|
| **Deadline** | the platform's. Everything here is straight-line work over two maps |
| **Ladder** | `Distrust`. There is no second rung: nothing that needs an answer can be attempted in this window |
| **Sends** | nothing |
| **Leaves scheduled** | nothing. `poll_timeout()` answers `None` |
| **Gives up** | not applicable; nothing was attempted |

## resumed — arbitrary time has passed and every transport may be dead

`Recovery::Reprove`:

| Rung | What it does | Then |
|---|---|---|
| `Distrust` | every live or restored binding becomes `Unverified`, forgetting any transaction from before the sleep too; every live subscription stops being evidence and its own timers go with it; nothing stays scheduled | at once |
| `Reregister` | a REGISTER for each unverified binding and a SUBSCRIBE for each subscription `Distrust` demoted, both out of dialog with a fresh `Call-ID`, on the transport the account already has | 64·T1 if one went out, at once if none could be sent, 3 s if it went on a connection that stays silent |
| `WantTransport` | an event: the transport cannot be written to and nothing here opens a socket | 64·T1, or at once when `rebind` is called |
| `Reregister` | again, on whatever the application bound | 64·T1 |
| `GiveUp` | `UaEvent::RecoveryGaveUp` with a reason code and the count of bindings left unproved | — |

`Reregister` sends nothing all at once. Its REGISTERs, then the SUBSCRIBEs,
go one per `RECOVERY_SPACING` (400 ms): with the authenticated copy a
challenge asks for, a server sees at most five requests a second, under the
flood guard a PBX keeps per address (Kamailio's `pike`, as deployed, bans at
sixteen in two seconds). A subscription of an account
that registers waits for its registrar's answer: any final response but a
challenge lets it go, a registrar that stays silent never gets the account's
lamps. A REGISTER nobody answers is retried on the account's own RFC 5626
§4.5 schedule, not by the ladder; `UserAgent::register` sends one at once
whenever the application wants it sooner.

The existing transport is used *first*: most wakes are short
and the socket survived them, so the application rebuilds nothing. When
it has not survived, `UserAgent::register` fails before anything reaches a
socket, no transaction exists, and the ladder climbs to `WantTransport` in the
same microsecond rather than waiting out a transaction that was never created.

Between the two is the connection that died without a word: the NAT or the
server let it go while the machine slept, no FIN or RST ever arrived, and
what is written to it is accepted and lost. Over TCP, TLS and WebSocket the
first REGISTER on the old connection therefore doubles as a question: if no
answer to a request has come within `PROOF_OF_LIFE`, 3 seconds, the connection
is taken for failed, as a ping unanswered on an idle connection is (RFC 5626
§4.4.1).
`UaEvent::FlowFailed` says so (`SIPRAL_EVENT_KIND_TRANSPORT_FAILED` in C),
every account on it is `Unverified`, and the next step is the one a closed
connection would have had: an account that has a connection of its own asks for
another at once (`TransportWanted`), and for one on a connection the
application bound the ladder climbs to `WantTransport`. A request that arrives
from the far end proves nothing, and neither does a keep-alive pong, since
either may have waited in the socket since before the sleep. A connection
bound after the wake is not asked: it did not sleep, and a registrar that
takes longer than three seconds to answer would lose each one it was given.
`rebind` for one of several accounts that shared the
connection sends that account's REGISTER whatever rung the ladder is on. A
datagram transport has no connection to lose and is not asked.

What is believed on the way out of it:

- **registrations** — nothing. Every one that claimed something is `Unverified`
  until a registrar answers;
- **subscriptions** — nothing about the resource. A live one is demoted, so
  `dialog_info` answers `None` from the instant of the wake: a lamp showing a
  colleague as free because a NOTIFY said so an hour and one suspend ago is the
  one wrong answer a busy lamp field must never give. Its own deadlines go with
  it, the same as a registration's — `suspending` still sends nothing, so
  re-proving it waits for whatever calls `resumed` next, and the next section
  says how bounded that wait now is;
- **dialogs and calls** — kept. See above;
- **timers** — this layer's are cleared and rearmed by what follows. The
  endpoint's transaction timers are not touched, because a transaction that was
  running when the machine slept still has to conclude, and it concludes as a
  failure with a reason code.

## network_changed(from, to) — enough detail to choose

Both sides are a `Network`: a `Link` kind, the local address, the platform's own
identity for the interface, and whether names resolve on it. Three facts and a
label, because three facts are what the decision needs.

- the **address** is the one every `Via` and every `Contact` this stack writes
  carries, so a change of it invalidates every transport and every binding at
  once;
- the **interface** is needed because two networks hand out the same private
  address all the time, and a phone that walks from one office to another gets
  away with it until a call comes in;
- **whether names resolve**, because that is the one failure that leaves
  everything else looking healthy.

The decision, in order, and the order is the argument:

| Condition | Answer | Why |
|---|---|---|
| `to.link == Down` | `Detach` | there is no path; see below |
| address or interface differs | `Rebuild` | a transport bound to an address that no longer exists carries nothing, resolver or no resolver |
| `!to.resolves` | `Resolve` | packets leave and no name can be turned into an address |
| link kind differs, or `!from.resolves` | `Reregister` | the path stands; what is upstream of it does not. A roam between access points on one subnet is exactly this, and so is a tunnel coming up |
| otherwise | `Nothing` | nothing this stack uses is different, and a laptop that flips between two access points all day must not produce a re-registration storm |

`Reregister`'s ladder is `Distrust, Reregister, Reregister, GiveUp`; `Rebuild`'s
is `Distrust, WantTransport, Reregister, WantAddress, Reregister, GiveUp`. The
answer is returned from the call as well as reported as an event, so an
application does not have to read an event to find out whether anything
happened.

### A call in progress moves with the address

A call that is up when the address changes goes on, with audio both ways: its
media was described at the old address, so the stack offers it again at the new
one. A `Rebuild` raises `UaEvent::CallAddressWanted` for every call that
can still be offered a new description: up, or early in a dialog that allows
UPDATE. A roam that keeps the address raises nothing, because every socket
bound to it still receives. A NAT that hands the signalling socket another
outside port, which a STUN refresh finds (`UserAgent::readdress` from one
public address to another), raises it too, for the calls of the accounts it
moved: only the media socket is then new, since the transport and the
accounts have already moved (`docs/06-nat.md`, "When the mapping changes").
After a network change, what the application does, in this order:

1. bind the SIP transport at the new address and say so
   (`Input::TransportBound`, same `TransportId`), and answer the ladder's
   `WantTransport` with `rebind(account, transport, remote, contact)`;
2. bind a media socket for each named call on the new network;
3. hand its address to `MediaEngine::readdress(call, local, public)`
   (`sipral_call_media_readdress` in C).

Without ICE the re-INVITE is the call's last description with only `c=` and the
port on `m=` moved: codecs, direction and fingerprint stay, an SDES stream gets
a new key under its old tag and suite (RFC 4568 §7.1.4), `o=` keeps its
address (RFC 3264 §8 wants it identical but for the version), and a DTLS
association outlives the move because a datagram transport lets one span
several 5-tuples (RFC 8842 §3.2). It carries the account's `Contact` as it is
then — which is why `rebind` goes first — so the far end addresses the rest of
the dialog, the BYE included, to the new target. The new socket is the call's
from the moment it is handed over, whatever the far end answers: the old one
names nothing any more.

A call running ICE moves with an ICE restart in the same re-INVITE (RFC 8445
§9): new credentials, the role it had, and the new socket's candidates — its
own address, the public one, and the relay, which `readdress_with_relay` takes
and the C ABI finds by itself on a socket named with `sipral_stack_nat_map`.
Its keys move as above, and a DTLS association goes on over the new pair. What
differs from a call without ICE:

- **Nothing is sent until a pair has passed its check** (RFC 8445 §12.1). The
  old pair died with its socket, so the call is silent from the offer until
  `PathChosen`: the far end's answer and a round trip or two of checks.
- **A refusal leaves the call without a path**, the far end still knowing only
  the old socket (RFC 8839 §4.4). It stands, and is moved again, to the same
  socket or another, or offered again there by `restart_ice`. Until then an
  offer of the far end's own is answered with what both ends last agreed, and
  one that restarts ICE with the new socket, which is a way back too.
- **A far end that answers without ICE** gets the call on its `c=` and `m=`,
  as RFC 8839 §4.2.5 has it, unless the call requires ICE.
- **The relay of the old socket is deleted** (RFC 8656 §8) from that socket,
  because the server knows the allocation by it. The network it was on may be
  gone; the call does not wait for the answer, and the stack gives up after
  some forty seconds. Keep the old socket open until then
  (`Relays::holds`, `sipral_stack_nat_held`).

A second move asked while the first is unanswered is refused
(`UaError::ChangeInProgress`), the call and the relay handed in staying as
they were; so is one of a call that is not up and whose far end takes no
UPDATE. A call that trickled its candidates offers them all at once when it
moves, a lite end offers its one, and a held call stays held. The far end
moving instead is its own restart, which this end answers at the address it
has (`docs/06-nat.md`, "Restarts, from either end"). A call that offered ICE
to a peer that answered without it is an ordinary call, and its re-offer
leaves the ICE lines out.

The lab proves it against Asterisk on its default endpoint settings, which
send RTP to the `c=` they were given and nowhere else (`scripts/lab.sh move`):
the harness's container is taken off the lab network mid-call and connected
again at another address, and the echo comes back after the re-INVITE. The
headless agent, which notices the move itself, heard audio again 335 ms after
its new address (22 December 2026, `docs/23-compared-with-pjsip.md`).

## interface_lost — nothing is tried, and that is the recovery

`Recovery::Detach`. One rung, `Distrust`, and then the machine rests.

With no interface nothing can leave, so the stack saves the battery:
`poll_timeout()` stops offering deadlines of this layer's, which is the
cheapest the stack ever is.

This ladder waits for as long as it takes, with no `GiveUp` rung. The way out is the application saying
the network is back, with `network_changed`, which is a notification every
platform delivers.

## name_resolution_lost — the dangerous one

`Recovery::Resolve`, and it is a separate state from `interface_lost` because
the recovery is the opposite one. The interface is up and packets leave, so
everything reads healthy — while every address this stack learned from a name
may now stand for somewhere else, or for nothing.

**It distinguishes accounts.** Only bindings whose registrar was written as a
name needed a resolver to become an address at all; an account pointed at a
literal `sip:192.0.2.9` never did, and is left running, refreshing, and
believed — as is an account with no registrar, whose outbound proxy is an
address and never a name. That distinction is the whole reason this is not just a flavour of
`interface_lost`.

| Rung | What it does | Then |
|---|---|---|
| `Distrust` | bindings and subscriptions that needed a name stop being evidence, timers included | at once |
| `WantAddress` | an event: the address held was learned from a name, and the application owns the resolver; an account located by RFC 3263 (`Account::located`) is looked up again through `UaEvent::LookupWanted` | 64·T1, or at once on `rebind` or once every such lookup has answered and one named an address |
| `Reregister` | try the address already held, and resubscribe whatever `Distrust` demoted | 64·T1 |
| `WantAddress` | ask again | 64·T1 |
| `Reregister` | try again, and resubscribe whatever is still owed one | 64·T1 |
| `GiveUp` | `RecoveryFailure::Unresolved` when nothing was ever supplied | — |

The cached address is asked about before it is used, and used before the ladder
gives up. A resolver usually dies while the registrar stays exactly where it
was, so one datagram to the address already held is the cheapest thing that can
end this — but it goes out only after the application has been asked for a
better one and has not produced one.

## The back-off, and why there is only one number

Every rung waits **64·T1, drawn uniformly between half of it and all of it**.

64·T1 is not a number chosen here. RFC 3261 §17.1.2.2 gives a non-INVITE client
transaction exactly that long to conclude, so a rung never fires while the
request the rung before it sent is still trying, and the ladder cannot outrun
itself. With the default T1 of 500 ms that is 32 seconds, and a resume that
recovers nothing at all reports `RecoveryGaveUp` after about a minute and a
half.

The ladder does **not** double. Doubling on top of that would only add dead time
to a wake, where somebody is waiting for their phone to work — and the doubling
that a registrar needs protecting by already exists one layer down, on the
RFC 5626 §4.5 schedule that every registration failure goes on. The draw between
half and whole is that schedule's idea, and it is here for its reason: a fleet
of phones waking from the same outage must not come back in the same
millisecond.

Two things shorten a rung. A `Reregister` that could not put anything on a
transport climbs immediately, because there is nothing in flight to wait for. A
`WantTransport` or `WantAddress` that the application answers with
`UserAgent::rebind` climbs immediately, because the answer is the thing the
wait was for.

`rebind` is this end's own address changing — the answer to `WantTransport` or
`WantAddress` — and carries a new `Contact` because of it, and it is this
ladder's own recovery. `UserAgent::retarget` (`docs/04-ua.md`) looks similar
but answers a different question: the registrar itself moved under an account
this ladder has no complaint about. It never climbs a rung and is not one of
these two answers, even where both could in principle be triggered by the same
DNS record changing underneath a name.

## The guarantee

**No failure of a network operation terminates the process.** Not on a
background timer, not on a dead transport, not during suspend, not when name
resolution has gone. Each is a `UaEvent` with a reason code.

The mechanism is the workspace lint set: `unsafe_code = "deny"` outside the FFI
and device crates, and `clippy::panic`, `unwrap_used`, `expect_used` and
`indexing_slicing` denied through `scripts/check.sh`. That makes the
guarantee structural. The tests drive the stack through the
adverse paths: a dead transport mid-refresh,
resolution gone while a cached registration still reads valid, a timer firing
after a suspend that never resumed, several accounts of which some are healthy
and some are not.

At the C boundary every entry point goes through one macro that catches a
panic, and `scripts/check.sh` fails the build if a symbol is exported around it.

What an application does on its side:

- **Keep its own callbacks from panicking.** A `Handler` (the reference loop's
  callback trait, `sipral_ua::Handler`, behind the `reference-loop` feature)
  runs on the application's thread, and a panic there is the application's.
- **Meet the platform's deadlines.** The guarantee is about network operations;
  memory exhaustion, a stack overflow or a `SIGKILL` from the platform ends any
  process.
- **Listen for `RecoveryGaveUp`.** Every attempt and every failure is an event
  with a reason code, and the stack ends in a state that can be asked about:
  after `GaveUp`, tell the user or call `network_changed` when something has
  changed.
- **Show a lamp as unknown while it is unknown.** After a wake a subscription
  is dark for up to one `Reregister` rung-wait, plus its turn in the queue
  (400 ms for each request ahead of it), and until its account's registrar
  answers. The next section says how it comes back.

### Re-proving a subscription after a wake

`Distrust` demotes a live subscription so that `dialog_info` stops being
evidence at once, which is the safety-critical half, and clears its own
`due`, `lapses_at` and `forks_until` in the same pass — a refresh or a lapse
scheduled against a clock that stopped while the machine slept is not
evidence of anything either, and left alone it would fire against a
wall-clock reading it was never measured for. `Reregister` is what re-proves
it: a fresh, out-of-dialog SUBSCRIBE with a new `Call-ID`, for every
subscription `Distrust` demoted and nothing has touched since, on the same
rung and the same 64·T1 bound as the registrations climbing beside it —
paced one per `RECOVERY_SPACING`, and for an account that registers, only
once its registrar has answered the REGISTER (above).

A lamp's state is shown from the moment the notifier confirms it, never
before, and the wait is bounded by the rung, whatever the subscription's own
refresh interval was when the machine went to sleep. An application that wants
a lamp back sooner calls `unsubscribe` and `subscribe` for the handles it cares
about.

## C5 — cheap when idle

With no call, the stack costs a phone one wake an hour per account, and
nothing at all while it is suspended. The application can ask:
`UserAgent::idle()` returns what is
scheduled, when the next deadline is, and whether there is anything at all to
do.

```rust
pub struct Idle {
    pub next: Option<Instant>,   // the same instant poll_timeout() answers with
    pub registrations: usize,    // bindings with something scheduled
    pub subscriptions: usize,    // subscriptions being kept alive
    pub calls: usize,
    pub transactions: usize,     // still running in the endpoint
    pub dialogs: usize,
}

impl Idle {
    pub const fn is_quiet(&self) -> bool;  // no deadline, no call, no transaction
}
```

`next.is_none()` is the whole answer to "may this loop stop?". Nothing in the
stack has a deadline, so nothing can happen until a packet arrives or the
application asks for something.

### What runs, and how often

| What | Cost when idle | May it be stopped? |
|---|---|---|
| Registration refresh | one wake per account per binding lifetime, at 0.85 of what the registrar granted. An hour granted is **one wake per hour**, at 3060 s | not without losing the binding |
| Subscription refresh | the same fraction of the same default hour: **one wake per subscription per hour**. Thirty lamps are thirty wakes an hour, and they land near the registration's because both ask for an hour | yes, by unsubscribing |
| Transaction timers | only while a transaction is running. A non-INVITE over UDP holds Timer K for 5 s after its final response and then there is nothing | no, and there is nothing to stop |
| Session timer (RFC 4028) | only while a call has one. 1800 s negotiated means the refresher wakes at 900 s and the other end at 1768 s. A call that is not up by the refresh time (a retry after a 422 still ringing, a 2xx still waiting for its ACK) wakes once every quarter of the interval until it is up or over | no; a call with no timer is a line billed for nothing |
| Stream keepalive | a 4-byte ping every 25 s per **stream** transport, jittered. Datagram transports have none | yes: `EndpointConfig::keepalive_interval = None`. It exists to keep a NAT binding open, so stopping it costs reachability on that flow |
| Reference loop tick | 200 ms by default, so 5 turns a second on a line where nothing happens | yes: `Runtime::idle_cap(None)` (reference loop only), and then a turn waits for a deadline or a packet |

### The floor

Three states have no deadline at all, and in each of them `poll_timeout()`
answers `None` and `idle().is_quiet()` is true:

- **`Suspending`** — nothing is scheduled, so a timer that fires after a suspend
  that never resumed does nothing at all. That is a test;
- **`InterfaceLost`** — nothing is tried, so nothing is scheduled;
- **`GaveUp`** — the ladder is over. Bindings whose REGISTER reached a transport
  are still on their own back-off; the ones that never got that far are counted
  in the event, and nothing is retrying them.

Combined with `Runtime::idle_cap(None)`, an idle backgrounded stack with no call
performs **no work between packets**: no timer fires, no allocation happens, and
the loop sits in one blocking read.

### The tests that produce those numbers

All of them in `crates/sipral-ua/src/lifecycle.rs`, on the fake clock, so a day
of a phone's life runs in microseconds:

- `an_idle_stack_wakes_once_an_hour_per_account_and_for_nothing_else` — one
  binding granted an hour, next deadline at exactly 3060 s, zero transactions
  once Timer K has run out;
- `nothing_registered_and_nothing_dialled_is_nothing_to_do` — `is_quiet`,
  `next == None`;
- `a_suspended_stack_has_no_deadline_left_to_fire` — `poll_timeout() == None`
  after `suspending`;
- `a_timer_that_fires_after_a_suspend_that_never_resumed_does_nothing` — eight
  hourly timeouts on a suspended stack: no bytes, no events;
- `losing_the_interface_stops_everything_and_tries_nothing` — and an hour later
  it is still true;
- `what_is_scheduled_is_answerable_without_reading_an_event` — the counts;
- in `crates/sipral-ua/src/runtime.rs`,
  `a_stack_with_nothing_scheduled_and_no_cap_waits_for_a_packet` — the
  arithmetic of the loop's wait, tested without waiting for any of it.

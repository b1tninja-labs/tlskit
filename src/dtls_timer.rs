//! The DTLS 1.2 flight retransmission state machine (RFC 6347 section 4.2.4, Figure 3, and section 4.2.4.1 for the
//! timer values).
//!
//! The component reads no clock and performs no I/O. The caller passes a monotonic time in milliseconds
//! (`now_ms`) with every call, reports what happened as an [`Event`], and acts on the returned [`Action`]. After each
//! call [`Retransmitter::next_deadline`] says when [`Retransmitter::handle_timeout`] must be called next.
//!
//! States: `Preparing` (the caller builds the next flight), `Sending` (the caller transmits a flight; entered after a
//! [`Action::Retransmit`] until the caller reports [`Event::FlightSent`]), `Waiting` (the timer runs) and `Finished`.
//!
//! Policy that RFC 6347 leaves open and this module fixes (all in [`Config`]): the retransmission cap, the hold time
//! after the last flight (the RFC says "at least twice the default MSL"; RFC 9293 takes the MSL as 2 minutes), and a
//! minimum interval between duplicate-triggered retransmissions, which bounds the amplification a peer can cause.
//! Time that goes backwards never panics: differences saturate at zero and a timer does not fire early.
//!
//! Rehandshake (`HelloRequest`, the `Finished` to `Preparing` edge of Figure 3) is not modelled.

use crate::error::{Error, Result};

/// Which side of the handshake this machine serves; it only decides the starting state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Sends the first flight: starts in `Preparing`.
    Client,
    /// Starts in `Waiting` with an empty buffer and no timer.
    Server,
}

/// The state of Figure 3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// The caller computes and buffers the next flight.
    Preparing,
    /// The caller transmits the buffered flight and then reports [`Event::FlightSent`].
    Sending,
    /// A flight is out and the retransmit timer runs (or, for a server before the first flight, nothing is buffered).
    Waiting,
    /// The handshake is over, failed, or the final flight is being held for retransmission.
    Finished,
}

/// Timer and policy parameters. Times are milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Config {
    /// Initial retransmit timer; RFC 6347 section 4.2.4.1 recommends 1 second.
    pub initial_ms: u64,
    /// Upper bound of the doubled timer; the RFC says "no less than" 60 seconds.
    pub max_ms: u64,
    /// Retransmissions by timer expiry before [`Action::Fail`]. Not set by the RFC.
    pub max_retransmits: u32,
    /// How long the sender of the last flight keeps answering a peer retransmission (twice the 2 minute MSL).
    pub hold_ms: u64,
    /// Minimum time between two retransmissions of a flight that a peer duplicate can trigger.
    pub dup_min_interval_ms: u64,
    /// An absolute limit on one handshake, in milliseconds of the caller's `now_ms` (owner decision D36); `None`, the
    /// default, sets no limit and leaves only the retransmission budget, which a peer that keeps answering part of the
    /// way can stretch. Read by the DTLS 1.2, DTLS 1.3 and dual-stack engines, not by [`Retransmitter`].
    ///
    /// The clock starts when a client is created and when a server first keeps state (the `ClientHello` it accepts, so
    /// the stateless cookie exchange before it is not counted), and stops when the engine reports the handshake
    /// complete. At the deadline `next_deadline` names it, and `handle_timeout` or `handle_datagram` at or after it
    /// ends the association with `Error::Invalid`, sending no alert. `Some(0)` is refused.
    /// [`SUGGESTED_HANDSHAKE_LIFETIME_MS`] is a value to start from.
    pub handshake_lifetime_ms: Option<u64>,
}

impl Config {
    /// The default settings, usable in a constant.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            initial_ms: 1_000,
            max_ms: 60_000,
            max_retransmits: 10,
            hold_ms: 240_000,
            dup_min_interval_ms: 500,
            handshake_lifetime_ms: None,
        }
    }

    crate::setters! {
        const;
        with_initial_ms => initial_ms: u64,
        with_max_ms => max_ms: u64,
        with_max_retransmits => max_retransmits: u32,
        with_hold_ms => hold_ms: u64,
        with_dup_min_interval_ms => dup_min_interval_ms: u64,
        with_handshake_lifetime_ms => handshake_lifetime_ms: Option<u64>,
    }
}

impl Default for Config {
    fn default() -> Self {
        Self::new()
    }
}

/// A suggested [`Config::handshake_lifetime_ms`]: 60 seconds, which with the default timer leaves room for five
/// retransmissions of one flight (at 1, 3, 7, 15 and 31 seconds). This crate's choice; the RFCs set no handshake limit.
pub const SUGGESTED_HANDSHAKE_LIFETIME_MS: u64 = 60_000;

/// [`Config::handshake_lifetime_ms`] as an engine holds it: the limit, and the deadline once the clock has started.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Lifetime {
    limit: Option<u64>,
    end: Option<u64>,
}

impl Lifetime {
    pub(crate) fn new(cfg: &Config) -> Result<Self> {
        if cfg.handshake_lifetime_ms == Some(0) {
            return Err(Error::Invalid("handshake lifetime of zero"));
        }
        Ok(Self {
            limit: cfg.handshake_lifetime_ms,
            end: None,
        })
    }

    /// Starts the clock; later calls change nothing.
    pub(crate) fn start(&mut self, now_ms: u64) {
        if self.end.is_none() {
            self.end = self.limit.map(|l| now_ms.saturating_add(l));
        }
    }

    /// The deadline to report, none once the handshake is `complete`.
    pub(crate) fn deadline(self, complete: bool) -> Option<u64> {
        self.end.filter(|_| !complete)
    }

    pub(crate) fn expired(self, complete: bool, now_ms: u64) -> bool {
        self.deadline(complete).is_some_and(|end| now_ms >= end)
    }
}

/// What the engines report when [`Lifetime::expired`].
pub(crate) const LIFETIME_EXPIRED: Error = Error::Invalid("handshake lifetime expired");

/// What the caller reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    /// The buffered flight was transmitted. `last` is true for the final flight of the handshake (only read for the
    /// first transmission of a flight).
    FlightSent {
        /// This is the final flight of the handshake.
        last: bool,
    },
    /// Records of the peer's next flight were processed. A flight that is not `complete` (a partial message or only
    /// some of the messages) changes nothing. A complete flight with `new == false` is a retransmission, treated as
    /// [`Event::PeerDuplicate`].
    PeerFlightReceived {
        /// Every message of the flight has arrived.
        complete: bool,
        /// The flight is the next one, not a repeat of one already processed.
        new: bool,
        /// It is the final flight of the handshake as seen by this side (nothing further to send).
        last: bool,
    },
    /// The peer repeated a flight we have already processed.
    PeerDuplicate,
}

/// What the caller must do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Nothing.
    None,
    /// Transmit the buffered flight again, then report [`Event::FlightSent`] (not needed while holding after the
    /// final flight).
    Retransmit,
    /// The retransmission budget is spent: abandon the handshake.
    Fail,
    /// The handshake is complete.
    Done,
    /// The hold after the final flight ended: the flight buffer can be dropped.
    Release,
}

/// The retransmission state machine.
#[derive(Clone, Debug)]
pub struct Retransmitter {
    cfg: Config,
    state: State,
    deadline: Option<u64>,
    interval: u64,
    retransmits: u32,
    last_tx: u64,
    has_flight: bool,
    flight_last: bool,
    holding: bool,
    end: End,
    /// The deadline that was running when a peer duplicate caused a retransmission: the timer armed after it is not
    /// later. A duplicate needs no key, so it must not be able to postpone the expiry that counts against the budget.
    resume: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Open,
    Failed,
}

impl Retransmitter {
    /// A machine in its role's starting state.
    #[must_use]
    pub fn new(role: Role, cfg: Config) -> Self {
        Retransmitter {
            cfg,
            state: match role {
                Role::Client => State::Preparing,
                Role::Server => State::Waiting,
            },
            deadline: None,
            interval: cfg.initial_ms,
            retransmits: 0,
            last_tx: 0,
            has_flight: false,
            flight_last: false,
            holding: false,
            end: End::Open,
            resume: None,
        }
    }

    /// The current state.
    #[must_use]
    pub fn state(&self) -> State {
        self.state
    }

    /// The current timer interval in milliseconds.
    #[must_use]
    pub fn interval_ms(&self) -> u64 {
        self.interval
    }

    /// Timer-driven retransmissions of the current flight so far.
    #[must_use]
    pub fn retransmits(&self) -> u32 {
        self.retransmits
    }

    /// True after [`Action::Fail`].
    #[must_use]
    pub fn failed(&self) -> bool {
        self.end == End::Failed
    }

    /// The time at which [`Self::handle_timeout`] must be called, if a timer (or hold) is running.
    #[must_use]
    pub fn next_deadline(&self) -> Option<u64> {
        self.deadline
    }

    fn reset_timer(&mut self) {
        self.interval = self.cfg.initial_ms;
        self.retransmits = 0;
        self.deadline = None;
        self.resume = None;
    }

    /// Feed one event at time `now_ms`.
    pub fn handle_event(&mut self, now_ms: u64, event: Event) -> Action {
        match event {
            Event::FlightSent { last } => self.flight_sent(now_ms, last),
            Event::PeerDuplicate => self.duplicate(now_ms),
            Event::PeerFlightReceived {
                complete,
                new,
                last,
            } => {
                if !complete {
                    Action::None
                } else if !new {
                    self.duplicate(now_ms)
                } else {
                    self.next_flight(last)
                }
            }
        }
    }

    fn flight_sent(&mut self, now_ms: u64, last: bool) -> Action {
        match self.state {
            State::Preparing => {
                self.has_flight = true;
                self.flight_last = last;
                self.reset_timer();
                self.start_wait_or_finish(now_ms)
            }
            State::Sending => self.start_wait_or_finish(now_ms),
            State::Waiting | State::Finished => Action::None,
        }
    }

    fn start_wait_or_finish(&mut self, now_ms: u64) -> Action {
        self.last_tx = now_ms;
        if self.flight_last {
            self.state = State::Finished;
            self.holding = true;
            self.deadline = Some(now_ms.saturating_add(self.cfg.hold_ms));
            Action::Done
        } else {
            self.state = State::Waiting;
            let fresh = now_ms.saturating_add(self.interval);
            self.deadline = Some(self.resume.take().map_or(fresh, |old| old.min(fresh)));
            Action::None
        }
    }

    fn next_flight(&mut self, last: bool) -> Action {
        if self.state != State::Waiting {
            return Action::None;
        }
        self.reset_timer();
        self.has_flight = false;
        if last {
            self.state = State::Finished;
            Action::Done
        } else {
            self.state = State::Preparing;
            Action::None
        }
    }

    fn duplicate(&mut self, now_ms: u64) -> Action {
        let waiting = self.state == State::Waiting && self.has_flight;
        let holding = self.state == State::Finished && self.holding;
        if !(waiting || holding)
            || now_ms.saturating_sub(self.last_tx) < self.cfg.dup_min_interval_ms
        {
            return Action::None;
        }
        self.last_tx = now_ms;
        if waiting {
            self.state = State::Sending;
            self.resume = self.deadline.take();
        }
        Action::Retransmit
    }

    /// Call when `now_ms` reaches [`Self::next_deadline`]. An early or backwards `now_ms` does nothing.
    pub fn handle_timeout(&mut self, now_ms: u64) -> Action {
        let Some(deadline) = self.deadline else {
            return Action::None;
        };
        if now_ms < deadline {
            return Action::None;
        }
        match self.state {
            State::Waiting => {
                if self.retransmits >= self.cfg.max_retransmits {
                    self.state = State::Finished;
                    self.end = End::Failed;
                    self.deadline = None;
                    return Action::Fail;
                }
                self.retransmits += 1;
                self.interval = self.interval.saturating_mul(2).min(self.cfg.max_ms);
                self.last_tx = now_ms;
                self.state = State::Sending;
                self.deadline = None;
                Action::Retransmit
            }
            State::Finished if self.holding => {
                self.holding = false;
                self.has_flight = false;
                self.deadline = None;
                Action::Release
            }
            _ => Action::None,
        }
    }
}

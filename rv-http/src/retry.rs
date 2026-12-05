//! The one retry rule Raeva's HTTP clients follow.
//!
//! An attempt that fails on the way, by a timeout or a broken connection,
//! is retried after an exponential, jittered backoff that starts at 500 ms
//! and doubles up to 30 s. A busy answer (429, 502, 503 or 504) belongs to
//! the server that gave it, which [`Outcome::From`] names when it is not
//! the one the request was sent to, such as a redirect's target or a proxy.
//! Its `Retry-After` is the wait, and holds back every request to that
//! server for that long.
//! A `Retry-After` past [`MAX_BUSY_WAIT`] ends the retries at once: asking
//! again sooner than the server said only spends the caller's time and the
//! server's rate limit, and until that time is up the other requests to
//! that server fail at once, unsent, with the same answer. Without one, a
//! lone busy answer is asked again by its own request after
//! [`QUICK_BUSY_WAIT`] and holds back nothing else. Busy answers repeat
//! when the server gives a second one with no other answer between, or
//! one request gets a second one from it: then the server's requests are
//! held back through their shared [`Cooldown`] for 5, 10, then 15 s, a
//! step for each such wait of the request, as maven-resolver waits, plus
//! up to half that again of jitter. The requests a hold kept back go out
//! spread over a quarter of their wait, at most [`RELEASE_SPREAD`], and
//! are not held again before they are sent, so a server that stays busy
//! fails them within a few waits, not one wait per request. A request
//! waiting for a server sees a refusal that begins meanwhile at once.
//!
//! A host name that did not resolve is looked up once more, after the same
//! backoff as a timeout, but not after two failed lookups in a row: then
//! the other requests to that server get no second lookup either, until
//! one gets past the lookup. Requests whose lookups fail while one of them
//! waits for its second lookup wait for that one, and look up again only
//! if it got past the lookup, so a host that is gone costs one retry per
//! run. Retrying stops after [`RetryPolicy::retries`] retries, or as soon
//! as the next wait after a failure on the way would take the total of
//! those waits past [`RetryPolicy::budget`]; the last error is returned
//! then without waiting. The waits after busy answers count against no
//! budget, as in maven-resolver.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use backon::{BackoffBuilder, ExponentialBuilder};
use reqwest::{StatusCode, Url};
use tokio::sync::Notify;
use tokio::sync::futures::Notified;
use tokio::time::Instant;

/// The longest wait after a busy answer, maven-resolver's default
/// `retryHandler.intervalMax`. A `Retry-After` past it is not waited for.
pub const MAX_BUSY_WAIT: Duration = Duration::from_secs(300);

/// The wait before a lone busy answer without `Retry-After` is asked
/// again, plus up to half that again of jitter.
pub const QUICK_BUSY_WAIT: Duration = Duration::from_millis(250);

/// The longest a request kept back by a hold waits past its end, at random,
/// so that the requests it kept back do not all go out at once.
pub const RELEASE_SPREAD: Duration = Duration::from_secs(2);

/// How many times servers on the way, such as a redirect's targets, may
/// hold one request back without spending a retry: each holds it once, and
/// a chain that leads to new ones without end stops.
const MAX_FREE_HOLDS: u32 = 10;

/// How many times, and for how long in total, a request may be retried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct RetryPolicy {
    /// Retries after the first attempt.
    pub retries: usize,
    /// The most time the waits after failures on the way may add up to.
    pub budget: Duration,
}

impl RetryPolicy {
    /// `retries` retries, with a budget of one `timeout` per attempt plus
    /// five seconds. The arithmetic saturates, so huge values from library
    /// callers cannot overflow.
    pub fn new(retries: usize, timeout: Duration) -> Self {
        let attempts = u32::try_from(retries).unwrap_or(u32::MAX).saturating_add(1);
        Self {
            retries,
            budget: timeout
                .saturating_mul(attempts)
                .saturating_add(Duration::from_secs(5)),
        }
    }
}

/// How one attempt failed.
#[derive(Debug)]
pub enum Outcome<E> {
    /// Retrying cannot help.
    Permanent(E),
    /// The request failed on the way; a later attempt may succeed.
    Transient(E),
    /// The host name did not resolve. It is looked up once more, for a
    /// resolver that failed for a moment, unless the last lookup failed too.
    Unresolved(E),
    /// The server answered that it cannot serve the request now.
    Busy {
        /// The error the attempt failed with.
        error: E,
        /// The status the server answered with.
        status: StatusCode,
        /// The server's `Retry-After`, which the next wait is at least.
        retry_after: Option<Duration>,
    },
    /// `outcome`, of an answer from the server whose cooldown is `server`
    /// rather than from the one the request was sent to: a redirect's
    /// target, or a proxy.
    From {
        /// The cooldown of the server that answered.
        server: Arc<Cooldown>,
        /// What it answered.
        outcome: Box<Outcome<E>>,
    },
    /// The request went no further: `server`, which it would reach on the
    /// way, holds back or refuses its requests. It waits for that server,
    /// with no retry spent.
    Held {
        /// The error the attempt failed with.
        error: E,
        /// The cooldown of that server.
        server: Arc<Cooldown>,
    },
}

impl<E> Outcome<E> {
    /// An [`Outcome::Permanent`] holding `error`.
    pub fn permanent(error: E) -> Self {
        Outcome::Permanent(error)
    }

    /// An [`Outcome::Transient`] holding `error`.
    pub fn transient(error: E) -> Self {
        Outcome::Transient(error)
    }

    /// Whether a later attempt may succeed.
    pub fn is_transient(&self) -> bool {
        match self {
            Outcome::Permanent(_) => false,
            Outcome::From { outcome, .. } => outcome.is_transient(),
            _ => true,
        }
    }

    /// The error, whichever kind of failure it was.
    pub fn error(&self) -> &E {
        match self {
            Outcome::Permanent(error)
            | Outcome::Transient(error)
            | Outcome::Unresolved(error)
            | Outcome::Busy { error, .. }
            | Outcome::Held { error, .. } => error,
            Outcome::From { outcome, .. } => outcome.error(),
        }
    }

    /// The error, whichever kind of failure it was.
    pub fn into_error(self) -> E {
        match self {
            Outcome::Permanent(error)
            | Outcome::Transient(error)
            | Outcome::Unresolved(error)
            | Outcome::Busy { error, .. }
            | Outcome::Held { error, .. } => error,
            Outcome::From { outcome, .. } => outcome.into_error(),
        }
    }

    /// The outcome and, when another server gave it, that server's
    /// cooldown: the innermost named.
    fn with_server(self) -> (Self, Option<Arc<Cooldown>>) {
        match self {
            Outcome::From { server, outcome } => match outcome.with_server() {
                (outcome, Some(inner)) => (outcome, Some(inner)),
                (outcome, None) => (outcome, Some(server)),
            },
            outcome => (outcome, None),
        }
    }
}

/// When the requests to one server may next go out. A busy answer that
/// repeats, or that names a `Retry-After`, holds back the requests to the
/// server for the wait it set off, so they do not each spend a retry on the
/// same window. Once two lookups of the host name failed in a row, a failed
/// lookup gets no retry until an attempt gets past the lookup, so a
/// repository whose host is gone costs one wait per run, not one per file.
#[derive(Debug, Default)]
pub struct Cooldown {
    /// The origin or proxy [`Cooldowns`] keeps it for.
    name: Option<String>,
    state: Mutex<State>,
    /// Woken by every change of `state` a waiting request must see; one
    /// for all the cooldowns of a [`Cooldowns`], so a request can wait on
    /// two servers at once.
    changed: Arc<Notify>,
    unresolvable: AtomicBool,
    /// A request is waiting for its second lookup; `lookup_done` tells the
    /// requests whose lookups failed meanwhile when it is over.
    looking_up: AtomicBool,
    lookup_done: Notify,
    /// For the cooldown of optional requests, that of the other requests
    /// to the server: optional requests wait out its holds and refusals
    /// too.
    under: Option<Arc<Cooldown>>,
}

#[derive(Debug, Default)]
struct State {
    /// Until when the requests are held back.
    until: Option<Instant>,
    /// A busy answer that asked for more than [`MAX_BUSY_WAIT`]: until
    /// when, its status and its `Retry-After`.
    refused: Option<(Instant, StatusCode, Duration)>,
    /// Busy answers in a row, with no other answer between.
    busy: u32,
}

/// Ends the second lookup a request took for the requests to its server,
/// however that request ends.
struct LookingUp<'a>(&'a Cooldown);

impl Drop for LookingUp<'_> {
    fn drop(&mut self) {
        self.0.looking_up.store(false, Ordering::SeqCst);
        self.0.lookup_done.notify_waiters();
    }
}

/// A change at one or two cooldowns, listened for from when it is made, so
/// a change that comes after a look at their state is not missed.
struct Changed<'a> {
    own: Pin<Box<Notified<'a>>>,
    other: Option<Pin<Box<Notified<'a>>>>,
}

impl<'a> Changed<'a> {
    fn new(own: &'a Cooldown, other: Option<&'a Cooldown>) -> Self {
        let listen = |cooldown: &'a Cooldown| {
            let mut notified = Box::pin(cooldown.changed.notified());
            notified.as_mut().enable();
            notified
        };
        let other = other.filter(|other| !Arc::ptr_eq(&other.changed, &own.changed));
        Self {
            own: listen(own),
            other: other.map(listen),
        }
    }

    /// Until a change, or until `wait` has passed.
    async fn or_after(self, wait: Option<Duration>) {
        let other = async {
            match self.other {
                Some(other) => other.await,
                None => std::future::pending().await,
            }
        };
        let deadline = async {
            match wait {
                Some(wait) => tokio::time::sleep(wait).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = self.own => {}
            () = other => {}
            () = deadline => {}
        }
    }
}

impl Cooldown {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The origin or proxy [`Cooldowns`] keeps this cooldown for.
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// Take the second lookup for the requests to the server, or, while
    /// another request has it, wait until that one is over: then `None`.
    async fn look_up(&self) -> Option<LookingUp<'_>> {
        // Optional requests share the other requests' second lookup: a
        // needed one's failure fails them, as the name is the same.
        let root = self.under.as_deref().unwrap_or(self);
        let done = root.lookup_done.notified();
        tokio::pin!(done);
        done.as_mut().enable();
        let free =
            (root.looking_up).compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst);
        if free.is_ok() {
            return Some(LookingUp(root));
        }
        done.await;
        None
    }

    fn refuse(&self, status: StatusCode, retry_after: Duration) {
        self.refuse_from(status, retry_after, Instant::now());
    }

    /// Refuse the requests to the server for the `retry_after` a busy
    /// answer with `status` asked for when it came `answered`, as [`run`]
    /// does when the answer is past [`MAX_BUSY_WAIT`]: for an answer to an
    /// optional request that a caller came to need.
    pub fn refuse_from(&self, status: StatusCode, retry_after: Duration, answered: Instant) {
        // A server's `Retry-After` can be any number of seconds, past what an
        // `Instant` holds; a century outlasts any run.
        let until = answered + retry_after.min(Duration::from_secs(100 * 365 * 24 * 60 * 60));
        let mut state = self.state();
        if state.refused.is_none_or(|(held, ..)| held < until) {
            state.refused = Some((until, status, retry_after));
            drop(state);
            self.changed.notify_waiters();
        }
    }

    /// The status and `Retry-After` of a refusal not yet over.
    pub fn refusal(&self) -> Option<(StatusCode, Duration)> {
        let refused = self.state().refused;
        refused
            .filter(|(until, ..)| *until > Instant::now())
            .map(|(_, status, retry_after)| (status, retry_after))
            .or_else(|| self.under.as_ref()?.refusal())
    }

    /// Whether a failed lookup gets no retry. Optional requests go by the
    /// other requests' lookups only, so that theirs change nothing a needed
    /// request meets.
    fn unresolvable(&self) -> bool {
        match &self.under {
            Some(under) => under.unresolvable(),
            None => self.unresolvable.load(Ordering::Relaxed),
        }
    }

    fn hold(&self, wait: Duration) {
        let until = Instant::now() + wait;
        let mut state = self.state();
        if state.until.is_none_or(|held| held < until) {
            state.until = Some(until);
            drop(state);
            self.changed.notify_waiters();
        }
    }

    fn remaining(&self) -> Duration {
        let own = (self.state().until).map_or(Duration::ZERO, |until| {
            until.saturating_duration_since(Instant::now())
        });
        own.max((self.under.as_ref()).map_or(Duration::ZERO, |under| under.remaining()))
    }

    /// Count a busy answer from the server: how many came in a row.
    fn busy(&self) -> u32 {
        let mut state = self.state();
        state.busy = state.busy.saturating_add(1);
        state.busy
    }

    /// Note that the server answered other than busy: its busy answers no
    /// longer repeat.
    pub fn served(&self) {
        self.state().busy = 0;
    }

    /// Whether the server neither holds back nor refuses its requests.
    pub fn is_clear(&self) -> bool {
        self.refusal().is_none() && self.remaining().is_zero()
    }

    /// Wait out what holds back the requests to the server, unless it is
    /// refused: then the status and `Retry-After` of that refusal.
    /// Requests sent together are let through at once this way, then each
    /// is run with [`run_admitted`], with no await in between.
    ///
    /// # Errors
    ///
    /// The refusal in force, before or after a wait.
    pub async fn ready(&self) -> Result<(), (StatusCode, Duration)> {
        (self.ready_with(None).await).map_err(|(_, status, retry_after)| (status, retry_after))
    }

    /// [`Self::ready`], waiting out the holds and refusals of `other`, a
    /// server the request reaches on the way, too. The error says whether
    /// `other` is the one that refuses.
    async fn ready_with(
        &self,
        other: Option<&Cooldown>,
    ) -> Result<(), (bool, StatusCode, Duration)> {
        let start = Instant::now();
        // The end of the hold waited for: a hold that begins after it is
        // not waited for, though one that grows before it ends is.
        let mut until = None;
        loop {
            let changed = Changed::new(self, other);
            if let Some(refusal) = self.refused_with(other) {
                return Err(refusal);
            }
            let now = Instant::now();
            if until.is_some_and(|until| until <= now) {
                break;
            }
            let held = self
                .remaining()
                .max(other.map_or(Duration::ZERO, Cooldown::remaining));
            if held.is_zero() {
                break;
            }
            until = Some(now + held);
            changed.or_after(Some(held)).await;
        }
        let Some(until) = until else {
            return Ok(());
        };
        let spread = ((until - start) / 4).min(RELEASE_SPREAD);
        self.wait_out(other, spread.mul_f64(fastrand::f64())).await;
        self.refused_with(other).map_or(Ok(()), Err)
    }

    /// The refusal of this server or else of `other`, and whether it is
    /// `other`'s.
    fn refused_with(&self, other: Option<&Cooldown>) -> Option<(bool, StatusCode, Duration)> {
        let own = self
            .refusal()
            .map(|(status, retry_after)| (false, status, retry_after));
        own.or_else(|| {
            let (status, retry_after) = other?.refusal()?;
            Some((true, status, retry_after))
        })
    }

    /// Wait `wait`, or less should this server or `other` refuse
    /// meanwhile.
    async fn wait_out(&self, other: Option<&Cooldown>, wait: Duration) {
        let end = Instant::now() + wait;
        loop {
            let changed = Changed::new(self, other);
            if std::iter::once(self)
                .chain(other)
                .any(|cooldown| cooldown.refusal().is_some())
            {
                return;
            }
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            changed.or_after(Some(left)).await;
        }
    }
}

/// A [`Cooldown`] per server, an origin or a proxy, and one per origin for
/// optional requests.
#[derive(Debug, Default)]
pub struct Cooldowns {
    servers: Mutex<HashMap<String, Arc<Cooldown>>>,
    optional: Mutex<HashMap<String, Arc<Cooldown>>>,
    changed: Arc<Notify>,
}

impl Cooldowns {
    /// The cooldown of the origin `url` names.
    pub fn of(&self, url: &Url) -> Arc<Cooldown> {
        self.named(&url.origin().ascii_serialization())
    }

    /// The cooldown of the server `name` names, such as an origin or a
    /// proxy.
    pub fn named(&self, name: &str) -> Arc<Cooldown> {
        let mut servers = self.servers.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = servers.entry(name.to_string());
        Arc::clone(entry.or_insert_with(|| {
            Arc::new(Cooldown {
                name: Some(name.to_string()),
                changed: Arc::clone(&self.changed),
                ..Cooldown::default()
            })
        }))
    }

    /// The cooldown of requests to the origin `url` names whose answers no
    /// caller may need, such as a sidecar asked for in case another is
    /// missing: they wait out what holds back the other requests there,
    /// but what they meet holds back only each other.
    pub fn of_optional(&self, url: &Url) -> Arc<Cooldown> {
        let name = url.origin().ascii_serialization();
        let mut optional = self.optional.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = optional.entry(name.clone());
        Arc::clone(entry.or_insert_with(|| {
            Arc::new(Cooldown {
                under: Some(self.named(&name)),
                name: Some(name),
                changed: Arc::clone(&self.changed),
                ..Cooldown::default()
            })
        }))
    }

    /// A cooldown for one request whose answer may go unused, such as a
    /// guess: it waits out what holds back the requests of `under`, but
    /// what it meets holds back no other request.
    pub fn apart(&self, under: Arc<Cooldown>) -> Arc<Cooldown> {
        Arc::new(Cooldown {
            name: under.name.clone(),
            under: Some(under),
            changed: Arc::clone(&self.changed),
            ..Cooldown::default()
        })
    }
}

/// Run `attempt` until it succeeds, fails permanently, or the policy stops
/// retrying (see the module documentation), each attempt after `cooldown`
/// lets it.
/// `on_retry` sees each failure that will be retried and the wait
/// before the next attempt. Until a `Retry-After` past [`MAX_BUSY_WAIT`]
/// that `cooldown`, or a server an attempt named, saw is up, nothing is
/// sent, and the error is what `refused` makes of that server's cooldown
/// and that answer's status and `Retry-After`.
pub async fn run<T, E, F, Fut>(
    policy: &RetryPolicy,
    cooldown: &Cooldown,
    attempt: F,
    on_retry: impl FnMut(&E, Duration),
    refused: impl Fn(&Cooldown, StatusCode, Duration) -> E,
) -> Result<T, E>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, Outcome<E>>>,
{
    run_admitted(false, policy, cooldown, attempt, on_retry, refused).await
}

/// [`run`], but when `admitted`, for a request that [`Cooldown::ready`]
/// let through with others sent together, with no await since: its first
/// attempt goes out without another look at `cooldown`, so an answer to
/// one of the others does not keep it unsent, whichever goes out first.
/// Its retries wait as any do.
pub async fn run_admitted<T, E, F, Fut>(
    admitted: bool,
    policy: &RetryPolicy,
    cooldown: &Cooldown,
    mut attempt: F,
    mut on_retry: impl FnMut(&E, Duration),
    refused: impl Fn(&Cooldown, StatusCode, Duration) -> E,
) -> Result<T, E>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, Outcome<E>>>,
{
    let mut backoff = ExponentialBuilder::default()
        .with_min_delay(Duration::from_millis(500))
        .with_max_delay(Duration::from_secs(30))
        .with_factor(2.0)
        .with_jitter()
        .without_max_times()
        .build();
    let mut retries = 0;
    // The servers that answered the request busy, its own as `None`.
    let mut busy_from: Vec<Option<Arc<Cooldown>>> = Vec::new();
    // The request's waits after repeated busy answers so far.
    let mut repeats: u32 = 0;
    // The times a server on the way held the request back.
    let mut held = 0;
    let mut waited = Duration::ZERO;
    let mut unresolved = false;
    let mut looking_up = None;
    let mut sent = false;
    // A server other than `cooldown`'s that held the request back on the
    // way or answered it busy: its later attempts wait for it too.
    let mut other: Option<Arc<Cooldown>> = None;
    loop {
        if (sent || !admitted)
            && let Err((by_other, status, retry_after)) =
                cooldown.ready_with(other.as_deref()).await
        {
            let server = match (by_other, &other) {
                (true, Some(other)) => other,
                _ => cooldown,
            };
            return Err(refused(server, status, retry_after));
        }
        sent = true;
        let (outcome, server) = match attempt().await {
            Ok(value) => (Ok(value), None),
            Err(outcome) => {
                let (outcome, server) = outcome.with_server();
                // An answer named as from the request's own server is its own.
                let server = server.filter(|server| !std::ptr::eq(Arc::as_ptr(server), cooldown));
                (Err(outcome), server)
            }
        };
        // Any other outcome got past the lookup, or needed none.
        let lookup_failed = matches!(outcome, Err(Outcome::Unresolved(_)));
        if !lookup_failed && cooldown.unresolvable.load(Ordering::Relaxed) {
            cooldown.unresolvable.store(false, Ordering::Relaxed);
        }
        if lookup_failed && unresolved {
            cooldown.unresolvable.store(true, Ordering::Relaxed);
        }
        drop(looking_up.take());
        let failed_before = std::mem::replace(&mut unresolved, lookup_failed);
        let (error, busy) = match outcome {
            Ok(value) => {
                cooldown.served();
                return Ok(value);
            }
            Err(Outcome::Permanent(error)) => {
                server.as_deref().unwrap_or(cooldown).served();
                return Err(error);
            }
            Err(Outcome::Transient(error)) => (error, None),
            Err(Outcome::Unresolved(error)) => {
                if failed_before || cooldown.unresolvable() {
                    return Err(error);
                }
                (error, None)
            }
            Err(Outcome::Held { error, server }) => {
                other = Some(server);
                held += 1;
                if held <= MAX_FREE_HOLDS {
                    continue;
                }
                (error, None)
            }
            Err(Outcome::From { .. }) => unreachable!("taken apart above"),
            Err(Outcome::Busy {
                error,
                status,
                retry_after,
            }) => {
                let at = server.as_deref().unwrap_or(cooldown);
                let in_row = at.busy();
                let again = busy_from.iter().any(|from| match (from, &server) {
                    (Some(from), Some(server)) => Arc::ptr_eq(from, server),
                    (None, None) => true,
                    _ => false,
                });
                busy_from.push(server.clone());
                if let Some(retry_after) = retry_after
                    && retry_after > MAX_BUSY_WAIT
                {
                    at.refuse(status, retry_after);
                    return Err(error);
                }
                let retry_after = retry_after.filter(|wait| !wait.is_zero());
                let repeated = in_row >= 2 || again;
                let wait = match retry_after {
                    Some(retry_after) => retry_after,
                    None => {
                        let step = match repeated {
                            true => {
                                repeats = repeats.saturating_add(1);
                                Duration::from_secs(5).saturating_mul(repeats)
                            }
                            false => QUICK_BUSY_WAIT,
                        };
                        (step.saturating_add(step.mul_f64(fastrand::f64() / 2.0)))
                            .min(MAX_BUSY_WAIT)
                    }
                };
                // The server's own word holds back its other requests, also
                // when this one stops here; a repeat, when it is retried.
                if retry_after.is_some() || (repeated && retries < policy.retries) {
                    at.hold(wait);
                }
                if server.is_some() {
                    other = server;
                }
                (error, Some(wait))
            }
        };
        if retries >= policy.retries {
            return Err(error);
        }
        let wait = match busy {
            Some(wait) => wait,
            None => {
                let wait = backoff.next().unwrap_or(Duration::from_secs(30));
                match waited.checked_add(wait) {
                    Some(total) if total <= policy.budget => waited = total,
                    _ => return Err(error),
                }
                wait
            }
        };
        if unresolved {
            looking_up = cooldown.look_up().await;
            if looking_up.is_none() {
                // Another request looked the name up again meanwhile, and
                // failed if it found the name unresolvable.
                if cooldown.unresolvable.load(Ordering::Relaxed) || cooldown.unresolvable() {
                    return Err(error);
                }
                unresolved = false;
                retries += 1;
                continue;
            }
        }
        on_retry(&error, wait);
        cooldown.wait_out(other.as_deref(), wait).await;
        retries += 1;
    }
}

#[cfg(test)]
mod tests {
    use std::ops::RangeInclusive;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    /// A request that waits out a hold is not sent once a refusal has begun
    /// meanwhile, whether it waits in [`run`] or in [`Cooldown::ready`]
    /// before a pair is let through.
    #[tokio::test(start_paused = true)]
    async fn a_refusal_that_begins_during_a_hold_stops_the_waiting_requests() {
        let policy = RetryPolicy::new(1, Duration::from_secs(10));
        let cooldown = Cooldown::default();
        cooldown.hold(Duration::from_secs(30));
        let made = AtomicUsize::new(0);
        let refuse = async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            cooldown.refuse(StatusCode::TOO_MANY_REQUESTS, Duration::from_secs(600));
        };
        let sent = run(
            &policy,
            &cooldown,
            || {
                made.fetch_add(1, Ordering::SeqCst);
                async { Ok::<_, Outcome<&str>>(()) }
            },
            |_, _| {},
            |_, _, _| "refused",
        );
        let ready = async { cooldown.ready().await };
        let (sent, ready, ()) = tokio::join!(sent, ready, refuse);
        assert_eq!(sent, Err("refused"));
        let refusal = (StatusCode::TOO_MANY_REQUESTS, Duration::from_secs(600));
        assert_eq!(ready, Err(refusal));
        assert_eq!(made.into_inner(), 0);
    }

    /// An admitted request's first attempt goes out whatever the cooldown
    /// says by then, and its retries wait for it as any do.
    #[tokio::test(start_paused = true)]
    async fn only_the_first_attempt_of_an_admitted_request_skips_the_cooldown() {
        let policy = RetryPolicy::new(1, Duration::from_secs(10));
        let cooldown = Cooldown::default();
        assert!(cooldown.ready().await.is_ok());
        cooldown.refuse(StatusCode::TOO_MANY_REQUESTS, Duration::from_secs(600));
        for admitted in [true, false] {
            let made = AtomicUsize::new(0);
            let sent = run_admitted(
                admitted,
                &policy,
                &cooldown,
                || {
                    made.fetch_add(1, Ordering::SeqCst);
                    async { Err::<(), _>(Outcome::Transient("lost")) }
                },
                |_, _| {},
                |_, _, _| "refused",
            )
            .await;
            assert_eq!(
                (sent, made.into_inner()),
                (Err("refused"), usize::from(admitted))
            );
        }
    }

    /// A refusal an optional request meets holds back only optional
    /// requests, one the other requests meet holds back both, and one a
    /// caller takes on from an optional answer lasts from that answer.
    #[tokio::test(start_paused = true)]
    async fn an_optional_requests_refusal_holds_back_only_optional_requests() {
        let policy = RetryPolicy::new(1, Duration::from_secs(10));
        let refuse = |cooldown: Arc<Cooldown>| async move {
            let refused: Result<(), _> = run(
                &policy,
                &cooldown,
                || async { Err(after(600).unwrap()) },
                |_, _| {},
                |_, _, _| "refused",
            )
            .await;
            assert_eq!(refused, Err("busy"));
        };
        let cooldowns = Cooldowns::default();
        let url = |server| Url::parse(&format!("https://repo{server}.example/")).unwrap();

        refuse(cooldowns.of_optional(&url(0))).await;
        assert!(cooldowns.of(&url(0)).is_clear());
        assert!(!cooldowns.of_optional(&url(0)).is_clear());

        refuse(cooldowns.of(&url(1))).await;
        assert!(!cooldowns.of_optional(&url(1)).is_clear());

        let answered = Instant::now();
        tokio::time::advance(Duration::from_secs(590)).await;
        let status = StatusCode::TOO_MANY_REQUESTS;
        cooldowns
            .of(&url(2))
            .refuse_from(status, Duration::from_secs(600), answered);
        assert!(!cooldowns.of(&url(2)).is_clear());
        tokio::time::advance(Duration::from_secs(11)).await;
        assert!(cooldowns.of(&url(2)).is_clear());
    }

    /// Failed lookups of optional requests leave the other requests their
    /// second lookup, and leave optional requests theirs too.
    #[tokio::test(start_paused = true)]
    async fn optional_requests_failed_lookups_take_no_lookup_away() {
        let policy = RetryPolicy::new(1, Duration::from_secs(10));
        let cooldowns = Cooldowns::default();
        let url = Url::parse("https://repo.example/").unwrap();
        let lookups = |cooldown: Arc<Cooldown>, failures: usize| async move {
            let made = AtomicUsize::new(0);
            let sent = run(
                &policy,
                &cooldown,
                || {
                    let fail = made.fetch_add(1, Ordering::SeqCst) < failures;
                    async move {
                        if fail {
                            Err(Outcome::Unresolved("lookup"))
                        } else {
                            Ok(())
                        }
                    }
                },
                |_, _| {},
                |_, _, _| "refused",
            )
            .await;
            (sent, made.into_inner())
        };
        assert_eq!(
            lookups(cooldowns.of_optional(&url), 2).await,
            (Err("lookup"), 2)
        );
        assert_eq!(lookups(cooldowns.of_optional(&url), 1).await, (Ok(()), 2));
        assert_eq!(lookups(cooldowns.of(&url), 1).await, (Ok(()), 2));
    }

    /// Requests to one server whose lookups fail together take one second
    /// lookup between them: one waits and looks up again, the others wait
    /// for it. When that lookup fails too, they all fail with one retry
    /// told; when it answers, they each look up again with no retry told.
    #[tokio::test(start_paused = true)]
    async fn requests_whose_lookups_fail_together_share_one_retry() {
        let policy = RetryPolicy::new(3, Duration::from_secs(60));
        for answers_after in [usize::MAX, 4] {
            let cooldown = Cooldown::default();
            let (lookups, told) = (AtomicUsize::new(0), AtomicUsize::new(0));
            let request = || {
                run(
                    &policy,
                    &cooldown,
                    || {
                        let fail = lookups.fetch_add(1, Ordering::SeqCst) < answers_after;
                        async move {
                            tokio::task::yield_now().await;
                            if fail {
                                Err(Outcome::Unresolved("lookup"))
                            } else {
                                Ok(())
                            }
                        }
                    },
                    |_, _| {
                        told.fetch_add(1, Ordering::SeqCst);
                    },
                    |_, _, _| "refused",
                )
            };
            let sent = futures::future::join_all((0..4).map(|_| request())).await;
            assert_eq!(told.into_inner(), 1, "answers after {answers_after}");
            if answers_after == usize::MAX {
                assert!(sent.iter().all(|sent| *sent == Err("lookup")), "{sent:?}");
                assert_eq!(lookups.into_inner(), 5);
            } else {
                assert!(sent.iter().all(|sent| *sent == Ok(())), "{sent:?}");
                assert_eq!(lookups.into_inner(), 8);
            }
        }
    }

    /// An optional request whose lookup fails while a needed one to the
    /// same server waits for its second lookup waits for it too, and fails
    /// with it: one retry is told for both.
    #[tokio::test(start_paused = true)]
    async fn optional_requests_share_a_needed_requests_second_lookup() {
        let policy = RetryPolicy::new(3, Duration::from_secs(60));
        let cooldowns = Cooldowns::default();
        let url = Url::parse("https://repo.example/").unwrap();
        let told = AtomicUsize::new(0);
        let request = |cooldown: Arc<Cooldown>| {
            let told = &told;
            let policy = &policy;
            async move {
                run(
                    policy,
                    &cooldown,
                    || async {
                        tokio::task::yield_now().await;
                        Err::<(), _>(Outcome::Unresolved("lookup"))
                    },
                    |_, _| {
                        told.fetch_add(1, Ordering::SeqCst);
                    },
                    |_, _, _| "refused",
                )
                .await
            }
        };
        let sent = futures::future::join_all([
            request(cooldowns.of(&url)),
            request(cooldowns.of_optional(&url)),
            request(cooldowns.of_optional(&url)),
        ])
        .await;
        assert!(sent.iter().all(|sent| *sent == Err("lookup")), "{sent:?}");
        assert_eq!(told.into_inner(), 1);
    }

    fn unavailable() -> Outcome<&'static str> {
        Outcome::Busy {
            error: "busy",
            status: StatusCode::SERVICE_UNAVAILABLE,
            retry_after: None,
        }
    }

    /// A lone busy answer without `Retry-After` is retried by its own
    /// request within half a second and holds back no other request to the
    /// server.
    #[tokio::test(start_paused = true)]
    async fn a_lone_busy_answer_holds_back_no_other_request() {
        let policy = RetryPolicy::new(3, Duration::from_secs(10));
        let cooldown = Cooldown::default();
        let start = Instant::now();
        let made = AtomicUsize::new(0);
        let first = run(
            &policy,
            &cooldown,
            || {
                let busy = made.fetch_add(1, Ordering::SeqCst) == 0;
                async move {
                    match busy {
                        true => Err(unavailable()),
                        false => Ok(start.elapsed()),
                    }
                }
            },
            |_, _| {},
            |_, _, _| "refused",
        );
        let second = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            run(
                &policy,
                &cooldown,
                || async { Ok::<_, Outcome<&str>>(start.elapsed()) },
                |_, _| {},
                |_, _, _| "refused",
            )
            .await
        };
        let (first, second) = tokio::join!(first, second);
        assert_eq!(second, Ok(Duration::from_millis(100)));
        let first = first.unwrap();
        assert!(first < Duration::from_millis(500), "{first:?}");
    }

    /// A refusal that begins while requests wait, out a hold or their own
    /// retry wait, ends their waits when it begins.
    #[tokio::test(start_paused = true)]
    async fn a_refusal_that_begins_during_a_wait_ends_it_at_once() {
        let policy = RetryPolicy::new(1, Duration::from_secs(10));
        let cooldown = Cooldown::default();
        let start = Instant::now();
        let retrying = async {
            let sent = run(
                &policy,
                &cooldown,
                || async { Err::<(), _>(after(30).unwrap()) },
                |_, _| {},
                |_, _, _| "refused",
            )
            .await;
            (sent, start.elapsed())
        };
        let waiting = async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            (cooldown.ready().await, start.elapsed())
        };
        let refuse = async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            cooldown.refuse(StatusCode::TOO_MANY_REQUESTS, Duration::from_secs(600));
        };
        let (retrying, waiting, ()) = tokio::join!(retrying, waiting, refuse);
        let refusal = (StatusCode::TOO_MANY_REQUESTS, Duration::from_secs(600));
        assert_eq!(retrying, (Err("refused"), Duration::from_secs(1)));
        assert_eq!(waiting, (Err(refusal), Duration::from_secs(1)));
    }

    /// A server that stays busy, answering at once or after 50 ms, fails
    /// the requests it keeps waiting within a few waits, not one wait per
    /// request: a request that waited out a hold is not held again by an
    /// answer to another before it is sent.
    #[tokio::test(start_paused = true)]
    async fn a_server_that_stays_busy_fails_its_waiting_requests_in_one_wait() {
        let policy = RetryPolicy::new(1, Duration::from_secs(10));
        for answer in [Duration::ZERO, Duration::from_millis(50)] {
            let cooldown = Cooldown::default();
            let start = Instant::now();
            let made = AtomicUsize::new(0);
            let request = || async {
                let failed = run(
                    &policy,
                    &cooldown,
                    || {
                        made.fetch_add(1, Ordering::SeqCst);
                        async move {
                            tokio::time::sleep(answer).await;
                            Err::<(), _>(unavailable())
                        }
                    },
                    |_, _| {},
                    |_, _, _| "refused",
                )
                .await;
                assert_eq!(failed, Err("busy"));
                start.elapsed()
            };
            let ended = futures::future::join_all((0..16).map(|_| request())).await;
            assert_eq!(made.load(Ordering::SeqCst), 32);
            assert!(
                ended.iter().all(|ended| *ended <= Duration::from_secs(30)),
                "{answer:?}: {ended:?}"
            );
        }
    }

    /// The requests a hold kept back go out spread over a quarter of their
    /// wait after it ends, not all at once.
    #[tokio::test(start_paused = true)]
    async fn the_requests_a_hold_kept_back_go_out_spread() {
        let policy = RetryPolicy::new(0, Duration::from_secs(10));
        let cooldown = Cooldown::default();
        cooldown.hold(Duration::from_secs(8));
        let start = Instant::now();
        let request = || {
            run(
                &policy,
                &cooldown,
                || async { Ok::<_, Outcome<&str>>(start.elapsed()) },
                |_, _| {},
                |_, _, _| "refused",
            )
        };
        let sent = futures::future::join_all((0..20).map(|_| request())).await;
        let sent: Vec<_> = sent.into_iter().map(Result::unwrap).collect();
        let window = Duration::from_secs(8)..=Duration::from_secs(10);
        assert!(sent.iter().all(|sent| window.contains(sent)), "{sent:?}");
        let distinct: std::collections::HashSet<_> = sent.iter().collect();
        assert!(distinct.len() > 10, "{sent:?}");
    }

    /// An answer that ends a request, such as a 404, breaks a run of busy
    /// answers from its server: the busy answer after it is a lone one.
    #[tokio::test(start_paused = true)]
    async fn an_answer_that_ends_a_request_breaks_a_run_of_busy_answers() {
        let policy = RetryPolicy::new(0, Duration::from_secs(10));
        let cooldown = Cooldown::default();
        for answer in [unavailable(), Outcome::Permanent("missing"), unavailable()] {
            let mut answer = Some(answer);
            let _ = run(
                &policy,
                &cooldown,
                || {
                    let answer = answer.take().unwrap();
                    async { Err::<(), _>(answer) }
                },
                |_, _| {},
                |_, _, _| "refused",
            )
            .await;
        }
        assert!(cooldown.is_clear());
    }

    /// A request's busy answers from two servers, one each, are each a lone
    /// one: the second server is not held, and the request asks again soon.
    #[tokio::test(start_paused = true)]
    async fn busy_answers_from_two_servers_do_not_repeat() {
        let policy = RetryPolicy::new(2, Duration::from_secs(10));
        let own = Cooldown::default();
        let servers = [Arc::new(Cooldown::default()), Arc::new(Cooldown::default())];
        let start = Instant::now();
        let made = AtomicUsize::new(0);
        let sent = run(
            &policy,
            &own,
            || {
                let made = made.fetch_add(1, Ordering::SeqCst);
                let server = servers.get(made).map(Arc::clone);
                async move {
                    match server {
                        Some(server) => Err(Outcome::From {
                            server,
                            outcome: Box::new(unavailable()),
                        }),
                        None => Ok(start.elapsed()),
                    }
                }
            },
            |_, _| {},
            |_, _, _| "refused",
        )
        .await;
        let sent = sent.unwrap();
        assert!(sent < Duration::from_secs(1), "{sent:?}");
        assert!(servers.iter().all(|server| server.is_clear()));
    }

    /// A short `Retry-After` is the wait, also when busy answers repeat.
    #[tokio::test(start_paused = true)]
    async fn a_short_retry_after_is_the_wait_when_busy_answers_repeat() {
        let policy = RetryPolicy::new(2, Duration::from_secs(10));
        let cooldown = Cooldown::default();
        let start = Instant::now();
        let sent = Mutex::new(Vec::new());
        let result = run(
            &policy,
            &cooldown,
            || {
                let mut sent = sent.lock().unwrap();
                sent.push(start.elapsed());
                let busy = sent.len() < 3;
                async move {
                    match busy {
                        true => Err(after(1).unwrap()),
                        false => Ok(()),
                    }
                }
            },
            |_, _| {},
            |_, _, _| "refused",
        )
        .await;
        assert_eq!(result, Ok(()));
        let seconds = [0, 1, 2].map(Duration::from_secs);
        assert_eq!(sent.into_inner().unwrap(), seconds);
    }

    /// A busy answer an attempt names as from the request's own server,
    /// such as a 502 to a `CONNECT`, repeats with one the server gives
    /// itself: the request waits Maven's wait, not the quick one.
    #[tokio::test(start_paused = true)]
    async fn a_busy_answer_named_as_from_the_own_server_repeats_with_its_own() {
        let policy = RetryPolicy::new(2, Duration::from_secs(10));
        let own = Arc::new(Cooldown::default());
        let start = Instant::now();
        let made = AtomicUsize::new(0);
        let sent = run(
            &policy,
            &own,
            || {
                let made = made.fetch_add(1, Ordering::SeqCst);
                let own = Arc::clone(&own);
                async move {
                    match made {
                        0 => Err(Outcome::From {
                            server: own,
                            outcome: Box::new(unavailable()),
                        }),
                        1 => {
                            // Another request was answered meanwhile.
                            own.served();
                            Err(unavailable())
                        }
                        _ => Ok(start.elapsed()),
                    }
                }
            },
            |_, _| {},
            |_, _, _| "refused",
        )
        .await;
        let sent = sent.unwrap();
        assert!(sent >= Duration::from_secs(5), "{sent:?}");
    }

    /// Servers on the way that each hold the request back once cannot keep
    /// it waiting without end: past a few, a hold spends a retry.
    #[tokio::test(start_paused = true)]
    async fn holds_on_the_way_do_not_keep_a_request_without_end() {
        let policy = RetryPolicy::new(1, Duration::from_secs(600));
        let own = Cooldown::default();
        let made = AtomicUsize::new(0);
        let attempts = async {
            run(
                &policy,
                &own,
                || {
                    made.fetch_add(1, Ordering::SeqCst);
                    let server = Arc::new(Cooldown::default());
                    server.hold(Duration::from_secs(1));
                    async move {
                        Err::<(), _>(Outcome::Held {
                            error: "held",
                            server,
                        })
                    }
                },
                |_, _| {},
                |_, _, _| "refused",
            )
            .await
        };
        let ended = tokio::time::timeout(Duration::from_secs(3600), attempts).await;
        assert_eq!(ended, Ok(Err("held")), "{} attempts", made.into_inner());
    }

    /// A busy answer from another server, such as a redirect's target,
    /// counts and holds there: the request's own server holds back nothing,
    /// and the request's retries wait for the other server. A request held
    /// back on the way spends no retry.
    #[tokio::test(start_paused = true)]
    async fn a_busy_answer_belongs_to_the_server_that_gave_it() {
        let policy = RetryPolicy::new(1, Duration::from_secs(10));
        let own = Cooldown::default();
        let target = Arc::new(Cooldown::default());
        let start = Instant::now();
        let made = AtomicUsize::new(0);
        let redirected = run(
            &policy,
            &own,
            || {
                let made = made.fetch_add(1, Ordering::SeqCst);
                let target = Arc::clone(&target);
                async move {
                    match made {
                        0 => Err(Outcome::From {
                            server: target,
                            outcome: Box::new(Outcome::Busy {
                                error: "busy",
                                status: StatusCode::SERVICE_UNAVAILABLE,
                                retry_after: Some(Duration::from_secs(20)),
                            }),
                        }),
                        1 => {
                            target.hold(Duration::from_secs(10));
                            Err(Outcome::Held {
                                error: "held",
                                server: target,
                            })
                        }
                        _ => Ok(start.elapsed()),
                    }
                }
            },
            |_, _| {},
            |_, _, _| "refused",
        );
        let direct = async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            run(
                &policy,
                &own,
                || async { Ok::<_, Outcome<&str>>(start.elapsed()) },
                |_, _| {},
                |_, _, _| "refused",
            )
            .await
        };
        let (redirected, direct) = tokio::join!(redirected, direct);
        assert_eq!(direct, Ok(Duration::from_secs(1)));
        let sent = redirected.unwrap();
        let window = Duration::from_secs(30)..=Duration::from_secs(32);
        assert!(window.contains(&sent), "{sent:?}");
        assert_eq!(made.into_inner(), 3);
    }

    fn after(secs: u64) -> Option<Outcome<&'static str>> {
        Some(Outcome::Busy {
            error: "busy",
            status: StatusCode::TOO_MANY_REQUESTS,
            retry_after: Some(Duration::from_secs(secs)),
        })
    }

    #[tokio::test(start_paused = true)]
    async fn retries_transient_failures_within_the_count_and_budget() {
        type Failure = fn(usize) -> Option<Outcome<&'static str>>;
        type Case = (
            usize,
            u64,
            Failure,
            RangeInclusive<usize>,
            RangeInclusive<u64>,
        );
        // Retries, budget in seconds, the failure of attempt n (none for
        // success), the attempts made and the milliseconds waited.
        let cases: [Case; 14] = [
            (
                3,
                600,
                |_| Some(Outcome::transient("busy")),
                4..=4,
                0..=600_000,
            ),
            (3, 600, |_| Some(Outcome::permanent("busy")), 1..=1, 0..=0),
            (
                3,
                600,
                |n| (n < 2).then(|| Outcome::transient("busy")),
                3..=3,
                0..=600_000,
            ),
            (
                3,
                600,
                |_| Some(unavailable()),
                4..=4,
                // A quick retry, then 5 and 10 s, as busy answers repeat.
                15_250..=22_875,
            ),
            (1, 600, |_| after(7), 2..=2, 7000..=7500),
            (1, 600, |_| after(0), 2..=2, 250..=375),
            (1, 600, |_| after(300), 2..=2, 300_000..=300_000),
            (3, 600, |_| after(301), 1..=1, 0..=0),
            // A busy server's wait counts against no budget.
            (1, 10, |_| after(120), 2..=2, 120_000..=120_000),
            // A host name that did not resolve is tried once more.
            (
                3,
                600,
                |n| (n < 1).then_some(Outcome::Unresolved("dns")),
                2..=2,
                0..=1000,
            ),
            (
                3,
                600,
                |_| Some(Outcome::Unresolved("dns")),
                2..=2,
                0..=1000,
            ),
            (0, 600, |_| Some(Outcome::Unresolved("dns")), 1..=1, 0..=0),
            (
                3,
                600,
                |n| {
                    Some(if n == 0 {
                        Outcome::transient("busy")
                    } else {
                        Outcome::Unresolved("dns")
                    })
                },
                3..=3,
                0..=3000,
            ),
            (
                3,
                600,
                |n| match n {
                    0 | 2 => Some(Outcome::Unresolved("dns")),
                    1 => Some(Outcome::transient("busy")),
                    _ => None,
                },
                4..=4,
                0..=7000,
            ),
        ];
        for (retries, budget, failure, attempts, waited) in cases {
            let made = AtomicUsize::new(0);
            let start = tokio::time::Instant::now();
            let policy = RetryPolicy {
                retries,
                budget: Duration::from_secs(budget),
            };
            let result = run(
                &policy,
                &Cooldown::default(),
                || {
                    let failure = failure(made.fetch_add(1, Ordering::SeqCst));
                    async move { failure.map_or(Ok(()), Err) }
                },
                |_, _| {},
                |_, _, _| "refused",
            )
            .await;
            let made = made.load(Ordering::SeqCst);
            assert!(attempts.contains(&made), "{made} attempts");
            // Each sleep ends on the next millisecond tick, so the waits a
            // budget admits can add up to one more millisecond per retry.
            let elapsed = u64::try_from(start.elapsed().as_millis()).unwrap();
            let rounding = u64::try_from(made - 1).unwrap();
            assert!(
                *waited.start() <= elapsed && elapsed <= waited.end() + rounding,
                "{elapsed} ms"
            );
            assert_eq!(result.is_ok(), failure(made - 1).is_none(), "{result:?}");
        }
    }

    /// Busy answers that repeat, two in a row from the server, hold back
    /// its other requests for Maven's wait.
    #[tokio::test(start_paused = true)]
    async fn repeated_busy_answers_hold_back_the_other_requests_to_their_server() {
        let policy = RetryPolicy {
            retries: 1,
            budget: Duration::from_secs(600),
        };
        let cooldown = Cooldown::default();
        let start = tokio::time::Instant::now();
        let busy_once = |after: u64| {
            let (cooldown, policy) = (&cooldown, &policy);
            async move {
                tokio::time::sleep(Duration::from_millis(after)).await;
                let made = AtomicUsize::new(0);
                run(
                    policy,
                    cooldown,
                    || {
                        let busy = made.fetch_add(1, Ordering::SeqCst) == 0;
                        async move {
                            match busy {
                                true => Err(unavailable()),
                                false => Ok(start.elapsed()),
                            }
                        }
                    },
                    |_, _| {},
                    |_, _, _| "refused",
                )
                .await
            }
        };
        let third = async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            run(
                &policy,
                &cooldown,
                || async { Ok::<_, Outcome<&str>>(start.elapsed()) },
                |_, _| {},
                |_, _, _| "refused",
            )
            .await
        };
        let (first, second, third) = tokio::join!(busy_once(0), busy_once(100), third);
        // The hold, 5 to 7.5 s from the second answer, then the spread.
        let window = Duration::from_millis(5100)..=Duration::from_millis(9500);
        for sent in [first.unwrap(), second.unwrap(), third.unwrap()] {
            assert!(window.contains(&sent), "{sent:?}");
        }

        // A hold that grows while a request waits holds it back to the end,
        // and up to the spread after it.
        let cooldown = Cooldown::default();
        cooldown.hold(Duration::from_secs(10));
        let extend = async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            cooldown.hold(Duration::from_secs(20));
        };
        let start = tokio::time::Instant::now();
        let ((), sent) = tokio::join!(
            extend,
            run(
                &policy,
                &cooldown,
                || async { Ok::<_, Outcome<&str>>(start.elapsed()) },
                |_, _| {},
                |_, _, _| "refused",
            )
        );
        let sent = sent.unwrap();
        let window = Duration::from_secs(25)..=Duration::from_secs(27);
        assert!(window.contains(&sent), "{sent:?}");
    }

    /// A `Retry-After` past the longest wait ends its request, and the other
    /// requests to that server fail without being sent, with its status and
    /// `Retry-After`, until that time is up.
    #[tokio::test(start_paused = true)]
    async fn a_retry_after_past_the_longest_wait_refuses_the_other_requests() {
        let policy = RetryPolicy {
            retries: 3,
            budget: Duration::from_secs(600),
        };
        let cooldown = Cooldown::default();
        let made = AtomicUsize::new(0);
        let request = || {
            run(
                &policy,
                &cooldown,
                || {
                    made.fetch_add(1, Ordering::SeqCst);
                    async {
                        Err::<(), _>(Outcome::Busy {
                            error: (StatusCode::SERVICE_UNAVAILABLE, None),
                            status: StatusCode::SERVICE_UNAVAILABLE,
                            retry_after: Some(Duration::from_secs(600)),
                        })
                    }
                },
                |_, _| {},
                |_, status, wait| (status, Some(wait)),
            )
        };
        assert_eq!(
            request().await,
            Err((StatusCode::SERVICE_UNAVAILABLE, None))
        );
        assert_eq!(made.load(Ordering::SeqCst), 1);
        tokio::time::sleep(Duration::from_secs(599)).await;
        assert_eq!(
            request().await,
            Err((
                StatusCode::SERVICE_UNAVAILABLE,
                Some(Duration::from_secs(600))
            ))
        );
        assert_eq!(made.load(Ordering::SeqCst), 1);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(
            request().await,
            Err((StatusCode::SERVICE_UNAVAILABLE, None))
        );
        assert_eq!(made.load(Ordering::SeqCst), 2);
    }

    /// A refusal fails a request at once, without waiting out a shorter
    /// hold first, and a `Retry-After` of any size holds.
    #[tokio::test(start_paused = true)]
    async fn a_refusal_does_not_wait_out_a_shorter_hold() {
        let policy = RetryPolicy {
            retries: 3,
            budget: Duration::from_secs(600),
        };
        let cooldown = Cooldown::default();
        cooldown.hold(Duration::from_secs(30));
        cooldown.refuse(StatusCode::TOO_MANY_REQUESTS, Duration::MAX);
        let made = AtomicUsize::new(0);
        let start = Instant::now();
        let result = run(
            &policy,
            &cooldown,
            || {
                made.fetch_add(1, Ordering::SeqCst);
                async { Ok::<_, Outcome<&'static str>>(()) }
            },
            |_, _| {},
            |_, _, _| "refused",
        )
        .await;
        assert_eq!(result, Err("refused"));
        assert_eq!(made.load(Ordering::SeqCst), 0);
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    /// A cooldown that outlasts the budget holds a request back to its end
    /// and leaves the budget to the waits after failures on the way.
    #[tokio::test(start_paused = true)]
    async fn a_cooldown_wait_counts_against_no_budget() {
        let policy = RetryPolicy {
            retries: 3,
            budget: Duration::from_secs(2),
        };
        let cooldown = Cooldown::default();
        cooldown.hold(Duration::from_secs(100));
        let start = tokio::time::Instant::now();
        let made = AtomicUsize::new(0);
        let result = run(
            &policy,
            &cooldown,
            || {
                let first = made.fetch_add(1, Ordering::SeqCst) == 0;
                async move {
                    match first {
                        true => Err(Outcome::transient("timeout")),
                        false => Ok(start.elapsed()),
                    }
                }
            },
            |_, _| {},
            |_, _, _| "refused",
        )
        .await
        .unwrap();
        assert_eq!(made.load(Ordering::SeqCst), 2);
        // The hold, up to the spread after it, then the backoff.
        let window = Duration::from_millis(100_500)..=Duration::from_millis(103_001);
        assert!(window.contains(&result), "{result:?}");
    }

    /// Two failed lookups in a row end a request, and the next request to
    /// that server gets no second lookup, until an attempt gets past the
    /// lookup.
    #[tokio::test(start_paused = true)]
    async fn a_name_that_failed_twice_gets_no_more_lookups() {
        type Plan = fn(usize) -> Result<(), Outcome<&'static str>>;
        let policy = RetryPolicy {
            retries: 3,
            budget: Duration::from_secs(600),
        };
        let cooldown = Cooldown::default();
        let attempts = |plan: Plan| {
            let made = AtomicUsize::new(0);
            let cooldown = &cooldown;
            async move {
                let _ = run(
                    &policy,
                    cooldown,
                    || {
                        let result = plan(made.fetch_add(1, Ordering::SeqCst));
                        async move { result }
                    },
                    |_, _| {},
                    |_, _, _| "refused",
                )
                .await;
                made.load(Ordering::SeqCst)
            }
        };
        let dns: Plan = |_| Err(Outcome::Unresolved("dns"));
        assert_eq!(attempts(dns).await, 2);
        assert_eq!(attempts(dns).await, 1);
        assert_eq!(attempts(|_| Err(Outcome::permanent("404"))).await, 1);
        assert_eq!(attempts(dns).await, 2);
        assert_eq!(attempts(|_| Ok(())).await, 1);
        // A lookup that worked in between starts the count again.
        let plan: Plan = |n| match n {
            0 | 2 => Err(Outcome::Unresolved("dns")),
            1 => Err(Outcome::transient("503")),
            _ => Ok(()),
        };
        assert_eq!(attempts(plan).await, 4);
    }

    #[test]
    fn the_budget_saturates() {
        let secs = Duration::from_secs;
        assert_eq!(
            RetryPolicy::new(usize::MAX, Duration::MAX).budget,
            Duration::MAX
        );
        assert_eq!(RetryPolicy::new(2, secs(30)).budget, secs(95));
    }
}

//! What a command owes the project files it changed, should it be stopped,
//! and whether it has kept them. A guard that puts a file back on drop also
//! owes the restore here: the signal watcher in `main.rs` ends a command
//! that does not stop in time without running drops, so it runs what is
//! owed first and prints the notes they return. Once a command keeps what
//! it wrote, a stop no longer ends it as stopped, and the decision between
//! the two is made here, once.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

type Restore = Box<dyn FnOnce() -> Option<String> + Send>;

struct Debts {
    owed: BTreeMap<u64, Restore>,
    end: End,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Open,
    /// The command kept what it wrote: a stop leaves its files and its
    /// status alone.
    Kept,
    /// The watcher took what is owed to put it back, and ends the process.
    Stopping,
}

impl Debts {
    const fn new() -> Self {
        Self {
            owed: BTreeMap::new(),
            end: End::Open,
        }
    }

    fn keep(&mut self, ids: &[u64]) {
        for id in ids {
            self.owed.remove(id);
        }
        if self.end == End::Open {
            self.end = End::Kept;
        }
    }

    fn stop(&mut self) -> Option<BTreeMap<u64, Restore>> {
        match self.end {
            End::Kept => None,
            End::Open | End::Stopping => {
                self.end = End::Stopping;
                Some(std::mem::take(&mut self.owed))
            }
        }
    }
}

static DEBTS: Mutex<Debts> = Mutex::new(Debts::new());
static NEXT: AtomicU64 = AtomicU64::new(0);

fn debts() -> MutexGuard<'static, Debts> {
    DEBTS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A restore owed until this is dropped. The restore checks the file
/// itself, so running it as its guard drops does no harm.
pub(crate) struct Owed(u64);

impl Owed {
    /// Run `restore`, the guard's own, while it is still owed, so that a
    /// watcher ending the process meanwhile runs it too, and only then owe
    /// nothing.
    pub(crate) fn discharge<T>(self, restore: impl FnOnce() -> T) -> T {
        let done = restore();
        drop(self);
        done
    }
}

impl Drop for Owed {
    fn drop(&mut self) {
        debts().owed.remove(&self.0);
    }
}

/// Owe none of `debts` any more, all at once: a watcher that ends the
/// process meanwhile runs all of them or none.
pub(crate) fn forgive(debts: impl IntoIterator<Item = Owed>) {
    let debts: Vec<Owed> = debts.into_iter().collect();
    let mut owed = self::debts();
    for debt in &debts {
        owed.owed.remove(&debt.0);
    }
}

/// [`forgive`] `debts` and mark what the command wrote kept, at once, so
/// that a stop from then on leaves the files and the status alone. A stop
/// the watcher began first goes on: it puts back what was owed and ends
/// the process.
pub(crate) fn keep(debts: impl IntoIterator<Item = Owed>) {
    let debts: Vec<Owed> = debts.into_iter().collect();
    let ids: Vec<u64> = debts.iter().map(|debt| debt.0).collect();
    self::debts().keep(&ids);
}

/// Whether the command has kept what it wrote.
pub(crate) fn kept() -> bool {
    debts().end == End::Kept
}

/// Owe `restore`, which returns a note to print, until the returned
/// [`Owed`] is dropped.
pub(crate) fn owe(restore: impl FnOnce() -> Option<String> + Send + 'static) -> Owed {
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    debts().owed.insert(id, Box::new(restore));
    Owed(id)
}

/// For the watcher: unless the command has kept what it wrote, run every
/// restore still owed, newest first, as the guards would drop, and return
/// their notes; from then on the watcher alone ends the process.
pub(crate) fn stop() -> Option<Vec<String>> {
    let restores = debts().stop()?;
    let notes = (restores.into_values().rev())
        .filter_map(|restore| restore())
        .collect();
    Some(notes)
}

/// Wait once the watcher has begun a stop, which ends the process when it
/// has put back what was owed: for two minutes, longer than the watcher's
/// second and a put-back's minute of waiting for the guard, should the
/// watcher fail before it exits.
pub(crate) fn settle() {
    if debts().end == End::Stopping {
        std::thread::sleep(std::time::Duration::from_secs(120));
    }
}

#[cfg(test)]
mod tests {
    use super::{Debts, End, debts, owe};

    fn owed(id: u64) -> bool {
        debts().owed.contains_key(&id)
    }

    #[test]
    fn a_discharged_restore_stays_owed_until_it_is_done() {
        let debt = owe(|| None);
        let id = debt.0;
        let during = debt.discharge(|| owed(id));
        assert!(
            during,
            "the watcher would find nothing owed during the restore"
        );
        assert!(!owed(id));
    }

    #[test]
    fn forgiven_debts_are_owed_no_more() {
        let debts = [owe(|| None), owe(|| None)];
        let ids = debts.each_ref().map(|debt| debt.0);
        super::forgive(debts);
        assert!(ids.iter().all(|&id| !owed(id)));
    }

    #[test]
    fn a_stop_after_a_keep_puts_nothing_back() {
        let mut debts = Debts::new();
        debts
            .owed
            .insert(0, Box::new(|| Some("put back".to_string())));
        debts.keep(&[0]);
        assert!(debts.stop().is_none());
        assert_eq!(debts.end, End::Kept);
    }

    #[test]
    fn a_keep_after_a_stop_began_leaves_the_stop_to_end_the_process() {
        let mut debts = Debts::new();
        debts
            .owed
            .insert(0, Box::new(|| Some("put back".to_string())));
        let taken = debts.stop().unwrap();
        assert_eq!(taken.len(), 1);
        debts.keep(&[0]);
        assert_eq!(debts.end, End::Stopping);
    }
}

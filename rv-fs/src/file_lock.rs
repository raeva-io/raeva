use std::fs::{File, TryLockError};
use std::time::{Duration, Instant};

/// Try an exclusive advisory lock immediately, even at an expired deadline.
/// Return `WouldBlock` if another holder keeps the lock until the deadline.
pub fn lock_exclusive_until(file: &mut File, deadline: Instant) -> Result<(), TryLockError> {
    lock_until(deadline, || file.try_lock())
}

/// Like [`lock_exclusive_until`], but other shared holders can coexist.
pub fn lock_shared_until(file: &mut File, deadline: Instant) -> Result<(), TryLockError> {
    lock_until(deadline, || file.try_lock_shared())
}

fn lock_until(
    deadline: Instant,
    try_lock: impl Fn() -> Result<(), TryLockError>,
) -> Result<(), TryLockError> {
    // A blocking lock cannot be cancelled at the deadline. Back off on the
    // caller's handle so a timeout leaves no waiting threads or open copies.
    let mut delay = Duration::from_micros(50);
    loop {
        match try_lock() {
            Err(TryLockError::WouldBlock) => {}
            result => return result,
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(TryLockError::WouldBlock);
        }
        std::thread::sleep(delay.min(remaining));
        delay = (delay + delay / 2).min(Duration::from_millis(2));
    }
}

#[cfg(test)]
mod tests {
    use std::fs::{File, OpenOptions, TryLockError};
    use std::time::{Duration, Instant};

    use super::{lock_exclusive_until, lock_shared_until};

    fn open(path: &std::path::Path) -> File {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        options.open(path).unwrap()
    }

    #[test]
    fn waits_for_the_holder_until_the_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("held.lock");
        let holder = open(&path);
        holder.lock().unwrap();
        let mut contender = open(&path);
        let result =
            lock_exclusive_until(&mut contender, Instant::now() + Duration::from_millis(30));
        assert!(matches!(result, Err(TryLockError::WouldBlock)));

        // A timed-out handle can be retried directly once the holder lets go.
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            holder.unlock().unwrap();
        });
        let start = Instant::now();
        lock_exclusive_until(&mut contender, start + Duration::from_secs(10)).unwrap();
        assert!(start.elapsed() < Duration::from_secs(5));
        release.join().unwrap();
        assert!(matches!(
            open(&path).try_lock(),
            Err(TryLockError::WouldBlock)
        ));
        contender.unlock().unwrap();
        lock_exclusive_until(&mut open(&path), Instant::now()).unwrap();
    }

    /// A permanently wedged holder must not accumulate blocked threads
    /// and file handles each time a caller retries.
    #[test]
    #[cfg(target_os = "linux")]
    fn timed_out_waiters_leave_no_open_copies() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap().join("held.lock");
        let holder = open(&path);
        holder.lock().unwrap();
        for _ in 0..3 {
            let deadline = Instant::now() + Duration::from_millis(1);
            let result = lock_shared_until(&mut open(&path), deadline);
            assert!(matches!(result, Err(TryLockError::WouldBlock)));
        }
        let copies = std::fs::read_dir("/proc/self/fd")
            .unwrap()
            .flatten()
            .filter_map(|entry| std::fs::read_link(entry.path()).ok())
            .filter(|target| target == &path)
            .count();
        assert_eq!(copies, 1, "only the holder should have the file open");
    }

    /// Shared holders do not wait for each other; one waits for an
    /// exclusive holder, and an exclusive one for every shared holder.
    ///
    /// Windows: shared and exclusive `LockFileEx` locks of one byte range
    /// from separate handles of one process.
    #[test]
    fn a_shared_lock_waits_only_for_an_exclusive_holder() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gc.lock");
        let soon = || Instant::now() + Duration::from_millis(30);
        let mut first = open(&path);
        lock_shared_until(&mut first, soon()).unwrap();
        let mut second = open(&path);
        lock_shared_until(&mut second, soon()).unwrap();
        let result = lock_exclusive_until(&mut open(&path), soon());
        assert!(matches!(result, Err(TryLockError::WouldBlock)));
        first.unlock().unwrap();
        second.unlock().unwrap();

        let mut exclusive = open(&path);
        lock_exclusive_until(&mut exclusive, soon()).unwrap();
        let result = lock_shared_until(&mut open(&path), soon());
        assert!(matches!(result, Err(TryLockError::WouldBlock)));
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            exclusive.unlock().unwrap();
        });
        let mut waiter = open(&path);
        lock_shared_until(&mut waiter, Instant::now() + Duration::from_secs(10)).unwrap();
        release.join().unwrap();
    }
}

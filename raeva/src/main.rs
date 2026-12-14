//! The `raeva` command-line interface for Raeva.
//!
//! This package builds only the `raeva` binary. Its contract is the behavior of
//! that binary: flags, exit codes, the split between stdout and stderr, and
//! the shape of the JSON envelope.

#![allow(missing_docs)]

mod commands;
mod dispatch;
mod error;
mod output;
mod restore;
mod session;

use std::process::ExitCode;

use clap_complete::CompleteEnv;

/// The docs of this release, which messages link to: a binary install has
/// no copy.
const DOCS: &str = concat!(
    "https://github.com/raeva-io/raeva/blob/v",
    env!("CARGO_PKG_VERSION"),
    "/docs/"
);

/// The stack of the thread that runs the CLI and of each runtime thread. A
/// main thread has 1 MiB on Windows and `ulimit -s` elsewhere, and tokio's
/// default is 2 MiB, while a debug build's async frames take over 2 MiB and
/// fifty nested BOM imports take over 1 MiB in a release build.
const STACK_SIZE: usize = 8 << 20;

/// musl's own malloc takes one lock for every call, which made a sync of a
/// large project several times slower than on glibc and grows with the
/// number of threads.
#[cfg(all(target_env = "musl", target_pointer_width = "64"))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> ExitCode {
    // The shell that sourced the mavenrc files runs raeva to read back
    // what they left.
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == rv_maven_model::mavenrc::DUMP_ARG)
    {
        return match rv_maven_model::mavenrc::write_dump() {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        };
    }
    #[cfg(unix)]
    raise_open_file_limit();
    #[cfg(all(target_env = "musl", target_pointer_width = "64"))]
    purge_freed_memory_at_once();
    let cli = std::thread::Builder::new()
        .name("main".to_string())
        .stack_size(STACK_SIZE)
        .spawn(run);
    match cli {
        Ok(cli) => cli
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
        Err(err) => {
            eprintln!("failed to start the main thread: {err}");
            error::ExitStatus::Startup.into()
        }
    }
}

/// Raise the soft limit on open files toward the hard one, as the JVM
/// does for Maven: macOS starts every shell at 256, which a sync that
/// downloads and reads many jars at once can exceed. It stops at 10240,
/// macOS's `OPEN_MAX`, and is never lowered; when the system refuses,
/// raeva runs with the limit it has.
#[cfg(unix)]
fn raise_open_file_limit() {
    use rustix::process::{Resource, getrlimit, setrlimit};
    const ENOUGH: u64 = 10240;
    let mut limit = getrlimit(Resource::Nofile);
    let target = limit.maximum.map_or(ENOUGH, |hard| hard.min(ENOUGH));
    if limit.current.is_some_and(|soft| soft < target) {
        limit.current = Some(target);
        let _ = setrlimit(Resource::Nofile, limit);
    }
}

/// Have mimalloc return freed memory to the system at once rather than
/// after a delay, which lowers the peak memory of a large sync. A
/// `MIMALLOC_PURGE_DELAY` in the environment still wins: mimalloc reads it
/// before `main`, and a default does not replace a value read from there.
#[cfg(all(target_env = "musl", target_pointer_width = "64"))]
#[allow(unsafe_code)]
fn purge_freed_memory_at_once() {
    // `mi_option_purge_delay` in the mimalloc.h of the pinned
    // libmimalloc-sys, which names no constant for it.
    const PURGE_DELAY: libmimalloc_sys::mi_option_t = 15;
    // SAFETY: no other thread runs yet to read the option as it changes.
    unsafe { libmimalloc_sys::mi_option_set_default(PURGE_DELAY, 0) };
}

/// Owns the tokio runtime, signal handling, and final exit-envelope
/// rendering.
fn run() -> ExitCode {
    // A shell asks for completions as `raeva -- <words>`; any other
    // argument is a command to run, also with `COMPLETE` set.
    if std::env::args_os().nth(1).is_none_or(|arg| arg == "--") {
        CompleteEnv::with_factory(dispatch::command).complete();
    }

    // Before anything can fail and print one of them.
    let args: Vec<String> = (std::env::args_os().skip(1))
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    rv_config::prime_secrets(&args);
    // Clap handles help and version before the async workers start.
    let command = dispatch::raeva();

    if let Err(err) = rustls::crypto::ring::default_provider().install_default() {
        // A startup failure has its own status, so CI tooling can tell
        // host-environment problems apart from a command's own failure.
        eprintln!("failed to install rustls crypto provider: {err:?}");
        return error::ExitStatus::Startup.into();
    }

    // One command is one run: what its lines say of a host holds for all
    // of its clients.
    rv_repo::Heard::share();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .thread_stack_size(STACK_SIZE)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("Failed to initialize async runtime: {}", e);
            return error::ExitStatus::Startup.into();
        }
    };
    if let Some(secs) = rv_config::left_blocking_secs() {
        runtime.spawn_blocking(move || std::thread::sleep(std::time::Duration::from_secs(secs)));
    }

    // The select below sees a signal only when the command awaits, and
    // building a costly model does not, so a watcher on a worker thread
    // ends the process when the command has not stopped a second after it,
    // putting back the project files the command owes first, or exits 0
    // once the command has kept what it wrote.
    runtime.spawn(async {
        let (code, said) = stopped().await;
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        let Some(notes) = restore::stop() else {
            std::process::exit(0);
        };
        say_stopped(said);
        for note in notes {
            say(&note);
        }
        std::process::exit(code.into());
    });

    // On Ctrl-C, SIGTERM or SIGHUP, drop the in-flight main future so tokio
    // cancels its tasks and RAII guards (file locks, temp files, SQLite
    // WAL) get a chance to run. A brief grace window after the runtime
    // stops lets those drops complete before we exit.
    let outcome = runtime.block_on(until_stopped(
        command,
        stopped(),
        |(result, _, _)| result.is_err(),
        restore::kept,
    ));
    restore::settle();

    let (result, output, session) = match outcome {
        Ok(finished) => finished,
        Err(code) => {
            runtime.shutdown_timeout(std::time::Duration::from_secs(2));
            restore::settle();
            return ExitCode::from(code);
        }
    };
    let hints = session
        .map(|session| session.hint_env())
        .unwrap_or_else(error::HintEnv::discover);
    let code = output.finish(result, &hints);
    drop((hints, output));
    // A blocking task the command gave up on, such as a read on a hung
    // file system, would otherwise keep the process from exiting.
    runtime.shutdown_timeout(std::time::Duration::from_secs(2));
    code
}

/// What ends the run: `command`'s output, or the status of the signal
/// `stop` resolves with, whose line is said before the command is dropped.
/// A command that fails as the signal comes, as one does where the signal
/// also ends a child it waits for, ends with the signal. One that has kept
/// what it wrote (`kept`) finishes.
async fn until_stopped<T>(
    command: impl Future<Output = T>,
    stop: impl Future<Output = (u8, &'static str)>,
    failed: impl Fn(&T) -> bool,
    kept: impl Fn() -> bool,
) -> Result<T, u8> {
    tokio::pin!(command, stop);
    let (code, said) = tokio::select! {
        biased;
        result = &mut command => match futures::FutureExt::now_or_never(&mut stop) {
            Some(stopped) if failed(&result) && !kept() => stopped,
            _ => return Ok(result),
        },
        stopped = &mut stop => match kept() {
            true => return Ok(command.await),
            false => stopped,
        },
    };
    say_stopped(said);
    Err(code)
}

/// Print the line of the stop once: the watcher, which ends a command
/// still putting files back, may come after the command said it.
fn say_stopped(said: &str) {
    static SAID: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !SAID.swap(true, std::sync::atomic::Ordering::Relaxed) {
        say(&format!("\n{said}"));
    }
}

/// Print `line` on stderr. eprintln! panics when stderr is closed, and a
/// watcher that panics would not end the process.
fn say(line: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr().lock(), "{line}");
}

/// The status and the line of the first Ctrl-C, SIGTERM or SIGHUP.
async fn stopped() -> (u8, &'static str) {
    tokio::select! {
        () = interrupted() => (130, "Interrupted."),
        () = terminated() => (143, "Terminated."),
        () = hung_up() => (129, "Hangup."),
    }
}

/// Resolves on Ctrl-C, except while a Maven `raeva mvn` runs, which gets it
/// too and which raeva waits for.
async fn interrupted() {
    loop {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
        if !commands::mvn::maven_in_foreground() {
            return;
        }
    }
}

/// Resolves on SIGHUP, which a closed terminal or a dropped SSH session
/// sends, except while a Maven `raeva mvn` runs, which raeva passes it on
/// to and waits for. Never resolves where SIGHUP was ignored when
/// raeva started, as under nohup.
async fn hung_up() {
    #[cfg(unix)]
    if !hangup_ignored() {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut hangup) = signal(SignalKind::hangup()) {
            while hangup.recv().await.is_some() {
                if !commands::mvn::maven_in_foreground() {
                    return;
                }
            }
        }
    }
    std::future::pending().await
}

/// Whether SIGHUP is ignored, as nohup leaves it, which a handler would undo.
#[cfg(unix)]
#[allow(unsafe_code)]
pub(crate) fn hangup_ignored() -> bool {
    // musl writes only some fields of the current action, so the rest start
    // as zeros.
    let mut current = std::mem::MaybeUninit::<libc::sigaction>::zeroed();
    // SAFETY: with no new action, sigaction only writes the current one.
    let read = unsafe { libc::sigaction(libc::SIGHUP, std::ptr::null(), current.as_mut_ptr()) };
    // SAFETY: zeros are a valid sigaction, whatever fields sigaction wrote.
    read == 0 && unsafe { current.assume_init() }.sa_sigaction == libc::SIG_IGN
}

/// Resolves on SIGTERM, which CI runners and `timeout` send to cancel a job,
/// except while a Maven `raeva mvn` runs, which raeva passes it on to.
/// Never resolves where SIGTERM cannot be caught.
async fn terminated() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                while term.recv().await.is_some() {
                    if !commands::mvn::maven_in_foreground() {
                        return;
                    }
                }
            }
            Err(err) => eprintln!(
                "warning: cannot handle SIGTERM ({err}); a run stopped with it skips its cleanup"
            ),
        }
    }
    std::future::pending().await
}

#[cfg(test)]
mod tests {
    use super::until_stopped;
    use std::future::ready;

    #[tokio::test]
    async fn a_command_that_fails_as_a_signal_comes_ends_with_the_signal() {
        let hangup = (129, "Hangup.");
        let failed = |result: &Result<(), ()>| result.is_err();
        let run = |result: Result<(), ()>, signal: bool, kept: bool| {
            let stop = async move {
                match signal {
                    true => hangup,
                    false => std::future::pending().await,
                }
            };
            until_stopped(ready(result), stop, failed, move || kept)
        };
        assert_eq!(run(Err(()), true, false).await, Err(129));
        assert_eq!(run(Ok(()), true, false).await, Ok(Ok(())));
        assert_eq!(run(Err(()), false, false).await, Ok(Err(())));
        assert_eq!(run(Err(()), true, true).await, Ok(Err(())));
    }
}

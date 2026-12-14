//! The Maven launcher of the tests. A launcher [`rv_test_support::launcher`]
//! writes runs it with its own path and the arguments it was given; the
//! launcher's `fake-maven` line says what it does, and the environment
//! variables `HANG`, `SCRIBBLE`, `FLOOD`, `LOG`, `TOOL` and `FAKE_STATUS`
//! add to that as the field docs of [`rv_test_support::launcher::FakeMaven`]
//! say. `FLOOD` holds the number of bytes the build writes to stderr, and
//! `VERSION_WRITES`, as `name=text`, a file beside the launcher that
//! `--version` writes.

use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use rv_test_support::launcher::{Config, Step};

fn main() {
    let mut args = std::env::args_os().skip(1);
    let launcher = PathBuf::from(args.next().expect("the launcher's path"));
    let args: Vec<OsString> = args.collect();
    let config = Config::read(&launcher);
    let dir = launcher.parent().unwrap_or(Path::new("."));
    std::process::exit(run(&config, dir, &args));
}

/// The log file Maven writes to: that of `-l file` among `args`, else of a
/// `--log-file=file` line of `.mvn/maven.config` in the working directory.
fn log_file(args: &[OsString]) -> Option<PathBuf> {
    let given = (args.windows(2))
        .find(|pair| pair[0] == "-l")
        .map(|pair| PathBuf::from(&pair[1]));
    given.or_else(|| {
        let config = fs::read_to_string(".mvn/maven.config").ok()?;
        (config.lines())
            .find_map(|line| line.trim().strip_prefix("--log-file="))
            .map(PathBuf::from)
    })
}

fn run(config: &Config, dir: &Path, args: &[OsString]) -> i32 {
    if let Some(reply) = &config.reply {
        print!("{}", reply.stdout);
        eprint!("{}", reply.stderr);
        return reply.status;
    }
    let name = config.name.as_deref();
    if let (Some(version), Some(name)) = (&config.version, name)
        && args.first().is_some_and(|arg| arg == "--version")
    {
        append(&dir.join(format!("{name}.version")), b"run\n");
        if let Some((file, text)) = (std::env::var("VERSION_WRITES").ok())
            .as_deref()
            .and_then(|written| written.split_once('='))
        {
            fs::write(dir.join(file), text).unwrap();
        }
        let mut report = format!(
            "Apache Maven {version} (fake)\nMaven home: {}\n",
            dir.join(format!("maven {version}")).display()
        );
        if let Some(java) = &config.java {
            report.push_str(&format!(
                "Java version: {java}, vendor: Fake, runtime: {}\n",
                dir.join(format!("jdk {java}")).display()
            ));
        }
        // As Maven 3.9.12 does, to the `-l` file of the command line, else
        // of `.mvn/maven.config`.
        match log_file(&args[1..]) {
            Some(log) => fs::write(log, report).unwrap(),
            None => print!("{report}"),
        }
        return 0;
    }
    let set = |name: &str| std::env::var_os(name).is_some_and(|value| !value.is_empty());
    if let Some(name) = name
        && set("HANG")
    {
        on_terminate(dir.join(format!("{name}.term")));
    }
    let m2 = args
        .iter()
        .filter_map(|arg| arg.to_str()?.strip_prefix("-Dmaven.repo.local="))
        .next_back()
        .map(PathBuf::from);
    if let Some(name) = name {
        let mut written = Vec::new();
        for arg in args {
            written.extend_from_slice(arg.as_encoded_bytes());
            written.push(b'\n');
        }
        fs::write(dir.join(format!("{name}.args")), written).unwrap();
        if let Some(m2) = &m2 {
            fs::write(
                dir.join(format!("{name}.repo")),
                format!("{}\n", m2.display()),
            )
            .unwrap();
            let mut files: Vec<String> = files(m2)
                .iter()
                .map(|file| format!("./{}\n", relative(m2, file)))
                .collect();
            files.sort();
            fs::write(dir.join(format!("{name}.files")), files.concat()).unwrap();
        }
    }
    if set("HANG") {
        loop {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
    if set("SCRIBBLE")
        && let Some(m2) = &m2
    {
        for jar in files(m2)
            .iter()
            .filter(|file| file.extension().is_some_and(|ext| ext == "jar"))
        {
            append(jar, b"x\n");
        }
    }
    if let Some(bytes) = (std::env::var("FLOOD").ok()).and_then(|bytes| bytes.parse().ok()) {
        let _ = std::io::stderr().write_all(&vec![0; bytes]);
    }
    if let Some(log) = std::env::var_os("LOG").filter(|log| !log.is_empty()) {
        let cwd = std::env::current_dir().unwrap();
        let mut line = cwd.display().to_string();
        for arg in args {
            line.push(' ');
            line.push_str(&arg.to_string_lossy());
        }
        line.push('\n');
        let here = |file: &str| Path::new(file).exists();
        if here("target/left") {
            line.push_str("left\n");
        }
        if !here(".git") {
            line.push_str("no-git\n");
        }
        if !here("extra.txt") {
            line.push_str("no-extra\n");
        }
        if !fs::read_to_string("notes.txt").is_ok_and(|notes| notes.contains("new")) {
            line.push_str("old-notes\n");
        }
        append(Path::new(&log), line.as_bytes());
    }
    if let Some(tool) = std::env::var_os("TOOL").filter(|tool| !tool.is_empty())
        && let Some(m2) = &m2
    {
        let jar = m2.join("t/tool/1/tool-1.jar");
        if args.iter().any(|arg| arg == "-o") {
            if !jar.is_file() {
                print!("{}", fs::read_to_string(tool).unwrap());
                return 1;
            }
        } else {
            let mut empty_zip = b"PK\x05\x06".to_vec();
            empty_zip.resize(22, 0);
            place(m2, "t/tool/1/tool-1.jar", &empty_zip);
            place(m2, "t/tool/1/_remote.repositories", b"tool-1.jar>stub=\n");
        }
    }
    if let Some(status) = steps(&config.steps, dir, m2.as_deref(), args) {
        return status;
    }
    if name.is_some() {
        println!("maven output");
        eprintln!("maven error output");
    }
    std::env::var("FAKE_STATUS")
        .ok()
        .and_then(|status| status.parse().ok())
        .unwrap_or(0)
}

/// Runs `steps`, and the status of the one that ends the run.
fn steps(steps: &[Step], dir: &Path, m2: Option<&Path>, args: &[OsString]) -> Option<i32> {
    for step in steps {
        let text = |template: &str| expand(template, args);
        match step {
            Step::Place(file, bytes) => {
                if let Some(m2) = m2 {
                    place(m2, file, bytes);
                }
            }
            Step::Copy(from, file) => {
                if let Some(m2) = m2 {
                    place(m2, file, &fs::read(dir.join(from)).unwrap());
                }
            }
            Step::Append(file, template) => append(&beside(dir, file), text(template).as_bytes()),
            Step::Write(file, template) => fs::write(beside(dir, file), text(template)).unwrap(),
            Step::Stdout(template) => print!("{}", text(template)),
            Step::Stderr(template) => eprint!("{}", text(template)),
            Step::Exit(status) => return Some(*status),
            Step::Sleep(millis) => std::thread::sleep(std::time::Duration::from_millis(*millis)),
            Step::TryLock(path, file) => {
                let answer = match fs::OpenOptions::new().read(true).write(true).open(path) {
                    Err(err) => format!("could not open: {:?}", err.kind()),
                    Ok(lock) => match lock.try_lock() {
                        Ok(()) => "taken".to_string(),
                        Err(fs::TryLockError::WouldBlock) => "held".to_string(),
                        Err(fs::TryLockError::Error(err)) => {
                            format!("could not lock: {:?}", err.kind())
                        }
                    },
                };
                fs::write(beside(dir, file), answer).unwrap();
            }
            Step::Link(file, to) => {
                fs::rename(beside(dir, file), beside(dir, to)).unwrap();
                #[cfg(unix)]
                std::os::unix::fs::symlink(to, beside(dir, file)).unwrap();
                #[cfg(not(unix))]
                panic!("Step::Link makes a symbolic link, on Unix only");
            }
            Step::IfFile(file, then) => {
                if dir.join(file).exists()
                    && let Some(status) = self::steps(then, dir, m2, args)
                {
                    return Some(status);
                }
            }
            Step::IfEnvHolds(name, part, then) => {
                if std::env::var(name).is_ok_and(|value| value.contains(part.as_str()))
                    && let Some(status) = self::steps(then, dir, m2, args)
                {
                    return Some(status);
                }
            }
        }
    }
    None
}

/// `template` with each `${NAME}` replaced by that environment variable
/// and `${*}` by the arguments joined with spaces.
fn expand(template: &str, args: &[OsString]) -> String {
    let mut text = String::new();
    let mut rest = template;
    while let Some(start) = rest.find("${") {
        text.push_str(&rest[..start]);
        let end = start + rest[start..].find('}').expect("a closed ${");
        let name = &rest[start + 2..end];
        match name {
            "*" => {
                let words: Vec<_> = args.iter().map(|arg| arg.to_string_lossy()).collect();
                text.push_str(&words.join(" "));
            }
            name => text.push_str(&std::env::var(name).unwrap_or_default()),
        }
        rest = &rest[end + 1..];
    }
    text.push_str(rest);
    text
}

/// `file` below the launcher's directory `dir`, whose directories are made.
fn beside(dir: &Path, file: &str) -> PathBuf {
    let path = dir.join(file);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    path
}

fn append(path: &Path, bytes: &[u8]) {
    fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .and_then(|mut file| file.write_all(bytes))
        .unwrap_or_else(|err| panic!("append to {}: {err}", path.display()));
}

fn place(m2: &Path, file: &str, bytes: &[u8]) {
    let path = m2.join(file);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

/// Every file under `dir`; none where it is missing.
fn files(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries {
            let entry = entry.unwrap();
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                pending.push(entry.path());
            } else if kind.is_file() {
                found.push(entry.path());
            }
        }
    }
    found
}

/// `file` below `dir`, with `/` between its parts, as `find` prints it.
fn relative(dir: &Path, file: &Path) -> String {
    let parts: Vec<String> = file
        .strip_prefix(dir)
        .unwrap()
        .components()
        .map(|part| part.as_os_str().to_string_lossy().into_owned())
        .collect();
    parts.join("/")
}

/// Writes `term` and exits with status 143, as `sh` does, on SIGTERM.
#[cfg(unix)]
fn on_terminate(term: PathBuf) {
    use tokio::signal::unix::{SignalKind, signal};

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    // Registered before the files that tell the test Maven started.
    let (mut terminate, mut hangup) = {
        let _entered = runtime.enter();
        let terminate = signal(SignalKind::terminate()).unwrap();
        (terminate, signal(SignalKind::hangup()).unwrap())
    };
    std::thread::spawn(move || {
        let (got, code) = runtime.block_on(async {
            tokio::select! {
                _ = terminate.recv() => ("term", 143),
                _ = hangup.recv() => ("hup", 129),
            }
        });
        fs::write(term.with_extension(got), format!("{got}\n")).unwrap();
        std::process::exit(code);
    });
}

#[cfg(not(unix))]
fn on_terminate(_term: PathBuf) {}

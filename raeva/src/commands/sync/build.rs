//! `raeva sync --build`: lock the plugins of a Maven build by writing what
//! raeva.toml needs for it, for the Maven the build runs with.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use rv_config::Config;

use crate::commands::mvn::distribution::{self, SelectedDistribution};
use crate::error::{CliError, Result};
use crate::session::Session;

/// Whether `arg` is a plugin goal, as `prefix:goal` or
/// `group:artifact[:version]:goal[@execution]`: what Maven runs when an
/// argument holds a `:`.
pub(crate) fn is_goal(arg: &str) -> bool {
    let parts: Vec<&str> = arg.split(':').collect();
    (2..=4).contains(&parts.len())
        && parts.iter().all(|part| {
            !part.is_empty()
                && (part.bytes()).all(|b| b.is_ascii_alphanumeric() || b"._-+@${}".contains(&b))
        })
}

/// The goals of `targets`, the phases and goals `--build` names, which go
/// into `[plugins] goals`; a phase needs nothing there, as `lock = true`
/// locks what every phase binds.
///
/// # Errors
///
/// A usage error for an option, which goes to raeva itself, and for what
/// is neither a phase nor a goal.
pub(super) fn goals(targets: &[String]) -> Result<Vec<String>> {
    let mut goals = Vec::new();
    for (index, target) in targets.iter().enumerate() {
        // An option is named by place, not text: it may hold a secret.
        let place = index + 1;
        if target.starts_with('-') {
            return Err(CliError::Usage(format!(
                "--build value {place} is an option; --build takes the phases and plugin goals \
                 of the build, such as 'test' or 'spotless:check'. Give -P, -D and -s to raeva \
                 itself, as in 'raeva sync -Pci --build test', or list profiles in raeva.toml"
            )));
        }
        if rv_maven_model::is_lifecycle_phase(target) {
            continue;
        }
        if !is_goal(target) {
            // A mistyped phase is a short word: anything else, such as a
            // URL with a password, is named by place too.
            let shown = match target.len() <= 40
                && (target.bytes()).all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
            {
                true => format!("{place}, {target},"),
                false => place.to_string(),
            };
            return Err(CliError::Usage(format!(
                "--build value {shown} is neither a Maven lifecycle phase, such as 'test' or \
                 'verify', nor a plugin goal, such as 'spotless:check'"
            )));
        }
        if !goals.contains(target) {
            goals.push(target.clone());
        }
    }
    Ok(goals)
}

/// raeva.toml as `--build` found it, put back when the sync after the edit
/// fails or is stopped, unless something else rewrote it meanwhile.
pub(super) struct Edited {
    path: PathBuf,
    before: Option<Vec<u8>>,
    after: Vec<u8>,
    /// Whether a put-back ran, after which nothing is written.
    put_back: Arc<Mutex<bool>>,
    owed: Option<crate::restore::Owed>,
}

impl Edited {
    /// Owe the put-back of `before` over `after`, then write `after` to
    /// `path`: a put-back that runs meanwhile, as the signal watcher's,
    /// waits for the write, and one that ran first leaves nothing written.
    fn write(path: PathBuf, before: Option<Vec<u8>>, after: Vec<u8>) -> Result<Self> {
        let edited = Self::owed(path, before, after);
        edited
            .write_after()
            .map_err(CliError::io_at(&edited.path))?;
        Ok(edited)
    }

    fn owed(path: PathBuf, before: Option<Vec<u8>>, after: Vec<u8>) -> Self {
        let put_back = Arc::new(Mutex::new(false));
        let owed = {
            let (put_back, path) = (put_back.clone(), path.clone());
            let (before, after) = (before.clone(), after.clone());
            crate::restore::owe(move || {
                put_back_once(&put_back, &path, before.as_deref(), &after);
                None
            })
        };
        Self {
            path,
            before,
            after,
            put_back,
            owed: Some(owed),
        }
    }

    fn write_after(&self) -> std::io::Result<()> {
        let put_back = self.put_back.lock().unwrap_or_else(PoisonError::into_inner);
        match *put_back {
            true => Err(std::io::Error::from(std::io::ErrorKind::Interrupted)),
            false => write_config(&self.path, &self.after),
        }
    }

    /// The sync completed: the edit stays, once the debt returned is
    /// forgiven, with raeva.lock's.
    pub(super) fn keep(mut self) -> Option<crate::restore::Owed> {
        self.owed.take()
    }
}

impl Drop for Edited {
    fn drop(&mut self) {
        if let Some(owed) = self.owed.take() {
            owed.discharge(|| {
                put_back_once(
                    &self.put_back,
                    &self.path,
                    self.before.as_deref(),
                    &self.after,
                )
            });
        }
    }
}

/// [`put_back_config`], after which [`Edited::write`] writes nothing.
fn put_back_once(put_back: &Mutex<bool>, path: &Path, before: Option<&[u8]>, after: &[u8]) {
    let mut put_back = put_back.lock().unwrap_or_else(PoisonError::into_inner);
    *put_back = true;
    put_back_config(path, before, after);
}

/// Put `before` back at `path`, or remove the file it was not, unless
/// something else rewrote the edit `after` or put another file in its
/// place meanwhile.
fn put_back_config(path: &Path, before: Option<&[u8]>, after: &[u8]) {
    // The edit was written as a regular file: a link put in its place would
    // be replaced or removed, and opening a named pipe waits for a writer.
    if !std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file()) {
        return;
    }
    // Up to one byte past the edit, which may be over the input cap.
    let now = (std::fs::File::open(path).ok()).and_then(|file| {
        let mut bytes = Vec::new();
        let limit = after.len() as u64 + 1;
        std::io::Read::read_to_end(&mut std::io::Read::take(file, limit), &mut bytes).ok()?;
        Some(bytes)
    });
    if now.as_deref() != Some(after) {
        return;
    }
    let _ = match before {
        Some(before) => write_config(path, before),
        None => std::fs::remove_file(path),
    };
}

/// Write into raeva.toml what locking the build `targets` names takes,
/// for the Maven the project's launcher runs: `[plugins] lock = true`,
/// the goals among the targets in `[plugins] goals`, and that Maven in
/// `[lock] maven`. Returns the edit when it changed the file, and the
/// distribution.
///
/// # Errors
///
/// A usage error for a target `--build` refuses, a configuration error for
/// a raeva.toml it cannot edit or a Maven raeva does not resolve as, and
/// an error when the launcher cannot say which Maven it runs.
pub(super) async fn apply(
    targets: &[String],
    record: bool,
    session: &Session,
) -> Result<(Option<Edited>, SelectedDistribution)> {
    let goals = goals(targets)?;
    refuse_offline_record(record, session)?;
    let record = record.then_some(targets);
    let path = session.project_root().join("raeva.toml");
    let before = read_config(&path)?;
    // Bounded and UTF-8, as the configuration loader reads it.
    let mut text =
        rv_config::read_optional_project_input_string(&path).map_err(CliError::Config)?;
    // `[plugins]` goals, trace or mvn without `lock = true` do not load, and
    // the edit sets it anyway; the guard puts the file back on a failure.
    let locked = (text.as_deref())
        .and_then(set_lock)
        .map(|locked| -> Result<Edited> {
            let edited = Edited::write(path.clone(), before.clone(), locked.clone().into_bytes())?;
            text = Some(locked);
            Ok(edited)
        })
        .transpose()?;
    // A wrapper raeva cannot read the release of selects nothing here: the
    // launcher names the release, and the sync after the edit loads
    // raeva.toml strictly again.
    let config = session
        .blocking("config load", Session::lock_config)
        .await?;
    // The configuration's offline mode, before raeva.lock is written; the
    // guard puts raeva.toml back.
    refuse_offline_record(record.is_some(), session)?;
    let launcher = distribution::project_launcher(&config)?;
    let selected = distribution::selected_distribution(&config, launcher).await?;
    distribution::warn_of_global_settings(&selected, session.output());
    let maven = distribution::lock_maven_value(&selected)?;
    // The launcher's `--version` can take minutes, as a wrapper's first
    // download; a save made meanwhile is the user's, which the edit of what
    // was read before would replace.
    let now = rv_config::read_optional_project_input(&path).map_err(CliError::Config)?;
    if now.as_deref() != text.as_deref().map(str::as_bytes) {
        return Err(invalid(
            &path,
            format!(
                "changed while raeva sync --build ran '{} --version', so raeva left it as it \
                 is; run {} again",
                selected.launcher.shown,
                crate::output::command_line("sync --build")
            ),
        ));
    }
    let Some(edited) = edit(text.as_deref().unwrap_or_default(), &goals, record, &maven)
        .map_err(|message| invalid(&path, message))?
        .filter(|edited| text.as_deref() != Some(edited.as_str()))
    else {
        return Ok((locked, selected));
    };
    note_maven_change(&config, &selected, &maven, session);
    let edited = Edited::write(path.clone(), before, edited.into_bytes())?;
    Ok((Some(edited), selected))
}

/// Refuse `--record` in an offline sync, which would not run the build.
fn refuse_offline_record(record: bool, session: &Session) -> Result<()> {
    match record && session.offline() {
        true => Err(CliError::Usage(
            "--record runs the build online, and this sync is offline, as --offline, -o in \
             .mvn/maven.config or MAVEN_ARGS, or <offline> in settings.xml makes it"
                .to_string(),
        )),
        false => Ok(()),
    }
}

/// Say when `[lock] maven` moves to another Maven than the one the project
/// selected, which a plain sync then resolves again.
fn note_maven_change(
    config: &Config,
    selected: &SelectedDistribution,
    maven: &str,
    session: &Session,
) {
    let selection = &config.lock.maven;
    let current = selection.release.version();
    let was = match &selection.source {
        // A line becomes a release even where the release stays.
        rv_config::MavenModeSource::Config(_) if !selection.exact || current != maven => {
            let value = match selection.exact {
                true => current,
                false => selection.mode().as_str(),
            };
            format!(" (it was {})", rv_maven_types::quoted(value))
        }
        _ if current == maven => return,
        rv_config::MavenModeSource::Default => String::new(),
        source => format!(" (it was not set, so raeva used {current}, as {source} selects)"),
    };
    session.output().note(&format!(
        "{} runs Maven {}, so [lock] maven in raeva.toml becomes \"{maven}\"{was}",
        selected.launcher.shown, selected.version
    ));
}

fn read_config(path: &Path) -> Result<Option<Vec<u8>>> {
    // Replacing a link would leave the file it names as it was.
    if path
        .symlink_metadata()
        .is_ok_and(|meta| !meta.is_file() || hard_linked(&meta))
    {
        return Err(invalid(
            path,
            "is a link, has another name, or is not a regular file, so raeva sync --build does \
             not edit it; set [plugins] lock = true and [lock] maven in it by hand"
                .to_string(),
        ));
    }
    rv_config::read_optional_project_input(path).map_err(CliError::Config)
}

/// Whether another name links to the file, which replacing it would leave
/// as it was.
fn hard_linked(meta: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    return std::os::unix::fs::MetadataExt::nlink(meta) > 1;
    #[cfg(not(unix))]
    return {
        let _ = meta;
        false
    };
}

/// Replace raeva.toml, a regular file or none, keeping its permissions.
fn write_config(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let permissions = std::fs::metadata(path).map(|meta| meta.permissions()).ok();
    rv_fs::write_file_atomic(path, contents, rv_fs::NewFileAccess::Shared)?;
    match permissions {
        Some(permissions) => std::fs::set_permissions(path, permissions),
        None => Ok(()),
    }
}

fn invalid(path: &Path, message: String) -> CliError {
    CliError::Config(rv_config::ConfigError::Invalid {
        origin: rv_config::ConfigOrigin::ProjectConfig(path.to_path_buf()),
        message,
    })
}

/// `text` with `[plugins] lock = true`, where its `[plugins]` table sets
/// goals, record or mvn without it.
fn set_lock(text: &str) -> Option<String> {
    let mut doc: toml_edit::DocumentMut = text.parse().ok()?;
    let plugins = doc.get_mut("plugins")?.as_table_like_mut()?;
    if !["goals", "record", "mvn"]
        .iter()
        .any(|key| plugins.contains_key(key))
    {
        return None;
    }
    // Any other value of `lock` is the loader's to refuse.
    match plugins.get_mut("lock") {
        None => {
            plugins.insert("lock", toml_edit::value(true));
        }
        Some(toml_edit::Item::Value(old)) if old.as_bool() == Some(false) => {
            let decor = old.decor().clone();
            *old = toml_edit::Value::from(true);
            *old.decor_mut() = decor;
        }
        Some(_) => return None,
    }
    Some(doc.to_string())
}

/// `text`, a raeva.toml, with `[plugins] lock = true`, each of `goals` in
/// `[plugins] goals`, `record` as `[plugins] record` when given, and
/// `[lock] maven = maven`, its comments, order and other keys as they were;
/// `None` when every value is already right, so that the file is not
/// written again in another spelling.
fn edit(
    text: &str,
    goals: &[String],
    record: Option<&[String]>,
    maven: &str,
) -> std::result::Result<Option<String>, String> {
    use toml_edit::{DocumentMut, Item, TableLike, Value};

    fn table<'a>(
        doc: &'a mut DocumentMut,
        key: &str,
    ) -> std::result::Result<&'a mut dyn TableLike, String> {
        doc.entry(key)
            .or_insert_with(toml_edit::table)
            .as_table_like_mut()
            .ok_or_else(|| format!("{key} is not a table, so raeva sync --build cannot set it"))
    }
    fn set(table: &mut dyn TableLike, key: &str, value: Value) {
        match table.get_mut(key) {
            Some(Item::Value(old)) => {
                let decor = old.decor().clone();
                *old = value;
                *old.decor_mut() = decor;
            }
            _ => {
                table.insert(key, Item::Value(value));
            }
        }
    }

    // What is added starts on a line of its own, after a last line without
    // a line break too.
    let ended = match (
        text.is_empty() || text.ends_with('\n'),
        text.contains("\r\n"),
    ) {
        (true, _) => text.to_string(),
        (false, true) => format!("{text}\r\n"),
        (false, false) => format!("{text}\n"),
    };
    let mut doc: DocumentMut = ended.parse().map_err(|error| format!("{error}"))?;
    let mut changed = !(doc.contains_key("plugins") && doc.contains_key("lock"));
    // A file of comments alone, such as a license header, holds them after
    // its last table, below the tables added here.
    if doc.is_empty() {
        let comments = doc.trailing().clone();
        doc.set_trailing("");
        let plugins = doc.entry("plugins").or_insert_with(toml_edit::table);
        if let Some(plugins) = plugins.as_table_mut() {
            plugins.decor_mut().set_prefix(comments);
        }
    }
    let plugins = table(&mut doc, "plugins")?;
    if plugins.get("lock").and_then(Item::as_bool) != Some(true) {
        set(plugins, "lock", Value::from(true));
        changed = true;
    }
    if !goals.is_empty() {
        let listed = plugins
            .entry("goals")
            .or_insert(toml_edit::value(toml_edit::Array::new()))
            .as_array_mut()
            .ok_or("plugins.goals is not an array, so raeva sync --build cannot add to it")?;
        for goal in goals {
            if !listed.iter().any(|item| item.as_str() == Some(goal)) {
                listed.push(goal.as_str());
                changed = true;
            }
        }
    }
    if let Some(record) = record {
        let listed = (plugins.get("record").and_then(Item::as_array))
            .map(|listed| listed.iter().map(|item| item.as_str()).collect::<Vec<_>>());
        if listed.as_deref() != Some(&record.iter().map(|t| Some(t.as_str())).collect::<Vec<_>>()) {
            set(
                plugins,
                "record",
                Value::from_iter(record.iter().map(String::as_str)),
            );
            changed = true;
        }
    }
    let lock = table(&mut doc, "lock")?;
    if lock.get("maven").and_then(Item::as_str) != Some(maven) {
        set(lock, "maven", Value::from(maven));
        changed = true;
    }
    Ok(changed.then(|| doc.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A named pipe swapped in for raeva.toml is left alone: opening it
    /// would wait for a writer.
    #[cfg(unix)]
    #[test]
    fn a_put_back_leaves_a_named_pipe_in_place_of_raeva_toml() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("raeva.toml");
        let made = std::process::Command::new("mkfifo").arg(&path).status();
        if !made.is_ok_and(|status| status.success()) {
            return;
        }
        let (done, ended) = std::sync::mpsc::channel();
        let fifo = path.clone();
        std::thread::spawn(move || {
            put_back_config(&fifo, Some(b"before"), b"after");
            let _ = done.send(());
        });
        let returned = ended.recv_timeout(std::time::Duration::from_secs(10));
        if returned.is_err() {
            // Let the blocked open go on, so the thread ends.
            let _ = std::fs::OpenOptions::new().write(true).open(&path);
        }
        assert!(returned.is_ok(), "the put-back waited on the pipe");
        assert!(!path.is_file());
    }

    /// A link swapped in for raeva.toml is left alone, also when the file
    /// it names holds the edit: putting back would replace or remove the
    /// link and leave that file as it is.
    #[cfg(unix)]
    #[test]
    fn a_put_back_leaves_a_link_in_place_of_raeva_toml() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("raeva.toml");
        let moved = dir.path().join("moved.toml");
        std::fs::write(&moved, b"after").unwrap();
        std::os::unix::fs::symlink(&moved, &path).unwrap();
        for before in [Some(&b"before"[..]), None] {
            put_back_config(&path, before, b"after");
            let meta = path.symlink_metadata();
            assert!(
                meta.is_ok_and(|meta| meta.file_type().is_symlink()),
                "{before:?}"
            );
            assert_eq!(std::fs::read(&moved).unwrap(), b"after");
        }
    }

    #[test]
    fn an_edit_keeps_comments_order_and_other_keys() {
        let text = "# project settings\n[lock]\njdks = [\"17\"] # the CI JDK\n\n\
                    [plugins]\n# locked on purpose\nlock = false # for now\ngoals = [\"a:b\"]\n";
        let goals = ["a:b".to_string(), "spotless:check".to_string()];
        let edited = edit(text, &goals, None, "3.9").unwrap().unwrap();
        assert_eq!(
            edited,
            "# project settings\n[lock]\njdks = [\"17\"] # the CI JDK\nmaven = \"3.9\"\n\n\
             [plugins]\n# locked on purpose\nlock = true # for now\n\
             goals = [\"a:b\", \"spotless:check\"]\n"
        );
        assert_eq!(edit(&edited, &goals, None, "3.9").unwrap(), None);
        let crlf = "[plugins]\r\nlock = true\r\n[lock]\r\nmaven = \"3.9\"";
        assert_eq!(edit(crlf, &[], None, "3.9").unwrap(), None);
    }

    /// A raeva.toml of a license header alone keeps it at the top.
    #[test]
    fn an_edit_of_comments_alone_keeps_them_first() {
        let header = "# Licensed under the Apache License, Version 2.0\n#\n";
        let edited = edit(header, &[], None, "3.9").unwrap().unwrap();
        assert_eq!(
            edited,
            format!("{header}[plugins]\nlock = true\n\n[lock]\nmaven = \"3.9\"\n")
        );
    }

    /// Whatever shape raeva.toml has, the edit parses, keeps each of its
    /// lines, and changes nothing a second time.
    #[test]
    fn an_edit_of_any_shape_of_file_keeps_its_lines() {
        for text in [
            "",
            "# licensed",
            "# licensed\n",
            "# a\r\n# b",
            "# a\r\n# b\r\n",
            "\u{feff}# licensed\n",
            "\u{feff}# licensed",
            "[plugins]",
            "[plugins]\n",
            "[plugins]\r\n",
            "# head\n[plugins]\n# tail",
            "[lock]\njdks = [\"17\"]",
            "[lock]\njdks = [\"17\"] # the CI JDK",
            "[plugins]\nlock = true\n[lock]\nmaven = \"3.8\"",
        ] {
            let goals = ["a:b".to_string()];
            let edited = edit(text, &goals, None, "3.9").unwrap().unwrap();
            let read: toml::Table = (edited.trim_start_matches('\u{feff}').parse())
                .unwrap_or_else(|error| panic!("{text:?} -> {edited:?}: {error}"));
            assert_eq!(read["plugins"]["lock"].as_bool(), Some(true), "{edited:?}");
            assert_eq!(read["lock"]["maven"].as_str(), Some("3.9"), "{edited:?}");
            let lines: Vec<&str> = (edited.trim_start_matches('\u{feff}').lines())
                .map(|line| line.trim_end_matches('\r'))
                .collect();
            for line in text.trim_start_matches('\u{feff}').lines() {
                let line = line.trim_end_matches('\r');
                assert!(
                    line.starts_with("maven =") || lines.contains(&line),
                    "{text:?} -> {edited:?} lost {line:?}"
                );
            }
            assert_eq!(
                edit(&edited, &goals, None, "3.9").unwrap(),
                None,
                "{text:?}"
            );
        }
    }

    #[test]
    fn a_recording_names_exactly_the_given_phases_and_goals_in_order() {
        let record = [
            "clean".to_string(),
            "package".to_string(),
            "a:b".to_string(),
        ];
        let text = "[plugins]\nlock = true\nrecord = [\"verify\"]\n";
        let edited = edit(text, &record[2..], Some(&record), "3.9")
            .unwrap()
            .unwrap();
        assert_eq!(
            edited,
            "[plugins]\nlock = true\nrecord = [\"clean\", \"package\", \"a:b\"]\ngoals = [\"a:b\"]\n\n\
             [lock]\nmaven = \"3.9\"\n"
        );
        assert_eq!(
            edit(&edited, &record[2..], Some(&record), "3.9").unwrap(),
            None
        );
    }

    /// A put-back that ran before the edit is written, as the signal
    /// watcher's may, leaves the file as it was.
    #[test]
    fn no_edit_is_written_after_its_put_back() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("raeva.toml");
        std::fs::write(&path, "before").unwrap();
        let edited = Edited::owed(path.clone(), Some(b"before".to_vec()), b"after".to_vec());
        put_back_once(&edited.put_back, &path, Some(b"before"), b"after");
        assert!(edited.write_after().is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "before");
        drop(edited);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "before");
    }

    #[test]
    fn an_empty_file_gets_both_tables() {
        assert_eq!(
            edit("", &[], None, "3.10").unwrap().as_deref(),
            Some("[plugins]\nlock = true\n\n[lock]\nmaven = \"3.10\"\n")
        );
        assert!(edit("plugins = 1\n", &[], None, "3.9").is_err());
    }

    #[test]
    fn phases_need_no_goal_and_options_are_refused() {
        let targets =
            |args: &[&str]| goals(&args.iter().map(|a| a.to_string()).collect::<Vec<_>>());
        assert_eq!(
            targets(&["clean", "test", "spotless:check", "test"]).unwrap(),
            ["spotless:check"]
        );
        assert!(targets(&["-Pci"]).is_err());
        assert!(targets(&["tset"]).is_err());
        assert!(targets(&["a:b:c:d:e"]).is_err());
        assert_eq!(
            targets(&["org.x:y-maven-plugin:1.0:run@one"]).unwrap(),
            ["org.x:y-maven-plugin:1.0:run@one"]
        );
    }
}

//! The Git merge conflicts a lock's text can hold.
//!
//! Git writes 7-character markers by default and longer ones under the
//! `conflict-marker-size` attribute or for the base of a recursive merge, so
//! a marker here is any run of 7 or more.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashSet};

use crate::error::LockError;
use crate::lock::{LockPlatform, Lockfile};

/// The versions of a text that Git merge conflicts split it into.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sides {
    /// No line of the text is a conflict marker.
    Clean,
    /// The text with each conflict replaced by our side, then by their
    /// side. A diff3 base belongs to neither.
    Conflicted {
        /// Our side.
        ours: String,
        /// Their side.
        theirs: String,
    },
    /// A marker, at this line counted from 1, that opens, splits or closes
    /// no conflict, or a conflict the text does not close.
    Malformed {
        /// The line of the marker, or one past the last line.
        line: usize,
    },
}

/// One side of a merge conflict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// The side of the branch merged into.
    Ours,
    /// The side of the branch merged in.
    Theirs,
}

impl std::fmt::Display for Side {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Ours => "our side",
            Self::Theirs => "their side",
        })
    }
}

/// The pins of each version of a lock that `text` holds: each side of its
/// merge conflicts, or the text itself, with no side, when it has none.
///
/// Each is a lockfile of artifact rows, support POMs and the modules' build
/// extension jars alone, read whatever its schema version: what
/// [`Lockfile::pinned_paths`], [`Lockfile::pinned_snapshots`] and
/// [`Lockfile::repinned_releases`] need of a lock that does not read whole.
/// It fails every check of a written lock and is never written. `Err` says
/// which version cannot be read and why: a part that is not TOML, a row
/// that does not decode or a conflict marker out of place, whose pins are
/// then lost.
pub fn recover_pins(text: &str) -> Result<Vec<(Option<Side>, Lockfile)>, String> {
    let versions = match own_sides(text) {
        Sides::Clean => vec![(None, text.replace("\r\n", "\n"))],
        Sides::Conflicted { ours, theirs } => {
            vec![(Some(Side::Ours), ours), (Some(Side::Theirs), theirs)]
        }
        Sides::Malformed { line } => {
            return Err(format!(
                "its merge conflict markers do not pair up at line {line}"
            ));
        }
    };
    read_pins(versions)
}

/// [`recover_pins`] of the two versions a merge conflict is between, as
/// whole texts, such as the ones git keeps in its index while a merge of
/// the file is in progress.
pub fn recover_pins_of(ours: &str, theirs: &str) -> Result<Vec<(Option<Side>, Lockfile)>, String> {
    let versions = [(Side::Ours, ours), (Side::Theirs, theirs)];
    read_pins((versions.into_iter()).map(|(side, text)| (Some(side), text.replace("\r\n", "\n"))))
}

fn read_pins(
    versions: impl IntoIterator<Item = (Option<Side>, String)>,
) -> Result<Vec<(Option<Side>, Lockfile)>, String> {
    (versions.into_iter())
        .map(|(side, text)| {
            let platforms = crate::codec::decode_pins(&text).map_err(|err| {
                let err = match err {
                    LockError::Toml { message, .. } => message,
                    err => err.to_string(),
                };
                match side {
                    Some(side) => format!("{side} of its merge conflict does not read: {err}"),
                    None => format!("its rows do not read: {err}"),
                }
            })?;
            if platforms.is_empty() {
                return Err(match side {
                    Some(side) => format!("{side} of its merge conflict has no platform"),
                    None => "it has no platform".to_string(),
                });
            }
            let mut pins = Lockfile::new();
            pins.platforms = platforms;
            Ok((side, pins))
        })
        .collect()
}

/// A file that two rows of the locks [`disagreements`] compares record
/// differently.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disagreement {
    /// The file's path below a Maven repository root.
    pub path: String,
    /// The index of the first lock and what it records: a digest, as
    /// `sha256 <hex>`, or `no POM`.
    pub first: (usize, String),
    /// The same for the second, which may be the same lock.
    pub second: (usize, String),
}

/// Each release file or timestamped snapshot build that rows of `locks`, in
/// one lock or across them, pin to other bytes by one algorithm, or that
/// one lock pins as a POM and another records as missing. Only
/// non-unique snapshot filenames, which can be redeployed, and POMs that
/// every lock pinning them marks [`crate::SupportPom::lost`] are left out.
pub fn disagreements(locks: &[&Lockfile]) -> Vec<Disagreement> {
    let held: HashSet<String> = (locks.iter())
        .flat_map(|lock| &lock.platforms)
        .flat_map(LockPlatform::pinned_files)
        .filter(|file| !matches!(file.row, crate::PinnedRow::Support(_, pin) if pin.lost))
        .map(|file| file.path())
        .collect();
    let mut seen: BTreeMap<(String, &'static str), (usize, String)> = BTreeMap::new();
    let mut found: BTreeMap<String, Disagreement> = BTreeMap::new();
    for (index, lock) in locks.iter().enumerate() {
        let platforms = &lock.platforms;
        let rows = platforms.iter().flat_map(|platform| &platform.artifacts);
        let mut records: Vec<(String, &'static str, String)> = Vec::new();
        for row in rows {
            for digest in &row.checksums {
                let algorithm = digest.algorithm().as_str();
                records.push((
                    row.repository_path(),
                    algorithm,
                    format!("{algorithm} {}", digest.hex()),
                ));
            }
            match &row.pom_sha256 {
                Some(pom) => {
                    records.push((row.pom_path(), "sha256", format!("sha256 {pom}")));
                    records.push((row.pom_path(), "pom", "a POM".to_string()));
                }
                None if !row.is_own_pom() => {
                    records.push((row.pom_path(), "pom", "no POM".to_string()));
                }
                None => {}
            }
        }
        for (path, jar) in lock.platforms.iter().flat_map(LockPlatform::extension_jars) {
            records.push((path, "sha256", format!("sha256 {}", jar.sha256)));
        }
        for platform in platforms {
            for (coord, pin) in &platform.support_poms {
                if let Some(path) = pin.repository_path(coord)
                    && (!pin.lost || held.contains(&path))
                {
                    records.push((path.clone(), "sha256", format!("sha256 {}", pin.sha256)));
                    records.push((path, "pom", "a POM".to_string()));
                }
            }
        }
        // A lock that pins a POM at a path says there is one, whatever row
        // was read without it.
        let pinned: BTreeSet<String> = (records.iter())
            .filter(|(_, kind, value)| *kind == "pom" && value == "a POM")
            .map(|(path, _, _)| path.clone())
            .collect();
        records.retain(|(path, kind, value)| {
            !(*kind == "pom" && value == "no POM" && pinned.contains(path))
        });
        for (path, kind, value) in records {
            if rv_maven_types::layout::is_mutable_snapshot_path(&path) || found.contains_key(&path)
            {
                continue;
            }
            match seen.entry((path.clone(), kind)) {
                Entry::Vacant(entry) => {
                    entry.insert((index, value));
                }
                Entry::Occupied(entry) if entry.get().1 != value => {
                    let first = entry.get().clone();
                    found.insert(
                        path.clone(),
                        Disagreement {
                            path,
                            first,
                            second: (index, value),
                        },
                    );
                }
                Entry::Occupied(_) => {}
            }
        }
    }
    found.into_values().collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Marker {
    Open,
    Base,
    Split,
    Close,
}

/// The kind and length of the conflict marker `line` is: 7 or more of one
/// marker character, then the end of the line or a space and a label.
fn marker(line: &str) -> Option<(Marker, usize)> {
    let kind = match line.as_bytes().first()? {
        b'<' => Marker::Open,
        b'|' => Marker::Base,
        b'=' => Marker::Split,
        b'>' => Marker::Close,
        _ => return None,
    };
    let first = line.as_bytes()[0];
    let size = line.bytes().take_while(|&byte| byte == first).count();
    let rest = &line[size..];
    (size >= 7 && (rest.is_empty() || rest.starts_with(' '))).then_some((kind, size))
}

/// The highest top-level `schema_version` above this raeva's that `text`
/// declares, on either side of a merge conflict, or, when its markers do
/// not pair up, in any part between them. A part that does not parse
/// declares the ones its lines before the first table set.
pub fn newer_schema(text: &str) -> Option<u32> {
    let versions = match sides(text) {
        Sides::Clean => vec![text.to_string()],
        Sides::Conflicted { ours, theirs } => vec![ours, theirs],
        Sides::Malformed { .. } => (text.lines().collect::<Vec<_>>())
            .split(|line| marker(line).is_some())
            .map(|part| part.join("\n"))
            .collect(),
    };
    (versions.iter())
        .filter_map(|side| match side.parse::<toml::Table>() {
            Ok(table) => u32::try_from(table.get("schema_version")?.as_integer()?).ok(),
            Err(_) => (side.lines())
                .take_while(|line| !line.trim_start().starts_with('['))
                .filter_map(schema_line)
                .max(),
        })
        .filter(|&found| found > crate::LOCKFILE_SCHEMA_VERSION)
        .max()
}

/// The version a `schema_version = <integer>` line sets.
fn schema_line(line: &str) -> Option<u32> {
    let value = (line
        .trim_start()
        .strip_prefix("schema_version")?
        .trim_start())
    .strip_prefix('=')?;
    let value = value.split_once('#').map_or(value, |(value, _)| value);
    value.trim().parse().ok()
}

/// The first line, counted from 1, that is a conflict marker.
pub(crate) fn first_marker_line(text: &str) -> Option<usize> {
    text.lines()
        .position(|line| marker(line).is_some())
        .map(|index| index + 1)
}

/// Split `text` into the versions its merge conflicts hold. A conflict opens
/// with `<`, may hold a diff3 base after `|`, splits at `=` and closes with
/// `>`, all of one length; a marker of another length inside it is a line
/// of the conflict.
pub fn sides(text: &str) -> Sides {
    match split(text) {
        Ok(Some([ours, theirs])) => Sides::Conflicted {
            ours: joined(&ours),
            theirs: joined(&theirs),
        },
        Ok(None) => Sides::Clean,
        Err(line) => Sides::Malformed { line },
    }
}

/// [`sides`], with each row that pins files left out of a side where a
/// conflict cuts it. Git merged the lines outside the conflicts from
/// either branch, so a row whose lines come from inside and outside a
/// conflict may pair one branch's coordinate with the other's digest. A
/// module so cut keeps no build extension jars. A row wholly outside the
/// conflicts is the merge's own text and goes to both sides.
pub fn own_sides(text: &str) -> Sides {
    match split(text) {
        Ok(Some([ours, theirs])) => Sides::Conflicted {
            ours: joined(&uncut(ours)),
            theirs: joined(&uncut(theirs)),
        },
        Ok(None) => Sides::Clean,
        Err(line) => Sides::Malformed { line },
    }
}

/// A line of one side of a merge conflict, and whether it is inside a
/// conflict, which gives it to that side alone.
type SideLine<'a> = (&'a str, bool);

fn joined(lines: &[SideLine<'_>]) -> String {
    let mut text = String::new();
    for (line, _) in lines {
        text.push_str(line);
        text.push('\n');
    }
    text
}

/// The rows of `text` that pin files and that one of its merge conflicts
/// cuts, in our side and then in theirs, each as `<row> in <side>`: the
/// artifact rows, support POMs and modules with build extension jars that
/// [`own_sides`] leaves out of a side. Each holds pins of one branch that
/// the side read without it lacks, so where two branches pin other bytes
/// for a file, or one a POM and the other none, these rows may be the
/// only place the text says so.
pub fn cut_rows(text: &str) -> Vec<String> {
    let Ok(Some(sides)) = split(text) else {
        return Vec::new();
    };
    let mut cut = Vec::new();
    for (side, lines) in [Side::Ours, Side::Theirs].into_iter().zip(sides) {
        for (name, row) in rows(lines) {
            let pins = match name.as_str() {
                "platforms.artifacts" | "platforms.support_poms" => true,
                "platforms.modules" => row.iter().any(|(line, _)| key(line) == Some("extensions")),
                _ => false,
            };
            if pins && is_cut(&row) {
                cut.push(format!("{} in {side}", row_name(&row)));
            }
        }
    }
    cut
}

/// The key `line` sets, if it sets one.
fn key(line: &str) -> Option<&str> {
    let (key, _) = line.split_once('=')?;
    let key = key.trim();
    (!key.is_empty() && !key.starts_with('[')).then_some(key)
}

/// What a row names itself by: a support POM's coordinate, a module's path
/// or an artifact row's coordinate.
fn row_name(row: &[SideLine<'_>]) -> String {
    let value = |name: &str| {
        row.iter().find_map(|(line, _)| {
            let value = line.split_once('=')?.1.trim();
            (key(line) == Some(name)).then(|| value.trim_matches('"').to_string())
        })
    };
    match [
        value("coordinate"),
        value("path"),
        value("group"),
        value("artifact"),
        value("version"),
    ] {
        [Some(coordinate), ..] => format!("the support POM {coordinate}"),
        [_, Some(path), ..] => format!("the module {path}"),
        [_, _, Some(group), Some(artifact), Some(version)] => {
            format!("the row of {group}:{artifact}:{version}")
        }
        _ => "an artifact row".to_string(),
    }
}

/// Whether some of `row`'s lines other than blank ones are inside a
/// conflict and some outside.
fn is_cut(row: &[SideLine<'_>]) -> bool {
    let mut kinds = (row.iter())
        .filter(|(line, _)| !line.trim().is_empty())
        .map(|(_, inside)| *inside);
    let first = kinds.next();
    first.is_some_and(|first| kinds.any(|inside| inside != first))
}

/// `lines` without the rows a conflict cuts: the artifact rows, support
/// POMs and modules whose lines other than blank ones are not all inside a
/// conflict or all outside. A module keeps its table header.
fn uncut(lines: Vec<SideLine<'_>>) -> Vec<SideLine<'_>> {
    let mut kept = Vec::new();
    for (name, row) in rows(lines) {
        let cut = is_cut(&row);
        match name.as_str() {
            "platforms.artifacts" | "platforms.support_poms" if cut => {}
            "platforms.modules" if cut => kept.extend(row.into_iter().take(1)),
            _ => kept.extend(row),
        }
    }
    kept
}

/// `lines` as rows, by the dotted name of the table that opens each.
fn rows(lines: Vec<SideLine<'_>>) -> Vec<(String, Vec<SideLine<'_>>)> {
    // Rows by the dotted name of the table that opens them; a header that
    // extends it, as an artifact row's `coordinate` and `checksums` do,
    // continues the row, but the tables a platform holds are rows of their
    // own.
    let mut rows: Vec<(String, Vec<SideLine<'_>>)> = vec![(String::new(), Vec::new())];
    let mut in_string = false;
    for line in lines {
        let name = (!in_string).then(|| header(line.0)).flatten();
        if line.0.matches("\"\"\"").count() % 2 == 1 {
            in_string = !in_string;
        }
        if let Some(name) = name {
            let current = &rows.last().expect("a row").0;
            let extends = current != "platforms"
                && !current.is_empty()
                && name
                    .strip_prefix(current.as_str())
                    .is_some_and(|rest| rest.starts_with('.'));
            if !extends {
                rows.push((name.to_string(), Vec::new()));
            }
        }
        rows.last_mut().expect("a row").1.push(line);
    }
    rows
}

/// The dotted name of the table or array of tables that `line` opens.
fn header(line: &str) -> Option<&str> {
    let line = line.trim();
    let inner = (line
        .strip_prefix("[[")
        .and_then(|rest| rest.strip_suffix("]]")))
    .or_else(|| {
        line.strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
    })?;
    Some(inner.trim())
}

/// The lines of each side of `text`'s merge conflicts, `None` when it has
/// none, or the line of a marker out of place.
fn split(text: &str) -> Result<Option<[Vec<SideLine<'_>>; 2]>, usize> {
    #[derive(Clone, Copy)]
    enum In {
        Both,
        Ours(usize),
        Base(usize),
        Theirs(usize),
    }
    let (mut ours, mut theirs) = (Vec::new(), Vec::new());
    let (mut state, mut conflicted, mut lines) = (In::Both, false, 0);
    for line in text.lines() {
        lines += 1;
        let next = match (state, marker(line)) {
            (In::Both, Some((Marker::Open, size))) => Some(In::Ours(size)),
            (In::Both, Some(_)) => return Err(lines),
            (In::Ours(open), Some((Marker::Base, size))) if size == open => Some(In::Base(open)),
            (In::Ours(open) | In::Base(open), Some((Marker::Split, size))) if size == open => {
                Some(In::Theirs(open))
            }
            (In::Theirs(open), Some((Marker::Close, size))) if size == open => Some(In::Both),
            (In::Ours(open) | In::Base(open) | In::Theirs(open), Some((_, size)))
                if size == open =>
            {
                return Err(lines);
            }
            _ => None,
        };
        if let Some(next) = next {
            conflicted = true;
            state = next;
            continue;
        }
        let (to_ours, to_theirs) = match state {
            In::Both => (true, true),
            In::Ours(_) => (true, false),
            In::Base(_) => (false, false),
            In::Theirs(_) => (false, true),
        };
        let inside = !matches!(state, In::Both);
        for (side, keep) in [(&mut ours, to_ours), (&mut theirs, to_theirs)] {
            if keep {
                side.push((line, inside));
            }
        }
    }
    match state {
        In::Both if conflicted => Ok(Some([ours, theirs])),
        In::Both => Ok(None),
        _ => Err(lines + 1),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Disagreement, Side, Sides, cut_rows, disagreements, first_marker_line, recover_pins, sides,
    };
    use crate::test_lock::{linux_lock, lock, locked_platform, package, set_support_pom};

    fn conflicted(ours: &str, theirs: &str) -> Sides {
        Sides::Conflicted {
            ours: ours.to_string(),
            theirs: theirs.to_string(),
        }
    }

    /// A newer schema stops a sync even when its text does not parse, so
    /// not even `--update` replaces it.
    #[test]
    fn a_newer_schema_is_found_in_a_text_that_does_not_parse() {
        let newer = crate::LOCKFILE_SCHEMA_VERSION + 1;
        let line = format!("schema_version = {newer} # a comment\n");
        for text in [
            format!("{line}{line}"),
            format!("{line}not toml\n"),
            format!("=======\n{line}"),
            format!("<<<<<<< ours\n{line}"),
            format!("<<<<<<< ours\nschema_version = 12\n[[platforms]]\n=======\n{line}"),
            format!(
                "<<<<<<< ours\nschema_version = 12\n[[platforms]]\nx = 1\n=======\n{line}{line}"
            ),
        ] {
            assert_eq!(super::newer_schema(&text), Some(newer), "{text:?}");
        }
        let current = format!("schema_version = {}\n", crate::LOCKFILE_SCHEMA_VERSION);
        let nested = format!("{current}not toml\n[x]\n{line}");
        assert_eq!(super::newer_schema(&nested), None);
    }

    #[test]
    fn each_side_keeps_the_lines_outside_the_conflicts() {
        let text = "a\n<<<<<<< HEAD\nb\n=======\nc\n>>>>>>> topic\nd\n";
        assert_eq!(sides(text), conflicted("a\nb\nd\n", "a\nc\nd\n"));
        let diff3 = "a\n<<<<<<< HEAD\nb\n||||||| base\nx\n=======\nc\n>>>>>>> topic\n";
        assert_eq!(sides(diff3), conflicted("a\nb\n", "a\nc\n"));
        assert_eq!(sides("a\n=====\nb\n"), Sides::Clean);
        assert_eq!(first_marker_line("a\n=====\n<<<<<<<x\n"), None);
    }

    /// Git writes longer markers under `conflict-marker-size`, and a
    /// recursive merge's base can hold markers of another length, which are
    /// lines of the conflict.
    #[test]
    fn markers_of_any_length_from_seven_split_a_conflict() {
        let long = "<<<<<<<<< HEAD\nb\n=========\nc\n>>>>>>>>> topic\n";
        assert_eq!(sides(long), conflicted("b\n", "c\n"));
        assert_eq!(first_marker_line(long), Some(1));
        let nested = "<<<<<<< HEAD\nb\n||||||| base\n<<<<<<<<< x\n=========\n\
                      >>>>>>>>> y\n=======\nc\n>>>>>>> topic\n";
        assert_eq!(sides(nested), conflicted("b\n", "c\n"));
        let inner = "<<<<<<<<< HEAD\n=======\n=========\nc\n>>>>>>>>> topic\n";
        assert_eq!(sides(inner), conflicted("=======\n", "c\n"));
    }

    #[test]
    fn a_marker_out_of_place_or_a_conflict_left_open_is_malformed() {
        for (text, line) in [
            ("a\n=======\n", 2),
            ("a\n>>>>>>> topic\n", 2),
            ("<<<<<<< HEAD\nb\n>>>>>>> topic\n", 3),
            ("<<<<<<< HEAD\nb\n=======\n<<<<<<< again\n", 4),
            ("<<<<<<< HEAD\nb\n=======\nc\n", 5),
        ] {
            assert_eq!(sides(text), Sides::Malformed { line }, "{text:?}");
        }
        assert_eq!(
            sides("a\r\n<<<<<<< HEAD\r\nb\r\n=======\r\nc\r\n>>>>>>> topic\r\n"),
            conflicted("a\nb\n", "a\nc\n")
        );
    }

    /// `text` with the checksums of its first row left out.
    fn unpinned(text: &str) -> String {
        let start = text.find("[[platforms.artifacts.checksums]]").unwrap();
        let end = start + text[start..].find("\n\n").unwrap() + 2;
        let text = format!("{}{}", &text[..start], &text[end..]);
        text.replacen(
            "[[platforms.artifacts]]\n",
            "[[platforms.artifacts]]\nchecksums = []\n",
            1,
        )
    }

    /// Each side keeps its rows' pins, read without the checks a whole lock
    /// passes, and a side with an unreadable or unpinned row, no platform
    /// or no module is lost.
    #[test]
    fn the_pins_of_each_side_are_recovered() {
        let ours = linux_lock("1.0", 'a').to_toml().unwrap();
        let theirs = linux_lock("2.0", 'b').to_toml().unwrap();
        let both = format!("<<<<<<< ours\n{ours}=======\n{theirs}>>>>>>> theirs\n");
        let versions = recover_pins(&both).unwrap();
        let sides: Vec<_> = versions.iter().map(|(side, _)| *side).collect();
        assert_eq!(sides, [Some(Side::Ours), Some(Side::Theirs)]);
        let paths = |index: usize| {
            let mut paths: Vec<String> = versions[index].1.pinned_paths().into_keys().collect();
            paths.sort();
            paths
        };
        assert_eq!(
            paths(1),
            ["com/example/a/2.0/a-2.0.jar", "com/example/a/2.0/a-2.0.pom"]
        );
        // Modules and inputs are not read, so a side that breaks them keeps
        // its pins.
        let broken = theirs.replace("com.example:a:2.0", "com.example:a:9.9");
        let pins = recover_pins(&broken).unwrap();
        assert_eq!(pins[0].0, None);
        assert!(pins[0].1.check().is_err());
        assert_eq!(pins[0].1.pinned_paths().len(), 2);

        let mut parent = linux_lock("1.0", 'a');
        set_support_pom(&mut parent, "com.example:parent:1.0", '7');
        let parent = parent.to_toml().unwrap();
        let row = "coordinate = \"com.example:parent:1.0\"\n";
        assert!(parent.contains(row), "{parent}");
        let stamp = "snapshot = { timestamp = \"20240101.010101\", build_number = 1 }\n";
        for (text, lost) in [
            (
                parent.replace(row, "coordinate = \"com.example:parent:1.0:extra\"\n"),
                "its rows do not read: invalid lockfile: support POM coordinate \
                 \"com.example:parent:1.0:extra\" must be 'group:artifact:version'",
            ),
            (
                parent.replace(row, &format!("{row}{stamp}")),
                "its rows do not read: invalid lockfile: support POM 'com.example:parent:1.0' \
                 on platform 'linux-x86_64' records a snapshot build",
            ),
            (
                ours.replace(
                    "[[platforms.modules]]\n",
                    "[[platforms.modules]]\nextensions = 1\n",
                ),
                "its rows do not read: invalid lockfile: a module on platform 'linux-x86_64' \
                 must be a table whose extensions are a string",
            ),
            (
                format!("<<<<<<< ours\n{ours}=======\nnot toml\n>>>>>>> theirs\n"),
                "their side of its merge conflict does not read",
            ),
            (
                format!("<<<<<<< ours\n{ours}=======\nschema_version = 8\n>>>>>>> theirs\n"),
                "their side of its merge conflict has no platform",
            ),
            (
                ours.replace(
                    "[[platforms.artifacts]]\n",
                    "[[platforms.artifacts]]\nextra = 1\n",
                ),
                "its rows do not read: unknown field `extra`",
            ),
            (
                format!("{ours}=======\n"),
                "its merge conflict markers do not pair up at line",
            ),
            (
                ours[..ours.find("[[platforms.modules]]").unwrap()].to_string(),
                "its rows do not read: invalid lockfile: a platform graph lists no module",
            ),
            (
                unpinned(&ours),
                "its rows do not read: invalid lockfile: artifact 'com.example:a:1.0:jar' has \
                 no sha256 checksum",
            ),
        ] {
            let err = recover_pins(&text).unwrap_err();
            assert!(err.starts_with(lost), "{lost}: {err}");
        }
    }

    /// A module's build extension jar pins its bytes outside the rows, so
    /// each side keeps it and two sides that pin other bytes disagree.
    #[test]
    fn a_build_extension_jar_keeps_its_pin() {
        let side = |digest: char| {
            let mut lock = linux_lock("1.0", 'a');
            lock.platforms[0].modules[0].extensions = vec![crate::ExtensionJar {
                gav: rv_maven_types::Gav::new("t", "ext", "2"),
                classifier: None,
                sha256: digest.to_string().repeat(64).parse().unwrap(),
                role: crate::ExtensionRole::Build,
            }];
            lock.to_toml().unwrap()
        };
        let both = format!(
            "<<<<<<< ours\n{}=======\n{}>>>>>>> theirs\n",
            side('c'),
            side('d')
        );
        let versions = recover_pins(&both).unwrap();
        let (pin, _) = &versions[0].1.pinned_paths()["t/ext/2/ext-2.jar"];
        assert_eq!(pin.as_str(), "c".repeat(64));
        let locks: Vec<_> = versions.iter().map(|(_, lock)| lock).collect();
        assert_eq!(disagreements(&locks)[0].path, "t/ext/2/ext-2.jar");
    }

    /// A conflict that cuts a row of pins names it in the side it cuts:
    /// one branch dropped the row's POM and the other changed its bytes,
    /// and only that side's lines inside the conflict say which.
    #[test]
    fn a_row_a_conflict_cuts_is_named() {
        let text = linux_lock("1.0", 'a').to_toml().unwrap();
        let pom = format!("pom_sha256 = \"{}\"\n", "7".repeat(64));
        assert!(text.contains(&pom), "{text}");
        let other = format!("pom_sha256 = \"{}\"\n", "8".repeat(64));
        let lost = text.replace(
            &pom,
            &format!("<<<<<<< ours\n=======\n{other}>>>>>>> theirs\n"),
        );
        assert_eq!(
            cut_rows(&lost),
            ["the row of com.example:a:1.0 in their side"]
        );
        let swapped = text.replace(
            &pom,
            &format!("<<<<<<< ours\n{other}=======\n>>>>>>> theirs\n"),
        );
        assert_eq!(
            cut_rows(&swapped),
            ["the row of com.example:a:1.0 in our side"]
        );
        let whole = format!(
            "<<<<<<< ours\n{text}=======\n{}>>>>>>> theirs\n",
            text.replace(&pom, &other)
        );
        assert!(cut_rows(&whole).is_empty());
        assert!(cut_rows(&text).is_empty());
        // A module's build extension jars pin files; its packages do not.
        let mut extended = linux_lock("1.0", 'a');
        extended.platforms[0].modules[0].extensions = vec![crate::ExtensionJar {
            gav: rv_maven_types::Gav::new("t", "ext", "2"),
            classifier: None,
            sha256: "c".repeat(64).parse().unwrap(),
            role: crate::ExtensionRole::Build,
        }];
        let extended = extended.to_toml().unwrap();
        let jar = format!("extensions = \"t:ext:2\\t{}\"\n", "c".repeat(64));
        assert!(extended.contains(&jar), "{extended}");
        let other = jar.replace(&"c".repeat(64), &"d".repeat(64));
        let cut = extended.replace(
            &jar,
            &format!("<<<<<<< ours\n{jar}=======\n{other}>>>>>>> theirs\n"),
        );
        assert_eq!(cut_rows(&cut).len(), 2, "{cut}");
        assert!(cut_rows(&cut)[0].starts_with("the module "), "{cut:?}");
    }

    #[test]
    fn rows_that_pin_one_file_two_ways_disagree() {
        let path = "com/example/a/1.0/a-1.0.jar";
        let (good, other) = (linux_lock("1.0", 'a'), linux_lock("1.0", 'b'));
        let found = disagreements(&[&good, &good, &other]);
        assert_eq!(
            found,
            [Disagreement {
                path: path.to_string(),
                first: (0, format!("sha256 {}", "a".repeat(64))),
                second: (2, format!("sha256 {}", "b".repeat(64))),
            }]
        );
        // Two rows of one lock, a SHA-1 beside the pin and a POM recorded
        // as missing.
        let mut both = good.clone();
        both.platforms.extend(other.platforms.clone());
        assert_eq!(disagreements(&[&both])[0].second.0, 0);
        let sha1 = |digest: char| {
            let mut lock = linux_lock("1.0", 'a');
            lock.platforms[0].artifacts[0].checksums.push(
                rv_maven_types::Digest::parse("sha1", &digest.to_string().repeat(40)).unwrap(),
            );
            lock
        };
        assert_eq!(disagreements(&[&sha1('d'), &sha1('e')])[0].path, path);
        assert!(disagreements(&[&sha1('d'), &good]).is_empty());
        let mut missing = good.clone();
        missing.platforms[0].artifacts[0].pom_sha256 = None;
        let found = disagreements(&[&good, &missing]);
        assert_eq!(found[0].path, "com/example/a/1.0/a-1.0.pom");
        assert_eq!(found[0].second.1, "no POM");
        let mut support = lock(vec![locked_platform("linux-x86_64", Vec::new(), '7')]);
        set_support_pom(&mut support, "com.example:a:1.0", '7');
        assert_eq!(disagreements(&[&support, &missing])[0].first.1, "a POM");
        // A row read without a POM beside a support POM the same lock pins
        // at its path, as Maven's local repository holds it, in one lock and
        // in two that say the same.
        let mut beside = missing.clone();
        set_support_pom(&mut beside, "com.example:a:1.0", '7');
        assert!(disagreements(&[&beside]).is_empty());
        assert!(disagreements(&[&beside, &beside]).is_empty());
        assert_eq!(disagreements(&[&beside, &missing])[0].second.1, "no POM");
        // A POM only a losing node read decides nothing, whatever bytes or
        // presence another lock records, unless one pins it as more.
        let lost = |digest| {
            let mut lock = good.clone();
            set_support_pom(&mut lock, "com.example:b:1.0", digest);
            for platform in &mut lock.platforms {
                platform
                    .support_poms
                    .values_mut()
                    .for_each(|pin| pin.lost = true);
            }
            lock
        };
        assert!(disagreements(&[&lost('c'), &lost('d')]).is_empty());
        let mut strict = good.clone();
        set_support_pom(&mut strict, "com.example:b:1.0", 'e');
        assert_eq!(
            disagreements(&[&lost('c'), &strict])[0].path,
            "com/example/b/1.0/b-1.0.pom"
        );
        // A non-unique snapshot filename can be redeployed.
        let snapshot = |digest| {
            let packages = vec![package("a", "1.0-SNAPSHOT", digest)];
            lock(vec![locked_platform("linux-x86_64", packages, '7')])
        };
        assert!(disagreements(&[&snapshot('a'), &snapshot('b')]).is_empty());
    }

    /// A lock of rows `(artifact, version, digest, POM digest)`, a POM digest
    /// `-` for a row read without its POM, and support POMs `(coordinate,
    /// digest, lost)`, as raeva writes it.
    fn rows_lock(rows: &[(&str, &str, char, char)], poms: &[(&str, char, bool)]) -> String {
        let packages = (rows.iter())
            .map(|&(artifact, version, digest, pom)| {
                let mut row = package(artifact, version, digest);
                row.pom_sha256 = (pom != '-').then(|| pom.to_string().repeat(64).parse().unwrap());
                row
            })
            .collect();
        let mut platform = locked_platform("linux-x86_64", Vec::new(), '7');
        platform.artifacts = packages;
        platform.modules = super::super::lock::LockPlatform::single_module(
            platform.platform.clone(),
            rv_maven_types::Gav::new("com.example", "root", "1"),
            "jar",
            platform.artifacts.clone(),
        )
        .modules;
        let mut written = lock(vec![platform]);
        for &(coordinate, digest, lost) in poms {
            set_support_pom(&mut written, coordinate, digest);
            for platform in &mut written.platforms {
                platform.support_poms.get_mut(coordinate).unwrap().lost = lost;
            }
        }
        written.to_toml().unwrap()
    }

    /// Git's merge of `ours` and `theirs` from `base` in `style`, `None`
    /// when it has no conflict.
    fn merged(
        dir: &std::path::Path,
        style: &str,
        [base, ours, theirs]: [&str; 3],
    ) -> Option<String> {
        for (name, text) in [("base", base), ("ours", ours), ("theirs", theirs)] {
            std::fs::write(dir.join(name), text).unwrap();
        }
        let mut command = std::process::Command::new("git");
        command.current_dir(dir).args(["merge-file", "-p"]);
        if !style.is_empty() {
            command.arg(style);
        }
        let out = command.args(["ours", "base", "theirs"]).output().unwrap();
        assert!(out.status.code().is_some_and(|code| code >= 0), "{out:?}");
        (out.status.code() != Some(0)).then(|| String::from_utf8(out.stdout).unwrap())
    }

    /// What `lock` records of the file at `path`: the digest it pins, or
    /// that a row was read without the POM there.
    fn record(lock: &crate::Lockfile, path: &str) -> Option<String> {
        if let Some((digest, _)) = lock.pinned_paths().get(path) {
            return Some(digest.to_string());
        }
        let rows = (lock.platforms.iter()).flat_map(|platform| &platform.artifacts);
        rows.filter(|row| row.pom_sha256.is_none() && row.pom_path() == path)
            .map(|_| "no POM".to_string())
            .next()
    }

    // Keep each Git marker style independently runnable. Each one starts
    // a process for every ordered pair, which is expensive on Windows.
    #[test]
    fn git_merge_preserves_pins() {
        check_merged_pins("");
    }

    #[test]
    fn git_merge_preserves_pins_diff3() {
        check_merged_pins("--diff3");
    }

    #[test]
    fn git_merge_preserves_pins_zdiff3() {
        check_merged_pins("--zdiff3");
    }

    /// Whatever text git's merge of two locks writes, unless a conflict
    /// cuts a row that pins files, each side read from it pins only what
    /// one of the two locks pins, and the sides disagree only where the two
    /// locks pin other bytes for one file. Where the two locks pin other
    /// bytes for a file, or one a POM and the other none, the sides
    /// disagree on it too, or git merged the lines of that file's row
    /// outside the conflicts, so both sides read it alike, as from a merge
    /// with no conflict.
    fn check_merged_pins(style: &str) {
        type Rows = Vec<(&'static str, &'static str, char, char)>;
        type Poms = Vec<(&'static str, char, bool)>;
        let base: (Rows, Poms) = (
            vec![
                ("lib", "1", '1', 'a'),
                ("other", "1", '2', 'b'),
                ("x", "1", '3', 'c'),
            ],
            vec![
                ("com.example:par:1", 'd', false),
                ("com.example:lib:0.9", 'e', true),
            ],
        );
        let edits: Vec<fn(&mut Rows, &mut Poms)> = vec![
            |rows, _| rows[0] = ("lib", "2", '4', 'f'),
            |rows, _| rows.push(("d2", "1", '5', '9')),
            |rows, _| rows.insert(0, ("aa", "1", '6', '8')),
            |rows, _| rows.retain(|row| row.0 != "other"),
            |rows, _| rows[1] = ("other", "2", '7', '0'),
            |rows, _| rows.last_mut().unwrap().2 = '9',
            |_, poms| poms[0].1 = '1',
            |_, poms| poms.push(("com.example:par:2", '2', false)),
            |_, poms| poms[1].2 = false,
            |_, poms| {
                poms.remove(1);
            },
            |rows, _| rows[1].3 = '-',
            |rows, _| rows[1].3 = 'e',
            |rows, _| rows[1].2 = 'e',
        ];
        let mut versions: Vec<(Rows, Poms)> = Vec::new();
        for (index, edit) in edits.iter().enumerate() {
            for second in [None]
                .into_iter()
                .chain((index + 1..edits.len()).step_by(3).map(Some))
            {
                let (mut rows, mut poms) = base.clone();
                edit(&mut rows, &mut poms);
                if let Some(second) = second {
                    edits[second](&mut rows, &mut poms);
                }
                versions.push((rows, poms));
            }
        }
        let versions: Vec<_> = versions
            .iter()
            .map(|(rows, poms)| {
                let text = rows_lock(rows, poms);
                let lock = crate::Lockfile::from_toml(&text).unwrap();
                let pins = lock
                    .pinned_paths()
                    .into_iter()
                    .map(|(path, (digest, _))| (path, digest.to_string()))
                    .collect::<std::collections::BTreeMap<_, _>>();
                (text, lock, pins)
            })
            .collect();
        let dir = tempfile::tempdir().unwrap();
        let base = rows_lock(&base.0, &base.1);
        let mut conflicts = 0;
        for (ours, left, a) in &versions {
            for (theirs, right, b) in &versions {
                let Some(merge) = merged(dir.path(), style, [&base, ours, theirs]) else {
                    continue;
                };
                conflicts += 1;
                if !cut_rows(&merge).is_empty() {
                    continue;
                }
                let sides = recover_pins(&merge).unwrap_or_else(|err| panic!("{err}\n{merge}"));
                for (side, lock) in &sides {
                    for (path, (digest, _)) in lock.pinned_paths() {
                        let digest = digest.to_string();
                        assert!(
                            a.get(&path) == Some(&digest) || b.get(&path) == Some(&digest),
                            "{side:?} pins {path} {digest}, which neither lock does:\n{merge}"
                        );
                    }
                }
                let locks: Vec<&crate::Lockfile> = sides.iter().map(|(_, lock)| lock).collect();
                let found = disagreements(&locks);
                for found in &found {
                    let (one, other) = (a.get(&found.path), b.get(&found.path));
                    assert!(
                        one.is_some() && other.is_some() && one != other,
                        "{found:?}, though the locks agree:\n{merge}"
                    );
                }
                for real in disagreements(&[left, right]) {
                    let read = [&sides[0].1, &sides[1].1].map(|lock| record(lock, &real.path));
                    assert!(
                        found.iter().any(|found| found.path == real.path)
                            || (read[0].is_some() && read[0] == read[1]),
                        "the locks disagree on {}, the sides read {read:?}:\n{merge}",
                        real.path
                    );
                }
            }
        }
        assert!(conflicts > 100, "{conflicts}");
    }
}

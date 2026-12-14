//! The user's arguments as the commands and messages raeva prints show
//! them. A command to paste repeats what the run was given, but no part
//! that may be a secret: [`shown_args`] reads the arguments as raeva or
//! Maven reads them and shows each part by what it is, never by where it
//! is or how it is spelled.

use super::WITHHELD;
pub(crate) use rv_config::maven_config::shown_unknown;

/// The program that reads the arguments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reader {
    Raeva,
    Maven,
}

/// A part of the user's arguments that [`shown_args`] shows as given, for
/// its caller to change or leave out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Part<'a> {
    /// An option: raeva's by its id, Maven's by its short name where it has
    /// one.
    Name(&'a str),
    /// The value of the option of that name.
    Value(&'a str, &'a str),
}

/// `args` as a command to paste shows them, read as `reader` reads them:
/// each option's value as [`shown_value`] shows it, each other argument as
/// [`shown_argument`] and each option the reader does not know as
/// [`shown_unknown`]. `edit` gets each option and each value shown as
/// given, and returns its text, or `None` to leave it out. `None` where
/// the arguments cannot be shown: Maven's with a quote, which `mvn` joins
/// across them.
pub(crate) fn shown_args(
    reader: Reader,
    args: &[String],
    mut edit: impl FnMut(Part<'_>) -> Option<String>,
) -> Option<Vec<String>> {
    match reader {
        Reader::Raeva => Some(shown_raeva(args, &mut edit, &mut Vec::new())),
        Reader::Maven => {
            rv_config::maven_config::shown_args(args, |part| maven_part(part, &mut edit))
        }
    }
}

/// `part` of Maven's arguments as [`shown_args`] shows it.
fn maven_part(
    part: rv_config::maven_config::MavenPart<'_>,
    edit: &mut dyn FnMut(Part<'_>) -> Option<String>,
) -> Option<String> {
    use rv_config::maven_config::MavenPart;
    match part {
        MavenPart::Name(name) => edit(Part::Name(name)),
        MavenPart::Value(name, value) => {
            shown_value(Reader::Maven, name, value).or_else(|| edit(Part::Value(name, value)))
        }
        MavenPart::Argument(word) => Some(shown_argument(word)),
        MavenPart::Unknown(word) => Some(shown_unknown(word)),
    }
}

/// How a command to paste shows `value`, the value of the option `name`
/// of `reader`: `None` where as given. A `-D` value only where it is
/// `true` or `false`, as no rule on a name or on the shape of a value
/// tells a secret apart; never a password Maven encrypts; a phase or goal
/// as [`shown_argument`]; and any other value but one that may hold a
/// password or a signature, as a URL's user info or query does.
pub(crate) fn shown_value(reader: Reader, name: &str, value: &str) -> Option<String> {
    match (reader, name) {
        (Reader::Maven, "D") | (Reader::Raeva, "defines") => shown_define(value),
        (Reader::Maven, "emp" | "ep") => Some(WITHHELD.to_string()),
        (Reader::Raeva, "build") => Some(shown_argument(value)).filter(|shown| shown != value),
        (Reader::Maven, "color") => (![
            "auto", "always", "never", "yes", "no", "force", "tty", "if-tty", "none",
        ]
        .contains(&value))
        .then(|| WITHHELD.to_string()),
        (Reader::Maven, "T") => (!value
            .chars()
            .all(|c| c.is_ascii_digit() || ".C".contains(c)))
        .then(|| WITHHELD.to_string()),
        // Text such as `--name=value` that an option took as its value.
        _ => (may_hold_secret(value) || (value.starts_with('-') && value.contains('=')))
            .then(|| WITHHELD.to_string()),
    }
}

/// `define`, a `-D` value, as a command to paste shows it, `None` where as
/// given: its name with [`WITHHELD`] for the value.
fn shown_define(define: &str) -> Option<String> {
    let name = &define[..define.find('=').unwrap_or_default()];
    if may_hold_secret(name) {
        return Some(WITHHELD.to_string());
    }
    (!shown_as_given(define)).then(|| format!("{name}={WITHHELD}"))
}

/// Whether a command to paste shows `define`, a `-D` value, as given: a
/// value of `true` or `false`, or none.
pub(crate) fn shown_as_given(define: &str) -> bool {
    // As `define_property` reads it: `=flag` is a name, set to true.
    match define.find('=') {
        Some(equals) if equals > 0 => matches!(
            rv_config::maven_config::define_property(define).1,
            "true" | "false"
        ),
        _ => !may_hold_secret(define),
    }
}

/// Whether `text` may hold a password or a signature: user info, as
/// `user:password@host`, or a URL's query.
pub(crate) fn may_hold_secret(text: &str) -> bool {
    (text.contains('@') && text.contains(':')) || (text.contains("://") && text.contains('?'))
}

/// `word`, an argument that is no option, as a command to paste shows it:
/// an empty one, a lifecycle phase, a plugin goal or a file that exists as
/// given, one
/// that looks like an option, as after `--`, as [`shown_unknown`], and
/// anything else as [`WITHHELD`]. A goal may name an execution, as
/// `exec:java@run`, so `user:password@host` reads as one too, but not with
/// a port or a dot after the `@`, as a host has.
pub(crate) fn shown_argument(word: &str) -> String {
    if word.starts_with('-') {
        return shown_unknown(word);
    }
    let goal = crate::commands::sync::is_goal(word)
        && (word.split_once('@')).is_none_or(|(_, execution)| !execution.contains([':', '.']));
    let known = (word.is_empty() || rv_maven_model::is_lifecycle_phase(word) || goal)
        && !word.contains(['?', '/']);
    match known || (!may_hold_secret(word) && std::path::Path::new(word).exists()) {
        true => word.to_string(),
        false => WITHHELD.to_string(),
    }
}

/// The `-D` values of `args`, raeva's own arguments, as [`shown_args`]
/// reads them, for the caller to check against what clap read.
pub(crate) fn raeva_defines(args: &[String]) -> Vec<String> {
    let mut read = Vec::new();
    shown_raeva(args, &mut |_| Some(String::new()), &mut read);
    (read.into_iter())
        .filter(|(id, _)| id == "defines")
        .map(|(_, value)| value)
        .collect()
}

/// [`shown_args`] for raeva's own arguments, read with its command
/// definition: what takes a value, in the command each subcommand name
/// selects. Each option's id and value goes to `read`.
fn shown_raeva(
    args: &[String],
    edit: &mut dyn FnMut(Part<'_>) -> Option<String>,
    read: &mut Vec<(String, String)>,
) -> Vec<String> {
    let mut root = crate::dispatch::command();
    root.build();
    let mut command = &root;
    let mut value = |edit: &mut dyn FnMut(Part<'_>) -> Option<String>, id: &str, value: &str| {
        read.push((id.to_string(), value.to_string()));
        match shown_value(Reader::Raeva, id, value) {
            Some(shown) => Some(shown),
            None => edit(Part::Value(id, value)),
        }
    };
    let mut shown = Vec::with_capacity(args.len());
    let mut rest = args.iter().peekable();
    while let Some(arg) = rest.next() {
        if arg == "--" {
            shown.push(arg.clone());
            shown.extend(rest.map(|arg| shown_argument(arg)));
            break;
        }
        if let Some(long) = arg.strip_prefix("--") {
            let (name, joined) = match long.split_once('=') {
                Some((name, joined)) => (name, Some(joined)),
                None => (long, None),
            };
            let Some(found) = (command.get_arguments())
                .find(|found| found.get_long() == Some(name) || has_alias(found, name))
            else {
                shown.push(shown_unknown(arg));
                continue;
            };
            let id = found.get_id().as_str();
            if !found.get_action().takes_values() {
                shown.extend(edit(Part::Name(id)).map(|_| arg.clone()));
                continue;
            }
            match joined {
                Some(joined) => {
                    shown.extend(value(edit, id, joined).map(|text| format!("--{name}={text}")));
                }
                None => {
                    let values: Vec<Option<String>> = (taken(found, &mut rest).iter())
                        .map(|taken| value(edit, id, taken))
                        .collect();
                    // With none, as clap refuses, the option stays.
                    if values.is_empty() || values.iter().any(Option::is_some) {
                        shown.push(arg.clone());
                        shown.extend(values.into_iter().flatten());
                    }
                }
            }
            continue;
        }
        if let Some(shorts) = arg.strip_prefix('-').filter(|shorts| !shorts.is_empty()) {
            let mut cluster = String::from("-");
            let mut after = None;
            let mut unknown = false;
            for (at, short) in shorts.char_indices() {
                let Some(found) = (command.get_arguments()).find(|found| {
                    found.get_short() == Some(short)
                        || found
                            .get_all_short_aliases()
                            .unwrap_or_default()
                            .contains(&short)
                }) else {
                    unknown = true;
                    break;
                };
                let id = found.get_id().as_str();
                if !found.get_action().takes_values() {
                    if edit(Part::Name(id)).is_some() {
                        cluster.push(short);
                    }
                    continue;
                }
                let joined = &shorts[at + short.len_utf8()..];
                if joined.is_empty() {
                    cluster.push(short);
                    let values: Vec<String> = (taken(found, &mut rest).iter())
                        .filter_map(|taken| value(edit, id, taken))
                        .collect();
                    after = Some(values);
                } else {
                    let equals = if joined.starts_with('=') { "=" } else { "" };
                    if let Some(text) = value(edit, id, &joined[equals.len()..]) {
                        cluster.push(short);
                        cluster.push_str(equals);
                        cluster.push_str(&text);
                    }
                }
                break;
            }
            match unknown {
                true => shown.push(shown_unknown(arg)),
                false => {
                    if cluster != "-" {
                        shown.push(cluster);
                    }
                    shown.extend(after.into_iter().flatten());
                }
            }
            continue;
        }
        match (command.get_subcommands())
            .find(|sub| sub.get_name() == arg || sub.get_all_aliases().any(|alias| alias == arg))
        {
            // Every argument after `mvn` is Maven's.
            Some(sub) if sub.get_name() == "mvn" => {
                shown.push(arg.clone());
                let maven: Vec<String> = rest.by_ref().cloned().collect();
                match rv_config::maven_config::shown_args(&maven, |part| {
                    maven_part(part, &mut *edit)
                }) {
                    Some(maven) => shown.extend(maven),
                    None => shown.extend(maven.iter().map(|_| WITHHELD.to_string())),
                }
                break;
            }
            Some(sub) => {
                shown.push(arg.clone());
                command = sub;
            }
            None => shown.push(shown_argument(arg)),
        }
    }
    shown
}

fn has_alias(found: &clap::Arg, name: &str) -> bool {
    (found.get_all_aliases().unwrap_or_default()).contains(&name)
}

/// The arguments after an option that takes a value that clap takes as
/// its values: the next one, and those after it up to an option where it
/// takes more.
fn taken<'a>(
    found: &clap::Arg,
    rest: &mut std::iter::Peekable<impl Iterator<Item = &'a String>>,
) -> Vec<&'a String> {
    let most = found.get_num_args().map_or(1, |range| range.max_values());
    let mut values: Vec<&String> = rest.next().into_iter().collect();
    while values.len() < most
        && let Some(next) = rest.next_if(|next| !next.starts_with('-'))
    {
        values.push(next);
    }
    values
}

/// `text`, a message clap wrote of `args`, raeva's own arguments, which
/// quotes what it refused, with each argument [`shown_args`] does not show
/// as given in its quotes replaced by what it shows. `None` where some of
/// what it does not show is still in the text, as a value clap quotes
/// apart from its option, outside the usage lines, which name options and
/// their placeholders only.
pub(crate) fn shown_clap_text(text: &str, args: &[String]) -> Option<String> {
    let shown = shown_raeva(
        args,
        &mut |part| match part {
            Part::Name(name) | Part::Value(_, name) => Some(name.to_string()),
        },
        &mut Vec::new(),
    );
    if shown.len() != args.len() {
        return None;
    }
    let mut text = text.to_string();
    let mut withheld = Vec::new();
    for (arg, shown) in args.iter().zip(&shown).filter(|(arg, shown)| arg != shown) {
        text = text.replace(&format!("'{arg}'"), &format!("'{shown}'"));
        let same = (arg.chars().zip(shown.chars()))
            .take_while(|(a, b)| a == b)
            .map(|(a, _)| a.len_utf8())
            .sum::<usize>();
        withheld.push(&arg[same..]);
    }
    let mut usage = false;
    let checked: String = (text.lines())
        .filter(|line| {
            usage = line.starts_with("Usage:") || (usage && line.starts_with(' '));
            !usage
        })
        .collect::<Vec<_>>()
        .join("\n");
    let kept = |part: &&str| match part.len() {
        0 => false,
        1..4 => checked.contains(&format!("'{part}")) || checked.contains(&format!("{part}'")),
        _ => checked.contains(*part),
    };
    match withheld.iter().any(kept) {
        true => None,
        false => Some(text),
    }
}

#[cfg(test)]
mod tests {
    use super::{Part, Reader, shown_args};

    const SECRET: &str = "MRKSECRET9";

    fn shown(reader: Reader, args: &[String]) -> Option<String> {
        let words = shown_args(reader, args, |part| match part {
            Part::Name(name) | Part::Value(_, name) => Some(name.to_string()),
        })?;
        Some(words.join(" "))
    }

    /// Where a secret can be in raeva's or Maven's arguments, each written
    /// every way its reader takes it: `{}` is the secret.
    fn secret_parts(reader: Reader) -> Vec<Vec<String>> {
        let parts: &[&[&str]] = match reader {
            Reader::Maven => &[
                &["-Ddb.pwd={}"],
                &["-D", "db.pwd={}"],
                &["--define=db.pwd={}"],
                &["--define", "db.pwd={}"],
                &["-Dx=a{}"],
                &["-emp", "{}"],
                &["-ep", "{}"],
                &["--encrypt-master-password", "{}"],
                &["--encrypt-master-password={}"],
                &["--encrypt-password={}"],
                &["-emp{}"],
                &["-P", "https://h/r?sig={}"],
                &["-s", "https://u:{}@h/s.xml"],
                &["-Dx=https://u:{}@h/r"],
                &["--foo={}"],
                &["{}"],
                &["https://h/r?X-Amz-Signature={}"],
                &["u:{}@proxy.example:3128"],
                &["u:{}@proxy.example"],
            ],
            Reader::Raeva => &[
                &["-Ddb.pwd={}"],
                &["-D", "db.pwd={}"],
                &["--define=db.pwd={}"],
                &["--define", "db.pwd={}"],
                &["-qDdb.pwd={}"],
                &["-qD", "db.pwd={}"],
                &["-D=db.pwd={}"],
                &["-P", "https://h/r?sig={}"],
                &["-s", "https://u:{}@h/s.xml"],
                &["--settings=https://h/s.xml?t={}"],
                &["--x={}"],
                &["https://h/r?X-Amz-Signature={}"],
                &["{}"],
                &["u:{}@proxy.example:3128"],
                &["u:{}@proxy.example"],
            ],
        };
        (parts.iter())
            .map(|part| (part.iter()).map(|arg| arg.replace("{}", SECRET)).collect())
            .collect()
    }

    /// Wherever the secret is, after whatever argument, it is not shown;
    /// a `-D` value of `true` or `false` is.
    #[test]
    fn no_secret_is_shown_wherever_it_is() {
        let strings = |args: &[&str]| args.iter().map(|arg| arg.to_string()).collect::<Vec<_>>();
        let cases = [
            (
                Reader::Maven,
                vec![
                    strings(&[]),
                    strings(&["--color"]),
                    strings(&["--color", "always"]),
                    strings(&["-q"]),
                    strings(&["-T", "2"]),
                    strings(&["-s", "s.xml"]),
                    strings(&["-emp"]),
                    strings(&["test"]),
                    strings(&["test", "--"]),
                ],
                strings(&["test"]),
            ),
            (
                Reader::Raeva,
                vec![
                    strings(&[]),
                    strings(&["-q"]),
                    strings(&["--json"]),
                    strings(&["-C", "."]),
                    strings(&["sync"]),
                    strings(&["sync", "-f"]),
                    strings(&["sync", "--build", "test"]),
                    strings(&["sync", "--platforms", "linux-x86_64"]),
                    strings(&["mvn"]),
                ],
                strings(&["sync"]),
            ),
        ];
        for (reader, before, after) in cases {
            for before in &before {
                for part in secret_parts(reader) {
                    for after in [&[][..], &after[..]] {
                        let args = [&before[..], &part, after].concat();
                        let shown = shown(reader, &args);
                        assert!(
                            shown.as_ref().is_none_or(|shown| !shown.contains(SECRET)),
                            "{reader:?} {args:?}: {shown:?}"
                        );
                    }
                }
                // After `--`, Maven reads them as goals.
                if before.last().is_some_and(|last| last == "--") {
                    continue;
                }
                let args = [
                    &before[..],
                    &["-Dk=true".to_string(), "-Dj=false".to_string()],
                ]
                .concat();
                let shown = shown(reader, &args).unwrap();
                assert!(shown.contains("-Dk=true -Dj=false"), "{args:?}: {shown}");
            }
        }
    }

    /// The parts a line of `reader`'s arguments is made of, each written as
    /// its reader takes it: attached, detached and after `=`, empty, with an
    /// optional value or none, in a cluster, a path with an expression, as
    /// PowerShell 5 splits `-Ddb.pwd={}` at its dot; `{}` is the secret.
    fn line_parts(reader: Reader) -> Vec<Vec<String>> {
        let parts: &[&[&str]] = match reader {
            Reader::Maven => &[
                &["-Ddb.pwd={}"],
                &["-D", "db.pwd={}"],
                &["--define=db.pwd={}"],
                &["-D=password={}"],
                &["-Dk=true"],
                &["-DskipTests"],
                &["-Ddb", ".pwd={}"],
                &["-s", "s.xml"],
                &["-ss.xml"],
                &["--settings=${user.home}/ci.xml"],
                &["-sDev=settings.xml"],
                &["-s", "https://u:{}@h/s.xml"],
                &["-gs", "g.xml"],
                &["-P", ""],
                &["-Pci"],
                &["--color"],
                &["--color", "always"],
                &["--color=never"],
                &["-qB"],
                &["-T", "1C"],
                &["-emp", "{}"],
                &["--encrypt-master-password", "{}"],
                &["-ep{}"],
                &["--encrypt-password={}"],
                &["-pl", ":a"],
                &["--"],
                &[""],
                &["{}"],
                &["u:{}@proxy.example:3128"],
                &["https://h/r?token={}"],
            ],
            Reader::Raeva => &[
                &["-q"],
                &["--offline"],
                &["-Ddb.pwd={}"],
                &["-D", "db.pwd={}"],
                &["-qDdb.pwd={}"],
                &["-D=password={}"],
                &["-Dk=true"],
                &["-Ddb", ".pwd={}"],
                &["-sDev=settings.xml"],
                &["-s", "ci.xml"],
                &["--settings=${user.home}/ci.xml"],
                &["-s", "https://u:{}@h/s.xml"],
                &["-P", ""],
                &["-Pci"],
                &["-C", "."],
                &["{}"],
                &["u:{}@proxy.example:3128"],
                &["https://h/r?token={}"],
            ],
        };
        (parts.iter())
            .map(|part| (part.iter()).map(|arg| arg.replace("{}", SECRET)).collect())
            .collect()
    }

    /// Each option name [`shown_args`] shows as given, with its value.
    type Read = Vec<(String, Option<String>)>;

    /// `args` as [`shown_args`] shows them, with what it shows as given.
    fn shown_and_read(reader: Reader, args: &[String]) -> Option<(Vec<String>, Read)> {
        let mut read = Vec::new();
        let shown = shown_args(reader, args, |part| {
            read.push(match part {
                Part::Name(name) => (name.to_string(), None),
                Part::Value(name, value) => (name.to_string(), Some(value.to_string())),
            });
            Some(match part {
                Part::Name(name) | Part::Value(_, name) => name.to_string(),
            })
        })?;
        Some((shown, read))
    }

    /// Every line of two parts, for raeva around its `sync`, for Maven with
    /// a phase after or none: shown, it reads again as the same options
    /// with the same values, but for a value it withholds, and shows the
    /// same; as any shell's word, it holds no secret.
    #[test]
    fn a_shown_line_reads_again_as_the_line_given() {
        use crate::commands::util::{Shell, quote_word};
        for reader in [Reader::Maven, Reader::Raeva] {
            let parts = line_parts(reader);
            // An option's attached value that ends in the letter of an
            // option, as `-PPROD` or `-sD.xml`, before every other part.
            let attached: Vec<Vec<String>> = (["-P", "-s", "-T", "-C"].iter())
                .flat_map(|option| {
                    ("DPsefqBXCUoTl".chars()).map(move |letter| vec![format!("{option}x{letter}")])
                })
                .collect();
            let firsts = parts.iter().chain(&attached);
            for (first, second) in firsts.flat_map(|a| parts.iter().map(move |b| (a, b))) {
                let lines: Vec<Vec<String>> = match reader {
                    Reader::Maven => vec![
                        [&first[..], second].concat(),
                        [&first[..], second, &["test".to_string()]].concat(),
                    ],
                    Reader::Raeva => vec![
                        [&first[..], &["sync".to_string()], second].concat(),
                        [&first[..], second, &["sync".to_string()]].concat(),
                    ],
                };
                for args in lines {
                    let Some((shown, read)) = shown_and_read(reader, &args) else {
                        continue;
                    };
                    let (again, read_again) = shown_and_read(reader, &shown)
                        .unwrap_or_else(|| panic!("{reader:?} {args:?}: {shown:?}"));
                    assert_eq!(again, shown, "{reader:?} {args:?}");
                    let read_again: Vec<_> = (read_again.into_iter())
                        .filter(|(_, value)| value.as_deref() != Some(super::WITHHELD))
                        .collect();
                    assert_eq!(read_again, read, "{reader:?} {args:?}: {shown:?}");
                    for shell in [Shell::Posix, Shell::Windows] {
                        let words: Vec<String> =
                            shown.iter().map(|word| quote_word(word, shell)).collect();
                        assert!(
                            !words.concat().contains(SECRET),
                            "{reader:?} {shell:?} {args:?}: {words:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn each_part_is_shown_by_what_it_is() {
        let strings = |args: &[&str]| args.iter().map(|arg| arg.to_string()).collect::<Vec<_>>();
        let maven = |args: &[&str]| shown(Reader::Maven, &strings(args)).unwrap();
        assert_eq!(
            maven(&["--color", "-Ddb.pwd=s", "-DskipTests", "-Dx=false", "test"]),
            "--color -Ddb.pwd=<value> -DskipTests -Dx=false test"
        );
        assert_eq!(maven(&["-emp", "s"]), "-emp <value>");
        assert_eq!(
            maven(&["--encrypt-password=s"]),
            "--encrypt-password=<value>"
        );
        assert_eq!(
            maven(&["-Pci", "-T", "1C", "-pl", ":a", "exec:java@run", "--fae"]),
            "-Pci -T 1C -pl :a exec:java@run --fae"
        );
        assert_eq!(maven(&["--x=y", "notagoal"]), "--x=<value> <value>");
        assert_eq!(maven(&["-Dx=true", "", "test"]), "-Dx=true  test");
        let raeva = |args: &[&str]| shown(Reader::Raeva, &strings(args)).unwrap();
        assert_eq!(
            raeva(&[
                "-qDa=1",
                "-sDev=west.xml",
                "sync",
                "-Db=true",
                "--build",
                "test",
                "s"
            ]),
            "-qDa=<value> -sDev=west.xml sync -Db=true --build test <value>"
        );
        assert_eq!(
            raeva(&["--json", "-D", "a=1", "mvn"]),
            "--json -D a=<value> mvn"
        );
        let without_frozen = |args: &[&str]| {
            let shown = shown_args(Reader::Raeva, &strings(args), |part| match part {
                Part::Name("frozen") => None,
                Part::Name(name) | Part::Value(_, name) => Some(name.to_string()),
            });
            shown.unwrap().join(" ")
        };
        assert_eq!(without_frozen(&["sync", "-f"]), "sync");
        assert_eq!(without_frozen(&["sync", "-qf", "-fv"]), "sync -q -v");
        assert_eq!(without_frozen(&["sync", "--frozen", "-Pf"]), "sync -Pf");
    }

    #[test]
    fn a_clap_message_quotes_no_secret() {
        let strings = |args: &[&str]| args.iter().map(|arg| arg.to_string()).collect::<Vec<_>>();
        let args = strings(&["sync", "https://h/r?X-Amz-Signature=s3cr3t"]);
        assert_eq!(
            super::shown_clap_text(
                "error: unexpected argument 'https://h/r?X-Amz-Signature=s3cr3t' found",
                &args
            )
            .as_deref(),
            Some("error: unexpected argument '<value>' found")
        );
        let args = strings(&["sync", "--platforms=https://h?s3cr3t"]);
        assert_eq!(
            super::shown_clap_text(
                "error: invalid value 'https://h?s3cr3t' for '--platforms'",
                &args
            ),
            None
        );
        let args = strings(&["sync", "--build"]);
        let text = "error: a value is required for '--build <PHASE_OR_GOAL>...' but none was \
                    supplied";
        assert_eq!(super::shown_clap_text(text, &args).as_deref(), Some(text));
        let args = strings(&["sync", "-Dmode=sync", "--bogus"]);
        let text = "error: unexpected argument '--bogus' found\n\n\
                    Usage: raeva sync --define <NAME=VALUE>\n\n\
                    For more information, try '--help'.\n";
        assert_eq!(super::shown_clap_text(text, &args).as_deref(), Some(text));
        let text = "error: unexpected argument '--bogus' found\n\n  tip: 'sync'\n";
        assert_eq!(super::shown_clap_text(text, &args), None);
        let args = strings(&["sync", "--platforms", "bogus"]);
        assert_eq!(
            super::shown_clap_text("error: invalid value 'bogus' for '--platforms'", &args)
                .as_deref(),
            Some("error: invalid value 'bogus' for '--platforms'")
        );
    }
}

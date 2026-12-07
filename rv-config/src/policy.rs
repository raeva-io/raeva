//! The `[policy]` table of raeva.toml: what `raeva lock diff --check`
//! holds a new lock to. The check reads it from a file it is given, the
//! base revision's raeva.toml, never from the working tree, so a change
//! cannot loosen the policy it is checked against.

use std::path::Path;

use serde::Deserialize;
use url::Url;

use crate::config::parse_toml;
use crate::error::{ConfigError, ConfigOrigin};

/// A rule of the check, by its stable id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyRule {
    /// A release file the base lock pins has other bytes.
    ChangedReleaseBytes,
    /// A file comes from an origin no file of the base lock came from.
    NewOrigin,
    /// A file both locks hold comes from another origin.
    ChangedOrigin,
}

impl PolicyRule {
    /// Every rule, in the order the check reports them.
    pub const ALL: [Self; 3] = [
        Self::ChangedReleaseBytes,
        Self::NewOrigin,
        Self::ChangedOrigin,
    ];

    /// The id raeva.toml and the JSON output spell.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ChangedReleaseBytes => "changed-release-bytes",
            Self::NewOrigin => "new-origin",
            Self::ChangedOrigin => "changed-origin",
        }
    }
}

/// An accepted change of a release file's bytes: the file and the new
/// SHA-256 it may have, with why.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Repinned {
    /// `group:artifact:version:extension[:classifier]`.
    pub coordinate: String,
    /// The SHA-256 the new lock may pin, lowercase hex.
    pub sha256: String,
    /// Why the change is accepted.
    pub reason: String,
}

/// The policy in effect. The default is every rule with no exception.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LockPolicy {
    /// The rules that are on.
    pub rules: Vec<PolicyRule>,
    /// Origins a file may newly come from, as raeva.lock spells an origin.
    pub allow_origins: Vec<String>,
    /// Accepted changes of release bytes.
    pub repinned: Vec<Repinned>,
}

impl Default for LockPolicy {
    fn default() -> Self {
        Self {
            rules: PolicyRule::ALL.to_vec(),
            allow_origins: Vec::new(),
            repinned: Vec::new(),
        }
    }
}

impl LockPolicy {
    /// Whether `rule` is on.
    pub fn applies(&self, rule: PolicyRule) -> bool {
        self.rules.contains(&rule)
    }
}

/// `[policy]` as written.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct PolicyToml {
    off: Vec<PolicyRule>,
    allow_origins: Vec<String>,
    repinned: Vec<RepinnedToml>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RepinnedToml {
    coordinate: String,
    sha256: String,
    reason: String,
}

impl PolicyToml {
    /// The policy, or what is wrong with the table.
    pub(crate) fn resolve(self, origin: &ConfigOrigin) -> Result<LockPolicy, ConfigError> {
        let invalid = |message: String| ConfigError::Invalid {
            origin: origin.clone(),
            message: format!("policy.{message}"),
        };
        for (index, entry) in self.allow_origins.iter().enumerate() {
            if !is_allowed_origin(entry) {
                return Err(invalid(format!(
                    "allow_origins entry {} must be an http, https or file URL without \
                     credentials, a query or a fragment, or a project-relative origin such as \
                     './repo/'",
                    index + 1
                )));
            }
        }
        let mut repinned = Vec::with_capacity(self.repinned.len());
        for (index, entry) in self.repinned.into_iter().enumerate() {
            let at = index + 1;
            if !is_repinned_coordinate(&entry.coordinate) {
                return Err(invalid(format!(
                    "repinned entry {at}: coordinate must be \
                     group:artifact:version:extension[:classifier]"
                )));
            }
            let hex = entry.sha256.len() == 64
                && (entry.sha256.bytes()).all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
            if !hex {
                return Err(invalid(format!(
                    "repinned entry {at}: sha256 must be 64 lowercase hex digits"
                )));
            }
            if entry.reason.trim().is_empty() {
                return Err(invalid(format!(
                    "repinned entry {at}: reason must say why the new bytes are accepted"
                )));
            }
            repinned.push(Repinned {
                coordinate: entry.coordinate,
                sha256: entry.sha256,
                reason: entry.reason,
            });
        }
        Ok(LockPolicy {
            rules: (PolicyRule::ALL.into_iter())
                .filter(|rule| !self.off.contains(rule))
                .collect(),
            allow_origins: self.allow_origins,
            repinned,
        })
    }
}

/// Whether `coordinate` is one a `[[policy.repinned]]` entry may name:
/// `group:artifact:version:extension[:classifier]`, each part one
/// raeva.lock accepts.
pub fn is_repinned_coordinate(coordinate: &str) -> bool {
    use rv_maven_types::CoordinateField as Field;
    let parts: Vec<&str> = coordinate.split(':').collect();
    let fields = [
        Field::Group,
        Field::Artifact,
        Field::Version,
        Field::Extension,
        Field::Classifier,
    ];
    (4..=5).contains(&parts.len())
        && (parts.iter().zip(fields))
            .all(|(part, field)| rv_maven_types::validate_coordinate_component(field, part).is_ok())
}

/// Whether `entry` is one `allow_origins` may list: a repository origin as
/// raeva.lock may record one, a URL a fetch can use that holds nothing
/// secret, or a project-relative token, `./` or `../` repeated, then
/// directory names each ending in `/`.
pub fn is_allowed_origin(entry: &str) -> bool {
    if !rv_maven_types::is_terminal_safe(entry) || entry.trim() != entry || entry.is_empty() {
        return false;
    }
    if entry.starts_with('.') {
        let rest = match entry.strip_prefix("./") {
            Some(rest) => rest,
            None => {
                let mut rest = entry;
                while let Some(after) = rest.strip_prefix("../") {
                    rest = after;
                }
                if rest.len() == entry.len() {
                    return false;
                }
                rest
            }
        };
        // raeva.lock writes a directory name as it is, but for `%`, `\`,
        // `#`, `?`, white space and what a terminal would act on, each byte
        // of which it percent-encodes.
        let segment = |name: &str| {
            let mut rest = name;
            while let Some(c) = rest.chars().next() {
                rest = &rest[c.len_utf8()..];
                let ok = match c {
                    '%' => {
                        let hex = rest
                            .get(..2)
                            .filter(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()));
                        rest = rest.get(2..).unwrap_or("");
                        hex.is_some()
                    }
                    ':' | '\\' | '#' | '?' => false,
                    c => {
                        !c.is_whitespace()
                            && rv_maven_types::is_terminal_safe(c.encode_utf8(&mut [0; 4]))
                    }
                };
                if !ok {
                    return false;
                }
            }
            !matches!(name, "" | "." | "..")
        };
        return rest.is_empty()
            || (rest.strip_suffix('/')).is_some_and(|inner| inner.split('/').all(segment));
    }
    Url::parse(entry).is_ok_and(|url| {
        matches!(url.scheme(), "http" | "https" | "file")
            && crate::redact::secret_url_part(entry).is_none()
    })
}

#[derive(Deserialize)]
struct PolicyFile {
    #[serde(default)]
    policy: Option<PolicyToml>,
}

/// The `[policy]` table of the raeva.toml at `path`, or the default policy
/// when it has none. Other tables are not read, so an error in one of them
/// does not hide the policy. A file that cannot be read or a table that is
/// not valid is an error.
pub fn load_policy(path: &Path) -> Result<LockPolicy, ConfigError> {
    let origin = ConfigOrigin::ProjectConfig(path.to_path_buf());
    let contents = crate::read_project_input_string(path)?;
    let file: PolicyFile = parse_toml(&contents, origin.clone())?;
    file.policy.unwrap_or_default().resolve(&origin)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(text: &str) -> Result<LockPolicy, ConfigError> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("raeva.toml");
        std::fs::write(&path, text).unwrap();
        load_policy(&path)
    }

    #[test]
    fn no_table_is_every_rule_without_exceptions() {
        assert_eq!(load("").unwrap(), LockPolicy::default());
        assert_eq!(
            load("[lock]\nsomething_newer = 1\n").unwrap(),
            LockPolicy::default()
        );
    }

    #[test]
    fn each_key_is_read() {
        let policy = load(
            "[policy]\noff = ['changed-origin']\n\
             allow_origins = ['https://repo.example/maven/', './repo/', '../shared/m2/', './café/', './a%20b/']\n\
             [[policy.repinned]]\ncoordinate = 'org.example:a:1.0:jar'\n\
             sha256 = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'\n\
             reason = 'republished by the vendor'\n",
        )
        .unwrap();
        assert_eq!(
            policy.rules,
            [PolicyRule::ChangedReleaseBytes, PolicyRule::NewOrigin]
        );
        assert_eq!(
            policy.allow_origins,
            [
                "https://repo.example/maven/",
                "./repo/",
                "../shared/m2/",
                "./café/",
                "./a%20b/",
            ]
        );
        assert_eq!(policy.repinned[0].coordinate, "org.example:a:1.0:jar");
        assert_eq!(policy.repinned[0].reason, "republished by the vendor");
    }

    #[test]
    fn invalid_values_are_refused_without_quoting_them() {
        for (text, message) in [
            ("[policy]\noff = ['min-age']\n", "unknown variant"),
            ("[policy]\nallow = []\n", "unknown field"),
            (
                "[policy]\nallow_origins = ['https://user:secret@repo.example/']\n",
                "allow_origins entry 1",
            ),
            (
                "[policy]\nallow_origins = ['ftp://repo.example/']\n",
                "allow_origins entry 1",
            ),
            (
                "[policy]\nallow_origins = ['./a/./']\n",
                "allow_origins entry 1",
            ),
            (
                "[policy]\nallow_origins = ['.//']\n",
                "allow_origins entry 1",
            ),
            (
                "[policy]\nallow_origins = ['./../repo/']\n",
                "allow_origins entry 1",
            ),
            (
                "[policy]\nallow_origins = ['./space here/']\n",
                "allow_origins entry 1",
            ),
            (
                "[policy]\nallow_origins = ['./a%2/']\n",
                "allow_origins entry 1",
            ),
            (
                "[policy]\nallow_origins = ['./a?b/']\n",
                "allow_origins entry 1",
            ),
            (
                "[[policy.repinned]]\ncoordinate = 'g:bad/name:1:jar'\nsha256 = \
                 '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'\nreason = 'x'\n",
                "repinned entry 1: coordinate",
            ),
            (
                "[[policy.repinned]]\ncoordinate = 'g:a:1'\nsha256 = ''\nreason = 'x'\n",
                "repinned entry 1: coordinate",
            ),
            (
                "[[policy.repinned]]\ncoordinate = 'g:a:1:jar'\nsha256 = 'ABC'\nreason = 'x'\n",
                "repinned entry 1: sha256",
            ),
            (
                "[[policy.repinned]]\ncoordinate = 'g:a:1:jar'\nsha256 = \
                 '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'\nreason = ' '\n",
                "repinned entry 1: reason",
            ),
            (
                "[[policy.repinned]]\ncoordinate = 'g:a:1:jar'\nreason = 'x'\n",
                "missing field",
            ),
        ] {
            let err = load(text).unwrap_err().to_string();
            assert!(err.contains(message), "{text}: {err}");
            assert!(!err.contains("secret"), "{err}");
        }
    }

    #[test]
    fn a_missing_file_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        assert!(load_policy(&dir.path().join("raeva.toml")).is_err());
    }
}

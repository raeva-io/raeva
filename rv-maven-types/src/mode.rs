use std::fmt;

/// The Maven release line whose resolution raeva reproduces.
///
/// Maven 3.9 collects with maven-resolver 1.9 depth first. Maven 3.10
/// collects with maven-resolver 2 breadth first, orders a version that
/// starts with text below every version that starts with a number, and
/// builds models with stricter rules; see docs/verification.md.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum MavenMode {
    /// Maven 3.9, and the releases before it.
    #[default]
    Maven39,
    /// Maven 3.10.
    Maven310,
}

impl MavenMode {
    /// `3.9` or `3.10`, as `[lock] maven` spells it.
    pub fn as_str(self) -> &'static str {
        match self {
            MavenMode::Maven39 => "3.9",
            MavenMode::Maven310 => "3.10",
        }
    }

    /// The release of this line whose data raeva carries built in, and
    /// takes when the project names only the line: the newest release of
    /// the line raeva follows exactly.
    pub fn version(self) -> &'static str {
        match self {
            MavenMode::Maven39 => "3.9.16",
            MavenMode::Maven310 => "3.10.2",
        }
    }

    /// The line of the Maven 3 release `version` (`3.9.16`, `3.10.0-rc-1`):
    /// 3.0 to 3.9 resolve as 3.9. `None` for another major or minor
    /// version, or text that is no Maven 3 version.
    pub fn of_release(version: &str) -> Option<Self> {
        let (major, rest) = version.split_once('.')?;
        let minor = rest.split(['.', '-']).next()?;
        if major != "3" || minor.is_empty() || !minor.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        match minor.parse::<u32>().ok()? {
            0..=9 => Some(MavenMode::Maven39),
            10 => Some(MavenMode::Maven310),
            _ => None,
        }
    }

    /// The line of `version` when it names one 3.9.x or 3.10.x release:
    /// three numbers, then an optional qualifier such as `-rc-1` of
    /// letters and digits in parts that `-` or `.` separate.
    pub fn of_exact_release(version: &str) -> Option<Self> {
        if version.len() > 32 {
            return None;
        }
        let (numbers, qualifier) = match version.split_once('-') {
            Some((numbers, qualifier)) => (numbers, Some(qualifier)),
            None => (version, None),
        };
        let parts: Vec<&str> = numbers.split('.').collect();
        let numeric = |part: &&str| {
            !part.is_empty() && part.len() <= 9 && part.bytes().all(|b| b.is_ascii_digit())
        };
        let qualified = qualifier.is_none_or(|qualifier| {
            (qualifier.split(['-', '.']))
                .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric()))
        });
        let line = match parts[..] {
            ["3", "9", _] => MavenMode::Maven39,
            ["3", "10", _] => MavenMode::Maven310,
            _ => return None,
        };
        (parts.iter().all(numeric) && qualified).then_some(line)
    }

    /// The mode `3.9` or `3.10` names.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "3.9" => Some(MavenMode::Maven39),
            "3.10" => Some(MavenMode::Maven310),
            _ => None,
        }
    }
}

impl fmt::Display for MavenMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What identifies the Maven release a lock's plugin tables were resolved
/// for: its version and the SHA-256 of the two jars raeva reads its data
/// from, which a Maven distribution ships unchanged on every OS.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MavenFingerprint {
    /// The release, such as `3.9.16`.
    pub version: String,
    /// SHA-256 of `maven-core-<version>.jar`, lower-case hex.
    pub maven_core_sha256: String,
    /// SHA-256 of `maven-model-builder-<version>.jar`, lower-case hex.
    pub maven_model_builder_sha256: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_release_names_its_line() {
        for (version, line) in [
            ("3.9.16", Some(MavenMode::Maven39)),
            ("3.8.4", Some(MavenMode::Maven39)),
            ("3.0", Some(MavenMode::Maven39)),
            ("3.10.0", Some(MavenMode::Maven310)),
            ("3.10.0-rc-1", Some(MavenMode::Maven310)),
            ("3.11.0", None),
            ("4.0.0", None),
            ("3", None),
            ("3.+1.0", None),
            ("", None),
        ] {
            assert_eq!(MavenMode::of_release(version), line, "{version}");
        }
        for (version, line) in [
            ("3.9.16", Some(MavenMode::Maven39)),
            ("3.10.0-rc-1", Some(MavenMode::Maven310)),
            ("3.10.0-beta.2", Some(MavenMode::Maven310)),
            ("3.9", None),
            ("3.8.6", None),
            ("3.9.foo", None),
            ("3.9.1-..", None),
            ("3.9.1-", None),
            ("3.9.16.1", None),
            ("03.9.1x", None),
        ] {
            assert_eq!(MavenMode::of_exact_release(version), line, "{version}");
        }
    }
}

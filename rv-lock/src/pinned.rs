//! The files raeva.lock pins, walked one way for every reader: each
//! artifact row's file, the companion POM it pins, and each support POM.

use std::collections::{BTreeMap, BTreeSet};

use rv_maven_types::{ArtifactCoord, Gav, Sha256};

use crate::lock::{LockArtifact, LockPlatform, Lockfile, SupportPom};
use crate::plugins::PluginFiles;

/// The row a [`PinnedFile`] comes from.
#[derive(Clone, Copy, Debug)]
pub enum PinnedRow<'a> {
    /// An artifact row's own file.
    File(&'a LockArtifact),
    /// The companion POM an artifact row pins.
    Pom(&'a LockArtifact),
    /// A parent or imported BOM, by its `group:artifact:version`.
    Support(&'a str, &'a SupportPom),
}

/// One file a row pins.
#[derive(Clone, Debug)]
pub struct PinnedFile<'a> {
    /// The file, with the timestamped version of a snapshot build.
    pub key: ArtifactCoord,
    /// The SHA-256 its bytes must match.
    pub pin: Sha256,
    /// The origins the row records as serving it, first the one it was
    /// fetched from.
    pub origins: Vec<&'a str>,
    /// Where the lock records it.
    pub row: PinnedRow<'a>,
}

impl PinnedFile<'_> {
    /// The file below a Maven repository root.
    pub fn path(&self) -> String {
        match self.row {
            PinnedRow::File(artifact) => artifact.repository_path(),
            PinnedRow::Pom(artifact) => artifact.pom_path(),
            PinnedRow::Support(coord, pin) => (pin.repository_path(coord))
                .expect("a pinned support POM's coordinate is group:artifact:version"),
        }
    }

    /// Whether the row records the file as accepted without a checksum
    /// file.
    pub fn missing_checksum(&self) -> bool {
        match self.row {
            PinnedRow::File(artifact) => artifact.missing_checksum,
            PinnedRow::Pom(artifact) => artifact.pom_missing_checksum,
            PinnedRow::Support(_, pin) => pin.missing_checksum,
        }
    }
}

/// Each file of `files`, once by file and pin, with the origins of every
/// row that pins it.
pub type PinnedFiles<'a> = BTreeMap<(ArtifactCoord, Sha256), BTreeSet<&'a str>>;

/// `files` as [`PinnedFiles`]: platforms share most rows.
pub fn pinned_once<'a>(files: impl IntoIterator<Item = PinnedFile<'a>>) -> PinnedFiles<'a> {
    let mut once = PinnedFiles::new();
    for file in files {
        (once.entry((file.key, file.pin)).or_default()).extend(file.origins);
    }
    once
}

fn rows<'a>(
    artifacts: &'a [LockArtifact],
    support_poms: &'a BTreeMap<String, SupportPom>,
) -> impl Iterator<Item = PinnedFile<'a>> {
    let artifacts = artifacts.iter().flat_map(|artifact| {
        let file = artifact.sha256().map(|pin| PinnedFile {
            key: artifact.coord(),
            pin: pin.clone(),
            origins: artifact.file_origins().collect(),
            row: PinnedRow::File(artifact),
        });
        let pom = artifact.pom_sha256.as_ref().map(|pom| PinnedFile {
            key: ArtifactCoord::of(artifact.pom_gav(), "pom", None),
            pin: pom.clone(),
            origins: artifact.pom_origins().collect(),
            row: PinnedRow::Pom(artifact),
        });
        file.into_iter().chain(pom)
    });
    // The codec refuses a support POM coordinate that is not
    // `group:artifact:version`, so none is left out.
    let support = support_poms.iter().filter_map(|(coord, pin)| {
        Some(PinnedFile {
            key: ArtifactCoord::of(pin.file_gav(coord)?, "pom", None),
            pin: pin.sha256.clone(),
            origins: pin.origins().collect(),
            row: PinnedRow::Support(coord, pin),
        })
    });
    artifacts.chain(support)
}

impl LockPlatform {
    /// Each file this platform's rows pin, as often as rows pin it.
    pub fn pinned_files(&self) -> impl Iterator<Item = PinnedFile<'_>> {
        rows(&self.artifacts, &self.support_poms)
    }

    /// The origins this platform's plugin tables record for the file of
    /// `row` beyond those the row records, as `lock diff --check` counts
    /// them: a companion POM's leave out those that served the sets the
    /// file without it.
    pub(crate) fn table_origins(&self, row: PinnedRow<'_>) -> Vec<&str> {
        let Some(tables) = &self.plugins else {
            return Vec::new();
        };
        let (read, without) = match row {
            PinnedRow::File(artifact) => (tables.shared_origins.get(&artifact.coordinate), None),
            PinnedRow::Pom(artifact) => (
                tables.shared_origins.get(&artifact.coordinate),
                tables.shared_without_pom.get(&artifact.coordinate),
            ),
            PinnedRow::Support(coord, _) => (tables.shared_pom_origins.get(coord), None),
        };
        (read.into_iter().flatten())
            .filter(|origin| without.is_none_or(|without| !without.contains(*origin)))
            .map(String::as_str)
            .collect()
    }
}

impl PluginFiles {
    /// Each file the plugin sets' rows pin.
    pub fn pinned_files(&self) -> impl Iterator<Item = PinnedFile<'_>> {
        rows(&self.artifacts, &self.poms)
    }
}

impl Lockfile {
    /// Each file any platform pins, once, with the origins every row
    /// records for it.
    pub fn pinned_files(&self) -> PinnedFiles<'_> {
        pinned_once(self.platforms.iter().flat_map(LockPlatform::pinned_files))
    }

    /// Each file of the lock the store can hold, with the pin its bytes
    /// match: the files [`Self::pinned_files`] walks, the plugin rows among
    /// them, each module extension jar, a plain `-SNAPSHOT` one too, and the
    /// `[maven_release]` jars.
    pub fn store_pins(&self) -> BTreeSet<(ArtifactCoord, Sha256)> {
        let mut pins: BTreeSet<_> = self.pinned_files().into_keys().collect();
        let extensions = (self.platforms.iter())
            .flat_map(|entry| &entry.modules)
            .flat_map(|module| &module.extensions);
        pins.extend(extensions.map(|jar| (jar.coord(), jar.sha256.clone())));
        if let Some(release) = &self.maven_release {
            for (artifact, sha256) in [
                ("maven-core", &release.maven_core_sha256),
                ("maven-model-builder", &release.maven_model_builder_sha256),
            ] {
                let Ok(sha256) = sha256.parse() else { continue };
                let gav = Gav::new("org.apache.maven", artifact, &release.version);
                pins.insert((ArtifactCoord::of(gav, "jar", None), sha256));
            }
        }
        pins
    }
}

#[cfg(test)]
mod tests {
    use crate::test_lock::{linux_lock, platform, set_support_pom};

    /// A row's file, its companion POM and a support POM, each with its
    /// own origins; a second platform with the same rows adds none.
    #[test]
    fn walks_each_file_once_with_its_origins() {
        let mut lock = linux_lock("1.0", 'a');
        set_support_pom(&mut lock, "com.example:parent:2", 'b');
        let row = &mut lock.platforms[0].artifacts[0];
        row.pom_repo_urls = vec!["https://poms.example/".to_string()];
        let mut other = lock.platforms[0].clone();
        other.platform = platform("macos-aarch64");
        lock.platforms.push(other);
        let walked: Vec<_> = (lock.platforms[0].pinned_files())
            .map(|file| (file.path(), file.origins))
            .collect();
        assert_eq!(
            walked,
            [
                (
                    "com/example/a/1.0/a-1.0.jar".to_string(),
                    vec!["https://repo.example/"]
                ),
                (
                    "com/example/a/1.0/a-1.0.pom".to_string(),
                    vec!["https://poms.example/"]
                ),
                (
                    "com/example/parent/2/parent-2.pom".to_string(),
                    vec!["https://repo.example/"]
                ),
            ]
        );
        assert_eq!(lock.pinned_files().len(), 3);
    }

    /// The store's pins of a lock add to its rows each extension jar, a
    /// plain `-SNAPSHOT` one too, and the Maven release jars.
    #[test]
    fn store_pins_add_extension_jars_and_the_maven_release() {
        use rv_maven_types::{ArtifactCoord, Gav, MavenFingerprint, Sha256};
        let mut lock = linux_lock("1.0", 'a');
        let module = &mut lock.platforms[0].modules[0];
        for (version, sha) in [("2", 'b'), ("3-SNAPSHOT", 'c')] {
            module.extensions.push(crate::lock::ExtensionJar {
                gav: Gav::new("com.example", "ext", version),
                classifier: None,
                sha256: sha.to_string().repeat(64).parse().unwrap(),
                role: crate::lock::ExtensionRole::Build,
            });
        }
        lock.maven_release = Some(MavenFingerprint {
            version: "3.10.0".to_string(),
            maven_core_sha256: "d".repeat(64),
            maven_model_builder_sha256: "e".repeat(64),
        });
        let sha = |c: char| -> Sha256 { c.to_string().repeat(64).parse().unwrap() };
        let key = |group: &str, artifact: &str, version: &str, extension: &str| {
            ArtifactCoord::new(group, artifact, version, extension, None)
        };
        let expected = [
            (key("com.example", "a", "1.0", "jar"), sha('a')),
            (key("com.example", "a", "1.0", "pom"), sha('7')),
            (key("com.example", "ext", "2", "jar"), sha('b')),
            (key("com.example", "ext", "3-SNAPSHOT", "jar"), sha('c')),
            (
                key("org.apache.maven", "maven-core", "3.10.0", "jar"),
                sha('d'),
            ),
            (
                key("org.apache.maven", "maven-model-builder", "3.10.0", "jar"),
                sha('e'),
            ),
        ];
        assert_eq!(lock.store_pins(), expected.into());
    }
}

//! What identifies the Maven in a home directory, such as the distribution
//! a wrapper unpacked or `MAVEN_HOME`: its version and the SHA-256 of its
//! `lib/maven-core-<v>.jar` and `lib/maven-model-builder-<v>.jar`. The
//! distribution ships those jars as Maven Central has them, the same bytes
//! on every OS, so the fingerprint names the release, not the machine.

use std::io::Read;
use std::path::{Path, PathBuf};

use rv_maven_types::{MavenFingerprint, quoted};
use sha2::{Digest, Sha256};

/// Why [`verify_launcher_matches_lock`] refuses a Maven.
#[derive(Debug, thiserror::Error)]
pub enum LauncherMavenError {
    /// The home holds no single readable pair of jars.
    #[error("cannot tell which Maven {} is: {reason}", home.display())]
    Unreadable {
        /// The Maven home.
        home: PathBuf,
        /// What is wrong with it.
        reason: String,
    },
    /// The home's Maven is another than the lock's plugin tables were
    /// resolved for.
    #[error(
        "raeva.lock's plugin tables were resolved for Maven {} (maven-core {}, \
         maven-model-builder {}), but the Maven in {} is {} (maven-core {}, \
         maven-model-builder {}); run that Maven's build with the one the lock names, \
         or run raeva sync --build with this one to resolve the tables for it",
        recorded.version,
        short(&recorded.maven_core_sha256),
        short(&recorded.maven_model_builder_sha256),
        home.display(),
        found.version,
        short(&found.maven_core_sha256),
        short(&found.maven_model_builder_sha256)
    )]
    Differs {
        /// The Maven home.
        home: PathBuf,
        /// What raeva.lock records.
        recorded: Box<MavenFingerprint>,
        /// What the home holds.
        found: Box<MavenFingerprint>,
    },
}

fn short(sha256: &str) -> String {
    format!("sha256 {}", sha256.get(..12).unwrap_or(sha256))
}

/// The jars [`maven_home_fingerprint`] reads: `lib/maven-core-<v>.jar` and
/// `lib/maven-model-builder-<v>.jar` of `home`.
pub fn maven_home_jars(home: &Path) -> Result<(String, PathBuf, PathBuf), LauncherMavenError> {
    let unreadable = |reason: String| LauncherMavenError::Unreadable {
        home: home.to_path_buf(),
        reason,
    };
    let lib = home.join("lib");
    let entries = std::fs::read_dir(&lib)
        .map_err(|error| unreadable(format!("{} does not read: {error}", lib.display())))?;
    let mut core = Vec::new();
    let mut model_builders = Vec::new();
    for entry in entries {
        let entry = entry
            .map_err(|error| unreadable(format!("{} does not read: {error}", lib.display())))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let version =
            |prefix: &str| (name.strip_prefix(prefix)).and_then(|rest| rest.strip_suffix(".jar"));
        if let Some(version) = version("maven-core-") {
            core.push(version.to_string());
        } else if let Some(version) = version("maven-model-builder-") {
            model_builders.push(version.to_string());
        }
    }
    // Maven puts every jar of lib on its class path, so another
    // maven-model-builder jar may be the one it loads.
    if model_builders.len() > 1 {
        model_builders.sort();
        return Err(unreadable(format!(
            "{} holds the maven-model-builder jars of {}",
            lib.display(),
            (model_builders.iter())
                .map(|v| quoted(v).to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }
    let version = match &core[..] {
        [version] => version.clone(),
        [] => {
            return Err(unreadable(format!(
                "{} holds no maven-core jar",
                lib.display()
            )));
        }
        _ => {
            core.sort();
            return Err(unreadable(format!(
                "{} holds the maven-core jars of {}",
                lib.display(),
                core.iter()
                    .map(|v| quoted(v).to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }
    };
    if rv_maven_types::MavenMode::of_exact_release(&version).is_none() {
        return Err(unreadable(format!(
            "its maven-core jar is of Maven {}, which is no 3.9.x or 3.10.x release",
            quoted(&version)
        )));
    }
    let core = lib.join(format!("maven-core-{version}.jar"));
    let model_builder = lib.join(format!("maven-model-builder-{version}.jar"));
    if !regular(&core) {
        return Err(unreadable(format!("{} is no regular file", core.display())));
    }
    if !regular(&model_builder) {
        return Err(unreadable(format!(
            "{} holds maven-core-{version}.jar but no maven-model-builder-{version}.jar",
            lib.display()
        )));
    }
    // The jar reader opens no link, so it reads the files they name.
    let resolved = |path: PathBuf| {
        std::fs::canonicalize(&path)
            .map_err(|error| unreadable(format!("{} does not read: {error}", path.display())))
    };
    Ok((version, resolved(core)?, resolved(model_builder)?))
}

/// Whether `path` is, or links to, a regular file: Debian's Maven links
/// its `lib` jars to `/usr/share/java`, and a FIFO would block the read.
fn regular(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|metadata| metadata.is_file())
}

/// The SHA-256 of the file at `path`, lower-case hex.
pub fn file_sha256(path: &Path) -> std::io::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

/// The version and fingerprint of the Maven in `home`.
pub fn maven_home_fingerprint(home: &Path) -> Result<MavenFingerprint, LauncherMavenError> {
    let (version, core, model_builder) = maven_home_jars(home)?;
    let hash = |path: &Path| {
        file_sha256(path).map_err(|error| LauncherMavenError::Unreadable {
            home: home.to_path_buf(),
            reason: format!("{} does not read: {error}", path.display()),
        })
    };
    Ok(MavenFingerprint {
        version,
        maven_core_sha256: hash(&core)?,
        maven_model_builder_sha256: hash(&model_builder)?,
    })
}

/// The fingerprint of the Maven in `home`, a launcher's distribution,
/// where it is the Maven `recorded`, the `maven_release` of raeva.lock,
/// names: the same version and the same bytes of both jars. A lock without
/// the record, which has no plugin tables, admits any Maven.
pub fn verify_launcher_matches_lock(
    home: &Path,
    recorded: Option<&MavenFingerprint>,
) -> Result<MavenFingerprint, LauncherMavenError> {
    let found = maven_home_fingerprint(home)?;
    match recorded {
        Some(recorded) if *recorded != found => Err(LauncherMavenError::Differs {
            home: home.to_path_buf(),
            recorded: Box::new(recorded.clone()),
            found: Box::new(found),
        }),
        _ => Ok(found),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home(version: &str, core: &[u8], model_builder: &[u8]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let lib = dir.path().join("lib");
        std::fs::create_dir_all(&lib).unwrap();
        std::fs::write(lib.join(format!("maven-core-{version}.jar")), core).unwrap();
        std::fs::write(
            lib.join(format!("maven-model-builder-{version}.jar")),
            model_builder,
        )
        .unwrap();
        std::fs::write(lib.join("maven-settings-3.9.16.jar"), b"other").unwrap();
        dir
    }

    /// The fingerprint is of the jars' bytes alone: two homes at other
    /// paths, with other launcher scripts, as on Linux and on Windows,
    /// give one fingerprint, and other bytes another.
    #[test]
    fn the_fingerprint_is_the_jars_not_the_machine() {
        let linux = home("3.9.16", b"core", b"builder");
        std::fs::create_dir_all(linux.path().join("bin")).unwrap();
        std::fs::write(linux.path().join("bin/mvn"), "#!/bin/sh\n").unwrap();
        let windows = home("3.9.16", b"core", b"builder");
        std::fs::create_dir_all(windows.path().join("bin")).unwrap();
        std::fs::write(windows.path().join("bin/mvn.cmd"), "@echo off\r\n").unwrap();
        let fingerprint = maven_home_fingerprint(linux.path()).unwrap();
        assert_eq!(fingerprint, maven_home_fingerprint(windows.path()).unwrap());
        assert_eq!(fingerprint.version, "3.9.16");
        assert_eq!(
            fingerprint.maven_core_sha256,
            format!("{:x}", Sha256::digest(b"core"))
        );
        let other = home("3.9.16", b"patched core", b"builder");
        assert_ne!(maven_home_fingerprint(other.path()).unwrap(), fingerprint);
    }

    #[test]
    fn a_launcher_of_another_maven_is_refused_naming_both() {
        let recorded = maven_home_fingerprint(home("3.9.16", b"core", b"builder").path()).unwrap();
        let same = home("3.9.16", b"core", b"builder");
        assert_eq!(
            verify_launcher_matches_lock(same.path(), Some(&recorded)).unwrap(),
            recorded
        );
        let older = home("3.9.12", b"old core", b"old builder");
        let error = verify_launcher_matches_lock(older.path(), Some(&recorded))
            .unwrap_err()
            .to_string();
        assert!(error.contains("resolved for Maven 3.9.16"), "{error}");
        assert!(
            error.contains(&format!("{} is 3.9.12", older.path().display())),
            "{error}"
        );
        // A dependency-only lock records no Maven.
        assert!(verify_launcher_matches_lock(older.path(), None).is_ok());
    }

    #[test]
    fn a_home_without_one_pair_of_jars_is_unreadable() {
        let empty = tempfile::tempdir().unwrap();
        let error = maven_home_fingerprint(empty.path())
            .unwrap_err()
            .to_string();
        assert!(error.contains("does not read"), "{error}");
        let two = home("3.9.16", b"core", b"builder");
        std::fs::write(two.path().join("lib/maven-core-3.9.12.jar"), b"x").unwrap();
        let error = maven_home_fingerprint(two.path()).unwrap_err().to_string();
        assert!(
            error.contains("maven-core jars of \"3.9.12\", \"3.9.16\""),
            "{error}"
        );
        let builders = home("3.9.16", b"core", b"builder");
        std::fs::write(
            builders.path().join("lib/maven-model-builder-3.9.12.jar"),
            b"x",
        )
        .unwrap();
        let error = maven_home_fingerprint(builders.path())
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("maven-model-builder jars of \"3.9.12\", \"3.9.16\""),
            "{error}"
        );
        let lone = home("3.9.16", b"core", b"builder");
        std::fs::remove_file(lone.path().join("lib/maven-model-builder-3.9.16.jar")).unwrap();
        let error = maven_home_fingerprint(lone.path()).unwrap_err().to_string();
        assert!(
            error.contains("no maven-model-builder-3.9.16.jar"),
            "{error}"
        );
        let four = home("4.0.0", b"core", b"builder");
        let error = maven_home_fingerprint(four.path()).unwrap_err().to_string();
        assert!(
            error.contains("which is no 3.9.x or 3.10.x release"),
            "{error}"
        );
        #[cfg(unix)]
        {
            let linked = home("3.9.16", b"core", b"builder");
            let core = linked.path().join("lib/maven-core-3.9.16.jar");
            std::fs::rename(&core, linked.path().join("elsewhere.jar")).unwrap();
            std::os::unix::fs::symlink(linked.path().join("elsewhere.jar"), &core).unwrap();
            let found = maven_home_fingerprint(linked.path()).unwrap();
            assert_eq!(
                found.maven_core_sha256,
                format!("{:x}", Sha256::digest(b"core"))
            );
            // A FIFO is refused unread.
            std::fs::remove_file(&core).unwrap();
            let made = std::process::Command::new("mkfifo").arg(&core).status();
            assert!(made.unwrap().success());
            let error = maven_home_fingerprint(linked.path())
                .unwrap_err()
                .to_string();
            assert!(error.contains("is no regular file"), "{error}");
        }
    }
}

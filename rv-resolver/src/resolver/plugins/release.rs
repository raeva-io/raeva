//! The data of the Maven release plugin resolution follows, read from its
//! `maven-core` and `maven-model-builder` jars: those of a Maven home, or
//! the artifacts `org.apache.maven:maven-core:<v>` and
//! `org.apache.maven:maven-model-builder:<v>` fetched through the plugin
//! repositories into the store, checksummed as any artifact is.

use std::path::Path;

use rv_maven_model::{MavenFiles, MavenRelease};
use rv_maven_types::{ArtifactCoord, MavenFingerprint};
use rv_repo::{ArtifactRequest, Repository};

use super::super::utils::{fetch_artifact_from_repos, stored_in_first};
use crate::error::ResolveError;
use crate::resolver::FetchError;

const JARS: [&str; 2] = ["maven-core", "maven-model-builder"];

/// The release in the jars at `core` and `model_builder`, whose version is
/// `version`.
pub fn read_maven_jars(
    version: &str,
    core: &Path,
    model_builder: &Path,
) -> Result<MavenRelease, ResolveError> {
    let unreadable = |path: &Path, error: String| ResolveError::MavenData {
        version: version.to_string(),
        reason: format!(
            "{} does not read: {error}",
            rv_fs::plain_path(path).display()
        ),
    };
    let entry = |path: &Path, name: &str| -> Result<Option<String>, ResolveError> {
        let bytes = super::jar::read_entry(path, name)
            .map_err(|error| unreadable(path, error.to_string()))?;
        bytes
            .map(|bytes| {
                String::from_utf8(bytes)
                    .map_err(|_| unreadable(path, format!("{name} is not UTF-8")))
            })
            .transpose()
    };
    let hash = |path: &Path| {
        rv_config::file_sha256(path).map_err(|error| unreadable(path, error.to_string()))
    };
    let fingerprint = MavenFingerprint {
        version: version.to_string(),
        maven_core_sha256: hash(core)?,
        maven_model_builder_sha256: hash(model_builder)?,
    };
    let build_properties = entry(core, rv_maven_model::BUILD_PROPERTIES_ENTRY)?;
    let default_bindings = entry(core, rv_maven_model::DEFAULT_BINDINGS_ENTRY)?;
    let components = entry(core, rv_maven_model::COMPONENTS_ENTRY)?;
    let plugin_versions = entry(core, rv_maven_model::PLUGIN_VERSIONS_ENTRY)?;
    let super_pom = entry(model_builder, rv_maven_model::SUPER_POM_ENTRY)?;
    let files = MavenFiles {
        build_properties: build_properties.as_deref(),
        super_pom: super_pom.as_deref(),
        default_bindings: default_bindings.as_deref(),
        components: components.as_deref(),
        plugin_versions: plugin_versions.as_deref(),
    };
    // The entries are of the bytes hashed only if the files did not change
    // in between.
    if hash(core)? != fingerprint.maven_core_sha256
        || hash(model_builder)? != fingerprint.maven_model_builder_sha256
    {
        return Err(ResolveError::MavenData {
            version: version.to_string(),
            reason: "its jars changed while raeva read them".to_string(),
        });
    }
    MavenRelease::read(&files, fingerprint).map_err(|error| ResolveError::MavenData {
        version: version.to_string(),
        reason: error.to_string(),
    })
}

/// The release of the Maven in `home`, such as a wrapper's unpacked
/// distribution or `MAVEN_HOME`, from its `lib` jars.
pub fn read_maven_home(home: &Path) -> Result<MavenRelease, ResolveError> {
    let (version, core, model_builder) = rv_config::maven_home_jars(home)?;
    read_maven_jars(&version, &core, &model_builder)
}

/// The release `pinned`, raeva.lock's record, names, read from the jars
/// the store holds under the checksums it records; `None` where the store
/// lacks one or they do not give that release.
pub fn stored_maven_release(
    store: &rv_store::Store,
    pinned: &MavenFingerprint,
) -> Option<MavenRelease> {
    let blob = |hex: &str| {
        let id: rv_maven_types::Sha256 = hex.parse().ok()?;
        store.open_blob(&id).ok()??;
        Some(store.get_path(&id))
    };
    let core = blob(&pinned.maven_core_sha256)?;
    let model_builder = blob(&pinned.maven_model_builder_sha256)?;
    let read = read_maven_jars(&pinned.version, &core, &model_builder).ok()?;
    (read.fingerprint() == Some(pinned)).then_some(read)
}

/// The release `release` names, with its data: as it is when raeva has
/// it, else read from its jars, which the store holds or `client` fetches
/// from the plugin repositories of `config`, those core extensions
/// resolve from. Where `pinned`, the record of an existing lock, names the
/// release, the jars must be the bytes it records.
pub async fn fetch_maven_release(
    config: &rv_config::Config,
    client: &rv_repo::RepoClient,
    store: &rv_store::Store,
    release: &MavenRelease,
    pinned: Option<&MavenFingerprint>,
) -> Result<MavenRelease, ResolveError> {
    let repos: Vec<Repository> = (config.plugin_repositories().iter())
        .map(Repository::from)
        .collect();
    let repos = repos.as_slice();
    let version = release.version();
    let pinned = pinned.filter(|pinned| pinned.version == version);
    if release.has_data() && pinned.is_none_or(|pinned| release.fingerprint() == Some(pinned)) {
        return Ok(release.clone());
    }
    if let Some(read) = pinned.and_then(|pinned| stored_maven_release(store, pinned)) {
        return Ok(read);
    }
    let failed = |reason: String| ResolveError::MavenData {
        version: version.to_string(),
        reason,
    };
    let (mut paths, mut fetched) = (Vec::new(), Vec::new());
    for artifact_id in JARS {
        let key = ArtifactCoord::new("org.apache.maven", artifact_id, version, "jar", None);
        let stored = stored_in_first(client, store, &key, repos)
            .await
            .map_err(|error| failed(error.to_string()))?;
        let blob = match stored {
            Some((blob, _)) => blob,
            None => {
                let request = ArtifactRequest::from(&key);
                match fetch_artifact_from_repos(client, store, &request, &key, repos).await {
                    Ok((blob, origin, _)) => {
                        fetched.push((key.clone(), blob.clone(), origin));
                        blob
                    }
                    Err(FetchError::NotFound { .. }) => {
                        return Err(failed(format!(
                            "{key} is in none of the plugin repositories; set maven under \
                             [lock] in raeva.toml to a release they hold"
                        )));
                    }
                    Err(FetchError::Failed { err, searched }) => {
                        return Err(ResolveError::Repo {
                            coord: Some(key.to_string()),
                            source: Box::new(err),
                            searched,
                        });
                    }
                }
            }
        };
        paths.push(store.get_path(&blob));
    }
    let read = read_maven_jars(version, &paths[0], &paths[1])?;
    if let Some(pinned) = pinned
        && read.fingerprint() != Some(pinned)
    {
        return Err(failed(format!(
            "its jars are other bytes than the maven_release of raeva.lock records \
             (maven-core sha256 {}, maven-model-builder sha256 {})",
            pinned.maven_core_sha256, pinned.maven_model_builder_sha256
        )));
    }
    // Indexed once they read as the release, so a later run finds them
    // offline and a refused jar is fetched again.
    (store.record_origins(fetched).await).map_err(|error| failed(error.to_string()))?;
    Ok(read)
}

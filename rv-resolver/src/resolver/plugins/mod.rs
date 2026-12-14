//! Plugin locking: what Maven 3.9 resolves from repositories for the build
//! of each module besides its dependencies. Each plugin of the effective
//! plugin model (lifecycle defaults included), each build extension, each
//! plugin a goal names by prefix or coordinate, the compiler plugin's
//! `annotationProcessorPaths`, and the root's core extensions are resolved
//! as Maven's plugin dependency resolver collects them, into a set of files
//! per distinct request. Version-less plugins take their version from the
//! plugin repositories' metadata, as Maven's plugin version resolver does.
//!
//! What a mojo resolves while it runs is in no model; see
//! `docs/design/plugin-locking.md`.

mod closure;
pub(super) mod jar;
mod prefix;
mod providers;
pub(crate) mod release;
mod request;
mod table;
mod versions;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use futures::StreamExt;
use rv_lock::{Platform, PluginFiles, PluginRole};
use rv_maven_model::{ActivationContext, HostInput, HostReads, ModelPolicy, Project};
use rv_maven_types::Sha256;

use super::PlatformResolver;
use super::backend::{ModelCache, ReadModels, WorkspaceSupportPomBuffer};
use super::reactor_models::KeptImports;
use super::scope::ModelScope;
use crate::context::{ResolveContext, ResolveState};
use crate::error::{ResolveError, Result};
use crate::output::ResolvedPackage;
use crate::util::lock;
use crate::workspace::Workspace;
use crate::{Resolver, SupportPomProvenance};

/// How many sets resolve at once.
const SET_CONCURRENCY: usize = 8;

/// The goals the `plugin.xml` of the plugin jar at `path` lists, none
/// where raeva cannot read it.
pub fn plugin_goals(path: &std::path::Path) -> Vec<String> {
    (jar::read_entry(path, "META-INF/maven/plugin.xml")
        .ok()
        .flatten())
    .and_then(|bytes| String::from_utf8(bytes).ok())
    .and_then(|text| rv_maven_model::parse_plugin_descriptor(&text).ok())
    .map(|descriptor| descriptor.goals)
    .unwrap_or_default()
}

/// What a plugin resolution covers beyond the model.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PluginRequest {
    /// The goals the build runs: a phase, `prefix:goal`,
    /// `prefix:version:goal`, `groupId:artifactId:goal` or
    /// `groupId:artifactId:version:goal`. The root's `<defaultGoal>` is
    /// read as well. Phases need nothing: every lifecycle plugin of the
    /// packaging is resolved.
    pub goals: Vec<String>,
    /// Each module's graph in raeva.lock, by POM path: its test class
    /// path, which decides the test framework provider.
    pub test_classpaths: BTreeMap<String, rv_lock::LockModule>,
}

impl PluginRequest {
    /// A request for `goals`.
    pub fn new(goals: Vec<String>) -> Self {
        Self {
            goals,
            test_classpaths: BTreeMap::new(),
        }
    }
}

/// What the builds of one platform's modules resolve besides their
/// dependencies.
#[derive(Debug)]
pub(crate) struct PluginResolution {
    /// Each distinct set, by key.
    pub(crate) sets: Vec<ResolvedPluginSet>,
    /// Each module, in workspace order, with the indexes of its sets.
    pub(crate) modules: Vec<ModulePluginSets>,
    /// Metadata `mvn -o` must find: the version lists of version-less
    /// plugins and the prefixes of the plugin groups goals were found in.
    pub(crate) metadata: Vec<PluginMetadata>,
    /// The versions version-less plugins and the sets took from
    /// repository metadata.
    pub(crate) metadata_versions: BTreeSet<rv_lock::MetadataVersion>,
    /// What the resolution read from the host.
    pub(crate) host_reads: BTreeSet<HostInput>,
}

/// The sets of one module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ModulePluginSets {
    /// The module's POM path, relative to the workspace root.
    pub(crate) pom_path: String,
    /// Indexes into [`PluginResolution::sets`], in the order Maven loads
    /// them.
    pub(crate) sets: Vec<usize>,
    /// The plugins and processor path entries a reactor module
    /// provides, as `groupId:artifactId`: Maven takes them from the reactor.
    pub(crate) built_in_reactor: Vec<String>,
}

/// What one plugin, extension or processor path read that raeva.lock does
/// not hold, for the Maven 3.9 checks.
#[derive(Debug, Clone)]
pub struct SetReads {
    /// Its role and coordinates, for errors.
    pub name: String,
    /// What it is for.
    pub role: PluginRole,
    /// Each `group:artifact:version` whose POM it read or looked for, and
    /// those it found none for.
    pub poms: rv_lock::PomReads,
    /// The reactor modules it reaches that Maven 3.9 may build after it.
    pub reactor_later: Vec<String>,
    /// Whether every module declares the plugin with no execution, no
    /// `<extensions>` and no binding from its packaging, so Maven reads it
    /// only for a goal that names it or a goal's prefix lookup.
    pub idle: bool,
}

/// The files one plugin, extension or processor path resolves to.
#[derive(Debug, Clone)]
pub(crate) struct ResolvedPluginSet {
    /// `sha256:` of the role, the coordinates, the plugin's own
    /// dependencies, the repositories and the filtered artifacts.
    pub(crate) key: String,
    /// What the set is for.
    pub(crate) role: PluginRole,
    /// `groupId:artifactId:version` of the plugin or extension, or each
    /// processor path entry as `groupId:artifactId:type[:classifier]:version`.
    pub(crate) coordinates: Vec<String>,
    /// The repositories it resolves from, in Maven's order.
    pub(crate) repo_urls: Vec<String>,
    /// The artifacts on its class path, the plugin's own first, each with
    /// its companion POM.
    pub(crate) artifacts: Vec<ResolvedPackage>,
    /// The POMs read for it besides the artifacts' own: parents, imported
    /// BOMs, and the POMs of versions mediation dropped. By `g:a:v`.
    pub(crate) poms: Vec<(String, SupportPomProvenance)>,
    /// The ids of the repositories that served it, by normalized URL.
    pub(crate) repositories: Vec<(String, String)>,
    /// The versions its collections took from repository metadata.
    pub(crate) metadata_versions: Vec<rv_lock::MetadataVersion>,
    /// The versions its collections' ranges took, by the repository whose
    /// list named each.
    pub(crate) range_versions: Vec<rv_lock::RangeVersion>,
    /// Each `group:artifact:version` whose POM it read or looked for, and
    /// those it found none for, losing versions and range candidates too.
    pub(crate) pom_reads: rv_lock::PomReads,
    /// The reactor modules a plugin reaches that Maven 3.9 does not build
    /// before it ([`closure::unordered_reactor_files`]).
    pub(crate) reactor_later: Vec<String>,
    /// Whether every module declares the plugin with no execution, no
    /// `<extensions>` and no binding from its packaging, so Maven reads it
    /// only for a goal that names it or a goal's prefix lookup.
    pub(crate) idle: bool,
}

/// A plugin prefix a goal named, which `mvn -o` finds in the group
/// metadata the export writes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct PluginMetadata {
    /// The plugin group.
    pub(crate) group_id: String,
    /// The repository whose group metadata listed it.
    pub(crate) repo_url: String,
    /// That repository's id.
    pub(crate) repo_id: String,
    /// The prefix.
    pub(crate) prefix: String,
    /// The plugin's `artifactId`.
    pub(crate) artifact_id: String,
}

impl Resolver {
    /// Resolve what the build of every module of `workspace` on `platform`
    /// reads from repositories besides its dependencies; see the module
    /// documentation. Also what that read from the host, apart from the
    /// record of the run: the models' host values and the profile
    /// conditions of the builds.
    pub async fn resolve_plugins(
        &self,
        workspace: &Workspace,
        platform: &Platform,
        request: &PluginRequest,
        inputs: Sha256,
    ) -> Result<(PluginFiles, BTreeSet<HostInput>, Vec<SetReads>)> {
        let reads = HostReads::default();
        let config =
            (self.config).for_platforms([(platform.os(), platform.arch(), platform.jdk())]);
        let client = self.client.for_platform(&config);
        let mut ctx = ResolveContext::from_config_with_state(
            config,
            Arc::clone(&self.store),
            platform.clone(),
            Some(client),
            ResolveState::with_plugin_sections(),
        )
        .recording_only_into(reads.clone());
        ctx.version_caps = self.caps_of(platform);
        let misses = Arc::clone(&ctx.model_misses);
        let listings = Arc::clone(&ctx.id_listings);
        let workspace = Arc::new(workspace.clone());
        let pass = |ctx: ResolveContext| {
            let workspace = Arc::clone(&workspace);
            let misses = Arc::clone(&misses);
            async move {
                (PlatformResolver::new(ctx)
                    .resolve_plugins(workspace, request)
                    .await)
                    .map_err(|error| ResolveContext::naming_model_searches(&misses, error))
            }
        };
        let mut outcome = Box::pin(pass(ctx.clone())).await;
        // Only os-maven-plugin sets `os.detected.*`, as the dependency
        // resolution finds out: a pass that looked one up runs again where
        // the build loads the plugin.
        if ctx.os_detection().read() {
            let discarded = WorkspaceSupportPomBuffer::default();
            let probe = PlatformResolver::new(ctx.clone());
            if probe.loads_os_maven_plugin(&workspace, &discarded).await? {
                outcome = Box::pin(pass(ctx.knowing_os(true))).await;
            }
        }
        let mut resolution = outcome?;
        let mode = self.config.lock.maven.mode();
        super::backend::refuse_split_listings(&listings, mode)?;
        let split_id = workspace.split_repository_id(&self.config).is_some();
        resolution.refuse_descriptor_reads(mode == rv_maven_types::MavenMode::Maven39, split_id)?;
        let mut host_reads = std::mem::take(&mut resolution.host_reads);
        host_reads.extend(reads.take());
        let set_reads = (resolution.sets.iter())
            .map(|set| SetReads {
                name: format!("{} {}", set.role.as_str(), set.coordinates.join(", ")),
                role: set.role,
                poms: set.pom_reads.clone(),
                reactor_later: set.reactor_later.clone(),
                idle: set.idle,
            })
            .collect();
        Ok((resolution.into_files(inputs)?, host_reads, set_reads))
    }

    /// The `group:artifact` of each build plugin and build extension of
    /// `workspace`'s modules on `platform` that no POM gives a version,
    /// which Maven takes from the plugin repositories' metadata, with why
    /// the lifecycle mapping of a module's build extensions, which may bind
    /// more, could not be read.
    pub async fn unversioned_plugins(
        &self,
        workspace: &Workspace,
        platform: &Platform,
    ) -> Result<(BTreeSet<(String, String)>, Option<ResolveError>)> {
        let config =
            (self.config).for_platforms([(platform.os(), platform.arch(), platform.jdk())]);
        let client = self.client.for_platform(&config);
        let mut ctx = ResolveContext::from_config_with_state(
            config,
            Arc::clone(&self.store),
            platform.clone(),
            Some(client),
            ResolveState::with_plugin_sections(),
        )
        .recording_only_into(HostReads::default());
        ctx.version_caps = self.caps_of(platform);
        let workspace = Arc::new(workspace.clone());
        let resolver = PlatformResolver::new(ctx);
        let lineages = resolver.read_lineages(&workspace, None, None, workspace.len(), |_| false);
        let (models, _) = lineages.await?;
        let (mut unversioned, mut unmapped) = (BTreeSet::new(), None);
        let request = PluginRequest::new(Vec::new());
        let imports = Arc::<KeptImports>::default();
        for module in workspace.modules() {
            let path = module.pom_file().to_path_buf();
            let module_resolver =
                PlatformResolver::new(resolver.ctx.for_module(resolver.ctx.config.clone()));
            let (project, _) = (module_resolver.plugin_project(
                &path,
                Arc::clone(&workspace),
                ModelPolicy::PROJECT_PLUGINS,
                None,
                Some(Arc::clone(&models)),
                &imports,
            ))
            .await
            .map_err(|error| error.in_module(&module.pom_path))?;
            let Some(model) = project.plugins()? else {
                continue;
            };
            let unversioned_in = |model: &rv_maven_model::EffectivePlugins| {
                let plugins = (model.plugins.iter())
                    .filter(|plugin| plugin.version.is_none())
                    .map(|plugin| (plugin.group_id.clone(), plugin.artifact_id.clone()));
                let extensions = (model.extensions.iter())
                    .filter(|extension| extension.version.is_none())
                    .map(|extension| (extension.group_id.clone(), extension.artifact_id.clone()));
                plugins.chain(extensions).collect::<Vec<_>>()
            };
            unversioned.extend(unversioned_in(&model));
            if model.build_extensions().is_empty() {
                continue;
            }
            let mut planner = request::Planner::new(&module_resolver, &workspace, &request);
            let repos = planner.plugin_repos(&model.plugin_repositories);
            let mapped = planner.with_extension_mapping(&module.pom_path, &project, model, &repos);
            match mapped.await {
                Ok((model, _, _)) => unversioned.extend(unversioned_in(&model)),
                Err(error) => unmapped = unmapped.or(Some(error.in_module(&module.pom_path))),
            }
        }
        Ok((unversioned, unmapped))
    }
}

/// os-maven-plugin's `groupId` and `artifactId`.
pub(crate) const OS_MAVEN_PLUGIN: (&str, &str) = ("kr.motd.maven", "os-maven-plugin");

impl PlatformResolver {
    async fn resolve_plugins(
        &self,
        workspace: Arc<Workspace>,
        request: &PluginRequest,
    ) -> Result<PluginResolution> {
        let mut planner = request::Planner::new(self, &workspace, request);
        let mut modules = Vec::new();
        let mut host_reads = BTreeSet::new();
        // Maven builds the projects in turn with one model cache, after
        // every lineage, and resolves a project's build extensions as it
        // builds it.
        let lineages = self.read_lineages(&workspace, None, None, workspace.len(), |_| false);
        let (models, _) = lineages.await?;
        planner.models = Arc::clone(&models);
        let imports = Arc::<KeptImports>::default();
        for (index, module) in workspace.modules().iter().enumerate() {
            let path = module.pom_file().to_path_buf();
            // The module's own state: its repositories decide what is missing.
            let resolver = Self::new(self.ctx.for_module(self.ctx.config.clone()));
            let (project, activation) = resolver
                .plugin_project(
                    &path,
                    Arc::clone(&workspace),
                    ModelPolicy::PROJECT_PLUGINS,
                    None,
                    Some(Arc::clone(&models)),
                    &imports,
                )
                .await
                .map_err(|error| error.in_module(&module.pom_path))?;
            let root = (index == 0).then_some(&activation);
            let (keys, reads) = planner
                .plan_module(&module.pom_path, &project, root)
                .await
                .map_err(|error| plugin_error(&module.pom_path, error))?;
            host_reads.extend(reads);
            modules.push(keys);
        }
        let (requests, metadata, resolved, mut metadata_versions, idle) = planner.finish();
        let built = lock(&models).clone();
        let mut resolved_sets = futures::stream::iter(requests)
            .map(|(key, request)| {
                let workspace = &workspace;
                let resolved = &resolved;
                // Core extensions are resolved before any project is.
                let models = match request.role {
                    PluginRole::CoreExtension => ModelCache::default(),
                    _ => built.clone(),
                };
                async move {
                    let set = match resolved.get(&key) {
                        Some(set) => Ok(set.clone()),
                        None => (self.resolve_set(&request, workspace, models, None, None))
                            .await
                            .map_err(|error| plugin_error(&request.module, request.failed(error))),
                    };
                    (key, set)
                }
            })
            .buffer_unordered(SET_CONCURRENCY)
            .collect::<Vec<_>>()
            .await;
        // The failure reported is the first in the build's order, whichever
        // came back first.
        let mut order = HashMap::new();
        for key in modules.iter().flat_map(|planned| &planned.keys) {
            let next = order.len();
            order.entry(key.clone()).or_insert(next);
        }
        let rank = |key: &String| (order.get(key).copied().unwrap_or(usize::MAX), key.clone());
        resolved_sets.sort_by_key(|(key, _)| rank(key));
        let mut by_key = BTreeMap::new();
        for (key, set) in resolved_sets {
            let mut set = set?;
            metadata_versions.extend(set.metadata_versions.iter().cloned());
            set.idle = idle.get(&key).copied().unwrap_or(false);
            by_key.insert(key, set);
        }
        let index: BTreeMap<String, usize> = (by_key.keys().cloned())
            .enumerate()
            .map(|(index, key)| (key, index))
            .collect();
        let modules = (modules.into_iter())
            .map(|planned| ModulePluginSets {
                pom_path: planned.pom_path,
                sets: planned.keys.iter().map(|key| index[key]).collect(),
                built_in_reactor: planned.built_in_reactor,
            })
            .collect();
        Ok(PluginResolution {
            sets: by_key.into_values().collect(),
            modules,
            metadata,
            metadata_versions,
            host_reads,
        })
    }

    /// The jar and artifact handlers of each build extension of the module
    /// at `path`, in Maven's order, and the SNAPSHOT parents and BOMs their
    /// realms read; see [`request::Planner::extension_handlers`].
    pub(super) async fn extension_handlers(
        &self,
        path: &std::path::Path,
        pom_path: &str,
        workspace: Arc<Workspace>,
        support_poms: Option<&WorkspaceSupportPomBuffer>,
        models: Arc<ModelCache>,
        imports: &Arc<KeptImports>,
    ) -> Result<(
        Vec<request::ExtensionHandlers>,
        Vec<(String, SupportPomProvenance)>,
        Vec<rv_lock::MetadataVersion>,
    )> {
        // What decides the build extensions is an input of the dependency
        // graph, which their handlers change.
        let resolver = Self::new(self.ctx.with_plugin_sections());
        let models = ReadModels::new(Mutex::new(Arc::unwrap_or_clone(models)));
        let (project, activation) = resolver
            .plugin_project(
                path,
                Arc::clone(&workspace),
                ModelPolicy::PROJECT_EXTENSIONS,
                support_poms,
                Some(Arc::clone(&models)),
                imports,
            )
            .await?;
        let model = (project.plugins())
            .map_err(|error| super::project_model_error(error.into(), path))?
            .ok_or_else(|| {
                ResolveError::InternalError("a plugins build keeps a plugin model".to_string())
            })?;
        self.ctx
            .record_reads(&Arc::new(model.extension_reads.clone()));
        let request = PluginRequest::default();
        let mut planner = request::Planner::new(&resolver, &workspace, &request);
        planner.support_poms = support_poms.cloned();
        planner.models = models;
        let (found, poms) = planner
            .extension_handlers(pom_path, &model, &activation)
            .await?;
        Ok((found, poms, planner.markers.into_iter().collect()))
    }

    /// Whether the build loads os-maven-plugin, which sets `os.detected.*`
    /// once Maven has read the projects, for every model of the build: as a
    /// core extension in `.mvn/extensions.xml`, or as a build extension of
    /// any module, declared or inherited, in `<extensions>` or as a plugin
    /// with `<extensions>true</extensions>`.
    pub(super) async fn loads_os_maven_plugin(
        &self,
        workspace: &Arc<Workspace>,
        support_poms: &WorkspaceSupportPomBuffer,
    ) -> Result<bool> {
        let is_plugin = |group: &str, artifact: &str| {
            group.trim() == OS_MAVEN_PLUGIN.0 && artifact.trim() == OS_MAVEN_PLUGIN.1
        };
        let core = self.ctx.config.mvn_dir().join("extensions.xml");
        if let Some(text) = rv_config::read_optional_project_input_string(&core)? {
            let extensions = rv_maven_model::parse_core_extensions(&text).map_err(|source| {
                ResolveError::LocalPom {
                    path: core.display().to_string(),
                    source,
                }
            })?;
            if (extensions.iter()).any(|core| is_plugin(&core.group_id, &core.artifact_id)) {
                return Ok(true);
            }
        }
        let resolver = Self::new(self.ctx.with_plugin_sections());
        // Maven builds the projects in turn with one model cache, after
        // every lineage, and loads a project's build extensions as it builds
        // it.
        let lineages =
            resolver.read_lineages(workspace, Some(support_poms), None, workspace.len(), |_| {
                false
            });
        let (models, _) = lineages.await?;
        let imports = Arc::<KeptImports>::default();
        for module in workspace.modules() {
            let path = module.pom_file();
            let module_resolver = Self::new(resolver.ctx.for_module(resolver.ctx.config.clone()));
            let (project, _) = module_resolver
                .plugin_project(
                    path,
                    Arc::clone(workspace),
                    ModelPolicy::PROJECT_EXTENSIONS,
                    Some(support_poms),
                    Some(Arc::clone(&models)),
                    &imports,
                )
                .await
                .map_err(|error| error.in_module(&module.pom_path))?;
            let model = (project.plugins())
                .map_err(|error| super::project_model_error(error.into(), path))?
                .ok_or_else(|| {
                    ResolveError::InternalError("a plugins build keeps a plugin model".to_string())
                })?;
            self.ctx
                .record_reads(&Arc::new(model.extension_reads.clone()));
            if (model.build_extensions().iter())
                .any(|plugin| is_plugin(&plugin.group_id, &plugin.artifact_id))
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The project at `path`, built as a sync builds it, with its plugin
    /// model kept.
    async fn plugin_project(
        &self,
        path: &std::path::Path,
        workspace: Arc<Workspace>,
        policy: ModelPolicy,
        support_poms: Option<&WorkspaceSupportPomBuffer>,
        models: Option<ReadModels>,
        imports: &Arc<KeptImports>,
    ) -> Result<(Project, ActivationContext)> {
        let (pom, activation, mut backend, local_parents) = self
            .root_model_inputs(
                path,
                &self.ctx.repos,
                workspace,
                support_poms,
                Some(imports),
                None,
            )
            .await?;
        if let Some(models) = models {
            backend.read_models = models;
        }
        let project = Project::build(
            pom,
            &ModelScope::root(&backend, local_parents),
            policy,
            &activation,
        )
        .await;
        // The next project builds again what logged, logging as its own.
        imports.forget_logged();
        let project = project.map_err(|error| super::project_model_error(error, path))?;
        Ok((project, activation))
    }
}

fn plugin_error(module: &str, error: ResolveError) -> ResolveError {
    match error {
        // A failure below a dependency of the set names its path there.
        ResolveError::Plugin {
            plugin,
            searched,
            error,
        } if matches!(*error, ResolveError::Declared { .. }) => ResolveError::Plugin {
            plugin,
            searched,
            error: Box::new(error.in_module(module)),
        },
        ResolveError::Plugin { .. } => ResolveError::Declared {
            module: module.to_string(),
            via: Vec::new(),
            error: Box::new(error),
            platform: None,
        },
        error => error.in_module(module),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;

    use rv_config::{Config, RepoConfig, ResolvedPaths};
    use rv_lock::Platform;
    use rv_repo::Repository;
    use rv_store::Store;

    use super::PluginRequest;
    use crate::context::ResolveContext;
    use crate::resolver::PlatformResolver;
    use crate::resolver::pom_source::MemoryPomSource;
    use crate::resolver::reactor_models::KeptImports;
    use crate::workspace::Workspace;

    /// A module of the plugin pass takes the first module's build of a BOM,
    /// as Maven's session cache gives it, so the build logs once. Modules
    /// whose build extensions' handlers a dependency pass reads share the
    /// BOM builds of one store, but each builds again one whose build
    /// logged, and logs it as its own.
    #[test]
    fn each_module_logs_a_shared_bom_build_that_logged() {
        const REPO: &str = "https://repo.example/maven2/";
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        // Refusing a repository the BOM declares logs.
        let bom = "<project><groupId>t</groupId><artifactId>bom</artifactId><version>1</version>\
                   <packaging>pom</packaging><repositories><repository><id>r</id>\
                   <url>ftp://r.example/</url></repository></repositories></project>";
        let files = HashMap::from([("t/bom/1/bom-1.pom".to_string(), bom.as_bytes().to_vec())]);
        let module = |artifact: &str| {
            format!(
                "<project><modelVersion>4.0.0</modelVersion><parent><groupId>t</groupId>\
                 <artifactId>root</artifactId><version>1</version></parent>\
                 <artifactId>{artifact}</artifactId><packaging>pom</packaging>\
                 <dependencyManagement><dependencies><dependency><groupId>t</groupId>\
                 <artifactId>bom</artifactId><version>1</version><type>pom</type>\
                 <scope>import</scope></dependency></dependencies></dependencyManagement>\
                 </project>"
            )
        };
        let dir = tempfile::tempdir().unwrap();
        for (path, contents) in [
            (
                "pom.xml",
                "<project><modelVersion>4.0.0</modelVersion><groupId>t</groupId>\
                 <artifactId>root</artifactId><version>1</version><packaging>pom</packaging>\
                 <modules><module>m1</module><module>m2</module></modules></project>"
                    .to_string(),
            ),
            ("m1/pom.xml", module("m1")),
            ("m2/pom.xml", module("m2")),
        ] {
            let path = dir.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, contents).unwrap();
        }
        let workspace = Arc::new(Workspace::discover(dir.path()).unwrap());
        let paths = ResolvedPaths::for_testing().unwrap();
        let mut repo = RepoConfig::new(Some("fixture"), REPO);
        repo.releases = Some(true);
        let config = Config::for_testing_with_repos(dir.path().to_path_buf(), paths, vec![repo]);
        let source = MemoryPomSource::new(config.security.clone()).with_files(REPO, &files);
        let repos = config.repositories().iter().map(Repository::from).collect();
        let store_dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(store_dir.path()).unwrap());
        let platform = Platform::new("linux", "x86_64").unwrap();
        let ctx = ResolveContext::new(config, repos, store, platform, None)
            .with_pom_source(Arc::new(source));
        let refusals = |log: String| log.matches("FETCHED_POM_REPO_REFUSED").count();
        let resolver = PlatformResolver::new(ctx.with_plugin_sections());
        let plugins = rv_test_support::capture_warnings(|| {
            // The lifecycle plugins' sets are not served; the module builds
            // before them are what logs.
            let request = PluginRequest::default();
            let _ = runtime.block_on(resolver.resolve_plugins(Arc::clone(&workspace), &request));
        });
        assert_eq!(refusals(plugins), 1);
        let resolver = PlatformResolver::new(ctx);
        let imports = Arc::<KeptImports>::default();
        let handlers = rv_test_support::capture_warnings(|| {
            for module in workspace.modules() {
                let read = resolver.extension_handlers(
                    module.pom_file(),
                    &module.pom_path,
                    Arc::clone(&workspace),
                    None,
                    Arc::default(),
                    &imports,
                );
                runtime.block_on(read).unwrap();
            }
        });
        assert_eq!(refusals(handlers), 2);
    }
}

//! Warnings for `system`-scope dependencies, which tie a build to a file
//! outside any repository. The warning names the file as `raeva.lock` records
//! it, after interpolation, such as `lib/tools.jar` for
//! `${project.basedir}/lib/tools.jar`.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Component, Path};

use rv_lock::Lockfile;

/// Warns once for each system file `lock` records, however many platforms
/// and modules record it.
pub(super) fn warn_system_scope_from_lock(lock: &Lockfile) {
    let mut seen = BTreeSet::new();
    let packages = lock
        .platforms
        .iter()
        .flat_map(|platform| &platform.modules)
        .flat_map(|module| &module.packages);
    for package in packages {
        let Some(path) = package.system_path.as_deref() else {
            continue;
        };
        let coords = package.coordinate.gav.to_string();
        let path = match path.trim() {
            "" => "<unspecified>".to_string(),
            trimmed => trimmed.to_string(),
        };
        if seen.insert((coords.clone(), path.clone())) {
            tracing::warn!(
                sec_code = "SYSTEM_SCOPE",
                coordinate = %coords,
                path = %path,
                "system-scoped dependency {coords} is non-portable"
            );
        }
    }
}

/// Warns once for each `system`-scoped dependency of a plugin that a module
/// POM of `lock`'s plugin tables declares, in `project_root`: raeva.lock
/// pins no such file, so other bytes there go unnoticed. A plugin's
/// dependencies a parent POM outside the project declares are not read.
pub(crate) fn warn_system_plugin_dependencies(project_root: &Path, lock: &Lockfile) {
    let modules: BTreeSet<&str> = (lock.platforms.iter())
        .flat_map(|platform| &platform.plugins)
        .flat_map(|tables| &tables.sets)
        .flat_map(|set| &set.modules)
        .map(String::as_str)
        .collect();
    let mut seen = BTreeSet::new();
    for module in modules {
        let inside = Path::new(module)
            .components()
            .all(|part| matches!(part, Component::Normal(_)));
        let found = inside
            .then(|| read_pom(&project_root.join(module)))
            .flatten()
            .and_then(|text| rv_maven_model::Pom::parse_with_plugins(&text).ok())
            .and_then(|pom| pom.system_plugin_dependencies().ok());
        for (plugin, dependency, path) in found.into_iter().flatten() {
            if seen.insert((plugin.clone(), dependency.clone(), path.clone())) {
                tracing::warn!(
                    sec_code = "SYSTEM_SCOPE",
                    plugin = %plugin,
                    coordinate = %dependency,
                    path = %path,
                    "the plugin {plugin} in {module} depends on {dependency}, the system-scoped \
                     file {path}, which raeva.lock does not pin: other bytes there go unnoticed"
                );
            }
        }
    }
}

/// The text of the POM at `path`, `None` past the size a POM may have.
fn read_pom(path: &Path) -> Option<String> {
    let limit = rv_maven_model::Pom::MAX_SIZE as u64;
    let mut text = String::new();
    let file = std::fs::File::open(path).ok()?;
    file.take(limit + 1).read_to_string(&mut text).ok()?;
    (text.len() as u64 <= limit).then_some(text)
}

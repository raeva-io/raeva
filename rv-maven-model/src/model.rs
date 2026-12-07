//! The stages both effective models are built in: a [`Lineage`] merges a
//! POM's parents and injects their active profiles, and [`Lineage::activate`]
//! gives the [`Activated`] model its properties and coordinates. Reactor
//! discovery stops there with an [`crate::EffectiveDescriptor`]; resolution
//! goes on to import BOMs and manage dependencies into a [`crate::Project`].

use crate::inheritance::{FetchedProperties, apply_inheritance_tracked};
use crate::pom::Build;
use crate::properties::{ParentInfo, ProjectInfo, PropertyMap};
use crate::source::{ModelPolicy, ModelSource, ParentLookup};
use std::collections::HashMap;
use std::path::PathBuf;

use crate::{ActivationContext, ModelEnvironment, Pom, PomError};

pub(crate) struct Lineage {
    pub(crate) pom: Pom,
    pub(crate) ctx: ActivationContext,
    pub(crate) fetched: FetchedProperties,
    root: bool,
}

impl Lineage {
    /// Merge the parents of `pom` from `source`. The POM's own repositories
    /// reach the source before its parent is fetched, so a POM can name the
    /// repository that hosts its parent.
    pub(crate) async fn build<S: ModelSource>(
        pom: Pom,
        source: &S,
        policy: ModelPolicy,
        ctx: &ActivationContext,
    ) -> Result<Self, S::Error> {
        let ctx = ctx.with_input_packaging(&pom);
        let mut pom = pom;
        if policy.root {
            pom.mark_root_repositories();
        }
        let settings = if policy.root {
            ctx.settings_repositories.as_slice()
        } else {
            &[]
        };
        crate::inheritance::observe_lineage_repositories(
            source,
            &pom,
            Some(&ctx),
            policy.root,
            settings,
        )?;
        let (pom, fetched) =
            apply_inheritance_tracked(pom, source, policy, ParentLookup::Project, Some(&ctx))
                .await?;
        Ok(Self {
            pom,
            ctx,
            fetched,
            root: policy.root,
        })
    }

    pub(crate) fn activate(self) -> Result<Activated, PomError> {
        let Self {
            pom,
            ctx,
            mut fetched,
            root,
        } = self;
        let properties = ctx.model_properties(&pom.properties);
        // Maven injects active settings.xml profiles as external profiles
        // after the POM's own profiles, and reads `-D` user properties ahead
        // of the model's.
        for (key, _) in ctx.settings_properties.iter() {
            fetched.remove(key);
        }
        for key in ctx.properties.keys() {
            fetched.remove(key);
        }
        let project =
            project_info(&pom, &properties, &ctx).map_err(|error| fetched.blame(error))?;
        if root {
            (properties.check_cycles(&project, &ctx.properties)).map_err(|error| match error {
                PomError::PropertyCycle(names)
                    if (names.iter()).all(|name| ctx.settings_properties.get(name).is_some()) =>
                {
                    PomError::SettingsPropertyCycle(names)
                }
                error => fetched.blame(error),
            })?;
        }
        Ok(Activated {
            pom,
            ctx,
            properties,
            project,
            fetched,
        })
    }
}

pub(crate) struct Activated {
    pub(crate) pom: Pom,
    pub(crate) ctx: ActivationContext,
    pub(crate) properties: PropertyMap,
    pub(crate) project: ProjectInfo,
    pub(crate) fetched: FetchedProperties,
}

/// The interpolated coordinates of `pom`, in `ctx`. A child without its own
/// group or version takes its `<parent>`'s, as Maven's inheritance does.
pub(crate) fn project_info(
    pom: &Pom,
    properties: &PropertyMap,
    ctx: &ActivationContext,
) -> Result<ProjectInfo, PomError> {
    project_info_in(
        pom,
        properties,
        (ctx.base_dir.clone(), ctx.root_directory()),
        ctx.interpolation_system_properties(),
        &ctx.model_environment(),
    )
}

/// [`project_info`] with the project and root directories, system
/// properties and environment given apart, as an imported BOM is built.
pub(crate) fn project_info_in(
    pom: &Pom,
    properties: &PropertyMap,
    (basedir, root_directory): (Option<PathBuf>, Option<PathBuf>),
    system_properties: HashMap<String, String>,
    environment: &ModelEnvironment,
) -> Result<ProjectInfo, PomError> {
    // The model fields whose text a fetched POM wrote, then those whose
    // value reads one.
    let mut fetched_fields = pom.fetched_fields.clone();
    let mut parent_field = |field: &'static str, value: &str| {
        let (value, fetched) = properties.interpolate_fetched_with_system_properties(
            value,
            &system_properties,
            environment,
        )?;
        if fetched {
            fetched_fields.insert(field);
        }
        Ok::<_, PomError>(value)
    };
    let parent = pom
        .parent
        .as_ref()
        .map(|parent| -> Result<ParentInfo, PomError> {
            Ok(ParentInfo {
                group_id: parent_field("parent.groupId", &parent.group_id)?,
                artifact_id: parent_field("parent.artifactId", &parent.artifact_id)?,
                version: parent_field("parent.version", &parent.version)?,
            })
        })
        .transpose()?;

    let raw_group_id = pom
        .group_id
        .as_deref()
        .or_else(|| pom.parent.as_ref().map(|parent| parent.group_id.as_str()))
        .ok_or(PomError::MissingField("groupId"))?;
    let raw_artifact_id = pom
        .artifact_id
        .as_deref()
        .ok_or(PomError::MissingField("artifactId"))?;
    let raw_version = pom
        .version
        .as_deref()
        .or_else(|| pom.parent.as_ref().map(|parent| parent.version.as_str()))
        .ok_or(PomError::MissingField("version"))?;
    let raw_packaging = pom.packaging.as_deref().unwrap_or("jar");

    // Coordinates interpolate one field at a time. The field being expanded
    // is empty, so a reference to it reads the property of its name, as
    // Maven reads `<groupId>${project.groupId}</groupId>` (aliyun-sdk-mns
    // 2.0.0), and is refused without one; the others hold their raw
    // text, then the interpolated value once it is known, so
    // `${project.artifactId}` in `<version>` reads the artifactId. Maven
    // trims stray whitespace in the coordinates.
    let mut project = ProjectInfo {
        group_id: raw_group_id.trim().to_string(),
        artifact_id: raw_artifact_id.trim().to_string(),
        version: raw_version.trim().to_string(),
        packaging: raw_packaging.trim().to_string(),
        parent,
        basedir: basedir.clone(),
        root_directory,
        build: Build::clone(&pom.build),
        system_properties,
        environment: environment.clone(),
        model_lookup: Some(Box::new(crate::properties::ModelLookup::new(
            pom,
            basedir.clone(),
        ))),
        fetched_fields,
        forward_reads: !crate::inheritance::is_fetched(pom),
    };
    let interpolate = |field: &'static str, raw: &str, project: &mut ProjectInfo| {
        let (value, fetched) = properties.interpolate_str_fetched(raw, project)?;
        if fetched {
            project.fetched_fields.insert(field);
        }
        Ok::<_, PomError>(value.trim().to_string())
    };
    // What is left of a reference to the field being expanded, which no
    // property of its name defined.
    let names_itself = |value: &str, field: &str| {
        crate::properties::expression_names(value)
            .into_iter()
            .any(|name| {
                ["project.", "pom.", ""]
                    .iter()
                    .any(|prefix| name.strip_prefix(prefix) == Some(field))
            })
    };
    project.group_id.clear();
    let group_id = interpolate("groupId", raw_group_id, &mut project)?;
    if group_id.is_empty() || names_itself(&group_id, "groupId") {
        return Err(PomError::InvalidModel(
            "groupId must not be empty".to_string(),
        ));
    }
    project.group_id = group_id;

    project.artifact_id.clear();
    let artifact_id = interpolate("artifactId", raw_artifact_id, &mut project)?;
    if artifact_id.is_empty() || names_itself(&artifact_id, "artifactId") {
        return Err(PomError::InvalidModel(
            "artifactId must not be empty".to_string(),
        ));
    }
    project.artifact_id = artifact_id;

    project.version.clear();
    let version = interpolate("version", raw_version, &mut project)?;
    if version.is_empty() || names_itself(&version, "version") {
        return Err(PomError::InvalidModel(
            "version must not be empty".to_string(),
        ));
    }
    project.version = version;
    // raeva.lock records the project's coordinates, and a parent's are a
    // repository request's path.
    let parent = (pom.parent.iter()).flat_map(|parent| {
        [
            ("parent groupId", parent.group_id.as_str()),
            ("parent artifactId", parent.artifact_id.as_str()),
            ("parent version", parent.version.as_str()),
        ]
    });
    let fields = [
        ("groupId", raw_group_id),
        ("artifactId", raw_artifact_id),
        ("version", raw_version),
    ];
    crate::project::refuse_secret_coordinates(
        properties,
        (fields.into_iter().chain(parent)).map(|(field, raw)| (field, Some(raw), &project)),
        || format!("project {raw_group_id}:{raw_artifact_id}:{raw_version}"),
    )?;
    if let Some(lookup) = project.model_lookup.as_mut() {
        for (field, raw, value) in [
            ("groupId", raw_group_id, &project.group_id),
            ("artifactId", raw_artifact_id, &project.artifact_id),
            ("version", raw_version, &project.version),
        ] {
            if names_itself(raw, field) {
                lookup.keep_coordinate(field, value);
            }
        }
    }

    project.packaging.clear();
    let packaging = interpolate("packaging", raw_packaging, &mut project)?;
    // A packaging that reads itself back, in part too, is one Maven fails
    // on: it is empty, which the lock refuses.
    project.packaging = "\u{0}".to_string();
    let reads_itself = interpolate("packaging", raw_packaging, &mut project)? != packaging;
    project.packaging = match reads_itself {
        true => String::new(),
        false => packaging,
    };
    Ok(project)
}

use std::collections::{BTreeMap, BTreeSet};

use foldhash::HashMap;
use rv_maven_types::{MavenMode, Version, VersionReq, snapshot_base_version};

use crate::{AmbientInput, LockPlatform};

/// A range listing shared by modules that kept the same versions.
/// Frozen resolution and offline Maven both see the union of the
/// versions selected by every module.
#[derive(Clone, Debug, Default)]
pub struct EvictedListing {
    /// Maven group ID.
    pub group: String,
    /// Maven artifact ID.
    pub artifact: String,
    /// The version requirement as recorded in the lock.
    pub range: String,
    /// The repository key returned by the caller.
    pub origin: String,
    /// The spellings that origin listed for the range.
    pub listed: BTreeSet<String>,
    /// The versions held by those modules, with snapshots in base form.
    pub held: BTreeSet<String>,
    collector_override: bool,
}

impl EvictedListing {
    /// Merge the modules that observed each range, grouping origins by
    /// their recorded keys during replay and by their spelling for export.
    pub fn collect(platforms: &[LockPlatform], origin_key: fn(&str) -> String) -> Vec<Self> {
        let mut listings = BTreeMap::<_, Self>::new();
        for platform in platforms {
            let explicit = std::cell::LazyCell::new(|| {
                platform.model_inputs.as_ref().is_some_and(|inputs| {
                    inputs.read_names().any(|name| {
                        matches!(
                            name,
                            AmbientInput::UserProperty(key) if key == "aether.dependencyCollector.impl"
                        )
                    })
                })
            });
            for module in platform
                .modules
                .iter()
                .filter(|m| !m.evicted_ranges.is_empty())
            {
                // Index only the coordinates these ranges ask about.
                let mut held = HashMap::<_, Vec<_>>::default();
                for range in &module.evicted_ranges {
                    held.entry((range.group.as_str(), range.artifact.as_str()))
                        .or_default();
                }
                for package in &module.packages {
                    let c = &package.coordinate;
                    if let Some(versions) = held.get_mut(&(c.group_id(), c.artifact_id())) {
                        versions.push(c.version());
                    }
                }
                for r in &module.evicted_ranges {
                    let key = (r.group.as_str(), r.artifact.as_str());
                    let origin = origin_key(&r.origin);
                    // A module with no winner in the range needs its own
                    // fallback, even if another module kept a lower version.
                    let versions = &held[&key];
                    let row = listings
                        .entry((key, &r.range, origin.clone(), versions.clone()))
                        .or_insert_with(|| Self {
                            group: r.group.clone(),
                            artifact: r.artifact.clone(),
                            range: r.range.clone(),
                            origin,
                            held: versions
                                .iter()
                                .map(|v| snapshot_base_version(v).unwrap_or_else(|| v.to_string()))
                                .collect(),
                            ..Default::default()
                        });
                    row.collector_override |= *explicit;
                    row.listed.extend(r.versions.iter().cloned());
                }
            }
        }
        listings.into_values().collect()
    }

    /// Keep the winner and later POMs Maven read while mediating the range.
    /// Without a winner in the range, retain all of its recorded POMs.
    /// An empty selection leaves the exporter to handle a missing POM.
    pub fn selected(
        &self,
        range: &VersionReq,
        mode: MavenMode,
        pinned: impl Fn(&str) -> bool,
    ) -> Vec<&str> {
        let held: Vec<_> = self
            .held
            .iter()
            .filter_map(|text| Version::parse(text).ok())
            .collect();
        let candidates: Vec<_> = self
            .listed
            .iter()
            .filter_map(|text| {
                let v = Version::parse(text).ok()?;
                range.matches_in(&v, mode).then_some((text.as_str(), v))
            })
            .collect();
        let order = |a: &&(&str, Version), b: &&(&str, Version)| {
            a.1.cmp_in(&b.1, mode)
                .then_with(|| self.held.contains(a.0).cmp(&self.held.contains(b.0)))
        };
        let kept = candidates
            .iter()
            .filter(|(_, v)| held.iter().any(|h| h.cmp_in(v, mode).is_eq()))
            .max_by(order);
        // Even a losing descriptor can change another dependency's scope
        // or presence. Breadth-first collection also caches a constraint
        // from the highest listing even if that POM was unavailable.
        let top = (mode == MavenMode::Maven310 || self.collector_override)
            .then(|| candidates.iter().max_by(order).map(|(text, _)| *text))
            .flatten();
        candidates
            .iter()
            .filter(|(text, v)| match kept {
                Some((pick, version)) => {
                    text == pick
                        || v.cmp_in(version, mode).is_gt() && (Some(*text) == top || pinned(text))
                }
                None => pinned(text),
            })
            .map(|(text, _)| *text)
            .collect()
    }
}

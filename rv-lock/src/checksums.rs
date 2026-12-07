//! Which locked files were accepted without a checksum file.

use std::collections::{BTreeMap, HashMap, HashSet};

use rv_maven_types::Sha256;

use crate::lock::{LockPlatform, Lockfile};
use crate::lock_origin::compared_origin;
use crate::pinned::{PinnedFile, PinnedRow};

/// The files a run admitted, by [`compared_origin`] of the repository the
/// lock records for the request and repository path: `true` when a
/// checksum file verified them, `false` when the repository published none.
pub type Admitted = HashMap<(String, String), bool>;

/// Where a row keeps a marker.
enum Marker {
    File(usize),
    Pom(usize),
    Support(String),
}

/// A file a row of a platform pins, with the origins that mark it.
struct Marked<'a> {
    marker: Marker,
    path: String,
    origins: Vec<&'a str>,
    pin: Option<&'a Sha256>,
    marked: bool,
}

/// Each file the rows of `platform` pin, with the origins the row records
/// and those its plugin tables add, as `lock diff --check` counts them: a
/// companion POM's leave out those that served the sets the file without
/// it.
fn marked_files(platform: &LockPlatform) -> Vec<Marked<'_>> {
    let mut files = Vec::new();
    for (at, artifact) in platform.artifacts.iter().enumerate() {
        files.push(Marked {
            marker: Marker::File(at),
            path: artifact.repository_path(),
            origins: (artifact.file_origins())
                .chain(platform.table_origins(PinnedRow::File(artifact)))
                .collect(),
            pin: artifact.sha256(),
            marked: artifact.missing_checksum,
        });
        if let Some(pom) = &artifact.pom_sha256 {
            files.push(Marked {
                marker: Marker::Pom(at),
                path: artifact.pom_path(),
                origins: (artifact.pom_origins())
                    .chain(platform.table_origins(PinnedRow::Pom(artifact)))
                    .collect(),
                pin: Some(pom),
                marked: artifact.pom_missing_checksum,
            });
        }
    }
    for (coord, pin) in &platform.support_poms {
        let Some(path) = pin.repository_path(coord) else {
            continue;
        };
        files.push(Marked {
            marker: Marker::Support(coord.clone()),
            path,
            origins: (pin.origins())
                .chain(platform.table_origins(PinnedRow::Support(coord, pin)))
                .collect(),
            pin: Some(&pin.sha256),
            marked: pin.missing_checksum,
        });
    }
    files
}

impl Lockfile {
    /// Set the missing-checksum markers of every row from `admitted`. A row
    /// is marked when one of the origins it records, or its plugin tables
    /// add, admitted its file without a checksum file, whatever another
    /// verified for the same bytes. An origin that did not admit the file
    /// this run, as a lock pin, a stored copy or a `file:` repository
    /// admits it, marks the row as it marked a row of `previous` that
    /// records it for the same bytes at the same path.
    pub fn mark_missing_checksums(&mut self, admitted: &Admitted, previous: Option<&Lockfile>) {
        let mut carried: HashMap<(String, String), Sha256> = HashMap::new();
        for platform in previous.iter().flat_map(|lock| &lock.platforms) {
            for file in marked_files(platform)
                .into_iter()
                .filter(|file| file.marked)
            {
                for origin in &file.origins {
                    if let Some(pin) = file.pin {
                        let key = (compared_origin(origin), file.path.clone());
                        carried.insert(key, pin.clone());
                    }
                }
            }
        }
        let marked = |file: &Marked<'_>| {
            (file.origins.iter()).any(|origin| {
                let key = (compared_origin(origin), file.path.clone());
                match admitted.get(&key) {
                    Some(verified) => !verified,
                    None => file.pin.is_some_and(|pin| carried.get(&key) == Some(pin)),
                }
            })
        };
        for platform in &mut self.platforms {
            let marks: Vec<(Marker, bool)> = (marked_files(platform).into_iter())
                .map(|file| {
                    let mark = marked(&file);
                    (file.marker, mark)
                })
                .collect();
            for artifact in &mut platform.artifacts {
                (artifact.missing_checksum, artifact.pom_missing_checksum) = (false, false);
            }
            for pin in platform.support_poms.values_mut() {
                pin.missing_checksum = false;
            }
            for (marker, mark) in marks {
                match marker {
                    Marker::File(at) => platform.artifacts[at].missing_checksum = mark,
                    Marker::Pom(at) => platform.artifacts[at].pom_missing_checksum = mark,
                    Marker::Support(coord) => {
                        if let Some(pin) = platform.support_poms.get_mut(&coord) {
                            pin.missing_checksum = mark;
                        }
                    }
                }
            }
        }
    }

    /// The files a row marks as accepted without a checksum file, by
    /// [`compared_origin`] of each origin the row or its plugin tables
    /// record and repository path: where a download asks for one again.
    pub fn missing_checksum_origins(&self) -> HashSet<(String, String)> {
        let mut marked = HashSet::new();
        for platform in &self.platforms {
            for file in marked_files(platform)
                .into_iter()
                .filter(|file| file.marked)
            {
                for origin in &file.origins {
                    marked.insert((compared_origin(origin), file.path.clone()));
                }
            }
        }
        marked
    }

    /// The files a row marks as accepted without a checksum file, by
    /// repository path, with the pin of each.
    pub fn missing_checksum_files(&self) -> BTreeMap<String, Sha256> {
        (self.platforms.iter())
            .flat_map(LockPlatform::pinned_files)
            .filter(PinnedFile::missing_checksum)
            .map(|file| (file.path(), file.pin))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeSet, HashMap};

    use crate::test_lock::linux_lock;

    /// A row of two origins is marked when either admitted its file
    /// without a checksum file; the other verifying the same bytes does
    /// not clear it, nor a run in which only it verified them clear a
    /// marker the lock gave the same bytes. Central's two names are one
    /// origin.
    #[test]
    fn a_row_of_two_origins_is_marked_by_either() {
        let mut lock = linux_lock("1.0", 'a');
        let central = "https://repo.maven.apache.org/maven2/";
        let other = "https://other.example/maven2/";
        lock.platforms[0].artifacts[0].repo_url = "https://repo1.maven.org/maven2/".to_string();
        lock.platforms[0].artifacts[0].other_repo_urls = vec![other.to_string()];
        let jar = lock.platforms[0].artifacts[0].repository_path();
        let key = |origin: &str| (crate::compared_origin(origin), jar.clone());
        let marked = |lock: &mut crate::Lockfile, admitted: &[(&str, bool)], previous| {
            let admitted = (admitted.iter())
                .map(|(origin, verified)| (key(origin), *verified))
                .collect();
            lock.mark_missing_checksums(&admitted, previous);
            lock.platforms[0].artifacts[0].missing_checksum
        };
        assert!(marked(&mut lock, &[(central, false), (other, true)], None));
        assert!(marked(&mut lock, &[(other, false)], None));
        assert!(!marked(&mut lock, &[(central, true)], None));
        let previous = {
            marked(&mut lock, &[(central, false)], None);
            lock.clone()
        };
        assert!(marked(&mut lock, &[(other, true)], Some(&previous)));
        assert!(!marked(
            &mut lock,
            &[(central, true), (other, true)],
            Some(&previous)
        ));
    }

    /// A file this run admitted takes the marker its admission gives; one a
    /// pin admitted keeps the previous marker only for the same bytes.
    #[test]
    fn markers_follow_this_run_and_carry_for_pinned_bytes() {
        let mut lock = linux_lock("1.0", 'a');
        let jar = lock.platforms[0].artifacts[0].repository_path();
        let origin = crate::compared_origin(&lock.platforms[0].artifacts[0].repo_url);
        let jar = (origin, jar);
        lock.mark_missing_checksums(&HashMap::from([(jar.clone(), false)]), None);
        assert!(lock.platforms[0].artifacts[0].missing_checksum);
        assert_eq!(
            lock.missing_checksum_files().keys().collect::<Vec<_>>(),
            [&jar.1]
        );
        let previous = lock.clone();

        let mut pinned = linux_lock("1.0", 'a');
        pinned.mark_missing_checksums(&HashMap::new(), Some(&previous));
        assert!(pinned.platforms[0].artifacts[0].missing_checksum);
        let mut other_bytes = linux_lock("1.0", 'b');
        other_bytes.mark_missing_checksums(&HashMap::new(), Some(&previous));
        assert!(!other_bytes.platforms[0].artifacts[0].missing_checksum);
        let mut verified = linux_lock("1.0", 'a');
        verified.mark_missing_checksums(&HashMap::from([(jar, true)]), Some(&previous));
        assert!(!verified.platforms[0].artifacts[0].missing_checksum);
        assert!(verified.missing_checksum_files().is_empty());
    }

    /// An origin only the plugin tables record for a file marks its row
    /// when it admitted the file without a checksum file: a module read
    /// the file verified from the row's repository, a plugin the same bytes
    /// from `shared` without one. The companion POM follows
    /// `shared_origins`, a support POM `shared_pom_origins`.
    #[test]
    fn an_origin_only_the_plugin_tables_record_marks_the_row() {
        let mut lock = linux_lock("1.0", 'a');
        let parent = "com.example:parent:1";
        crate::test_lock::set_support_pom(&mut lock, parent, 'e');
        let shared = "https://plugins.example/";
        let platform = &mut lock.platforms[0];
        let row = &platform.artifacts[0];
        let (coordinate, own) = (row.coordinate.clone(), row.repo_url.clone());
        let paths = [
            row.repository_path(),
            row.pom_path(),
            platform.support_poms[parent]
                .repository_path(parent)
                .unwrap(),
        ];
        let mut tables = crate::PluginFiles::new("f".repeat(64).parse().unwrap()).tables;
        (tables.shared_origins).insert(coordinate, BTreeSet::from([shared.to_string()]));
        (tables.shared_pom_origins)
            .insert(parent.to_string(), BTreeSet::from([shared.to_string()]));
        platform.plugins = Some(tables);
        let admitted: crate::Admitted = (paths.iter())
            .flat_map(|path| {
                [
                    ((crate::compared_origin(&own), path.clone()), true),
                    ((crate::compared_origin(shared), path.clone()), false),
                ]
            })
            .collect();
        lock.mark_missing_checksums(&admitted, None);
        let platform = &lock.platforms[0];
        let row = &platform.artifacts[0];
        assert_eq!(
            (row.missing_checksum, row.pom_missing_checksum),
            (true, true)
        );
        assert!(platform.support_poms[parent].missing_checksum);
    }

    /// A run that admits nothing leaves each row's marker as it was: one
    /// platform's row from `y`, which verified the file, does not take the
    /// marker of another platform's row from `x` for the same bytes.
    #[test]
    fn a_marker_carries_only_to_rows_of_the_repository_that_lacked_the_checksum_file() {
        let row = |origin: &str| {
            let mut row = crate::test_lock::package("a", "1.0", 'a');
            row.repo_url = origin.to_string();
            row
        };
        let (x, y) = ("https://x.example/", "https://y.example/");
        let mut previous = crate::test_lock::lock(vec![
            crate::test_lock::locked_platform("linux-x86_64", vec![row(x)], '7'),
            crate::test_lock::locked_platform("windows-x86_64", vec![row(y)], '7'),
        ]);
        let jar = previous.platforms[0].artifacts[0].repository_path();
        let key = |origin: &str| (crate::compared_origin(origin), jar.clone());
        previous.mark_missing_checksums(&HashMap::from([(key(x), false), (key(y), true)]), None);
        let marked = |lock: &crate::Lockfile| -> Vec<bool> {
            (lock.platforms.iter())
                .map(|platform| platform.artifacts[0].missing_checksum)
                .collect()
        };
        assert_eq!(marked(&previous), [true, false]);
        let mut warm = previous.clone();
        warm.mark_missing_checksums(&HashMap::new(), Some(&previous));
        assert_eq!(marked(&warm), [true, false]);
    }
}

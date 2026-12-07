//! What an offline Maven build's output says it could not get, read a line
//! at a time as raeva passes the output on, and what raeva then tells the
//! user to do about it.

use std::collections::BTreeSet;

/// How many names of each kind raeva keeps from Maven's output.
const MAX_KEPT: usize = 100;

/// What the lines of one build said.
#[derive(Debug, Default)]
pub(super) struct Said {
    /// Artifacts Maven said it could not get, as it names them.
    pub(super) missing: Vec<String>,
    /// The `g:a:v:goal` of Maven's first failed goal, and the module.
    pub(super) goal: Option<(String, Option<String>)>,
    /// Plugins, as `g:a`, Maven could not choose a version of.
    pub(super) unversioned: Vec<String>,
    /// Goal prefixes Maven found no plugin for.
    pub(super) prefixes: Vec<String>,
    /// Hosts a plugin could not download from, outside Maven's
    /// repositories.
    pub(super) hosts: Vec<String>,
    /// Whether a program failed to connect to a host it did not name.
    pub(super) unnamed_connection: bool,
    /// Artifacts, as `g:a:v`, whose POM Maven warned is missing.
    pub(super) missing_poms: Vec<String>,
    /// Whether the lines that follow list missing artifacts, as `1) g:a:t:v`.
    listing: bool,
}

impl Said {
    pub(super) fn line(&mut self, line: &str) {
        let line = without_escapes(line.trim_end_matches(['\r', '\n']));
        let line = line.as_str();
        if self.goal.is_none()
            && let Some(failed) = crate::commands::sync::failed_goal(line.as_bytes())
            && let Some(goal) = failed.goal.and_then(|goal| plain(goal, b":-_.+"))
        {
            let module = failed.module.and_then(|module| plain(module, b"-_."));
            self.goal = Some((goal, module));
        }
        let mut found = Vec::new();
        // Only Maven's own error lines name what it missed, not what a test
        // prints.
        let error = line.starts_with("[ERROR] ");
        // Maven 3.9 and 3.10: "... in offline mode and the artifact g:a:jar:1
        // has not been downloaded from it before".
        if error
            && let Some(end) = line.find(" has not been downloaded from it before")
            && let Some(start) = line[..end].rfind("the artifact ")
        {
            found.push(&line[start + "the artifact ".len()..end]);
        }
        // Resolver's "The following artifacts could not be resolved: g:a:jar:1
        // (absent), g:b:jar:2 (present, but unavailable): ...", as the
        // remote-resources plugin's "Resources archive cannot be found" ends.
        const LIST: &str = "The following artifacts could not be resolved: ";
        if error && let Some(at) = line.find(LIST) {
            // Each artifact, then its state in parentheses, which may hold
            // ", ", until the state that ends the list with ':'.
            let mut words = line[at + LIST.len()..].split(' ').peekable();
            while let Some(word) = words.next() {
                if is_coordinate(word) && words.peek().is_some_and(|next| next.starts_with('(')) {
                    found.push(word);
                } else if word.ends_with("):") {
                    break;
                }
            }
        }
        // Maven 2's "Missing:" list, as Surefire 2's "Unable to generate
        // classpath" prints it: "1) org.apache.maven.surefire:surefire-junit4:jar:2.20".
        if error && line.ends_with("Missing:") {
            self.listing = true;
        } else if self.listing {
            let item = line.trim_start_matches("[ERROR]").trim_start();
            if let Some((number, rest)) = item.split_once(") ")
                && !number.is_empty()
                && number.bytes().all(|b| b.is_ascii_digit())
            {
                found.push(rest.trim());
            } else if line.contains("required artifact") {
                self.listing = false;
            }
        }
        for artifact in found {
            if is_coordinate(artifact) {
                keep(&mut self.missing, artifact.to_string());
            }
        }
        // "[WARNING] The POM for g:a:jar:1 is missing, no dependency
        // information available".
        if let Some(rest) = line.strip_prefix("[WARNING] The POM for ")
            && let Some((artifact, _)) = rest.split_once(" is missing")
            && is_coordinate(artifact)
            && let [group, name, .., version] = artifact.split(':').collect::<Vec<_>>()[..]
        {
            keep(&mut self.missing_poms, format!("{group}:{name}:{version}"));
        }
        // "Error resolving version for plugin 'g:a' from the repositories
        // [...]: Plugin not found in any plugin repository".
        const VERSION: &str = "Error resolving version for plugin '";
        if line.contains("Plugin not found in any plugin repository")
            && let Some(at) = line.find(VERSION)
            && let Some((plugin, _)) = line[at + VERSION.len()..].split_once('\'')
            && plugin.split(':').count() == 2
            && let Some(plugin) = plain(plugin.as_bytes(), b":-_.")
        {
            keep(&mut self.unversioned, plugin);
        }
        // "No plugin found for prefix 'antrun' in the current project and in
        // the plugin groups [...]", where no plugin the lock holds has it.
        const PREFIX: &str = "No plugin found for prefix '";
        if error
            && let Some(at) = line.find(PREFIX)
            && let Some((prefix, _)) = line[at + PREFIX.len()..].split_once('\'')
            && let Some(prefix) = plain(prefix.as_bytes(), b"-_.+")
        {
            keep(&mut self.prefixes, prefix);
        }
        // A plugin's own download, as frontend-maven-plugin's "Could not
        // download Node.js: Could not download https://nodejs.org/...".
        const DOWNLOAD: &str = "Could not download http";
        if let Some(at) = line.find(DOWNLOAD) {
            self.network_host(url_host(&line[at + "Could not download ".len()..]));
        }
        // What a program a plugin runs prints when it cannot connect: pip's
        // "HTTPSConnection(host='pypi.org', port=443): Failed to establish
        // a new connection" or "HTTPSConnectionPool(host='pypi.org', ...):
        // Read timed out", and npm's "request to https://registry.npmjs.org/x
        // failed, reason: ...". Java's UnknownHostException is left out: a
        // test that looks up its own host name fails with it too.
        for marker in [
            "HTTPSConnection(host='",
            "HTTPConnection(host='",
            "HTTPSConnectionPool(host='",
            "HTTPConnectionPool(host='",
        ] {
            if let Some(at) = line.find(marker) {
                self.network_host(line[at + marker.len()..].split('\'').next());
            }
        }
        // urllib3's connection error, as pip 21 prints it on macOS, where a
        // refused connect is EPERM: "NewConnectionError('<pip._vendor.urllib3.
        // connection.HTTPSConnection object at 0x10737d340>: Failed to
        // establish a new connection: [Errno 1] Operation not permitted')",
        // which names no host.
        if line.contains("NewConnectionError(")
            && line.contains("Failed to establish a new connection")
        {
            self.unnamed_connection = true;
        }
        const NPM: &str = "request to http";
        if let Some(at) = line.find(NPM)
            && line[at..].contains(" failed, reason: ")
        {
            self.network_host(url_host(&line[at + "request to ".len()..]));
        }
    }

    /// Keeps `host`, a host a build failed to connect to, when it is a
    /// plain host name.
    fn network_host(&mut self, host: Option<&str>) {
        let host = host.and_then(|host| plain(host.as_bytes(), b"-."));
        if let Some(host) = host.filter(|host| !host.is_empty()) {
            keep(&mut self.hosts, host);
        }
    }
}

/// The host of the URL `text` starts with, without userinfo and port.
fn url_host(text: &str) -> Option<&str> {
    let (_, rest) = text.split_once("://")?;
    let authority = rest.split(['/', ' ']).next()?;
    let host = authority.rsplit('@').next().unwrap_or(authority);
    host.split(':').next()
}

/// `line` without the colour sequences Maven writes with
/// `-Dstyle.color=always`, as `ESC [ 1;31m`.
fn without_escapes(line: &str) -> String {
    let mut plain = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c != '\u{1b}' {
            plain.push(c);
            continue;
        }
        if chars.next() == Some('[') {
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
        }
    }
    plain
}

fn keep(list: &mut Vec<String>, item: String) {
    if list.len() < MAX_KEPT && !list.contains(&item) {
        list.push(item);
    }
}

/// `text` when it is short and of ASCII letters, digits and `also`, which a
/// terminal shows as it is.
fn plain(text: &[u8], also: &[u8]) -> Option<String> {
    (!text.is_empty()
        && text.len() <= 256
        && (text.iter()).all(|b| b.is_ascii_alphanumeric() || also.contains(b)))
    .then(|| String::from_utf8_lossy(text).into_owned())
}

/// Whether `text` is `g:a:type[:classifier]:version`, as Maven names an
/// artifact.
fn is_coordinate(text: &str) -> bool {
    (4..=5).contains(&text.split(':').count())
        && text.split(':').all(|part| !part.is_empty())
        && plain(text.as_bytes(), b"._:-+").is_some()
}

/// What raeva makes of [`Said`] once the build failed: which missing
/// artifacts raeva.lock pins and which it does not.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Diagnosis {
    /// Missing artifacts raeva.lock does not pin.
    pub(super) unpinned: Vec<String>,
    /// Missing artifacts raeva.lock pins, which Maven did not take from
    /// the local repository raeva gave it.
    pub(super) pinned: Vec<String>,
    pub(super) goal: Option<String>,
    pub(super) module: Option<String>,
    pub(super) unversioned: Vec<String>,
    pub(super) prefixes: Vec<String>,
    pub(super) hosts: Vec<String>,
    /// Whether the build failed to connect outside Maven's repositories,
    /// to `hosts` or to a host the program did not name.
    pub(super) network: bool,
}

impl Diagnosis {
    /// The diagnosis of `said`, where raeva.lock pins the files `pins` and
    /// locks the plugins of the goal prefixes `prefixes`: a prefix whose
    /// plugin it locks is no prefix locking would help with.
    pub(super) fn new(said: Said, pins: &BTreeSet<String>, prefixes: &BTreeSet<String>) -> Self {
        let (pinned, unpinned) =
            (said.missing.into_iter()).partition(|artifact| pinned(artifact, pins));
        let (goal, module) = said
            .goal
            .map_or((None, None), |(goal, module)| (Some(goal), module));
        Self {
            unpinned,
            pinned,
            goal,
            module,
            unversioned: said.unversioned,
            prefixes: (said.prefixes.into_iter())
                .filter(|prefix| !prefixes.contains(prefix))
                .collect(),
            network: !said.hosts.is_empty() || said.unnamed_connection,
            hosts: said.hosts,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.unpinned.is_empty()
            && self.pinned.is_empty()
            && self.unversioned.is_empty()
            && self.prefixes.is_empty()
            && !self.network
    }

    /// Whether recording the build would pin what it missed: a goal that
    /// failed wanted artifacts raeva.lock does not pin, and nothing else
    /// that a recording cannot give was missing.
    pub(super) fn wants_recording(&self) -> bool {
        self.goal.is_some() && !self.unpinned.is_empty() && !self.network
    }
}

/// Whether `pins`, raeva.lock's files by repository path, hold `artifact`:
/// its file, or for a SNAPSHOT a file of its base version's directory, as
/// the lock pins a timestamped one.
fn pinned(artifact: &str, pins: &BTreeSet<String>) -> bool {
    let parts: Vec<&str> = artifact.split(':').collect();
    let (group, name, extension, classifier, version) = match parts[..] {
        [group, name, extension, version] => (group, name, extension, None, version),
        [group, name, extension, classifier, version] => {
            (group, name, extension, Some(classifier), version)
        }
        _ => return false,
    };
    let path = rv_maven_types::layout::artifact_path_from_parts(
        group, name, version, version, extension, classifier,
    );
    if pins.contains(&path) {
        return true;
    }
    if !version.ends_with("SNAPSHOT") {
        return false;
    }
    // A timestamped file ends with its build number, a classified one with
    // the classifier.
    let directory = format!("{}/{name}/{version}/", group.replace('.', "/"));
    let base = version.trim_end_matches("SNAPSHOT");
    let ending = |file: &str| -> bool {
        let Some(stem) = (file.strip_prefix(&format!("{name}-{base}")))
            .and_then(|rest| rest.strip_suffix(&format!(".{extension}")))
        else {
            return false;
        };
        let stem = match classifier {
            Some(classifier) => match stem.strip_suffix(&format!("-{classifier}")) {
                Some(stem) => stem,
                None => return false,
            },
            None => stem,
        };
        // `stamp-build` and nothing more, so that the file of a numeric
        // classifier is not taken for the main one.
        stem.split_once('-').is_some_and(|(stamp, build)| {
            !stamp.is_empty()
                && stamp != "SNAPSHOT"
                && !stamp.contains('/')
                && !build.is_empty()
                && build.bytes().all(|b| b.is_ascii_digit())
        })
    };
    (pins.range(directory.clone()..))
        .take_while(|path| path.starts_with(&directory))
        .any(|path| ending(&path[directory.len()..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn said(lines: &str) -> Said {
        let mut said = Said::default();
        for line in lines.lines() {
            said.line(line);
        }
        said
    }

    /// A prefix takes the characters a goal `raeva sync --build` accepts,
    /// and one whose plugin raeva.lock locks is no prefix to lock.
    #[test]
    fn reads_a_prefix_maven_found_no_plugin_for() {
        let lines = "[ERROR] No plugin found for prefix 'qa+fmt' in the current project\n\
                     [ERROR] No plugin found for prefix 'help' in the current project\n\
                     [INFO] No plugin found for prefix 'printed' in a test\n";
        assert_eq!(said(lines).prefixes, ["qa+fmt", "help"]);
        let locked = BTreeSet::from(["help".to_string()]);
        let diagnosis = Diagnosis::new(said(lines), &BTreeSet::new(), &locked);
        assert_eq!(diagnosis.prefixes, ["qa+fmt"]);
    }

    #[test]
    fn reads_the_poms_maven_warns_are_missing() {
        let read = said(
            "[WARNING] The POM for org.webjars.npm:babel__types:jar:7.27.3 is missing, no \
             dependency information available\n\
             [WARNING] The POM for t:c:jar:tests:2 is missing, no dependency information available\n\
             [INFO] The POM for t:d:jar:1 is missing\n",
        );
        assert_eq!(
            read.missing_poms,
            ["org.webjars.npm:babel__types:7.27.3", "t:c:2"]
        );
    }

    #[test]
    fn reads_each_wording_of_a_missing_artifact() {
        let read = said(
            "[ERROR] Failed to execute goal com.diffplug.spotless:spotless-maven-plugin:2.43.0:check \
             (default) on project app: Execution default of goal \
             com.diffplug.spotless:spotless-maven-plugin:2.43.0:check failed: The following \
             artifacts could not be resolved: com.google.googlejavaformat:google-java-format:jar:1.22.0 \
             (absent), com.google.guava:guava:jar:33.0.0-jre (absent): Cannot access central \
             (https://repo.maven.apache.org/maven2) in offline mode and the artifact \
             com.google.googlejavaformat:google-java-format:jar:1.22.0 has not been downloaded from \
             it before. -> [Help 1]\n\
             [ERROR] Failed to execute goal org.apache.maven.plugins:maven-remote-resources-plugin:3.1.0:process \
             (process-resource-bundles) on project other: Resources archive cannot be found. The \
             following artifacts could not be resolved: org.apache:apache-jar-resource-bundle:jar:1.4 \
             (absent): Cannot access central in offline mode\n",
        );
        assert_eq!(
            read.missing,
            [
                "com.google.googlejavaformat:google-java-format:jar:1.22.0",
                "com.google.guava:guava:jar:33.0.0-jre",
                "org.apache:apache-jar-resource-bundle:jar:1.4",
            ]
        );
        assert_eq!(
            read.goal,
            Some((
                "com.diffplug.spotless:spotless-maven-plugin:2.43.0:check".to_string(),
                Some("app".to_string())
            ))
        );
        let surefire = said(
            "[ERROR] Failed to execute goal org.apache.maven.plugins:maven-surefire-plugin:2.20:test \
             (default-test) on project JustAuth: Unable to generate classpath: \
             org.apache.maven.artifact.resolver.MultipleArtifactsNotFoundException: Missing:\n\
             [ERROR] ----------\n\
             [ERROR] 1) org.apache.maven.surefire:surefire-junit4:jar:2.20\n\
             [ERROR] \n\
             [ERROR]   Try downloading the file manually from the project website.\n\
             [ERROR] 2) org.apache.maven.surefire:common-junit4:jar:2.20\n\
             [ERROR] ----------\n\
             [ERROR] 2 required artifacts are missing.\n\
             [ERROR] 3) not:listed:jar:1\n",
        );
        assert_eq!(
            surefire.missing,
            [
                "org.apache.maven.surefire:surefire-junit4:jar:2.20",
                "org.apache.maven.surefire:common-junit4:jar:2.20",
            ]
        );
        let other = said(
            "[ERROR] Error resolving version for plugin 'org.codehaus.mojo:flatten-maven-plugin' \
             from the repositories [local (/r), central (https://repo.maven.apache.org/maven2)]: \
             Plugin not found in any plugin repository -> [Help 1]\n\
             [ERROR] Failed to execute goal com.github.eirslett:frontend-maven-plugin:1.12.1:install-node-and-npm \
             (install node and npm) on project web: Could not download Node.js: Could not download \
             https://nodejs.org/dist/v16.14.0/node-v16.14.0-linux-x64.tar.gz: nodejs.org: Name or \
             service not known -> [Help 1]\n\
             [INFO] BUILD FAILURE\n",
        );
        assert!(other.missing.is_empty(), "{other:?}");
        assert_eq!(
            other.unversioned,
            ["org.codehaus.mojo:flatten-maven-plugin"]
        );
        assert_eq!(other.hosts, ["nodejs.org"]);
        // As Bastillion's build printed it on macOS, where the connect fails
        // with EPERM.
        let eperm = said(
            "[ERROR] Failed to execute goal com.github.eirslett:frontend-maven-plugin:2.0.2:\
             install-node-and-npm (install-node-and-npm) on project bastillion: Could not \
             download Node.js: Could not download https://nodejs.org/dist/v24.18.0/\
             node-v24.18.0-darwin-arm64.tar.gz: Operation not permitted -> [Help 1]\n",
        );
        assert_eq!(eperm.hosts, ["nodejs.org"]);
        let states = said(
            "[ERROR] Failed to execute goal g:p:1:run (x) on project m: The following artifacts \
             could not be resolved: g:a:jar:1 (present, but unavailable), g:b:jar:1 (absent): \
             Cannot access c in offline mode and the artifact h:h:jar:1 x\n\
             [ERROR] Could not download https://user:pw@files.example:8443/x.tgz\n",
        );
        assert_eq!(states.missing, ["g:a:jar:1", "g:b:jar:1"]);
        assert_eq!(states.hosts, ["files.example"]);
        let programs = said(
            "WARNING: Retrying (Retry(total=4, connect=None, read=None, redirect=None, \
             status=None)) after connection broken by 'NewConnectionError(\"HTTPSConnection(\
             host='pypi.org', port=443): Failed to establish a new connection: [Errno 101] \
             Network is unreachable\")': /simple/pip/\n\
             ERROR: ReadTimeoutError(\"HTTPSConnectionPool(host='files.pythonhosted.org', \
             port=443): Read timed out.\")\n\
             npm error request to https://user:pw@registry.npmjs.org:8443/left-pad failed, reason: \
             connect ECONNREFUSED 127.0.0.1:443\n\
             [ERROR] java.net.UnknownHostException: buildbox: buildbox: Name or service not known\n",
        );
        assert!(programs.missing.is_empty(), "{programs:?}");
        assert_eq!(
            programs.hosts,
            ["pypi.org", "files.pythonhosted.org", "registry.npmjs.org"]
        );
        // pip 21 on macOS, where a refused connect is EPERM, names no host,
        // as opengrok's build printed it; "Operation not permitted" alone is
        // no connection.
        let unnamed = |lines: &str| {
            let diagnosis = Diagnosis::new(said(lines), &BTreeSet::new(), &BTreeSet::new());
            (diagnosis.hosts.is_empty(), diagnosis.network)
        };
        assert_eq!(
            unnamed(
                "WARNING: Retrying (Retry(total=4, connect=None, read=None, redirect=None, \
                 status=None)) after connection broken by 'NewConnectionError('<pip._vendor.\
                 urllib3.connection.HTTPSConnection object at 0x10737d340>: Failed to establish \
                 a new connection: [Errno 1] Operation not permitted')': /simple/pip/\n\
                 ERROR: No matching distribution found for certifi\n"
            ),
            (true, true)
        );
        assert_eq!(
            unnamed("[ERROR] cp: /x: Operation not permitted\nERROR: No matching distribution\n"),
            (true, false)
        );
        let plugin = said(
            "[ERROR] Plugin org.apache.maven.plugins:maven-resources-plugin:3.3.1 or one of its \
             dependencies could not be resolved: Cannot access central \
             (https://repo.maven.apache.org/maven2) in offline mode and the artifact \
             org.apache.maven.plugins:maven-resources-plugin:jar:3.3.1 has not been downloaded \
             from it before. -> [Help 1]",
        );
        assert_eq!(
            plugin.missing,
            ["org.apache.maven.plugins:maven-resources-plugin:jar:3.3.1"]
        );
        assert_eq!(plugin.goal, None);
        assert!(said("[INFO] BUILD SUCCESS\n").missing.is_empty());
        let coloured = said(
            "[\u{1b}[1;31mERROR\u{1b}[m] Failed to execute goal \u{1b}[32mt:p:1:run\u{1b}[m \
             \u{1b}[1m(x)\u{1b}[m on project \u{1b}[36mapp\u{1b}[m: \u{1b}[1;31mthe artifact \
             t:tool:jar:1 has not been downloaded from it before\u{1b}[m\n",
        );
        assert_eq!(
            coloured.goal,
            Some(("t:p:1:run".to_string(), Some("app".to_string())))
        );
        assert_eq!(coloured.missing, ["t:tool:jar:1"]);
        assert!(
            said("the artifact a b:c:d has not been downloaded from it before")
                .missing
                .is_empty()
        );
    }

    #[test]
    fn an_artifact_the_lock_pins_is_told_apart() {
        let pins: BTreeSet<String> = [
            "org/a/a/1/a-1.jar",
            "com/github/x/util/main-SNAPSHOT/util-main-0d99b1a098-1.jar",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        let read = said(
            "[ERROR] Failed to execute goal g:p:1:run (x) on project m: the artifact org.a:a:jar:1 \
             has not been downloaded from it before\n\
             [ERROR] the artifact com.github.x:util:jar:main-SNAPSHOT has not been downloaded from it before\n\
             [ERROR] the artifact org.b:b:jar:2 has not been downloaded from it before\n\
             [INFO] the artifact org.c:c:jar:3 has not been downloaded from it before\n",
        );
        let diagnosis = Diagnosis::new(read, &pins, &BTreeSet::new());
        assert_eq!(
            diagnosis.pinned,
            ["org.a:a:jar:1", "com.github.x:util:jar:main-SNAPSHOT"]
        );
        assert_eq!(diagnosis.unpinned, ["org.b:b:jar:2"]);
        assert!(diagnosis.wants_recording());
        let tests: BTreeSet<String> =
            ["g/s/1-SNAPSHOT/s-1-20240101.120000-3-tests.jar".to_string()]
                .into_iter()
                .collect();
        assert!(!pinned("g:s:jar:1-SNAPSHOT", &tests));
        assert!(pinned("g:s:jar:tests:1-SNAPSHOT", &tests));
        for file in [
            "g/s/1-SNAPSHOT/s-1-20240101.120000-3-7.jar",
            "g/s/1-SNAPSHOT/s-1-SNAPSHOT-7.jar",
        ] {
            let numbered = BTreeSet::from([file.to_string()]);
            assert!(!pinned("g:s:jar:1-SNAPSHOT", &numbered), "{file}");
            assert!(pinned("g:s:jar:7:1-SNAPSHOT", &numbered), "{file}");
        }
        let deeper = BTreeSet::from(["g/s/1-SNAPSHOT/s-1-x/q/1/q-1.jar".to_string()]);
        assert!(!pinned("g:s:jar:1-SNAPSHOT", &deeper));
    }
}

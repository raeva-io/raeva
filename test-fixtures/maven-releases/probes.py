"""Probe Maven behaviours that changed in patch releases and that neither
plugins.py nor the maven-parity cases cover, and compare the releases.

Each probe writes a small project and runs maven-help-plugin on it:

    lifecycle-mapping  a build extension's components.xml remaps the jar
                       lifecycle; which plugin binds compile
    root-directory     ${rootDirectory}, ${project.rootDirectory} and a
                       property using the first, with a property of that name
    os-override        the os profiles -Dos.name, -Dos.arch and -Dos.version
                       activate
    repeated-id        two profiles with one id in a parent from the
                       repository, only the first activated

and lists the `exportedArtifacts` of maven-core's extension.xml, which
plugin and extension realms leave out (core-exports). For each project of
FIXTURES, executed.py compares the plugin versions Maven executes with those
the raeva binary `--raeva` locks for that exact release; any difference
fails, whatever the other releases give:

    core-jar-mapping   a plugin with extensions whose realm holds a jar
                       Maven's core provides, mapping `jar` with old plugins
    own-mapping        a plugin with extensions whose own jar maps a
                       packaging of its own

It prints `<version> <probe> <value>` for each release, then compares each
release with the one before it among those given of its line (3.9 and 3.10
differ by design). probe-changes.txt, which a test of
rv-maven-model/src/maven_release.rs keeps equal to `MavenRelease::has`,
gives each MavenChange's probe and releases: a probe's value must differ
between two releases exactly when one of its changes holds in one and not
the other. Each expected difference prints as `changed`; an UNEXPECTED
difference, a MISSING one, a probe that failed or a fixture that is not
`same` exits 1. Run from the repository root, with a JDK:

    python3 -I test-fixtures/maven-releases/probes.py <scratch-directory> \\
        <reference-home> <new-home> ... --settings <settings.xml> --raeva <raeva>

The settings reach maven-help-plugin, downloaded once per release into
`<scratch>/<version>/repo`.
"""

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

HELP = "org.apache.maven.plugins:maven-help-plugin:3.5.1"


def pom(body, packaging="pom"):
    return (
        "<project><modelVersion>4.0.0</modelVersion><groupId>t</groupId>"
        f"<artifactId>app</artifactId><version>1</version><packaging>{packaging}</packaging>"
        f"{body}</project>"
    )


def lifecycle_mapping(project, repo):
    base = repo / "org/example/jar-remap/1.0"
    base.mkdir(parents=True, exist_ok=True)
    (base / "jar-remap-1.0.pom").write_text(
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.example</groupId>"
        "<artifactId>jar-remap</artifactId><version>1.0</version></project>"
    )
    with zipfile.ZipFile(base / "jar-remap-1.0.jar", "w") as jar:
        jar.writestr(
            "META-INF/plexus/components.xml",
            mapping("jar", [("compile", "org.example:marker-maven-plugin:1.0:compile")]),
        )
    (project / "pom.xml").write_text(pom(
        "<build><extensions><extension><groupId>org.example</groupId>"
        "<artifactId>jar-remap</artifactId><version>1.0</version></extension></extensions></build>",
        "jar",
    ))
    return [f"{HELP}:effective-pom"], lambda out: {
        (True, False): "marker-maven-plugin",
        (False, True): "maven-compiler-plugin",
        (True, True): "both",
        (False, False): "neither",
    }[("marker-maven-plugin" in out, "maven-compiler-plugin" in out)]


def root_directory(project, repo):
    (project / ".mvn").mkdir()
    (project / "pom.xml").write_text(pom(
        "<url>u:${rootDirectory}|${project.rootDirectory}|${v}</url>"
        "<properties><rootDirectory>/custom</rootDirectory><v>${rootDirectory}</v></properties>"
    ))
    return [f"{HELP}:effective-pom"], lambda out: re.search(r"<url>(.*?)</url>", out).group(1).replace(str(project), "<dir>")


def os_override(project, repo):
    profiles = "".join(
        f"<profile><id>{name}</id><activation><os><{tag}>{value}</{tag}></os></activation></profile>"
        for name, tag, value in (
            ("name-wibble", "name", "wibble"),
            ("arch-wobble", "arch", "wobble"),
            ("version-v9", "version", "v9"),
            ("family-unix", "family", "unix"),
        )
    )
    (project / "pom.xml").write_text(pom(f"<profiles>{profiles}</profiles>"))
    goals = ["-Dos.name=wibble", "-Dos.arch=wobble", "-Dos.version=v9", f"{HELP}:active-profiles"]
    return goals, lambda out: " ".join(sorted(re.findall(r"^\s*- (\S+) \(source:", out, re.M))) or "none"


def repeated_id(project, repo):
    # Only a parent read from the repository is validated leniently enough
    # for a repeated id to be a warning; in the project's POM it is an error.
    base = repo / "t/parent/1"
    base.mkdir(parents=True, exist_ok=True)
    (base / "parent-1.pom").write_text(
        "<project><modelVersion>4.0.0</modelVersion><groupId>t</groupId>"
        "<artifactId>parent</artifactId><version>1</version><packaging>pom</packaging><profiles>"
        "<profile><id>twice</id><activation><property><name>a</name></property></activation>"
        "<properties><p1>x</p1></properties></profile>"
        "<profile><id>twice</id><activation><property><name>b</name></property></activation>"
        "<properties><p2>y</p2></properties></profile>"
        "</profiles></project>"
    )
    (project / "pom.xml").write_text(pom(
        "<parent><groupId>t</groupId><artifactId>parent</artifactId><version>1</version>"
        "<relativePath/></parent>"
    ))
    return ["-Da", f"{HELP}:effective-pom"], lambda out: " ".join(
        f"{k}={v}" for k, v in re.findall(r"<(p[12])>(.*?)</p[12]>", out)
    ) or "none"


def mapping(hint, phases):
    """A components.xml mapping packaging `hint`'s default lifecycle."""
    bound = "".join(f"<{phase}>{mojo}</{phase}>" for phase, mojo in phases)
    return (
        "<component-set><components><component>"
        "<role>org.apache.maven.lifecycle.mapping.LifecycleMapping</role>"
        f"<role-hint>{hint}</role-hint>"
        "<implementation>org.apache.maven.lifecycle.mapping.DefaultLifecycleMapping</implementation>"
        "<configuration><lifecycles><lifecycle><id>default</id>"
        f"<phases>{bound}</phases></lifecycle></lifecycles></configuration>"
        "</component></components></component-set>"
    )


def publish(repo, gav, body="", components=None, packaging="jar"):
    """A POM and a jar with checksums at `group:artifact:version` in `repo`."""
    group, artifact, version = gav.split(":")
    base = repo / group.replace(".", "/") / artifact / version
    base.mkdir(parents=True, exist_ok=True)
    pom_file = base / f"{artifact}-{version}.pom"
    pom_file.write_text(
        f"<project><modelVersion>4.0.0</modelVersion><groupId>{group}</groupId>"
        f"<artifactId>{artifact}</artifactId><version>{version}</version>"
        f"<packaging>{packaging}</packaging>{body}</project>"
    )
    jar_file = base / f"{artifact}-{version}.jar"
    with zipfile.ZipFile(jar_file, "w") as jar:
        jar.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
        if components:
            jar.writestr("META-INF/plexus/components.xml", components)
    for file in (pom_file, jar_file):
        for algorithm in ("sha1", "sha256"):
            digest = hashlib.new(algorithm, file.read_bytes()).hexdigest()
            Path(f"{file}.{algorithm}").write_text(digest)


def extension_project(root, packaging, extension):
    repository = "<id>probe</id><url>file://${project.basedir}/repo</url>"
    (root / "pom.xml").write_text(pom(
        f"<repositories><repository>{repository}</repository></repositories>"
        f"<pluginRepositories><pluginRepository>{repository}</pluginRepository></pluginRepositories>"
        f"<build><plugins><plugin><groupId>org.example</groupId><artifactId>{extension}</artifactId>"
        "<version>1.0</version><extensions>true</extensions></plugin></plugins></build>",
        packaging,
    ))


def core_jar_mapping(root):
    # A jar of the realm that Maven's core provides, as nexus-staging-maven-plugin
    # 1.7.0 drags in maven-core 3.0.4: its mapping of `jar` counts for nothing.
    old = [
        ("process-resources", "org.apache.maven.plugins:maven-resources-plugin:2.5:resources"),
        ("compile", "org.apache.maven.plugins:maven-compiler-plugin:2.3.2:compile"),
        ("test", "org.apache.maven.plugins:maven-surefire-plugin:2.10:test"),
        ("package", "org.apache.maven.plugins:maven-jar-plugin:2.3.2:jar"),
    ]
    publish(root / "repo", "org.apache.maven:maven-core:0.0.1-probe", components=mapping("jar", old))
    publish(
        root / "repo", "org.example:core-jar-ext:1.0", packaging="maven-plugin",
        body="<dependencies><dependency><groupId>org.apache.maven</groupId>"
        "<artifactId>maven-core</artifactId><version>0.0.1-probe</version></dependency></dependencies>",
    )
    extension_project(root, "jar", "core-jar-ext")


def own_mapping(root):
    # The extension's own jar maps a packaging of its own, which wins.
    own = [
        ("process-resources", "org.apache.maven.plugins:maven-resources-plugin:3.3.1:resources"),
        ("package", "org.apache.maven.plugins:maven-jar-plugin:3.4.1:jar"),
    ]
    publish(root / "repo", "org.example:own-ext:1.0", packaging="maven-plugin",
            components=mapping("probe", own))
    extension_project(root, "probe", "own-ext")


# Projects whose plugins real Maven executes and raeva locks, which must agree.
FIXTURES = {
    "core-jar-mapping": core_jar_mapping,
    "own-mapping": own_mapping,
}


PROBES = {
    "lifecycle-mapping": lifecycle_mapping,
    "root-directory": root_directory,
    "os-override": os_override,
    "repeated-id": repeated_id,
}


def core_exports(home):
    # Plugin and extension realms leave these jars out, raeva's CORE_EXPORTS.
    jar = next((home / "lib").glob("maven-core-*.jar"))
    text = zipfile.ZipFile(jar).read("META-INF/maven/extension.xml").decode()
    return " ".join(sorted(re.findall(r"<exportedArtifact>\s*(.*?)\s*</exportedArtifact>", text)))


def probe(make, home, work, repo, settings):
    shutil.rmtree(work, ignore_errors=True)
    project, user_home = work / "project", work / "home"
    project.mkdir(parents=True)
    user_home.mkdir()
    args, read = make(project, repo)
    output = work / "output.txt"
    cmd = [
        str(home / "bin/mvn"), "-B", "-s", str(settings), f"-Duser.home={user_home}",
        f"-Dmaven.repo.local={repo}", f"-Doutput={output}", *args,
    ]
    env = {"PATH": os.environ["PATH"], "HOME": str(user_home), "MAVEN_SKIP_RC": "1", "LANG": "C.UTF-8"}
    if "JAVA_HOME" in os.environ:
        env["JAVA_HOME"] = os.environ["JAVA_HOME"]
    p = subprocess.run(cmd, cwd=project, env=env, capture_output=True, text=True, errors="replace", timeout=900)
    (work / "mvn.log").write_text(p.stdout + p.stderr)
    if p.returncode != 0 or not output.is_file():
        errors = (re.sub(r"^(\[ERROR\] )+", "", l) for l in p.stdout.splitlines() if l.startswith("[ERROR]"))
        error = next((e for e in errors if e.strip() and "Some problems were encountered" not in e), "no error")
        return "failed: " + error.replace(str(project), "<dir>")
    return read(output.read_text())


def release_key(version):
    return tuple(int(part) for part in re.findall(r"\d+", version)[:3])


def has(version, start, end):
    key = release_key(version)
    return release_key(start) <= key and (end == "-" or key < release_key(end))


def read_changes(path):
    """The rows of probe-changes.txt, each naming a probe this script runs or `-`."""
    rows = [line.split() for line in path.read_text().splitlines() if line.strip() and not line.startswith("#")]
    known = {"core-exports", *PROBES, "-"}
    for row in rows:
        if len(row) != 4 or row[1] not in known:
            sys.exit(f"{path}: {' '.join(row)!r} is not `<change> <probe or -> <from> <until or ->`")
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("scratch", type=Path)
    parser.add_argument("homes", type=Path, nargs="+")
    parser.add_argument("--settings", type=Path, required=True, help="settings.xml for the plugin downloads")
    parser.add_argument("--raeva", type=Path, required=True, help="the raeva binary to compare with Maven")
    parser.add_argument("--changes", type=Path, default=Path(__file__).resolve().parent / "probe-changes.txt",
                        help="the MavenChange table (default: probe-changes.txt beside this script)")
    args = parser.parse_args()
    scratch, settings = args.scratch.resolve(), args.settings.resolve()
    compare = Path(__file__).resolve().parent / "executed.py"
    changes = read_changes(args.changes)
    mismatched = 0
    results = {}
    for home in (h.resolve() for h in args.homes):
        version = next((home / "lib").glob("maven-core-*.jar")).stem[len("maven-core-"):]
        facts = {"core-exports": core_exports(home)}
        print(f"{version:12} {'core-exports':18} {facts['core-exports']}", flush=True)
        for name, make in PROBES.items():
            facts[name] = probe(make, home, scratch / version / name, scratch / version / "repo", settings)
            print(f"{version:12} {name:18} {facts[name]}", flush=True)
        for name, make in FIXTURES.items():
            fixture = scratch / version / "fixtures" / name
            shutil.rmtree(fixture, ignore_errors=True)
            fixture.mkdir(parents=True)
            make(fixture)
            p = subprocess.run(
                [sys.executable, "-I", str(compare), str(fixture), str(home), str(args.raeva.resolve()),
                 "--settings", str(settings), "--work", str(scratch / version / "executed" / name)],
                capture_output=True, text=True,
            )
            mismatched += p.returncode != 0
            value = p.stdout.strip() or p.stderr.strip().splitlines()[-1]
            print(f"{version:12} {name:18} {value}", flush=True)
        results.setdefault(".".join(version.split(".")[:2]), []).append((version, facts))
    bad = 0
    for releases in results.values():
        releases.sort(key=lambda release: release_key(release[0]))
        for (a, before), (b, after) in zip(releases, releases[1:]):
            for name in before:
                held = [change for change, probe, start, end in changes
                        if probe == name and has(a, start, end) != has(b, start, end)]
                seen = f"{a} {before[name]} | {b} {after[name]}"
                if before[name] != after[name] and held:
                    print(f"changed {name}: {seen} ({', '.join(held)})")
                elif before[name] != after[name]:
                    bad += 1
                    print(f"UNEXPECTED {name}: {seen}")
                elif held:
                    bad += 1
                    print(f"MISSING {name}: {', '.join(held)} should change it between {a} and {b}, both {before[name]}")
    for releases in results.values():
        for version, facts in releases:
            for name, value in facts.items():
                if value.startswith("failed"):
                    bad += 1
                    print(f"FAILED {name}: {version} {value}")
    sys.exit(1 if bad or mismatched else 0)


if __name__ == "__main__":
    main()

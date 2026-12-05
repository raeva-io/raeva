"""Check which plugin real Maven releases take where raeva's plugin
resolution depends on the exact release (`MavenChange` in
rv-maven-model/src/maven_release.rs).

Each case writes a file:// repository of stub plugins (a plugin.xml and no
mojo), a settings.xml that mirrors every repository to it, and a project,
then runs one goal. The plugin Maven chose shows in its error: the goal is
in no mojo of the plugin, or no plugin has the prefix. The script prints
what each release chose and whether that is what raeva models.

Run from the repository root, with a JDK:

    python3 -I test-fixtures/maven-releases/plugins.py <scratch-directory> \\
        <apache-maven-3.9.x or 3.10.x home> ...
"""

import os
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

DEMO = "org.apache.maven.plugins:maven-demo-plugin"


def plugin(repo, group, artifact, version, prefix, java=None):
    base = repo / group.replace(".", "/") / artifact / version
    base.mkdir(parents=True, exist_ok=True)
    (base / f"{artifact}-{version}.pom").write_text(
        f"<project><modelVersion>4.0.0</modelVersion><groupId>{group}</groupId>"
        f"<artifactId>{artifact}</artifactId><version>{version}</version>"
        "<packaging>maven-plugin</packaging></project>"
    )
    java = f"<requiredJavaVersion>{java}</requiredJavaVersion>" if java else ""
    with zipfile.ZipFile(base / f"{artifact}-{version}.jar", "w") as jar:
        jar.writestr(
            "META-INF/maven/plugin.xml",
            f"<plugin><groupId>{group}</groupId><artifactId>{artifact}</artifactId>"
            f"<version>{version}</version><goalPrefix>{prefix}</goalPrefix>{java}"
            "<mojos></mojos><dependencies></dependencies></plugin>",
        )


def versions(repo, group, artifact, *listed):
    path = repo / group.replace(".", "/") / artifact / "maven-metadata.xml"
    path.parent.mkdir(parents=True, exist_ok=True)
    tags = "".join(f"<version>{v}</version>" for v in listed)
    path.write_text(
        f"<metadata><groupId>{group}</groupId><artifactId>{artifact}</artifactId>"
        f"<versioning><release>{listed[-1]}</release><versions>{tags}</versions>"
        "</versioning></metadata>"
    )


def prefixes(repo, group, *entries):
    path = repo / group.replace(".", "/") / "maven-metadata.xml"
    path.parent.mkdir(parents=True, exist_ok=True)
    listed = "".join(
        f"<plugin><prefix>{p}</prefix><artifactId>{a}</artifactId></plugin>" for p, a in entries
    )
    path.write_text(f"<metadata><plugins>{listed}</plugins></metadata>")


def project(build):
    return (
        "<project><modelVersion>4.0.0</modelVersion><groupId>t</groupId>"
        f"<artifactId>app</artifactId><version>1</version><packaging>pom</packaging>"
        f"<build>{build}</build></project>"
    )


def managed_demo(repo):
    """A prefix the default group's metadata and a managed plugin both give."""
    prefixes(repo, "org.apache.maven.plugins", ("demo", "maven-demo-plugin"))
    versions(repo, "org.apache.maven.plugins", "maven-demo-plugin", "1")
    plugin(repo, "org.apache.maven.plugins", "maven-demo-plugin", "1", "demo")
    plugin(repo, "t", "demo-maven-plugin", "1", "demo")
    pom = project(
        "<pluginManagement><plugins><plugin><groupId>t</groupId>"
        "<artifactId>demo-maven-plugin</artifactId><version>1</version></plugin>"
        "</plugins></pluginManagement>"
    )
    return pom, "demo:run"


def project_group(repo):
    """A prefix only the metadata of a project plugin's group lists."""
    prefixes(repo, "t", ("demo", "x-maven-plugin"))
    versions(repo, "t", "x-maven-plugin", "1")
    plugin(repo, "t", "x-maven-plugin", "1", "x")
    pom = project(
        "<plugins><plugin><groupId>t</groupId><artifactId>x-maven-plugin</artifactId>"
        "<version>1</version></plugin></plugins>"
    )
    return pom, "demo:run"


def named_first(repo):
    """A prefix two project plugins have, one named after it and managed."""
    plugin(repo, "t", "x-maven-plugin", "1", "demo")
    plugin(repo, "t", "demo-maven-plugin", "1", "demo")
    pom = project(
        "<plugins><plugin><groupId>t</groupId><artifactId>x-maven-plugin</artifactId>"
        "<version>1</version></plugin></plugins><pluginManagement><plugins><plugin>"
        "<groupId>t</groupId><artifactId>demo-maven-plugin</artifactId><version>1</version>"
        "</plugin></plugins></pluginManagement>"
    )
    return pom, "demo:run"


def java_prerequisite(repo):
    """A versionless plugin whose newest version needs Java 99."""
    versions(repo, "t", "j-maven-plugin", "1", "2")
    plugin(repo, "t", "j-maven-plugin", "1", "j")
    plugin(repo, "t", "j-maven-plugin", "2", "j", java="99")
    pom = project(
        "<plugins><plugin><groupId>t</groupId><artifactId>j-maven-plugin</artifactId>"
        "<executions><execution><phase>validate</phase><goals><goal>run</goal></goals>"
        "</execution></executions></plugin></plugins>"
    )
    return pom, "validate"


# Each case: what raeva models before and from the release that changed it.
CASES = {
    "managed-demo": (managed_demo, lambda v: DEMO if (9, 12) <= v < (9, 16) else "t:demo-maven-plugin"),
    "project-group": (project_group, lambda v: "t:x-maven-plugin" if v >= (9, 12) else "none"),
    "named-first": (named_first, lambda v: "t:demo-maven-plugin" if v >= (9, 16) else "t:x-maven-plugin"),
    "java-prerequisite": (java_prerequisite, lambda v: "t:j-maven-plugin:1" if v >= (9, 12) else "t:j-maven-plugin:2"),
}


def chosen(log):
    if re.search(r"No plugin found for prefix", log):
        return "none"
    m = re.search(r"Could not find goal '[^']*' in plugin ([^: ]+:[^: ]+):([^ ]+) among", log)
    if m:
        return f"{m.group(1)}:{m.group(2)}" if m.group(1) == "t:j-maven-plugin" else m.group(1)
    m = re.search(r"\[ERROR\] (.*)", log)
    return f"?? {m.group(1) if m else 'no error'}"


def main():
    if len(sys.argv) < 3:
        sys.exit(f"usage: {sys.argv[0]} <scratch-directory> <maven-home> ...")
    scratch = Path(sys.argv[1]).resolve()
    bad = 0
    for home in map(Path, sys.argv[2:]):
        home = home.resolve()
        version = next((home / "lib").glob("maven-core-*.jar")).stem[len("maven-core-") :]
        minor, patch = (int(x) for x in version.split("-")[0].split(".")[1:3])
        for name, (make, expected) in CASES.items():
            work = scratch / version / name
            shutil.rmtree(work, ignore_errors=True)
            repo, project_dir, home_dir = work / "repo", work / "project", work / "home"
            for d in (repo, project_dir, home_dir):
                d.mkdir(parents=True)
            pom, goal = make(repo)
            (project_dir / "pom.xml").write_text(pom)
            (work / "settings.xml").write_text(
                f"<settings><mirrors><mirror><id>fixture</id><url>{repo.as_uri()}</url>"
                "<mirrorOf>*</mirrorOf></mirror></mirrors></settings>"
            )
            cmd = [
                str(home / "bin/mvn"), "-B", "-s", str(work / "settings.xml"),
                f"-Duser.home={home_dir}", f"-Dmaven.repo.local={work / 'local'}", goal,
            ]
            env = {"PATH": os.environ["PATH"], "HOME": str(home_dir), "MAVEN_SKIP_RC": "1"}
            if "JAVA_HOME" in os.environ:
                env["JAVA_HOME"] = os.environ["JAVA_HOME"]
            log = subprocess.run(cmd, cwd=project_dir, env=env, capture_output=True, text=True).stdout
            got, want = chosen(log), expected((minor, patch))
            bad += got != want
            print(f"{version:12} {name:18} {got:40} {'ok' if got == want else 'DIFFERS, raeva: ' + want}")
            if got == want:
                shutil.rmtree(work)
            else:
                (work / "mvn.log").write_text(log)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()

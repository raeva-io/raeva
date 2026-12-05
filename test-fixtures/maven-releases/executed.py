"""Compare the plugin versions real Maven executes for a project with the
versions raeva locks for it.

    python3 -I test-fixtures/maven-releases/executed.py <fixture-dir> \\
        <maven-home> <raeva> --settings <settings.xml> --work <scratch> \\
        [--goal package]

The fixture directory holds a pom.xml and whatever it reads by relative
path, such as a file repository. It is copied twice into the scratch
directory: in one copy `mvn -X <goal>` runs and the plan's `Goal:` lines
give each mojo's plugin and version; in the other `raeva sync` runs and the
plugin sets of raeva.lock give the locked versions. Without a raeva.toml of
its own, the copy gets one with `[plugins] lock = true`, `goals` the goal
when it is not a phase, and `[lock] maven` the home's exact release, as
`raeva sync --build` writes it for that launcher. For each plugin Maven
executes, raeva must lock that version and no other. It prints `same` or each difference,
and exits 1 on a difference or a failed run.
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

GOAL = re.compile(r"^\[DEBUG\] Goal:\s+([^:\s]+):([^:\s]+):([^:\s]+):\S+", re.M)


def run(cmd, cwd, home):
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(home),
        "MAVEN_SKIP_RC": "1",
        "MAVEN_OPTS": f"-Duser.home={home}",
        "LANG": "C.UTF-8",
    }
    if "JAVA_HOME" in os.environ:
        env["JAVA_HOME"] = os.environ["JAVA_HOME"]
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, errors="replace", timeout=1500)


def executed(fixture, maven, settings, work, goal):
    """The `group:artifact` and version of each mojo `mvn -X <goal>` plans."""
    project, home = work / "maven", work / "maven-home"
    shutil.copytree(fixture, project)
    home.mkdir()
    p = run([str(maven / "bin/mvn"), "-X", "-B", "-s", str(settings), f"-Duser.home={home}",
             f"-Dmaven.repo.local={work / 'maven-repo'}", goal], project, home)
    (work / "mvn.log").write_text(p.stdout + p.stderr)
    if p.returncode != 0:
        raise RuntimeError(f"mvn {goal} failed, see {work / 'mvn.log'}")
    return {(f"{g}:{a}", v) for g, a, v in GOAL.findall(p.stdout)}


def locked(fixture, maven, raeva, settings, work, goal):
    """The `group:artifact` and version of each plugin set raeva.lock holds."""
    project, home = work / "raeva", work / "raeva-home"
    shutil.copytree(fixture, project)
    if not (project / "raeva.toml").exists():
        version = next((maven / "lib").glob("maven-core-*.jar")).stem[len("maven-core-"):]
        goals = f"goals = [\"{goal}\"]\n" if ":" in goal else ""
        (project / "raeva.toml").write_text(f"[lock]\nmaven = \"{version}\"\n\n[plugins]\nlock = true\n{goals}")
    (home / ".m2").mkdir(parents=True)
    shutil.copy(settings, home / ".m2/settings.xml")
    p = run([str(raeva), "sync"], project, home)
    (work / "raeva.log").write_text(p.stdout + p.stderr)
    if p.returncode != 0:
        raise RuntimeError(f"raeva sync failed, see {work / 'raeva.log'}")
    lock = tomllib.loads((project / "raeva.lock").read_text())
    pairs = set()
    for platform in lock.get("platforms", []):
        for plugin_set in (platform.get("plugins") or {}).get("sets", []):
            if plugin_set.get("role") == "plugin":
                for coordinate in plugin_set["coordinates"]:
                    group, artifact, version = coordinate.split(":")[:3]
                    pairs.add((f"{group}:{artifact}", version))
    return pairs


def compare(fixture, maven, raeva, settings, work, goal="package"):
    """`same`, or each plugin whose executed and locked versions differ."""
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    ran = executed(fixture, maven, settings, work, goal)
    held = locked(fixture, maven, raeva, settings, work, goal)
    differences = []
    for plugin in sorted({plugin for plugin, _ in ran}):
        want = sorted(v for p, v in ran if p == plugin)
        have = sorted(v for p, v in held if p == plugin)
        if want != have:
            differences.append(f"{plugin} runs {','.join(want)}, locked {','.join(have) or 'none'}")
    return "; ".join(differences) or "same"


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("fixture", type=Path)
    parser.add_argument("maven", type=Path)
    parser.add_argument("raeva", type=Path)
    parser.add_argument("--settings", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--goal", default="package")
    args = parser.parse_args()
    try:
        result = compare(args.fixture.resolve(), args.maven.resolve(), args.raeva.resolve(),
                         args.settings.resolve(), args.work.resolve(), args.goal)
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as error:
        result = f"failed: {error}"
    print(result)
    sys.exit(0 if result == "same" else 1)


if __name__ == "__main__":
    main()

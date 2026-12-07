#!/usr/bin/env python3
"""Run the maven-parity cases with a real Maven distribution and compare.

Each case's header says which goals Maven ran for its recording. `run`
runs them with the distribution, serves a case's `srv/` over HTTP as the
Rust test does, and writes the normalized outcome of each case (result,
first errors, modules, active profiles, resolved artifacts with the
repository that served each, new local repository files) to
`<scratch>/out/<version>/<case>.txt`, with the Maven log beside it.
`verify` compares a run with the 3.9.11 recordings, `diff` two runs.

From the repository root, with a JDK:

    python3 -I test-fixtures/maven-releases/parity.py run <scratch> <maven-home> \\
        --settings <settings.xml for plugin downloads> [<case glob> ...]
    python3 -I test-fixtures/maven-releases/parity.py verify <scratch> <version>
    python3 -I test-fixtures/maven-releases/parity.py diff <scratch> <version> <version>

The first `run` of a version downloads maven-dependency-plugin and
maven-help-plugin into `<scratch>/seed-<version>` with the settings,
which each case then reads as `maven.repo.local.tail`; the cases
themselves read their `srv/` or files, and Central for a build extension
a case loads. A case that times out, or that the harness cannot run, fails
`run`. `verify` compares the recorded keys, and of a recorded failure only
that Maven failed. JOBS (8) runs cases in parallel, MVN_TIMEOUT (300)
bounds each Maven run in seconds.
"""
import argparse
import concurrent.futures as cf
import fnmatch
import hashlib
import http.server
import os
import re
import shutil
import subprocess
import sys
import threading
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent.parent / "maven-parity"
RECORDING = "maven-3.9.11-linux-x86_64.txt"
BASE = b"@BASE@"
DEP = "org.apache.maven.plugins:maven-dependency-plugin:3.6.1"
HELP = "org.apache.maven.plugins:maven-help-plugin:3.4.1"
TIMEOUT = int(os.environ.get("MVN_TIMEOUT", "300"))
SEED_POM = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>seed</groupId><artifactId>seed</artifactId><version>1</version>
  <packaging>pom</packaging>
</project>
"""


def cases():
    return sorted(str(p.parent.relative_to(FIXTURES)) for p in FIXTURES.rglob(RECORDING))


def header(case):
    lines = []
    for line in (FIXTURES / case / RECORDING).read_text().splitlines():
        if not line.startswith("#"):
            break
        lines.append(line)
    return "\n".join(lines[1:])


class Handler(http.server.BaseHTTPRequestHandler):
    """Serves srv/ as raeva's StubServer does: @BASE@ replaced, .sha1 computed."""

    root = None
    base = None

    def log_message(self, *args):
        pass

    def body(self):
        path = self.path.split("?", 1)[0].lstrip("/")
        if any(part in ("", "..") for part in path.split("/")):
            return None
        sidecar = False
        if path.endswith(".sha1") and not (self.root / path).is_file():
            path, sidecar = path[: -len(".sha1")], True
        try:
            data = (self.root / path).read_bytes()
        except OSError:
            return None
        data = data.replace(BASE, self.base.encode())
        if sidecar:
            data = hashlib.sha1(data).hexdigest().encode()
        return data

    def reply(self, head_only):
        data = self.body()
        if data is None:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if not head_only:
            self.wfile.write(data)

    def do_GET(self):
        self.reply(False)

    def do_HEAD(self):
        self.reply(True)


def serve(root):
    handler = type("H", (Handler,), {"root": root})
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    handler.base = f"http://127.0.0.1:{server.server_address[1]}"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, handler.base


def plan(case):
    """The Maven invocations a case's header describes: list of (offline, goals)."""
    h = header(case)
    runs = []
    if "help:effective-pom" in h:
        runs.append((False, [f"{HELP}:effective-pom", f"{HELP}:active-profiles"]))
    elif "dependency:list" in h:
        goals = [f"{DEP}:list"]
        if "dependency:tree" in h:
            goals.append(f"{DEP}:tree")
        runs.append((False, goals + [f"{HELP}:active-profiles"]))
        if "-o validate" in h:
            runs.append((True, ["validate"]))
    elif "validate" in h:
        runs.append((True, ["validate", f"{HELP}:active-profiles"]))
    elif "help:active-profiles" in h:
        runs.append(("-o " in h, [f"{HELP}:active-profiles"]))
    else:
        raise SystemExit(f"{case}: no plan for header {h!r}")
    return runs


def setup(case, dest, base):
    src = FIXTURES / case
    skip = lambda d, names: [n for n in names if n.startswith("maven-3.9.11") or (d == str(src) and n in ("srv", "mvn-args.txt"))]
    shutil.copytree(src, dest, ignore=skip, symlinks=True)
    if base:
        for p in dest.iterdir():
            if p.is_file() and (p.name.endswith(".xml") or p.name == "raeva.toml"):
                p.write_bytes(p.read_bytes().replace(BASE, base.encode()))


def norm(text, project, repo, base):
    text = text.replace(str(project), "<project>").replace(str(repo), "<repo>")
    if base:
        text = text.replace(base, "@BASE@")
    return text


def seed_dirs(seed):
    return {str(p.parent.relative_to(seed)) for p in seed.rglob("_remote.repositories")}


def parse(log, repo, seed_set):
    out = []
    ok = "BUILD SUCCESS" in log
    out.append(("result", "success" if ok else "failure"))
    errors = [l for l in log.splitlines() if l.startswith(("[ERROR]", "[FATAL]")) and l.strip() not in ("[ERROR]",)]
    if errors:
        out.append(("error", errors[0]))
        for l in errors[1:6]:
            if "re-run Maven" in l or "-e switch" in l or "[Help " in l or "For more information" in l:
                continue
            out.append(("error+", l))
    for l in log.splitlines():
        if l.startswith("[WARNING]") and ("The POM for" in l or "is invalid" in l or "must be unique" in l or "Duplicate" in l):
            out.append(("warning", l))
    # help:active-profiles
    module = None
    for l in log.splitlines():
        m = re.match(r"\[INFO\] Active Profiles for Project '([^']*)':", l) or re.match(r"Active Profiles for Project '([^']*)':", l)
        if m:
            g, a, p, v = m.group(1).split(":", 3)
            module = f"{g}:{a}:{v}"
            out.append(("module", module))
            out.append(("packaging", f"{module}:{p}"))
            continue
        m = re.match(r"(?:\[INFO\])?\s+- (\S+) \(source: (.*)\)\s*$", l)
        if m and module:
            out.append(("active", m.group(1)))
            out.append(("active@", f"{module}:{m.group(1)}:{m.group(2)}"))
    # dependency:list
    lines = log.splitlines()
    i = 0
    while i < len(lines):
        if "The following files have been resolved:" in lines[i]:
            i += 1
            while i < len(lines) and lines[i].strip() not in ("[INFO]", ""):
                item = lines[i].replace("[INFO]", "").strip()
                item = re.sub(r" -- module .*$", "", item).replace(" (optional)", "").strip()
                if item != "none":
                    out.append(("dep", item))
                i += 1
        i += 1
    for kind, item in list(out):
        if kind != "dep":
            continue
        parts = item.split(":")
        if len(parts) == 5:
            g, a, t, v, s = parts
            c = ""
        elif len(parts) == 6:
            g, a, t, c, v, s = parts
        else:
            out.append(("unparsed-dep", item))
            continue
        out.append(("scope", f"{g}:{a}:{v}:{s}"))
        if c:
            out.append(("classifier", c))
        source = artifact_source(repo, g, a, t, c, v)
        if s == "system" and source.endswith(":?"):
            out.append(("system", f"{g}:{a}:{v}"))
            continue
        out.append(("artifact", source))
    # effective-pom properties of os-activation
    for name in ("n", "a", "v", "f"):
        m = re.search(rf"<{name}>(.*?)</{name}>", log)
        if m and ("help:3.4.1:effective-pom" in log or "maven-help-plugin:3.4.1:effective-pom" in log):
            out.append((name, m.group(1)))
    # local repository content outside the plugin seed
    if repo.is_dir():
        for rr in sorted(repo.rglob("_remote.repositories")):
            d = str(rr.parent.relative_to(repo))
            if d in seed_set:
                continue
            for l in rr.read_text(errors="replace").splitlines():
                if not l.startswith("#"):
                    out.append(("localrepo", f"{d}/{l}"))
        for f in sorted(repo.rglob("*")):
            if f.is_file():
                d = str(f.parent.relative_to(repo))
                if d in seed_set or f.name in ("_remote.repositories", "resolver-status.properties"):
                    continue
                out.append(("file", str(f.relative_to(repo))))
    return out


def artifact_source(repo, g, a, t, c, v):
    gdir = repo / g.replace(".", "/") / a
    want_pom = t == "pom"
    best = None
    if gdir.is_dir():
        for d in sorted(gdir.iterdir()):
            rr = d / "_remote.repositories"
            if not rr.is_file():
                continue
            for l in rr.read_text(errors="replace").splitlines():
                if l.startswith("#") or ">" not in l:
                    continue
                fname, rid = l.split(">", 1)
                rid = rid.rstrip("=")
                ver = re.escape(v)
                if v.endswith("SNAPSHOT"):
                    ver = f"(?:{ver}|{re.escape(v[:-len('SNAPSHOT')])}\\d{{8}}\\.\\d{{6}}-\\d+)"
                stem = re.escape(a) + "-" + ver + (re.escape("-" + c) if c else "")
                if not re.match(stem + r"\.[^-]+$", fname):
                    continue
                if fname.endswith(".pom") != want_pom:
                    continue
                best = f"{g}:{a}:{d.name}:{rid}"
    return best or f"{g}:{a}:{v}:?"


def maven_env(home):
    """The environment of a Maven run: PATH and JAVA_HOME pass through."""
    env = {"PATH": os.environ["PATH"], "HOME": str(home), "MAVEN_SKIP_RC": "1", "LANG": "C.UTF-8"}
    if "JAVA_HOME" in os.environ:
        env["JAVA_HOME"] = os.environ["JAVA_HOME"]
    return env


def maven_version(home):
    jars = sorted((home / "lib").glob("maven-core-*.jar"))
    if not jars:
        raise SystemExit(f"{home}: no lib/maven-core-*.jar")
    return jars[0].stem[len("maven-core-"):]


def seed(scratch, home, version, settings):
    """The local repository with the plugins the cases run, made once."""
    repo = scratch / f"seed-{version}"
    if repo.is_dir():
        return repo
    work = scratch / f"seed-{version}.work"
    shutil.rmtree(work, ignore_errors=True)
    (work / "home").mkdir(parents=True)
    (work / "pom.xml").write_text(SEED_POM)
    goals = [f"{DEP}:list", f"{DEP}:tree", f"{HELP}:active-profiles", f"{HELP}:effective-pom", "validate"]
    cmd = [str(home / "bin/mvn"), "-B", f"-Duser.home={work / 'home'}", f"-Dmaven.repo.local={work / 'repo'}"]
    cmd += (["-s", str(settings)] if settings else []) + goals
    env = maven_env(work / "home")
    p = subprocess.run(cmd, cwd=work, env=env, capture_output=True, text=True, errors="replace", timeout=1800)
    if p.returncode != 0:
        sys.stdout.write(p.stdout[-4000:])
        raise SystemExit(f"downloading the plugins for {version} failed")
    (work / "repo").rename(repo)
    shutil.rmtree(work)
    return repo


def run_case(scratch, home, version, seed_repo, seed_set, case):
    key = case.replace("/", "__")
    od = scratch / "out" / version
    for stale in (od / f"{key}.txt", od / f"{key}.log"):
        stale.unlink(missing_ok=True)
    wdir = scratch / "work" / version / key
    if wdir.exists():
        shutil.rmtree(wdir)
    project, user_home, repo = wdir / "project", wdir / "home", wdir / "repo"
    try:
        user_home.mkdir(parents=True)
        repo.mkdir()
        srv = FIXTURES / case / "srv"
        server, base = serve(srv) if srv.is_dir() else (None, None)
        try:
            setup(case, project, base)
            settings = project / "settings.xml"
            argfile = FIXTURES / case / "mvn-args.txt"
            extra = argfile.read_text().splitlines() if argfile.is_file() else []
            h = header(case)
            if settings.is_file() and ("settings.xml passed with -s" in h or "mvn -s settings.xml" in h):
                extra = ["-s", "settings.xml"] + extra
            elif settings.is_file():
                (user_home / ".m2").mkdir()
                shutil.copy(settings, user_home / ".m2" / "settings.xml")
            env = maven_env(user_home)
            logs, results, passed = [], [], []
            for offline, goals in plan(case):
                cmd = [str(home / "bin/mvn"), "-B", f"-Duser.home={user_home}", f"-Dmaven.repo.local={repo}"]
                cmd.append(f"-Dmaven.repo.local.tail={seed_repo}")
                if offline:
                    cmd.append("-o")
                cmd += extra + goals
                try:
                    p = subprocess.run(cmd, cwd=project, env=env, capture_output=True, text=True, errors="replace", timeout=TIMEOUT)
                    log = p.stdout + p.stderr
                    passed.append(p.returncode == 0)
                except subprocess.TimeoutExpired as e:
                    passed.append(None)
                    log = e.stdout.decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
                    log += "\n[TIMEOUT]\n"
                log = norm(log, project, repo, base).replace(str(seed_repo), "<seed>")
                logs.append("$ " + norm(" ".join(cmd), project, repo, base).replace(str(seed_repo), "<seed>") + "\n" + log)
                results.append(log)
        finally:
            if server:
                server.shutdown()
        parsed = []
        for n, log in enumerate(results):
            tag = "" if n == 0 else f"run{n + 1}."
            for k, v in parse_one(log, repo, seed_set, n == len(results) - 1):
                parsed.append((tag + k if k not in ("localrepo", "file") else k, v))
        overall = "timeout" if None in passed else "success" if all(passed) else "failure"
        od.mkdir(parents=True, exist_ok=True)
        (od / f"{key}.log").write_text("\n".join(logs))
        text = f"case={case}\noverall={overall}\n" + "".join(f"{k}={v}\n" for k, v in parsed)
        # The id Maven gives a repository without one, and the key Maven 3.10
        # records a repository under, hash its URL, whose port changes from
        # run to run.
        text = re.sub(r"-[0-9a-f]{40}\b", "-<url-hash>", text)
        (od / f"{key}.txt").write_text(text)
        return case, overall
    finally:
        shutil.rmtree(wdir, ignore_errors=True)


def parse_one(log, repo, seed_set, last):
    items = parse(log, repo, seed_set)
    if not last:
        items = [(k, v) for k, v in items if k not in ("localrepo", "file")]
    return items


def load(path):
    d = {}
    for l in path.read_text().splitlines():
        k, _, v = l.partition("=")
        d.setdefault(k, []).append(v)
    return d


def recorded(case):
    d = {}
    for l in (FIXTURES / case / RECORDING).read_text().splitlines():
        if l.startswith("#") or not l.strip():
            continue
        k, _, v = l.partition("=")
        d.setdefault(k, []).append(v)
    return d


def verify(out, version, pats):
    bad = 0
    sel = [c for c in cases() if not pats or any(fnmatch.fnmatch(c, p) for p in pats)]
    for case in sel:
        f = out / version / (case.replace("/", "__") + ".txt")
        if not f.is_file():
            print(f"MISSING {case}")
            bad += 1
            continue
        got, rec = load(f), recorded(case)
        h = header(case)
        diffs = []
        rres = rec.get("result", [None])[0]
        if rres and rres != got["overall"][0]:
            diffs.append(f"result: recorded {rres} got {got['overall'][0]}")
        if rres != "failure":
            for key in ("module", "packaging", "active", "artifact", "scope", "system", "classifier", "n", "a", "v", "f"):
                r = sorted(set(rec.get(key, [])))
                g = sorted(set(got.get(key, [])))
                if key == "active" and not r and "help:active-profiles" not in h:
                    continue
                if key in ("module", "packaging", "artifact", "scope", "classifier", "n", "a", "v", "f") and not r:
                    continue
                if r != g:
                    diffs.append(f"{key}: recorded {r} got {g}")
        if diffs:
            bad += 1
            print(f"DIFF {case}")
            for d in diffs:
                print("   ", d)
        else:
            print(f"OK   {case}")
    print(f"{len(sel) - bad}/{len(sel)} match")
    return 1 if bad else 0


PRIMARY = ("overall", "result", "module", "packaging", "active", "active@", "dep", "scope", "artifact", "classifier", "system", "n", "a", "v", "f", "unparsed-dep")


def diff(out, a, b):
    same = 0
    rows = []
    for case in cases():
        key = case.replace("/", "__") + ".txt"
        fa, fb = out / a / key, out / b / key
        if not (fa.is_file() and fb.is_file()):
            print(f"MISSING {case}")
            continue
        da, db = load(fa), load(fb)
        prim, sec = [], []
        for k in sorted(set(da) | set(db)):
            va, vb = da.get(k, []), db.get(k, [])
            base = k.split(".", 1)[-1]
            cmp_a = sorted(set(va)) if base not in ("error", "error+") else va[:1]
            cmp_b = sorted(set(vb)) if base not in ("error", "error+") else vb[:1]
            if cmp_a != cmp_b:
                entry = (k, [x for x in cmp_a if x not in cmp_b], [x for x in cmp_b if x not in cmp_a])
                (prim if base in PRIMARY else sec).append(entry)
        if prim or sec:
            print(f"{'DIFF' if prim else 'diff'} {case}")
            for k, only_a, only_b in prim + sec:
                print(f"    {'*' if (k, only_a, only_b) in prim else ' '} {k}: only {a}: {only_a} | only {b}: {only_b}")
        if not prim:
            same += 1
    print(f"{same}/{len(cases())} cases agree on primary keys")
    return 0 if same == len(cases()) else 1


def selected(pats):
    return [c for c in cases() if not pats or any(fnmatch.fnmatch(c, p) for p in pats)]


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run")
    run.add_argument("scratch", type=Path)
    run.add_argument("home", type=Path, help="the Maven distribution")
    run.add_argument("--settings", type=Path, help="settings.xml for the plugin downloads")
    run.add_argument("cases", nargs="*")
    check = sub.add_parser("verify")
    check.add_argument("scratch", type=Path)
    check.add_argument("version")
    check.add_argument("cases", nargs="*")
    compare = sub.add_parser("diff")
    compare.add_argument("scratch", type=Path)
    compare.add_argument("a")
    compare.add_argument("b")
    args = parser.parse_args()
    scratch = args.scratch.resolve()
    if args.command == "verify":
        if not selected(args.cases):
            sys.exit(f"no case matches {args.cases}")
        return verify(scratch / "out", args.version, args.cases)
    if args.command == "diff":
        return diff(scratch / "out", args.a, args.b)
    home = args.home.resolve()
    version = maven_version(home)
    if not selected(args.cases):
        sys.exit(f"no case matches {args.cases}")
    seed_repo = seed(scratch, home, version, args.settings and args.settings.resolve())
    seed_set = seed_dirs(seed_repo)
    with cf.ThreadPoolExecutor(int(os.environ.get("JOBS", "8"))) as pool:
        def one(case):
            try:
                return run_case(scratch, home, version, seed_repo, seed_set, case)
            except Exception as error:
                return case, f"HARNESS-ERROR {error!r}"
        errors = 0
        for case, overall in pool.map(one, selected(args.cases)):
            print(f"{version} {case} {overall}", flush=True)
            errors += overall.startswith(("HARNESS-ERROR", "timeout"))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())

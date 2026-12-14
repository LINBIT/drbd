#!/usr/bin/env python3
"""
Run sparse or smatch on out-of-tree DRBD at a base commit and at HEAD, and
fail on the findings HEAD adds. Used by CI (.gitlab-ci.yml) in the
linux-build image, which has both checkers and a kernel prepared for
external modules at $LINUX_KDIR.

Usage: misc/new-checker-findings.py [--kdir DIR] [--out DIR] sparse|smatch BASE

The tree already has findings, so only new ones count. A finding is
compared without its line and column: an unrelated change above it moves
it, and that is not a new finding. What remains is the file, the message
(and, for smatch, the function) and the text of the source line it is on,
counted, so that a second instance of a known finding is still new. The
same message on a line that changed, or on another line in place of one
that went away, is new too.

Line numbers in the report are those of the compat-patched copies in
drbd/build-current/, which can differ from the source tree's.

This checks out BASE and back, rebuilding drbd/build-*/ each time. It
refuses to run in a tree with uncommitted changes.

Exit status: 0 no new findings (or the base does not build), 1 new
findings or HEAD does not build, 2 usage error or uncommitted changes.
"""

import argparse
import collections
import dataclasses
import glob
import json
import os
import re
import shutil
import subprocess
import sys

CHECK_ARGS = {
    # W=1 as the kernel test robot builds it; its gcc warnings are findings too
    "sparse": ["W=1", "CHECK=sparse"],
    "smatch": ["CHECK=smatch -p=kernel"],
}

# sparse and gcc: file:line:col: warning: message
# Only DRBD's files count: anything with an absolute path is in the
# kernel's headers.
SPARSE_RE = re.compile(r"^([^/ :][^ :]*):(\d+):(\d+): (warning|error): (.*)$")
# smatch: file:line function() warn: message
SMATCH_RE = re.compile(r"^([^/ :][^ :]*):(\d+) (\S+ (?:warn|error|info): .*)$")
# Line numbers inside a message ("(see line 988)") move like the finding
# itself does.
LINE_REF_RE = re.compile(r"(^|[ (])lines? \d+")


class BuildError(Exception):
    pass


@dataclasses.dataclass
class Finding:
    file: str
    line: int
    message: str
    raw: list
    source: str = ""

    @property
    def key(self):
        msg = LINE_REF_RE.sub(" line N", self.message)
        return f"{self.file}: {msg} @ {self.source}"


def git(*args, cwd=None):
    return subprocess.run(["git", *args], cwd=cwd, check=True,
                          stdout=subprocess.PIPE, text=True).stdout.strip()


def checkout(rev):
    """Check out rev and the drbd-headers commit it records, fetched if this
    clone does not have it. In CI the submodule's remote may need the job
    token; the runner only sets that up for its own fetch."""
    git("checkout", "-q", "--detach", rev)
    sub = git("rev-parse", f"{rev}:drbd/drbd-headers")
    have = subprocess.run(
        ["git", "-C", "drbd/drbd-headers", "cat-file", "-e", f"{sub}^{{commit}}"],
        stderr=subprocess.DEVNULL).returncode == 0
    if not have:
        token = os.environ.get("CI_JOB_TOKEN")
        if token:
            remote = (f"https://gitlab-ci-token:{token}@"
                      f"{os.environ['CI_SERVER_HOST']}/drbd/drbd-headers.git")
        else:
            remote = "origin"
        git("-C", "drbd/drbd-headers", "fetch", "-q", remote, sub)
    # --checkout: .gitmodules asks for rebase, which is not "go to this commit"
    git("submodule", "update", "-q", "--checkout", "drbd/drbd-headers")


def build(checker, kdir, log_path):
    """Build with the checker, the log to log_path. Every file is checked
    (C=2), not only the ones make rebuilds, and sparse does not stop
    reporting after 100 warnings in a file, which would hide what comes
    after. Returns the log."""
    for d in glob.glob("drbd/build-*"):
        if os.path.islink(d):
            os.unlink(d)
        else:
            shutil.rmtree(d)
    cmd = ["make", "-C", "drbd", f"KDIR={kdir}", "KBUILD_MODPOST_WARN=1",
           "C=2", "CF=-fmax-warnings=unlimited", *CHECK_ARGS[checker],
           f"-j{os.cpu_count()}"]
    with open(log_path, "w") as log:
        rc = subprocess.run(cmd, stdout=log, stderr=subprocess.STDOUT).returncode
    with open(log_path) as log:
        text = log.read()
    # Kbuild drops a checker it thinks too old with only a warning, and the
    # build then passes without anything checked.
    for line in text.splitlines():
        if "not available or not up to date" in line:
            raise BuildError(line)
    if rc != 0:
        raise BuildError(f"make failed (exit {rc})")
    if not re.search(r"^  CHECK ", text, re.M):
        raise BuildError(f"{checker} checked no file")
    return text


def parse_findings(log):
    """The findings in a build log. Sparse prints the detail of a finding
    ("   expected ...", "   got ...") on lines of their own with the same
    position; those are joined to it."""
    findings = []
    cur = None
    pos = None
    for line in log.splitlines():
        m = SPARSE_RE.match(line)
        if m:
            file, lineno, col, kind, msg = m.groups()
            pos = f"{file}:{lineno}:{col}"
            cur = Finding(file, int(lineno), f"{kind}: {msg}", [line])
            findings.append(cur)
            continue
        if cur is not None and pos is not None and line.startswith(pos + ":    "):
            cur.message += " | " + line[len(pos) + 1:].strip()
            cur.raw.append(line)
            continue
        m = SMATCH_RE.match(line)
        if m:
            file, lineno, rest = m.groups()
            cur = Finding(file, int(lineno), rest, [line])
            pos = None
            findings.append(cur)
            continue
        cur = None
        pos = None
    return findings


def add_source(findings, build_dir):
    """Attach the text of the source line each finding is on, whitespace
    collapsed, from the compat-patched files the checker saw. A file that
    cannot be read (a header outside the build directory) gives an empty
    text."""
    files = {}
    for x in findings:
        if x.file not in files:
            try:
                with open(os.path.join(build_dir, x.file), errors="replace") as f:
                    files[x.file] = f.read().splitlines()
            except OSError:
                files[x.file] = []
        lines = files[x.file]
        if 0 < x.line <= len(lines):
            x.source = " ".join(lines[x.line - 1].split())


def write_findings(findings, path):
    with open(path, "w") as f:
        json.dump([{"key": x.key, "file": x.file, "line": x.line,
                    "message": x.message, "source": x.source, "raw": x.raw}
                   for x in findings],
                  f, indent=1)


def run(rev, checker, kdir, out, name):
    checkout(rev)
    log = build(checker, kdir, os.path.join(out, f"{checker}-{name}.log"))
    findings = parse_findings(log)
    # Before the next checkout rebuilds it.
    add_source(findings, "drbd/build-current")
    write_findings(findings, os.path.join(out, f"{checker}-{name}.json"))
    return findings


def main():
    ap = argparse.ArgumentParser(
        description="Fail on the sparse or smatch findings HEAD adds to BASE.")
    ap.add_argument("checker", choices=sorted(CHECK_ARGS))
    ap.add_argument("base")
    ap.add_argument("--kdir", default=os.environ.get("KDIR") or os.environ.get("LINUX_KDIR"),
                    help="kernel build directory (default: $KDIR, then $LINUX_KDIR)")
    ap.add_argument("--out", default=".",
                    help="directory for the logs and findings (default: .)")
    args = ap.parse_args()
    if not args.kdir:
        ap.error("neither --kdir, KDIR nor LINUX_KDIR is set")

    if git("status", "--porcelain", "--untracked-files=no"):
        print("uncommitted changes; this script checks out other commits",
              file=sys.stderr)
        return 2

    head = git("rev-parse", "HEAD")
    base = git("rev-parse", f"{args.base}^{{commit}}")

    try:
        try:
            head_findings = run(head, args.checker, args.kdir, args.out, "head")
        except (BuildError, subprocess.CalledProcessError) as e:
            log = os.path.join(args.out, f"{args.checker}-head.log")
            print(f"build of HEAD with {args.checker} failed: {e}, see {log}:",
                  file=sys.stderr)
            if os.path.exists(log):
                with open(log) as f:
                    sys.stderr.writelines(f.readlines()[-30:])
            return 1
        try:
            base_findings = run(base, args.checker, args.kdir, args.out, "base")
        except (BuildError, subprocess.CalledProcessError) as e:
            # Nothing to compare against; do not blame the merge request.
            print(f"build of base {base} with {args.checker} failed: {e}; "
                  f"not comparing. Findings at HEAD:", file=sys.stderr)
            for x in head_findings:
                print("\n".join(x.raw))
            return 0
    finally:
        checkout(head)

    # Findings HEAD has more of than base, per key. Every finding at HEAD
    # with such a key is shown, since which of them is the new one cannot
    # be told.
    new = (collections.Counter(x.key for x in head_findings)
           - collections.Counter(x.key for x in base_findings))
    if not new:
        print(f"{args.checker}: no new findings ({len(head_findings)} at HEAD, "
              f"all also at base {base})")
        return 0

    print(f"{args.checker}: {sum(new.values())} new finding(s) compared with base {base}")
    print("(line numbers are those in drbd/build-current/, after the compat patches):")
    print()
    for x in head_findings:
        if x.key in new:
            print("\n".join(x.raw))
    return 1


if __name__ == "__main__":
    sys.exit(main())

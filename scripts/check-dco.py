#!/usr/bin/env python3
"""Check that every commit in BASE..HEAD carries a DCO sign-off.

Usage: python3 scripts/check-dco.py BASE HEAD

Every non-merge commit in BASE..HEAD needs a `Signed-off-by:` trailer whose value
equals `<author name> <<author email>>`, exactly what `git commit -s` writes.
Merge commits are skipped. Only the standard library is used.

Exit codes: 0 all commits pass (an empty range passes), 1 a commit fails,
2 usage error or a revision git cannot resolve.
"""
from __future__ import annotations

import subprocess
import sys

USAGE = "usage: check-dco.py BASE HEAD"
FIELD_SEP = "\x1f"


class GitError(Exception):
    """A git command failed."""


def git(args: list[str], cwd: str | None) -> str:
    try:
        done = subprocess.run(["git", "-c", "log.showSignature=false", *args], cwd=cwd, capture_output=True, text=True)
    except OSError as exc:
        raise GitError("cannot run git: %s" % exc) from exc
    if done.returncode != 0:
        raise GitError(done.stderr.strip() or "git %s failed" % args[0])
    return done.stdout


def resolve(rev: str, cwd: str | None) -> str:
    return git(["rev-parse", "--verify", "--quiet", rev + "^{commit}"], cwd).strip()


def signoffs(sha: str, cwd: str | None) -> list[str]:
    out = git(["log", "-1", "--format=%(trailers:key=Signed-off-by,valueonly,unfold)", sha], cwd)
    return [line.strip() for line in out.splitlines() if line.strip()]


def problem(sha: str, cwd: str | None) -> tuple[str, str] | None:
    """Return (subject, reason) when the commit fails, else None."""
    name, email, subject = git(
        ["log", "-1", "--format=%an" + FIELD_SEP + "%ae" + FIELD_SEP + "%s", sha], cwd
    ).rstrip("\n").split(FIELD_SEP)
    found = signoffs(sha, cwd)
    expected = "%s <%s>" % (name, email)
    if not found:
        return subject, "no Signed-off-by line"
    if expected not in found:
        return subject, "Signed-off-by %s does not match the author %s" % (
            ", ".join(found), expected)
    return None


def main(argv: list[str], cwd: str | None = None) -> int:
    if len(argv) != 2 or not all(argv):
        print(USAGE, file=sys.stderr)
        return 2
    base, head = argv
    try:
        resolve(base, cwd)
        resolve(head, cwd)
        shas = git(["rev-list", "--reverse", "--no-merges", "%s..%s" % (base, head)], cwd).split()
        failures = [(sha, found) for sha in shas if (found := problem(sha, cwd))]
    except GitError as exc:
        print("check-dco: %s" % exc, file=sys.stderr)
        return 2
    for sha, (subject, reason) in failures:
        print("%s %s: %s" % (sha[:10], subject, reason))
    if failures:
        print("\n%d of %d commit(s) fail the DCO check." % (len(failures), len(shas)))
        print("Fix: git rebase --signoff %s" % base)
        print("then force-push the PR branch (git push --force-with-lease).")
        return 1
    print("DCO check passed for %d commit(s)." % len(shas))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

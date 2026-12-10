#!/usr/bin/env bash
# Fails if the AI assistant or its vendor is named anywhere in the repository:
#   A. contents of tracked and untracked (non-ignored) text files
#   B. the paths of those files
#   C. commit messages
#   D. commit authorship (author and committer name and email)
# Matching is case-insensitive. Names are assembled at runtime so this script does not match itself.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
ai="Cl""aude"
vendor="Anthrop""ic"
regex="${ai}|${vendor}|🤖"" Generated"
status=0
fail() { echo "attribution check: forbidden name found in $1" >&2; status=1; }
scan() { git ls-files -z --cached --others --exclude-standard; }
check() { # check <label> <hits>
  if [ -n "$2" ]; then printf '%s\n' "$2"; fail "$1"; fi
}
check files "$(scan | xargs -0 grep -nIiE "$regex" -- 2>/dev/null || true)"
check paths "$(scan | tr '\0' '\n' | grep -iE "$regex" || true)"
if git rev-parse --verify -q HEAD >/dev/null; then
  check "commit messages" "$(git log --format=%B | grep -niE "$regex" || true)"
  check "commit authorship" "$(git log --format='%an <%ae> %cn <%ce>' | grep -niE "$regex" || true)"
fi
[ "$status" -eq 0 ] && echo "attribution check: OK"
exit "$status"

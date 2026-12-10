#!/usr/bin/env python3
"""Contract 09 (P4, P5): check the package READMEs.

Checks, for bindings/{python,node,ruby}/README.md:
  * every fenced code block that is not shell has one marker line directly above it,
    `<!-- check: run -->` (executed) or `<!-- check: syntax -->` (syntax-checked);
  * `run` blocks execute against the packages that e2e/run.sh installed;
  * absolute links to the repository (blob/tree on main) point at tracked paths and
    existing heading anchors; relative and in-page links are not allowed in the READMEs;
  * relative links with an #anchor to bindings/*/README.md from any tracked .md resolve.

Only the standard library is used. Exit codes: 0 all passed, 1 a check failed,
2 an install from e2e/run.sh is missing.
"""
from __future__ import annotations

import argparse
import os
import posixpath
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parent.parent
LANGS = ("python", "node", "ruby")
SHELL_LANGS = {"sh"}   # the only unchecked language (P4)
LANG_ALIASES = {"python": "python", "py": "python", "python3": "python",
                "js": "node", "javascript": "node", "mjs": "node", "node": "node",
                "ruby": "ruby", "rb": "ruby"}
EXT = {"python": ".py", "node": ".mjs", "ruby": ".rb"}
MARKERS = {"run", "syntax"}
FENCE_RE = re.compile(r"^(`{3,}|~{3,})(.*)$")                 # fences start at column 0 (P4)
FENCE_LIKE_RE = re.compile(r"^[ \t>]*(`{3,}|~{3,})")          # anything else that looks like a fence
SECRET_RE = re.compile(r"pqe1sk:[A-Za-z0-9_+/=-]{20,}")
CODE_SPAN_RE = re.compile(r"(`+).+?\1")
HTML_RE = re.compile(r"<[A-Za-z/!]")
MARKER_ANY_RE = re.compile(r"<!--\s*check:")
MARKER_RE = re.compile(r"^\s*<!--\s*check:\s*(\S*)\s*-->\s*$")
HEADING_RE = re.compile(r"^ {0,3}#{1,6}[ \t]+(.*?)[ \t]*(?:#+[ \t]*)?$")
INLINE_LINK_RE = re.compile(r"\]\(\s*<?([^)\s>]+)>?(?:\s+(?:\"[^\"]*\"|'[^']*'))?\s*\)")
REF_LINK_RE = re.compile(r"^ {0,3}\[[^\]]+\]:\s*<?(\S+?)>?(?:\s+.*)?$")
AUTOLINK_RE = re.compile(r"<((?:https?://|mailto:)[^>\s]+)>")
REPO_ANY_RE = re.compile(r"(?:https?://)?(?:www\.)?github\.com/0xv8/xwing-hpke(?![\w-])[^\s)>\]\"'`<]*", re.I)
REPO_PREFIX = "https://github.com/0xV8/xwing-hpke"
REPO_BLOB_RE = re.compile(r"^/(?:blob|tree)/main(?:/([^#?]*))?(?:\?[^#]*)?(?:#(.*))?$")
REPO_OTHER_RE = re.compile(r"^(?:/?|/issues(?:[/?#].*)?|/security/advisories/new(?:[?#].*)?)$")
EXTERNAL_RE = re.compile(r"^(?:https?://|mailto:)", re.I)


# ---------------------------------------------------------------- parsing

@dataclass
class Block:
    lang: str          # raw first word of the info string ("" if none)
    line: int          # 1-based line of the opening fence
    marker: str | None  # marker value found directly above, if any
    code: str


def split_fences(text):
    """Split Markdown into fenced blocks and the lines outside them.

    Returns (fences, plain, issues): fences as [(open_line_index, info, body_lines)],
    plain as [(index, line)] for lines outside fences, issues as [(line, message)].
    Fences must start at column 0; a fence-like line that does not is an issue.
    """
    lines = text.splitlines()
    fences, plain, issues = [], [], []
    i = 0
    while i < len(lines):
        m = FENCE_RE.match(lines[i])
        if m and not (m.group(1)[0] == "`" and "`" in m.group(2)):
            fence, info = m.group(1), m.group(2).strip()
            close = re.compile(re.escape(fence[0]) + "{%d,}[ \t]*$" % len(fence))
            j = i + 1
            while j < len(lines) and not close.match(lines[j]):
                j += 1
            if j >= len(lines):
                issues.append((i + 1, "unclosed-fence"))
            fences.append((i, info, lines[i + 1:j]))
            i = j + 1
            continue
        if FENCE_LIKE_RE.match(lines[i]):
            issues.append((i + 1, "fence-not-at-column-0"))
        plain.append((i, lines[i]))
        i += 1
    return fences, plain, issues


def parse_markdown(text):
    """Return (blocks, orphan_markers, issues); orphan_markers is [(line, value)]."""
    fences, plain, issues = split_fences(text)
    markers = {}
    for i, line in plain:
        if MARKER_ANY_RE.search(line):
            mm = MARKER_RE.match(line)
            markers[i] = mm.group(1) if mm else "?"
    blocks, consumed = [], set()
    for i, info, body in fences:
        marker = markers.get(i - 1)
        if marker is not None:
            consumed.add(i - 1)
        blocks.append(Block(info.split()[0] if info else "", i + 1, marker, "\n".join(body) + "\n"))
    orphans = [(n + 1, v) for n, v in sorted(markers.items()) if n not in consumed]
    return blocks, orphans, issues


def outside_fences(text):
    """Yield (line_number, line) for lines that are not inside a fenced block."""
    for i, line in split_fences(text)[1]:
        yield i + 1, line


# ---------------------------------------------------------------- block checks

@dataclass
class Result:
    ok: bool
    lang: str
    where: str
    kind: str
    detail: str = ""


def readme_label(path):
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return str(path)


def classify(block):
    """Return (lang, kind, problem). kind is run/syntax; problem is None when the block is valid."""
    raw = block.lang.lower()
    if not raw:
        return "-", None, "no-language"
    if raw in SHELL_LANGS:
        return raw, None, "marker-on-shell-block" if block.marker is not None else "skip"
    lang = LANG_ALIASES.get(raw)
    if block.marker is None:
        return lang or raw, None, "unmarked"
    if block.marker not in MARKERS:
        return lang or raw, None, "unknown-marker(%s)" % block.marker
    if lang is None:
        return raw, block.marker, "unsupported-language"
    return lang, block.marker, None


def clean_env(extra):
    env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG") if k in os.environ}
    env.update(extra)
    return env


def runtime(lang):
    """Return (command_prefix, env_extra) for a language, per Contract 09 P5."""
    if lang == "python":
        return [str(ROOT / "e2e/.artifacts/py/bin/python")], {}
    if lang == "node":
        return ["node"], {}
    gems = str(ROOT / "e2e/.artifacts/gems")
    return ["ruby"], {"GEM_HOME": gems, "GEM_PATH": gems}


def missing_installs(langs):
    problems = []
    checks = {
        "python": (ROOT / "e2e/.artifacts/py/bin/python").exists(),
        "node": (ROOT / "e2e/node/node_modules").is_dir() and shutil.which("node"),
        "ruby": (ROOT / "e2e/.artifacts/gems").is_dir() and shutil.which("ruby"),
    }
    for lang in sorted(langs):
        if not checks[lang]:
            problems.append("%s install missing: run e2e/run.sh first" % lang)
    return problems


def kill_group(proc):
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def redact(text):
    return SECRET_RE.sub("pqe1sk:<redacted>", text)


def run_process(cmd, cwd, env, timeout):
    """Run cmd and always kill its process group afterwards.

    Returns (returncode, stdout, stderr); returncode None means timeout. Output goes to
    temporary files, so a detached child holding the descriptors cannot block us.
    """
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                stdout=out, stderr=err, start_new_session=True)
        try:
            code = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            code = None
        finally:
            kill_group(proc)
            proc.wait()
        texts = []
        for f in (out, err):
            f.seek(0)
            texts.append(f.read().decode("utf-8", "replace"))
    return code, texts[0], texts[1]


def execute(block, lang, kind, timeout):
    prefix, extra = runtime(lang)
    with tempfile.TemporaryDirectory(prefix="readme-check-") as tmp:
        tmp = Path(tmp)
        if lang == "node":
            (tmp / "node_modules").symlink_to(ROOT / "e2e/node/node_modules")
        src = tmp / ("example" + EXT[lang])
        src.write_text(block.code)
        if kind == "run":
            cmd = prefix + [src.name]
        elif lang == "python":
            cmd = prefix + ["-m", "py_compile", src.name]
        elif lang == "node":
            cmd = prefix + ["--check", src.name]
        else:
            cmd = prefix + ["-c", src.name]
        try:
            code, out, err = run_process(cmd, str(tmp), clean_env(extra), timeout)
        except OSError as exc:
            return False, "cannot start %s (%s)" % (cmd[0], exc.__class__.__name__)
    if code is None:
        return False, "timed out after %s s" % timeout
    if kind == "run" and SECRET_RE.search(out + err):
        return False, "output contains a secret key literal (not shown)"
    tail = redact((err.strip() or out.strip())).splitlines()[-8:]
    return code == 0, "\n".join(tail)


def check_text(label, text):
    """Rules on the prose and on literals: secret keys, images, raw HTML (P4, P5)."""
    fails = []
    for n, line in enumerate(text.splitlines(), 1):
        if SECRET_RE.search(line):
            fails.append(Result(False, "-", "%s:%d" % (label, n), "secret-key-literal"))
    for n, line in outside_fences(text):
        if MARKER_RE.match(line):
            continue
        if line.strip() and re.match(r"(?: {4}| {0,3}\t)", line):
            fails.append(Result(False, "-", "%s:%d" % (label, n), "indented-line"))
        prose = AUTOLINK_RE.sub("", CODE_SPAN_RE.sub("", line))
        if "![" in prose:
            fails.append(Result(False, "-", "%s:%d" % (label, n), "image"))
        if HTML_RE.search(prose):
            fails.append(Result(False, "-", "%s:%d" % (label, n), "raw-html"))
    return fails


def check_blocks(path, text, timeout):
    """Return (results, run_count, syntax_count) for one README."""
    label = readme_label(path)
    blocks, orphans, issues = parse_markdown(text)
    results, counts = check_text(label, text), {"run": 0, "syntax": 0}
    results += [Result(False, "-", "%s:%d" % (label, n), msg) for n, msg in issues]
    for block in blocks:
        lang, kind, problem = classify(block)
        where = "%s:%d" % (label, block.line)
        if problem == "skip":
            continue
        if problem:
            results.append(Result(False, lang, where, problem))
            continue
        counts[kind] += 1
        ok, tail = execute(block, lang, kind, timeout)
        results.append(Result(ok, lang, where, kind, "" if ok else tail))
    for line, value in orphans:
        problem = "orphan-marker" if value in MARKERS else "unknown-marker(%s)" % value
        results.append(Result(False, "-", "%s:%d" % (label, line), problem))
    return results, counts["run"], counts["syntax"]


def list_blocks(path, text):
    label = readme_label(path)
    blocks, orphans, _ = parse_markdown(text)
    for b in blocks:
        print("%-8s %s:%d marker=%s" % (b.lang or "-", label, b.line, b.marker or "-"))
    for line, value in orphans:
        print("%-8s %s:%d marker=%s (not above a block)" % ("-", label, line, value))


# ---------------------------------------------------------------- links

def tracked_files():
    out = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    return set(out.splitlines())


def slugify(heading):
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", heading)   # links and images keep their text
    text = re.sub(r"<[^>]+>", "", text)                          # inline html
    text = unicodedata.normalize("NFC", text).lower()
    text = re.sub(r"[^\w\- ]", "", text)                         # keep word chars (incl. _), - and space
    return text.replace(" ", "-")


def heading_slugs(text):
    """GitHub anchors of a Markdown text: duplicates get -1, -2; code fences are skipped."""
    seen, used = {}, set()
    for _, line in outside_fences(text):
        m = HEADING_RE.match(line)
        if not m:
            continue
        base = slug = slugify(m.group(1))
        while slug in used:
            seen[base] = seen.get(base, 0) + 1
            slug = "%s-%d" % (base, seen[base])
        used.add(slug)
    return used


def anchor_problem(target, anchor):
    """Return a message if `anchor` does not resolve in the Markdown file `target`, else None."""
    try:
        text = (ROOT / target).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return "cannot read %s (%s)" % (target, exc.__class__.__name__)
    if unquote(anchor) not in heading_slugs(text):       # exact, case-sensitive
        return "no heading with anchor #%s in %s" % (anchor, target)
    return None


def extract_links(text):
    """Return [(line, url)] for Markdown links outside code fences."""
    links = []
    for n, line in outside_fences(text):
        line = CODE_SPAN_RE.sub("", line)
        urls = INLINE_LINK_RE.findall(line) + AUTOLINK_RE.findall(line)
        ref = REF_LINK_RE.match(line)
        if ref:
            urls.append(ref.group(1))
        links += [(n, u) for u in urls]
    return links


def repo_urls(text):
    """Return [(line, url)] for every repository URL outside fences (links and bare URLs)."""
    found = []
    for n, line in outside_fences(text):
        for m in REPO_ANY_RE.finditer(line):
            if (n, m.group(0).rstrip(".,;:!?")) not in found:
                found.append((n, m.group(0).rstrip(".,;:!?")))
    return found


def target_anchor_problem(target, anchor, tracked):
    """Anchor on a tracked Markdown file, or on a folder (checked against its README.md)."""
    if target in tracked:
        return anchor_problem(target, anchor) if target.endswith(".md") else None
    readme = (target + "/" if target else "") + "README.md"
    if readme not in tracked:
        return "anchor on a folder without a tracked %s" % readme
    return anchor_problem(readme, anchor)


def repo_url_problems(where, url, tracked):
    if not url.startswith(REPO_PREFIX):
        return ["FAIL link %s %s: repository URLs use exactly %s" % (where, url, REPO_PREFIX)]
    rest = url[len(REPO_PREFIX):]
    if REPO_OTHER_RE.match(rest):
        return []
    m = REPO_BLOB_RE.match(rest)
    if not m:
        return ["FAIL link %s %s: use blob/main or tree/main" % (where, url)]
    target, anchor = unquote(m.group(1) or "").rstrip("/"), m.group(2)
    if target and target not in tracked and not any(f.startswith(target + "/") for f in tracked):
        return ["FAIL link %s %s: not a tracked file or folder" % (where, url)]
    if anchor:
        problem = target_anchor_problem(target, anchor, tracked)
        if problem:
            return ["FAIL link %s %s: %s" % (where, url, problem)]
    return []


def check_readme_links(path, text, tracked):
    """Links in a package README: absolute repository URLs only."""
    label, fails = readme_label(path), []
    for n, url in extract_links(text):
        where = "%s:%d" % (label, n)
        if url.startswith("#"):
            fails.append("FAIL link %s %s: in-page anchor (PyPI does not render heading ids)" % (where, url))
        elif not EXTERNAL_RE.match(url):
            fails.append("FAIL link %s %s: relative link (use an absolute repository URL)" % (where, url))
    for n, url in repo_urls(text):
        fails += repo_url_problems("%s:%d" % (label, n), url, tracked)
    return fails


BINDINGS_RE = re.compile(r"^bindings(?:/|$)", re.I)


def relative_problem(target, anchor, tracked):
    """Problem with a relative link into bindings/: it must be a tracked file or folder."""
    if target not in tracked and not any(f.startswith(target + "/") for f in tracked):
        return "not a tracked file or folder"
    return target_anchor_problem(target, anchor, tracked) if anchor else None


def check_relative_readme_links(tracked):
    """Relative links from any tracked .md into bindings/ (the READMEs): path tracked, anchor exact."""
    fails = []
    for md in sorted(f for f in tracked if f.endswith(".md")):
        try:
            text = (ROOT / md).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            fails.append("FAIL link %s: cannot read file (%s)" % (md, exc.__class__.__name__))
            continue
        for n, url in extract_links(text):
            if EXTERNAL_RE.match(url) or url.startswith("#"):
                continue
            ref, _, anchor = url.partition("#")
            target = posixpath.normpath(posixpath.join(posixpath.dirname(md), unquote(ref)))
            if BINDINGS_RE.match(target):
                problem = relative_problem(target, anchor, tracked)
                if problem:
                    fails.append("FAIL link %s:%d %s: %s" % (md, n, url, problem))
    return fails


def select_readmes(args):
    if args.readme:
        langs = args.lang or []
        return [(langs[0] if len(langs) == 1 else Path(p).resolve().parent.name, Path(p).resolve())
                for p in args.readme]
    return [(lang, ROOT / "bindings" / lang / "README.md") for lang in (args.lang or LANGS)]


def print_result(r):
    print("%s %s %s %s" % ("PASS" if r.ok else "FAIL", r.lang, r.where, r.kind))
    for line in r.detail.splitlines():
        print("    " + line)


def read_readme(path):
    try:
        return path.read_text(encoding="utf-8"), None
    except (OSError, UnicodeDecodeError) as exc:
        return None, "FAIL - %s unreadable (%s)" % (readme_label(path), exc.__class__.__name__)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Check the code blocks and links of the package READMEs (Contract 09).")
    ap.add_argument("--lang", action="append", choices=LANGS, help="limit block checks to these READMEs (repeatable)")
    ap.add_argument("--list", action="store_true", help="list the blocks found, run nothing")
    ap.add_argument("--readme", action="append", help=argparse.SUPPRESS)   # tests only: check this file instead
    ap.add_argument("--timeout", type=int, default=60, help=argparse.SUPPRESS)
    args = ap.parse_args(argv)

    failed, texts = False, {}
    readmes = select_readmes(args)
    for _, path in readmes:
        texts[path], problem = read_readme(path)
        if problem:
            print(problem)
            failed = True
    readmes = [(lang, path) for lang, path in readmes if texts[path] is not None]
    if args.list:
        for _, path in readmes:
            list_blocks(path, texts[path])
        return 1 if failed else 0

    missing = missing_installs({lang for lang, _ in readmes if lang in LANGS})
    if missing:
        print("\n".join(missing), file=sys.stderr)
        return 2

    summaries = []
    for _, path in readmes:
        results, n_run, n_syntax = check_blocks(path, texts[path], args.timeout)
        for r in results:
            print_result(r)
            failed |= not r.ok
        summaries.append("%s: %d run, %d syntax" % (readme_label(path), n_run, n_syntax))

    try:
        tracked = tracked_files()
    except (OSError, subprocess.CalledProcessError) as exc:
        print("FAIL - git ls-files failed (%s)" % exc.__class__.__name__)
        return 1
    link_fails = []
    if args.readme:
        sources = list(texts.items())
    else:
        sources = [(ROOT / "bindings" / l / "README.md", texts.get(ROOT / "bindings" / l / "README.md")) for l in LANGS]
    for path, text in sources:
        if text is None:
            text, problem = read_readme(path)
            if problem:
                print(problem)
                failed = True
                continue
        link_fails += check_readme_links(path, text, tracked)
    link_fails += check_relative_readme_links(tracked)
    for line in link_fails:
        print(line)
    failed |= bool(link_fails)

    print("\n".join(summaries))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

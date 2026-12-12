"""Tests for scripts/check-readme-examples.py (Contract 09, P5). Standard library only."""
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parent.parent / "check-readme-examples.py"
spec = importlib.util.spec_from_file_location("check_readme_examples", SCRIPT)
checker = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = checker
spec.loader.exec_module(checker)

OK = {
    "python": 'from xwing_hpke import Keyring, SecretKey\nring = Keyring([SecretKey.generate()])\n'
              't = ring.encrypt_text(b"hi", aad=["a"], context="c")\n'
              'assert ring.decrypt_text(t, aad=["a"], context="c") == b"hi"\n',
    "node": 'import { Keyring, SecretKey } from "xwing-hpke";\nimport assert from "node:assert";\n'
            'const ring = new Keyring([SecretKey.generate()]);\n'
            'const t = ring.encryptJson({ a: 1 }, ["p"], "c");\n'
            'assert.deepEqual(ring.decryptJson(t, ["p"], "c"), { a: 1 });\n',
    "ruby": 'require "xwing_hpke"\nring = XWingHPKE::Keyring.new([XWingHPKE::SecretKey.generate])\n'
            'b = ring.seal("hello", ["i", 7], "billing")\nraise "bad" unless ring.open(b, ["i", 7], "billing") == "hello"\n',
}
FENCE_LANG = {"python": "python", "node": "js", "ruby": "ruby"}
BROKEN = {"python": "def (:\n", "node": "const = ;\n", "ruby": "def x(\n"}
RUN, SYN = "<!-- check: run -->", "<!-- check: syntax -->"


def block(marker, lang, code):
    return "%s\n```%s\n%s```\n" % (marker, lang, code)


class CliCase(unittest.TestCase):
    """Runs the script on fixture README files in a temp dir."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="readme-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def cli(self, text, lang="python", *extra, name="README.md"):
        folder = self.tmp / lang
        folder.mkdir(exist_ok=True)
        (folder / name).write_text(text, encoding="utf-8")
        return self.cli_path(folder / name, *extra)

    def cli_path(self, path, *extra):
        p = subprocess.run([sys.executable, str(SCRIPT), "--readme", str(path), *extra],
                           capture_output=True, text=True, timeout=120)
        return p.returncode, p.stdout + p.stderr

    def assertFails(self, text, needle, lang="python", *extra):
        code, out = self.cli(text, lang, *extra)
        self.assertEqual(code, 1, out)
        self.assertIn(needle, out)
        self.assertNotIn("Traceback", out)
        return out


class PassingBlocks(CliCase):
    def test_run_and_syntax_pass_in_every_language(self):
        for lang in ("python", "node", "ruby"):
            with self.subTest(lang=lang):
                text = "# t\n\n" + block(RUN, FENCE_LANG[lang], OK[lang]) + "\n" + block(SYN, FENCE_LANG[lang], OK[lang])
                code, out = self.cli(text, lang)
                self.assertEqual(code, 0, out)
                self.assertEqual(out.count("PASS %s" % lang), 2, out)
                self.assertIn("1 run, 1 syntax", out)

    def test_tilde_fences_shell_blocks_and_nested_backticks(self):
        text = ("# t\n\n" + RUN + "\n~~~python\n" + OK["python"] + "~~~\n\n```sh\nnot executed\n```\n\n"
                "````sh\n```python\nnot a block\n```\n````\n")
        code, out = self.cli(text)
        self.assertEqual(code, 0, out)
        self.assertIn("1 run, 0 syntax", out)

    def test_list_runs_nothing(self):
        code, out = self.cli("# t\n\n" + block(RUN, "python", "raise SystemExit(1)\n"), "python", "--list")
        self.assertEqual(code, 0, out)
        self.assertIn("marker=run", out)


class BlockFailures(CliCase):
    def test_unmarked_block(self):
        self.assertFails("# t\n```python\nprint(1)\n```\n", "FAIL python")
        self.assertFails("# t\n```python\nprint(1)\n```\n", "unmarked")

    def test_orphan_marker(self):
        self.assertFails("# t\n" + RUN + "\n\ntext\n", "orphan-marker")

    def test_marker_two_lines_above(self):
        out = self.assertFails("# t\n" + RUN + "\n\n```python\nassert False\n```\n", "orphan-marker")
        self.assertIn("unmarked", out)

    def test_unknown_marker(self):
        self.assertFails("# t\n<!-- check: maybe -->\n```python\npass\n```\n", "unknown-marker(maybe)")

    def test_block_without_language(self):
        self.assertFails("# t\n```\nplain\n```\n", "no-language")

    def test_only_sh_is_unchecked(self):
        for lang in ("text", "bash", "shell", "console"):
            with self.subTest(lang=lang):
                self.assertFails("# t\n```%s\nexit 1\n```\n" % lang, "unmarked")
                self.assertFails("# t\n" + RUN + "\n```%s\nexit 1\n```\n" % lang, "unsupported-language")

    def test_marker_on_shell_block(self):
        self.assertFails("# t\n" + RUN + "\n```sh\nls\n```\n", "marker-on-shell-block")

    def test_failing_run_shows_stderr_tail(self):
        out = self.assertFails("# t\n" + block(RUN, "python", 'import sys\nprint("boom", file=sys.stderr)\nsys.exit(3)\n'), "FAIL python")
        self.assertIn("boom", out)

    def test_syntax_error_in_every_language(self):
        for lang in ("python", "node", "ruby"):
            with self.subTest(lang=lang):
                self.assertFails("# t\n" + block(SYN, FENCE_LANG[lang], BROKEN[lang]), "FAIL %s" % lang, lang)

    def test_timeout(self):
        out = self.assertFails("# t\n" + block(RUN, "python", "import time\ntime.sleep(30)\n"), "timed out", "python", "--timeout", "2")
        self.assertIn("FAIL python", out)

    def test_run_block_without_proof_still_runs_only(self):
        # the checker runs programs; whether they assert is a review matter, so exit 0 passes
        code, out = self.cli("# t\n" + block(RUN, "python", 'print("hi")\n'))
        self.assertEqual(code, 0, out)

    def test_detached_child_is_killed_after_a_pass(self):
        pidfile = self.tmp / "child.pid"
        code_text = ("import subprocess, sys\n"
                     "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'],\n"
                     "                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=False)\n"
                     "open(%r, 'w').write(str(p.pid))\n" % str(pidfile))
        code, out = self.cli("# t\n" + block(RUN, "python", code_text))
        self.assertEqual(code, 0, out)
        pid = int(pidfile.read_text())
        for _ in range(50):
            try:
                os.kill(pid, 0)
                try:   # a zombie still answers signal 0; check its state
                    state = Path("/proc/%d/stat" % pid).read_text().split(")")[-1].split()[0]
                except OSError:
                    break
                if state == "Z":
                    break
            except ProcessLookupError:
                break
            time.sleep(0.1)
        else:
            os.kill(pid, 9)
            self.fail("child process survived the PASS")


class TextRules(CliCase):
    def test_indented_fence(self):
        self.assertFails("# t\n\n- item\n\n    ```python\n    assert False\n    ```\n", "fence-not-at-column-0")

    def test_fence_in_blockquote(self):
        self.assertFails("# t\n\n> ```js\n> process.exit(1)\n> ```\n", "fence-not-at-column-0")

    def test_indented_lines_outside_fences(self):
        self.assertFails("# t\n\n    indented code block\n", "indented-line")
        self.assertFails("# t\n\n\ttab indented\n", "indented-line")
        self.assertFails("# t\n\n- item\n    - nested\n", "indented-line")
        for lead in ("  \t", " \t", "   \t"):
            with self.subTest(lead=repr(lead)):
                self.assertFails("# t\n\n%scode\n" % lead, "indented-line")
        code, out = self.cli("# t\n\n- item\n  - two spaces ok\n\n```sh\n    indented inside a fence ok\n```\n")
        self.assertEqual(code, 0, out)

    def test_secret_literal_anywhere(self):
        key = "pqe1sk:" + "A" * 40
        self.assertFails("# t\n\nKey %s here\n" % key, "secret-key-literal")
        self.assertFails("# t\n\n```sh\nexport K=%s\n```\n" % key, "secret-key-literal")
        code, out = self.cli("# t\n\nThe prefix `pqe1sk:` and pqe1sk:short are fine\n")
        self.assertEqual(code, 0, out)

    def test_secret_in_run_output_is_failed_and_not_echoed(self):
        out = self.assertFails("# t\n" + block(RUN, "python", 'print("pqe1sk:" + "B" * 40)\n'), "secret key literal")
        self.assertNotIn("B" * 20, out)

    def test_image(self):
        self.assertFails("# t\n\n![badge](https://example.com/x.svg)\n", "image")
        code, out = self.cli("# t\n\nCode `![x](y)` is fine\n")
        self.assertEqual(code, 0, out)

    def test_raw_html(self):
        self.assertFails("# t\n\n<details><summary>x</summary></details>\n", "raw-html")
        self.assertFails("# t\n\n<!-- a comment -->\n", "raw-html")
        code, out = self.cli("# t\n\nAuto <https://example.com/x> and `<b>` are fine\n\n" + block(SYN, "python", "x = 1\n"))
        self.assertEqual(code, 0, out)

    def test_missing_file_is_a_fail_line(self):
        code, out = self.cli_path(self.tmp / "python" / "nope" / "README.md")
        self.assertEqual(code, 1, out)
        self.assertIn("FAIL - ", out)
        self.assertIn("unreadable", out)
        self.assertNotIn("Traceback", out)

    def test_unreadable_encoding_is_a_fail_line(self):
        folder = self.tmp / "python"
        folder.mkdir()
        (folder / "README.md").write_bytes(b"\xff\xfe\x00bad")
        code, out = self.cli_path(folder / "README.md")
        self.assertEqual(code, 1, out)
        self.assertNotIn("Traceback", out)


class LinkRules(CliCase):
    BASE = "https://github.com/0xV8/xwing-hpke"

    def link_text(self, *urls):
        return "# t\n\n" + "\n".join("[l](%s)" % u for u in urls) + "\n"

    def test_valid_links_pass(self):
        code, out = self.cli(self.link_text(
            self.BASE, self.BASE + "/issues", self.BASE + "/security/advisories/new",
            self.BASE + "/blob/main/CONTRIBUTING.md", self.BASE + "/tree/main/docs/architecture",
            self.BASE + "/blob/main/README.md#documentation", "https://example.com/x"))
        self.assertEqual(code, 0, out)

    def test_missing_path_and_anchor(self):
        self.assertFails(self.link_text(self.BASE + "/blob/main/docs/nope.md"), "not a tracked file or folder")
        self.assertFails(self.link_text(self.BASE + "/blob/main/README.md#no-such-heading"), "no heading with anchor")

    def test_anchor_is_case_sensitive(self):
        self.assertFails(self.link_text(self.BASE + "/blob/main/README.md#Documentation"), "no heading with anchor")

    def test_relative_and_in_page_links(self):
        self.assertFails(self.link_text("../../CONTRIBUTING.md"), "relative link")
        self.assertFails(self.link_text("#t"), "in-page anchor")

    def test_wrong_branch_scheme_and_spelling(self):
        for url in (self.BASE + "/blob/master/README.md", "http://github.com/0xV8/xwing-hpke/blob/main/README.md",
                    "https://github.com/0xv8/xwing-hpke/blob/main/README.md", "github.com/0xV8/xwing-hpke/blob/main/README.md"):
            with self.subTest(url=url):
                self.assertFails(self.link_text(url), "FAIL link")

    def test_bare_url_is_checked(self):
        self.assertFails("# t\n\nSee " + self.BASE + "/blob/main/docs/nope.md for more.\n", "not a tracked file or folder")

    def test_urls_in_fences_are_ignored(self):
        code, out = self.cli("# t\n\n```sh\ngit clone " + self.BASE + "/blob/main/nope\n```\n")
        self.assertEqual(code, 0, out)


class LinkFunctions(unittest.TestCase):
    """Relative-link rules, on a temporary tree standing in for the repository."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="readme-tree-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        (self.root / "bindings/python").mkdir(parents=True)
        (self.root / "bindings/python/README.md").write_text("# T\n\n## Install\n\n## Install\n\n```\n# not a heading\n```\n")
        patcher = mock.patch.object(checker, "ROOT", self.root)
        patcher.start()
        self.addCleanup(patcher.stop)

    def write(self, name, text):
        (self.root / name).write_text(text)
        return name

    def run_rel(self, text, tracked_extra=()):
        md = self.write("doc.md", text)
        tracked = {md, "bindings/python/README.md", *tracked_extra}
        return checker.check_relative_readme_links(tracked)

    def test_valid_and_duplicate_heading_anchors(self):
        self.assertEqual(self.run_rel("[a](bindings/python/README.md#install) [b](bindings/python/README.md#install-1)\n"), [])

    def test_missing_anchor_and_heading_in_fence(self):
        self.assertIn("no heading", self.run_rel("[a](bindings/python/README.md#nope)\n")[0])
        self.assertIn("no heading", self.run_rel("[a](bindings/python/README.md#not-a-heading)\n")[0])

    def test_case_sensitive(self):
        self.assertIn("no heading", self.run_rel("[a](bindings/python/README.md#Install)\n")[0])

    def test_misspelled_or_untracked_readme_path(self):
        for url in ("bindings/python/READ.md#install", "bindings/Python/README.md#install",
                    "bindings/python/readme.md#install", "bindings/node/README.md#install"):
            with self.subTest(url=url):
                out = self.run_rel("[a](%s)\n" % url)
                self.assertEqual(len(out), 1, out)
                self.assertIn("not a tracked file", out[0])

    def test_relative_links_into_bindings_need_a_tracked_target(self):
        (self.root / "bindings/python/sub").mkdir()
        for url in ("bindings/python/README#install", "bindings/python/README.mdx", "bindings/python/README.mdx#install",
                    "bindings/nope/", "BINDINGS/python/README.md#install"):
            with self.subTest(url=url):
                out = self.run_rel("[a](%s)\n" % url)
                self.assertEqual(len(out), 1, out)
                self.assertIn("not a tracked file or folder", out[0])

    def test_relative_link_with_dotdot_and_folder(self):
        (self.root / "docs").mkdir()
        (self.root / "docs/d.md").write_text("[a](../bindings/python/README#install) [b](../bindings/python/#install)\n")
        out = checker.check_relative_readme_links({"docs/d.md", "bindings/python/README.md"})
        self.assertEqual(len(out), 1, out)
        self.assertIn("README#install", out[0])      # the folder link resolves; the extensionless file does not

    def test_folder_anchor_is_checked_against_its_readme(self):
        self.assertEqual(self.run_rel("[a](bindings/python/#install)\n"), [])
        out = self.run_rel("[a](bindings/python/#nope)\n")
        self.assertIn("no heading", out[0])
        (self.root / "bindings/node").mkdir()
        out = self.run_rel("[a](bindings/node/#install)\n", ("bindings/node/x.txt",))
        self.assertIn("without a tracked bindings/node/README.md", out[0])

    def test_absolute_tree_anchor_on_folder(self):
        tracked = {"bindings/python/README.md", "bindings/node/x.txt"}
        url = "https://github.com/0xV8/xwing-hpke/tree/main/"
        self.assertEqual(checker.repo_url_problems("w", url + "bindings/python#install", tracked), [])
        self.assertIn("no heading", checker.repo_url_problems("w", url + "bindings/python#nope", tracked)[0])
        self.assertIn("without a tracked", checker.repo_url_problems("w", url + "bindings/node#install", tracked)[0])

    def test_anchor_checked_only_on_markdown_targets(self):
        self.assertEqual(self.run_rel("[a](bindings/python/data.json#whatever)\n", ("bindings/python/data.json",)), [])

    def test_missing_path_with_readme_shape_fails(self):
        out = self.run_rel("[a](bindings/Python/README.md#install)\n")
        self.assertIn("not a tracked file", out[0])

    def test_unreadable_tracked_file_is_a_fail_line(self):
        out = checker.check_relative_readme_links({"gone.md"})
        self.assertIn("cannot read file", out[0])

    def test_slugs(self):
        self.assertEqual(checker.slugify("Where the middleware goes in the stack"), "where-the-middleware-goes-in-the-stack")
        self.assertEqual(checker.slugify("`ActiveRecord` & [Rails](http://x)"), "activerecord--rails")
        self.assertEqual(checker.slugify("Keys_and rotation!"), "keys_and-rotation")


class MissingInstall(unittest.TestCase):
    def test_exit_2_with_instructions(self):
        tmp = Path(tempfile.mkdtemp(prefix="readme-noinstall-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        (tmp / "scripts").mkdir()
        shutil.copy(SCRIPT, tmp / "scripts" / SCRIPT.name)
        (tmp / "bindings/python").mkdir(parents=True)
        (tmp / "bindings/python/README.md").write_text("# t\n")
        p = subprocess.run([sys.executable, str(tmp / "scripts" / SCRIPT.name), "--lang", "python"],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertIn("run e2e/run.sh first", p.stderr)


if __name__ == "__main__":
    unittest.main()

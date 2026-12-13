"""Tests for scripts/check-dco.py (Contract 10, C6). Real git repositories, standard library only."""
import contextlib
import importlib.util
import io
import os
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "check-dco.py"
spec = importlib.util.spec_from_file_location("check_dco", SCRIPT)
dco = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = dco
spec.loader.exec_module(dco)

ALICE = ("Alice Dev", "alice@example.test")


class Repo:
    """A throwaway git repository in a temp dir; never touches the real configuration."""

    def __init__(self, path):
        self.path = path
        self.env = {
            **os.environ,
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_SYSTEM": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
        }
        self.git("init", "-q", "-b", "main")
        self.git("config", "commit.gpgsign", "false")
        self.n = 0

    def git(self, *args, env=None):
        done = subprocess.run(["git", *args], cwd=self.path, env={**self.env, **(env or {})},
                              capture_output=True, text=True, check=True)
        return done.stdout.strip()

    def commit(self, message, author=ALICE, signoff=None, extra=(), config=()):
        """Commit a new file. `signoff` is the trailer value, or None for no trailer."""
        self.n += 1
        (Path(self.path) / ("f%d.txt" % self.n)).write_text(str(self.n))
        self.git("add", ".")
        if signoff is not None:
            message += "\n\nSigned-off-by: %s" % signoff
        env = {"GIT_AUTHOR_NAME": author[0], "GIT_AUTHOR_EMAIL": author[1],
               "GIT_COMMITTER_NAME": author[0], "GIT_COMMITTER_EMAIL": author[1]}
        flags = [arg for c in config for arg in ("-c", c)]
        self.git(*flags, "commit", "-q", "-m", message, *extra, env=env)
        return self.git("rev-parse", "HEAD")

    def signed(self, message, author=ALICE):
        return self.commit(message, author, "%s <%s>" % author)


class DcoCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = Repo(tmp.name)
        self.base = self.repo.signed("base")

    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = dco.main(list(argv), cwd=self.repo.path)
        return code, out.getvalue(), err.getvalue()

    def test_signed_commit_passes(self):
        self.repo.signed("add feature")
        code, out, _ = self.run_main(self.base, "HEAD")
        self.assertEqual(code, 0)
        self.assertIn("passed for 1 commit", out)

    def test_missing_signoff_fails_with_fix(self):
        sha = self.repo.commit("no signoff here")
        code, out, _ = self.run_main(self.base, "HEAD")
        self.assertEqual(code, 1)
        self.assertIn(sha[:10], out)
        self.assertIn("no signoff here", out)
        self.assertIn("no Signed-off-by line", out)
        self.assertIn("git rebase --signoff " + self.base, out)
        self.assertIn("force-push", out)

    def test_other_trailer_is_not_a_signoff(self):
        self.repo.commit("reviewed\n\nReviewed-by: Bob <bob@example.test>")
        code, out, _ = self.run_main(self.base, "HEAD")
        self.assertEqual(code, 1)
        self.assertIn("no Signed-off-by line", out)

    def test_name_mismatch_fails(self):
        self.repo.commit("wrong name", signoff="Mallory <alice@example.test>")
        code, out, _ = self.run_main(self.base, "HEAD")
        self.assertEqual(code, 1)
        self.assertIn("does not match the author Alice Dev <alice@example.test>", out)

    def test_email_mismatch_fails(self):
        self.repo.commit("wrong email", signoff="Alice Dev <other@example.test>")
        code, out, _ = self.run_main(self.base, "HEAD")
        self.assertEqual(code, 1)
        self.assertIn("Alice Dev <other@example.test>", out)

    def test_extra_signoff_by_author_is_accepted(self):
        self.repo.commit("co-signed\n\nSigned-off-by: Bob <bob@example.test>\n"
                         "Signed-off-by: Alice Dev <alice@example.test>")
        self.assertEqual(self.run_main(self.base, "HEAD")[0], 0)

    def test_merge_commit_is_skipped(self):
        self.repo.git("checkout", "-q", "-b", "side")
        self.repo.signed("side work")
        self.repo.git("checkout", "-q", "main")
        self.repo.signed("main work")
        self.repo.git("merge", "-q", "--no-ff", "-m", "merge without signoff", "side",
                      env={"GIT_AUTHOR_NAME": ALICE[0], "GIT_AUTHOR_EMAIL": ALICE[1],
                           "GIT_COMMITTER_NAME": ALICE[0], "GIT_COMMITTER_EMAIL": ALICE[1]})
        code, out, _ = self.run_main(self.base, "HEAD")
        self.assertEqual(code, 0)
        self.assertIn("passed for 2 commit", out)

    def test_lowercase_trailer_key_is_accepted(self):
        self.repo.commit("lower\n\nsigned-off-by: Alice Dev <alice@example.test>")
        self.assertEqual(self.run_main(self.base, "HEAD")[0], 0)

    def test_signoff_in_body_is_not_a_trailer(self):
        self.repo.commit("body\n\nSigned-off-by: Alice Dev <alice@example.test>\n\nMore text follows.")
        code, out, _ = self.run_main(self.base, "HEAD")
        self.assertEqual(code, 1)
        self.assertIn("no Signed-off-by line", out)

    def test_show_signature_config_does_not_break_parsing(self):
        """An SSH-signed commit with log.showSignature=true must still parse."""
        with tempfile.TemporaryDirectory() as keys:
            key = os.path.join(keys, "key")
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key],
                           check=True, capture_output=True)
            self.repo.git("config", "log.showSignature", "true")
            self.repo.commit("signed commit", signoff="%s <%s>" % ALICE,
                             extra=("-S",), config=("gpg.format=ssh", "user.signingkey=" + key))
            self.assertIn("gpgsig", self.repo.git("cat-file", "commit", "HEAD"))
            code, out, _ = self.run_main(self.base, "HEAD")
        self.assertEqual(code, 0)
        self.assertIn("passed for 1 commit", out)

    def test_empty_range_passes(self):
        code, out, _ = self.run_main("HEAD", "HEAD")
        self.assertEqual(code, 0)
        self.assertIn("passed for 0 commit", out)

    def test_several_commits_one_bad(self):
        self.repo.signed("good one")
        bad = self.repo.commit("bad one")
        self.repo.signed("good two", author=("Carol", "carol@example.test"))
        code, out, _ = self.run_main(self.base, "HEAD")
        self.assertEqual(code, 1)
        self.assertEqual(out.count("no Signed-off-by line"), 1)
        self.assertIn(bad[:10], out)
        self.assertIn("1 of 3 commit(s) fail", out)

    def test_bad_arguments(self):
        for argv in ([], ["only-one"], ["a", "b", "c"], ["", "HEAD"], ["HEAD", ""]):
            with self.subTest(argv=argv):
                code, out, err = self.run_main(*argv)
                self.assertEqual(code, 2)
                self.assertIn("usage:", err)
                self.assertEqual(out, "")

    def test_bad_revision(self):
        for argv in (("no-such-rev", "HEAD"), (self.base, "no-such-rev")):
            with self.subTest(argv=argv):
                code, _, err = self.run_main(*argv)
                self.assertEqual(code, 2)
                self.assertIn("check-dco:", err)
                self.assertIn("git rev-parse failed", err)

    def test_git_missing_in_process(self):
        with tempfile.TemporaryDirectory() as empty:
            saved = os.environ["PATH"]
            os.environ["PATH"] = empty
            self.addCleanup(os.environ.__setitem__, "PATH", saved)
            code, _, err = self.run_main("a", "b")
        self.assertEqual(code, 2)
        self.assertIn("cannot run git", err)

    def test_not_a_repository(self):
        with tempfile.TemporaryDirectory() as empty:
            env = {**self.repo.env, "GIT_CEILING_DIRECTORIES": os.path.dirname(empty)}
            done = subprocess.run([sys.executable, str(SCRIPT), "a", "b"], cwd=empty, env=env,
                                  capture_output=True, text=True)
        self.assertEqual(done.returncode, 2)
        self.assertIn("check-dco:", done.stderr)


class CommandLineCase(unittest.TestCase):
    """The script as a command: exit status through a real process."""

    def test_script_runs_as_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Repo(tmp)
            base = repo.signed("base")
            repo.commit("unsigned")
            done = subprocess.run([sys.executable, str(SCRIPT), base, "HEAD"], cwd=tmp,
                                  env=repo.env, capture_output=True, text=True)
            self.assertEqual(done.returncode, 1)
            self.assertIn("git rebase --signoff", done.stdout)
            done = subprocess.run([sys.executable, str(SCRIPT)], cwd=tmp, env=repo.env,
                                  capture_output=True, text=True)
            self.assertEqual(done.returncode, 2)

    def test_git_missing_from_path(self):
        with tempfile.TemporaryDirectory() as empty:
            done = subprocess.run([sys.executable, str(SCRIPT), "a", "b"], cwd=empty,
                                  env={"PATH": empty}, capture_output=True, text=True)
        self.assertEqual(done.returncode, 2)
        self.assertIn("cannot run git", done.stderr)

    def test_main_guard_in_process(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Repo(tmp)
            base = repo.signed("base")
            old = os.getcwd()
            os.chdir(tmp)
            self.addCleanup(os.chdir, old)
            saved = sys.argv
            sys.argv = [str(SCRIPT), base, "HEAD"]
            self.addCleanup(setattr, sys, "argv", saved)
            with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as ctx:
                runpy.run_path(str(SCRIPT), run_name="__main__")
            self.assertEqual(ctx.exception.code, 0)


if __name__ == "__main__":
    unittest.main()

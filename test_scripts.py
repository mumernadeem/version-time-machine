"""Tests for the shell scripts, with small stand-ins for the programs that they call: python3 -m unittest"""
import os
import pathlib
import shutil
import subprocess
import tempfile
import time
import unittest

HERE = pathlib.Path(__file__).resolve().parent
NOT_ROOT = 'echo "Permission denied (you must be root)" >&2\nexit 4'


@unittest.skipUnless(shutil.which("sh") and shutil.which("git"), "needs sh and git")
class Scripts(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder, self.tools = pathlib.Path(folder.name) / "server", pathlib.Path(folder.name) / "tools"
        self.folder.mkdir()
        self.tools.mkdir()
        self.env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")} | {
            "PATH": f"{self.tools}{os.pathsep}{os.environ['PATH']}", "HOME": folder.name, "XDG_CONFIG_HOME": folder.name,
            "GIT_CONFIG_NOSYSTEM": "1"}
        for role in ("AUTHOR", "COMMITTER"):
            self.env |= {f"GIT_{role}_NAME": "Server", f"GIT_{role}_EMAIL": "server@example.invalid"}

    def tool(self, name, text):
        path = self.tools / name
        path.write_text(f"#!/bin/sh\n{text}\n", encoding="utf-8", newline="\n")
        path.chmod(0o755)

    def start(self, script, *arguments, **env):
        shutil.copy(HERE / script, self.folder)
        done = subprocess.run(["sh", pathlib.Path(script).name, *arguments], cwd=self.folder, env={**self.env, **env}, capture_output=True,
                              text=True, encoding="utf-8", errors="replace")
        return done.returncode, done.stdout + done.stderr

    def git(self, *arguments):
        return subprocess.run(["git", *arguments], cwd=self.folder, env=self.env, capture_output=True, text=True, check=True).stdout

    def record(self, **env):
        """Run daily.sh. Return its exit code, what it says and what it tells the alert service."""
        self.tool("flock", "exit 0")
        self.tool("python3", "mkdir -p data/daily && date +%s%N > data/daily/$$.csv")
        self.tool("curl", 'for last; do :; done; echo "$last" >> ../told.txt')
        (self.folder / "alert_url.txt").write_text("https://alarm.example/x\n", encoding="utf-8")
        told = self.folder.parent / "told.txt"
        told.unlink(missing_ok=True)
        return (*self.start("daily.sh", **env), told.read_text(encoding="utf-8").strip())

    def test_a_recording_is_saved_in_git(self):
        self.assertEqual(self.record(), (0, "", "https://alarm.example/x/0"))  # without Git, the files are enough
        self.git("init", "-q")
        self.assertEqual(self.record(), (0, "", "https://alarm.example/x/0"))
        self.assertRegex(self.git("log", "--format=%s"), r"^Recording \d{4}-\d\d-\d\dT\d\d:\d\dZ\n$")
        self.assertEqual(self.git("status", "--short", "data/daily"), "")
        self.left_behind("index.lock")  # the server went off while Git worked
        self.assertEqual(self.record(), (0, "", "https://alarm.example/x/0"))
        self.assertEqual(self.git("rev-list", "--count", "HEAD"), "2\n")

    def left_behind(self, name, minutes=11):
        path = self.folder / ".git" / name
        path.touch()
        os.utime(path, (time.time() - minutes * 60,) * 2)

    def test_a_new_lock_of_git_belongs_to_somebody(self):
        self.git("init", "-q")
        self.left_behind("index.lock", minutes=5)
        self.assertEqual(self.record()[0], 1)
        self.assertTrue((self.folder / ".git" / "index.lock").exists())

    def test_an_alarm_if_git_does_not_work(self):
        """The recording was not saved in Git, but the alert service heard that everything was fine."""
        self.git("init", "-q")
        for reason, env in (("dubious ownership", {"GIT_TEST_ASSUME_DIFFERENT_OWNER": "1"}), ("not a git repository", {})):
            if not env:
                (self.folder / ".git" / "HEAD").write_text("", encoding="utf-8")  # as after a power cut
            code, text, told = self.record(**env)
            self.assertEqual((code, told), (1, "https://alarm.example/x/1"))
            self.assertIn(reason, text)
            self.assertIn("Git does not work here. The recording is saved on this server, but not in Git.", text)
            self.assertLess(text.count("\n"), 12)  # without the long help of Git

    def hour(self, *read, **env):
        """Run hourly.sh while describe.py reads these contents. Return its exit code, what it says and what is on GitHub then."""
        self.tool("python3", f"""mkdir -p data/seen data/inside data/renovate renovate data/cache/builds/layers data/cache/fixes
date +%s%N > data/seen/x.json; touch data/inside/x data/renovate/x renovate/x data/cache/fixes/list.json data/cache/builds/layers/part.json
for name in {' '.join(read)}; do [ -e data/cache/builds/$name.json ] || echo $name > data/cache/builds/$name.json; done""")
        code, text = self.start("hourly.sh", **env)
        kept = self.git("ls-remote", "origin", "contents") and self.git(
            "-C", str(self.github), "ls-tree", "-r", "--name-only", "contents").split()
        return code, text, [pathlib.PurePosixPath(path).stem for path in kept]

    def new_server(self, name):
        self.folder = self.folder.parent / name
        subprocess.run(["git", "clone", "-q", str(self.github), str(self.folder)], env=self.env, check=True)

    def at_github(self):
        """An empty repository and the first server, which uploads to it."""
        for name in ("flock", "sleep"):
            self.tool(name, "exit 0")
        self.github = self.folder.parent / "github"
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(self.github)], env=self.env, check=True)
        self.git("init", "-q", "-b", "main")
        self.git("remote", "add", "origin", str(self.github))
        shutil.copy(HERE / ".gitignore", self.folder)
        self.git("add", ".gitignore")
        self.git("commit", "-q", "-m", "Start")
        self.git("push", "-q", "origin", "main")

    def test_what_we_read_is_also_on_github(self):
        self.at_github()
        self.assertEqual(self.hour("one"), (0, "", ["one"]))
        first = self.git("rev-parse", "contents")
        self.assertEqual(self.hour(), (0, "", ["one"]))
        self.assertEqual(self.git("rev-parse", "contents"), first)  # nothing new, so no new commit
        self.assertEqual(self.hour("two"), (0, "", ["one", "two"]))
        self.assertEqual(self.git("rev-parse", "contents^"), first)
        # The other files know nothing about it, and the other way round.
        self.assertEqual(self.git("ls-tree", "-r", "--name-only", "origin/main").split(),
                         [".gitignore", "data/inside/x", "data/renovate/x", "data/seen/x.json", "renovate/x"])
        self.assertEqual(self.git("status", "--short"), "?? hourly.sh\n")
        for name in ("index.lock", "refs/heads/contents.lock"):
            self.left_behind(name)
        self.assertEqual(self.hour("three"), (0, "", ["one", "three", "two"]))

    def test_an_hour_without_anything_to_read(self):
        self.at_github()
        self.tool("python3", "mkdir -p data/seen data/inside data/renovate renovate; touch data/seen/x data/inside/x data/renovate/x renovate/x")
        self.assertEqual(self.start("hourly.sh"), (0, ""))
        self.assertEqual(self.git("ls-remote", "origin", "contents"), "")

    def test_a_new_server_gets_back_what_the_old_one_read(self):
        self.at_github()
        self.hour("one", "two")
        self.new_server("second")
        (self.folder / "data/cache/builds").mkdir(parents=True)
        (self.folder / "data/cache/builds/one.json").touch()  # the disk was full, or the server went off
        self.assertEqual(self.hour("three"), (0, "", ["one", "three", "two"]))
        self.assertEqual((self.folder / "data/cache/builds/one.json").read_text(encoding="utf-8"), "one\n")
        # What a server has read itself stays as it is.
        (self.folder / "data/cache/builds/one.json").write_text("better\n", encoding="utf-8", newline="\n")
        self.assertEqual(self.hour(), (0, "", ["one", "three", "two"]))
        self.assertEqual(self.git("show", "origin/contents:data/cache/builds/one.json"), "better\n")

    def test_no_file_ever_leaves_the_branch(self):
        """Files get lost here while the script works, or the disk is full and they do not come back."""
        self.at_github()
        self.hour("one", "two")
        self.tool("python3", "rm -f data/cache/builds/*.json; echo three > data/cache/builds/three.json; exit 0")
        self.assertEqual(self.start("hourly.sh"), (0, ""))
        self.assertEqual(self.hour(), (0, "", ["one", "three", "two"]))
        self.assertEqual((self.folder / "data/cache/builds/two.json").read_text(encoding="utf-8"), "two\n")

    def test_the_contents_arrive_later_if_github_was_silent(self):
        self.at_github()
        self.hour("one")
        self.new_server("second")
        self.git("remote", "set-url", "origin", str(self.folder / "nothing"))
        self.tool("python3", "mkdir -p data/cache/builds; echo two > data/cache/builds/two.json; exit 0")
        code, text = self.start("hourly.sh")
        self.assertEqual(code, 1)
        self.assertIn("What we read inside the versions is saved here, but not on GitHub.\n", text)
        self.git("remote", "set-url", "origin", str(self.github))
        self.assertEqual(self.hour(), (0, "", ["one", "two"]))

    def test_an_alarm_if_github_refuses_only_the_contents(self):
        """GitHub refuses files that look like a password. Then the other files must still arrive."""
        self.at_github()
        hook = self.github / "hooks" / "update"
        hook.parent.mkdir(exist_ok=True)
        hook.write_text('#!/bin/sh\n[ "$1" != refs/heads/contents ]\n', encoding="utf-8", newline="\n")
        hook.chmod(0o755)
        code, text, kept = self.hour("one")
        self.assertEqual((code, kept), (1, []))
        self.assertIn("What we read inside the versions is saved here, but not on GitHub.\n", text)
        self.assertEqual(self.git("rev-parse", "HEAD"), self.git("-C", str(self.github), "rev-parse", "main"))
        # One short fault is no alarm.
        hook.write_text('#!/bin/sh\n[ "$1" != refs/heads/contents ] || rm again 2>/dev/null || { touch again; exit 1; }\n',
                        encoding="utf-8", newline="\n")
        code, text, kept = self.hour("two")
        self.assertEqual((code, kept), (0, ["one", "two"]))

    def test_a_forgotten_word_is_no_successful_check(self):
        code, text = self.start("setup/check.sh", "100.64.0.1")
        self.assertEqual((code, text), (1, "Write server or agent first, and then the addresses.\n"))

    def test_the_rules_of_the_firewall_can_be_removed_only_by_root(self):
        for answer, expected in ((NOT_ROOT, 1), ('case " $* " in *" -C "*|*" -F "*) exit 1 ;; esac', 0)):
            for name in ("iptables", "ip6tables"):
                self.tool(name, answer)
            code, text = self.start("setup/firewall.sh", "remove")
            self.assertEqual((code, "you must be root" in text), (expected, bool(expected)))


if __name__ == "__main__":
    unittest.main()

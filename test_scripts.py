"""Tests for the shell scripts, with small stand-ins for the programs that they call: python3 -m unittest"""
import os
import pathlib
import shutil
import subprocess
import tempfile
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

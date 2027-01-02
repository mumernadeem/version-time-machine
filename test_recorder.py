"""Tests against a small fake registry on this computer. Run: python3 -m unittest"""
import contextlib
import io
import pathlib
import tempfile
import threading
import time
import unittest
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

import recorder

A, B = "sha256:" + "a" * 64, "sha256:" + "b" * 64


class FakeRegistry(BaseHTTPRequestHandler):
    tags, fail_next, seen, names = {}, [], [], set()

    def log_message(self, *args):
        pass

    def reply(self, code, headers=(), body=b""):
        self.send_response(code)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command == "GET":
            self.wfile.write(body)

    def do_GET(self):
        self.reply(200, body=b'{"token": "free"}')

    def do_HEAD(self):
        auth = self.headers.get("Authorization")
        self.seen.append((self.path, auth))
        self.names.add(self.headers.get("User-Agent"))
        if self.path.startswith("/moved/"):
            return self.reply(200, [("Docker-Content-Digest", A)])
        if auth != "Bearer free":
            realm = f"http://127.0.0.1:{self.server.server_port}/token"
            return self.reply(401, [("WWW-Authenticate", f'Bearer realm="{realm}",service="s",scope="x"')])
        if self.fail_next:
            return self.reply(self.fail_next.pop(0), [("Retry-After", "0")])
        tag = self.path.rsplit("/", 1)[1]
        if tag == "redirect":
            return self.reply(307, [("Location", f"http://127.0.0.1:{self.server.server_port}/moved/x")])
        if tag not in self.tags:
            return self.reply(404)
        self.reply(200, [("Docker-Content-Digest", self.tags[tag])])


class RecorderTest(unittest.TestCase):
    def setUp(self):
        FakeRegistry.tags, FakeRegistry.fail_next, FakeRegistry.seen, FakeRegistry.names = {"1.0.0": A}, [], [], set()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), FakeRegistry)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.host = f"127.0.0.1:{self.server.server_port}"
        self.temp = tempfile.TemporaryDirectory()
        self.folder = pathlib.Path(self.temp.name)
        self.list = self.folder / "images.txt"
        self.use("1.0.0")

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.temp.cleanup()

    def use(self, *tags):
        self.list.write_text("# comment\n" + "\n".join(f"{self.host}/app:{t}" for t in tags), encoding="utf-8")

    def run_once(self):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()), \
                mock.patch.object(recorder.time, "sleep"), \
                mock.patch.object(recorder, "clock_error", return_value=0):
            return recorder.main(["run", "--images", str(self.list), "--data", str(self.folder / "data"), "--delay", "0"])

    def rows(self):
        with contextlib.closing(recorder.open_database(self.folder / "data")) as db:
            return db.execute("SELECT status, digest FROM checks ORDER BY rowid").fetchall()

    def changes(self):
        with contextlib.closing(recorder.open_database(self.folder / "data")) as db:
            return [(c["old"], c["new"]) for c in recorder.find_changes(db)]

    def test_same_content_is_not_a_change(self):
        self.assertEqual([self.run_once(), self.run_once()], [0, 0])
        self.assertEqual(self.rows(), [("found", A)] * 2)
        self.assertEqual(self.changes(), [])

    def test_every_registry_can_see_who_asks(self):
        self.run_once()
        self.assertEqual(FakeRegistry.names, {"version-time-machine/0.1 (+https://version-time-machine.com)"})

    def test_new_content_is_a_change(self):
        self.run_once()
        FakeRegistry.tags["1.0.0"] = B
        self.run_once()
        self.assertEqual(self.changes(), [(A, B)])

    def test_removed_and_returned_tag(self):
        self.run_once()
        del FakeRegistry.tags["1.0.0"]
        self.run_once()
        FakeRegistry.tags["1.0.0"] = A
        self.run_once()
        self.assertEqual(self.changes(), [(A, "missing"), ("missing", A)])

    def test_errors_are_reported_but_never_become_changes(self):
        self.run_once()
        FakeRegistry.fail_next = [500] * 4
        self.assertEqual(self.run_once(), 1)
        self.run_once()
        self.assertEqual([r[0] for r in self.rows()], ["found", "error", "found"])
        self.assertEqual(self.changes(), [])

    def test_short_problem_is_retried(self):
        FakeRegistry.fail_next = [429, 503]
        self.assertEqual(self.run_once(), 0)
        self.assertEqual(self.rows(), [("found", A)])

    def test_redirect_keeps_head_and_drops_token(self):
        self.use("redirect")
        self.run_once()
        self.assertEqual(self.rows(), [("found", A)])
        self.assertEqual(FakeRegistry.seen[-1], ("/moved/x", None))

    def test_invalid_digest_is_an_error(self):
        FakeRegistry.tags["1.0.0"] = "nonsense"
        self.run_once()
        self.assertEqual(self.rows(), [("error", None)])

    def test_each_run_has_its_own_file(self):
        with mock.patch.object(recorder, "now", side_effect=[f"2027-01-02T00:00:0{i}Z" for i in range(6)]):
            self.run_once()
            self.run_once()
        files = sorted((self.folder / "data" / "daily").glob("*.csv"))
        self.assertEqual(len(files), 2)
        self.assertIn(A, files[0].read_text(encoding="utf-8"))

    def dump(self):
        with contextlib.closing(recorder.open_database(self.folder / "data")) as db:
            return db.execute("SELECT * FROM checks ORDER BY rowid").fetchall()

    def rebuild(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            recorder.main(["rebuild", "--data", str(self.folder / "data")])
        return out.getvalue()

    def three_runs(self):
        self.use("1.0.0", "2.0.0")
        times = [f"2027-01-0{d}T00:00:0{s}Z" for d in (2, 3, 4) for s in range(4)]
        with mock.patch.object(recorder, "now", side_effect=times):
            self.run_once()
            FakeRegistry.tags["1.0.0"] = B
            self.run_once()
            FakeRegistry.fail_next = [500] * 4
            self.run_once()

    def test_rebuild_gives_the_same_history(self):
        self.three_runs()
        before, changes = self.dump(), self.changes()
        (self.folder / "data" / "history.db").unlink()
        self.rebuild()
        self.assertEqual(self.dump(), before)
        self.assertEqual(changes, [(A, B)])
        self.assertEqual(self.changes(), changes)

    def test_a_copy_of_our_folder_without_the_database(self):
        """Git does not have the database, only the files. So "0 changes" would be wrong there."""
        data, out = self.folder / "data", io.StringIO()
        ask = lambda *what: recorder.main([*what, "--data", str(data)])
        with self.assertRaisesRegex(SystemExit, "Nothing has been recorded yet"):
            ask("changes")
        self.three_runs()
        with contextlib.redirect_stdout(out):
            self.assertEqual((ask("changes"), ask("show", f"{self.host}/app:1.0.0")), (0, 0))
            self.assertEqual(ask("show", "docker.io/library/x:1"), 1)
        self.assertIn("1 change(s) found so far", out.getvalue())
        (data / "history.db").unlink()
        for what in (("changes",), ("show", f"{self.host}/app:1.0.0")):
            with self.assertRaisesRegex(SystemExit, "3 of the saved recordings are not in the database. Run this first: python3 recorder.py rebuild"):
                ask(*what)
        self.rebuild()
        with contextlib.redirect_stdout(out):
            self.assertEqual(ask("changes"), 0)

    def test_rebuild_keeps_the_old_database(self):
        self.three_runs()
        self.assertIn("6 checks", self.rebuild())
        self.assertTrue((self.folder / "data" / "history.db.old").exists())

    def test_rebuild_refuses_a_damaged_file_and_changes_nothing(self):
        self.three_runs()
        before = self.dump()
        file = sorted((self.folder / "data" / "daily").glob("*.csv"))[1]
        file.write_text(file.read_text(encoding="utf-8").replace(B, "sha256:broken"), encoding="utf-8")
        with self.assertRaises(SystemExit) as stop:
            self.rebuild()
        self.assertIn("line 2", str(stop.exception))
        self.assertEqual(self.dump(), before)

    def test_wrong_clock_records_nothing(self):
        for error, word in ((3840, "64 minutes ahead"), (-600, "10 minutes behind")):
            with mock.patch.object(recorder, "clock_error", return_value=error):
                with self.assertRaises(SystemExit) as stop:
                    recorder.run(self.folder / "data", self.list, 0)
            self.assertIn(word, str(stop.exception))
        self.assertFalse((self.folder / "data").exists())

    def test_clock_uses_the_middle_answer_and_needs_two(self):
        def servers(*offsets):
            answers = [mock.MagicMock(headers={"Date": formatdate(time.time() + o, usegmt=True)}) for o in offsets]
            for answer in answers:
                answer.__enter__.return_value = answer
            return mock.patch.object(
                recorder, "request",
                side_effect=answers + [recorder.urllib.error.URLError("down")] * (3 - len(answers)))
        with servers(0, 9999, 0):  # one server with a wrong clock does no harm
            self.assertLess(abs(recorder.clock_error()), 5)
        with servers(-600, -600):
            self.assertAlmostEqual(recorder.clock_error(), 600, delta=5)
        with servers(0), self.assertRaises(RuntimeError):
            recorder.clock_error()

    def test_the_included_list_is_readable(self):
        self.assertTrue(recorder.read_images(recorder.HERE / "images.txt"))

    def test_bad_line_in_list_stops_with_a_clear_message(self):
        self.list.write_text("postgres\n", encoding="utf-8")
        with self.assertRaises(SystemExit) as stop:
            recorder.read_images(self.list)
        self.assertIn("line 1: postgres", str(stop.exception))

    def test_unsafe_token_address_is_refused(self):
        with self.assertRaises(ValueError):
            recorder.get_token('Bearer realm="http://evil.example/token",service="s"')


if __name__ == "__main__":
    unittest.main()

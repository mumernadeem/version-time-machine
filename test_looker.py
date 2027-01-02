"""Tests for comparing on request. They need no internet: python3 -m unittest"""
import contextlib
import io
import json
import threading
import time
import unittest
import urllib.error
from datetime import datetime, timezone
from unittest import mock
from urllib.parse import urlencode
from wsgiref.simple_server import make_server

import describe
import inside
import looker
import website
from test_describe import NOW, Base, csv_file
from test_inside import NEW, OLD

A, B = "sha256:" + "a" * 64, "sha256:" + "b" * 64


class Questions(unittest.TestCase):
    def test_names(self):
        for given, name in (("postgres", "docker.io/library/postgres"), ("postgres:16.16", "docker.io/library/postgres"),
                            ("grafana/grafana", "docker.io/grafana/grafana"), ("ghcr.io/a/b_c.d", "ghcr.io/a/b_c.d"),
                            ("docker.io/library/postgres", "docker.io/library/postgres"), (f"quay.io/x/y:1@{A}", "quay.io/x/y")):
            self.assertEqual(inside.read_question(given, A, B), name)

    def test_nobody_can_use_us_to_reach_another_computer(self):
        for image in ("localhost/x", "127.0.0.1:8080/x", "10.43.0.21/x", "169.254.169.254/latest", "evil.example/x",
                      "[::1]/x", "ghcr.io:8443/x", "docker.io/../../admin", "docker.io/a/../b",
                      "ghcr.io/a%2f..%2fb", "ghcr.io/a?x=1", "ghcr.io/a#b", "ghcr.io/a b", "ghcr.io/", "", " ", "ghcr.io/A/b",
                      "x" * 300, "http://ghcr.io/a", "ghcr.io/a\r\nHost: x"):
            with self.subTest(image=image), self.assertRaises(ValueError):
                inside.read_question(image, A, B)

        # A strange name is only a name at Docker Hub. It never leads to the other computer.
        self.assertEqual(inside.read_question("ghcr.io@evil.example/x", A, B), "docker.io/library/ghcr.io")

    def test_digests(self):
        for old, new in ((A, A), (A[:19], B), ("", ""), (A, "latest"), (A + "\n", B), (A.upper(), B)):
            with self.subTest(old=old, new=new), self.assertRaises(ValueError):
                inside.read_question("postgres", old, new)


class LookerBase(Base):
    IMAGE = "docker.io/library/shop"

    def setUp(self):
        super().setUp()
        self.looker = looker.Looker(self.folder / "compare", self.sources, describe.Builds(self.folder / "cache"), lambda: NOW)


class Ask(LookerBase):
    def test_one_question_is_answered_and_remembered(self):
        first = self.looker.ask(self.IMAGE, self.old, self.new)
        self.assertEqual(first, {"state": "working", "before_you": 0})
        self.assertEqual(self.looker.ask(self.IMAGE, self.old, self.new), first)  # asked twice, waiting once
        self.assertTrue(self.looker.work_once())
        self.assertFalse(self.looker.work_once())
        answer = self.looker.ask(self.IMAGE, self.old, self.new)
        self.assertEqual((answer["state"], answer["result"]["marks"], answer["result"]["source"]), ("done", ["security"], "asked"))
        asked = len(self.server.asked)
        looker.Looker(self.folder / "compare", None, None).ask(self.IMAGE, self.old, self.new)  # also after a restart
        self.assertEqual(len(self.server.asked), asked)

    def test_a_saved_list_from_before_the_new_build(self):
        """Somebody opens the link in a pull request some minutes after the build, and we remember this answer for ever."""
        self.looker.sources = self.security.with_an_older_list()
        self.looker.ask(self.IMAGE, self.old, self.new)
        self.looker.work_once()
        self.assertEqual(self.looker.ask(self.IMAGE, self.old, self.new)["result"]["marks"], ["security"])

    def test_a_failure_is_explained_and_not_repeated_at_once(self):
        def private(url, method="GET", token=None):
            raise urllib.error.HTTPError(url, 403, "Forbidden", {}, io.BytesIO())
        inside.Registry.__init__.__defaults__ = (private,)
        self.looker.ask("ghcr.io/shop/secret", A, B)
        self.looker.work_once()
        for _ in range(2):
            self.assertEqual(self.looker.ask("ghcr.io/shop/secret", A, B), {"state": "failed", "reason": "This image is private, or it does not exist."})
        self.assertEqual(len(self.looker.waiting), 0)

    def test_too_many_questions(self):
        for number in range(looker.MOST_WAITING):
            self.looker.ask(self.IMAGE, A, f"sha256:{number:064}")
        self.assertEqual(self.looker.ask(self.IMAGE, A, B), {"state": "busy"})

    def test_a_surprise_does_not_stop_the_next_answer(self):
        def broken(url, method="GET", token=None):
            raise TypeError("strange answer")  # not one of the errors that we expect
        good = inside.Registry.__init__.__defaults__
        inside.Registry.__init__.__defaults__ = (broken,)
        self.looker.ask(self.IMAGE, A, B)
        with contextlib.redirect_stderr(io.StringIO()):
            self.looker.work_once()
        inside.Registry.__init__.__defaults__ = good
        self.looker.ask(self.IMAGE, self.old, self.new)
        self.looker.work_once()
        self.assertEqual(self.looker.ask(self.IMAGE, self.old, self.new)["state"], "done")


    def test_a_missing_content_is_asked_again_later(self):
        missing = self.server.files.pop(self.new)
        self.looker.ask(self.IMAGE, self.old, self.new)
        self.looker.work_once()
        answer = self.looker.ask(self.IMAGE, self.old, self.new)
        self.assertEqual(answer, {"state": "failed", "reason": f"The registry does not have the content {self.new[:19]}…"})
        self.server.files[self.new] = missing
        self.looker.failed.clear()  # some minutes later
        self.looker.ask(self.IMAGE, self.old, self.new)
        self.looker.work_once()
        self.assertEqual(self.looker.ask(self.IMAGE, self.old, self.new)["state"], "done")

    def test_kubernetes_starts_it_again_if_something_hangs(self):
        def health():
            result = []
            b"".join(self.looker.answer({"PATH_INFO": "/healthz"}, lambda code, headers: result.append(code[:3])))
            return result[0]
        self.assertEqual(health(), "200")
        self.looker.started = time.monotonic() - 60
        self.assertEqual(health(), "200")
        self.looker.started = time.monotonic() - looker.TOO_LONG - 1
        self.assertEqual(health(), "503")

    def test_strangers_cannot_add_something_to_github(self):
        """hourly.sh puts everything from data/cache/builds there."""
        with mock.patch.object(looker.sys, "argv", ["looker.py"]), mock.patch.object(looker, "make_server"), \
                mock.patch.object(looker, "Looker") as made, mock.patch.object(looker.threading, "Thread"), \
                mock.patch.object(looker.signal, "signal"), mock.patch.object(describe, "right_time"), \
                contextlib.redirect_stdout(io.StringIO()):
            looker.main()
        self.assertEqual(made.call_args.args[2].folder, looker.HERE / "data" / "cache" / "looker" / "builds")

    def test_strangers_cannot_fill_the_disk(self):
        self.addCleanup(setattr, looker, "MOST_KEPT", looker.MOST_KEPT)
        looker.MOST_KEPT = 3
        for number in range(6):
            describe.write_json(self.folder / "compare" / f"{number}.json", {})
        self.looker.make_room()
        self.assertEqual(len(list((self.folder / "compare").glob("*.json"))), 3)


class ComparePage(LookerBase):
    def setUp(self):
        super().setUp()
        self.http = make_server("127.0.0.1", 0, self.looker.answer, looker.Server, looker.Quiet)
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        self.addCleanup(self.http.server_close)
        self.addCleanup(self.http.shutdown)
        csv_file(self.folder, "2027-01-03", self.old)
        self.start(f"http://127.0.0.1:{self.http.server_port}")

    def start(self, address):
        self.app = website.create_app(self.folder, "https://example.dev", check_every=-1, looker=address,
                                      now=lambda: datetime(2027, 1, 4, 12, tzinfo=timezone.utc))

    def get(self, path, **query):
        result = {}

        def start(code, headers):
            result.update(code=code[:3], headers=dict(headers))
        body = b"".join(self.app({"REQUEST_METHOD": "GET", "PATH_INFO": path,
                                  "QUERY_STRING": urlencode({k.rstrip("_"): v for k, v in query.items()})}, start))
        return result["code"], body.decode(), result["headers"]

    def test_a_link_in_a_pull_request(self):
        question = {"image": "shop", "from_": self.old, "to": self.new}
        code, body, headers = self.get("/compare", **question)
        self.assertEqual(code, "202")
        self.assertIn('http-equiv="refresh"', body)
        self.assertNotIn("Cache-Control", headers)
        self.assertEqual(self.get("/api/v1/compare", **question)[0], "202")
        self.looker.work_once()
        code, body, _ = self.get("/compare", **question)
        self.assertEqual(code, "200")
        for text in ("What changed inside shop", "The updated packages contain fixes for 2 known security problems.", "You asked us to compare"):
            self.assertIn(text, body)
        answer = json.loads(self.get("/api/v1/compare", **question)[1])
        self.assertEqual((answer["state"], answer["marks"], len(answer["fixed"])), ("done", ["security"], 3))

    def test_saved_changes_need_no_looker(self):
        csv_file(self.folder, "2027-01-04", self.new)
        self.run_describe()
        self.start("")
        code, _, headers = self.get("/compare", image="docker.io/library/shop", from_=self.old, to=self.new)
        self.assertEqual((code, headers["Location"].rpartition("/")[0]), ("302", "/inside"))
        self.assertEqual(json.loads(self.get("/api/v1/compare", image="shop", from_=self.old, to=self.new)[1])["marks"], ["security"])
        newest = self.server.build(NEW, commit="f" * 40, settings={"User": "shop"})
        csv_file(self.folder, "2027-01-05", newest)
        self.run_describe()
        body = self.get("/compare", image="shop", from_=self.old, to=newest)[1]
        self.assertIn("2 changes between these two contents of shop:1.0", body)
        self.assertIn("Together they contain fixes for 2 known security problems.", body)
        marks = json.loads(self.get("/api/v1/compare", image="shop", from_=self.old, to=newest)[1])["marks"]
        self.assertEqual(marks, ["security", "settings"])

    def test_wrong_questions(self):
        code, body, _ = self.get("/compare", image="10.0.0.1/x", from_=self.old, to=self.new)
        self.assertEqual(code, "400")
        self.assertIn("We can read only these registries", body)
        code, body, _ = self.get("/compare", image='"><script>', from_="<b>", to="")
        self.assertEqual(code, "400")
        self.assertNotIn("<script>", body)
        self.assertEqual(self.get("/api/v1/compare")[0], "400")

    def test_the_form_and_the_rule_for_renovate(self):
        self.assertIn('name="from"', self.get("/compare")[1])
        code, body, _ = self.get("/renovate")
        self.assertEqual(code, "200")
        self.assertIn("https://example.dev/compare?image={{encodeURIComponent packageName}}&amp;from={{currentDigest}}&amp;to={{newDigest}}", body)

    def test_waiting_visitors_do_not_block_the_website(self):
        for _ in range(3):
            website.WAITING.acquire()
            self.addCleanup(website.WAITING.release)
        code, body, _ = self.get("/compare", image="shop", from_=self.old, to=self.new)
        self.assertEqual(code, "503")
        self.assertEqual(self.get("/")[0], "200")

    def test_the_website_goes_on_without_the_looker(self):
        self.start("http://127.0.0.1:9")
        code, body, _ = self.get("/compare", image="shop", from_=self.old, to=self.new)
        self.assertEqual(code, "502")
        self.assertIn("does not answer", body)
        self.assertEqual(self.get("/")[0], "200")


class Collect(Base):
    def test_the_old_content_is_known_even_if_the_registry_deletes_it(self):
        csv_file(self.folder, "2027-01-03", self.old)
        builds = describe.Builds(self.folder / "cache")
        with contextlib.redirect_stdout(io.StringIO()) as screen:
            self.assertEqual(describe.collect(self.folder, builds, 10), 0)
            describe.collect(self.folder, builds, 10)
        self.assertIn("Remembered 1 version, 0 failed.\nRemembered 0 versions", screen.getvalue())
        del self.server.files[self.old]
        csv_file(self.folder, "2027-01-04", self.new)
        self.run_describe()
        self.assertEqual(json.loads(self.saved()[0].read_text(encoding="utf-8"))["level"], "security")


if __name__ == "__main__":
    unittest.main()

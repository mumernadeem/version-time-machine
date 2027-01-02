"""Tests for the website and the API. Run: python3 -m unittest"""
import contextlib
import csv
import io
import json
import pathlib
import re
import sqlite3
import tempfile
import time
import unittest
import xml.etree.ElementTree as ElementTree
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import urlencode
from wsgiref.util import setup_testing_defaults
from wsgiref.validate import validator

import first_seen
import history
import recorder
import website

A, B, C = ("sha256:" + letter * 64 for letter in "abc")
PG, APP, OLD = "docker.io/library/postgres:16.4", "ghcr.io/acme/app:v1.0", "quay.io/acme/old:2"
NOW = datetime(2027, 1, 6, 9, 0, tzinfo=timezone.utc)


class Page(HTMLParser):
    """Checks that every opened tag is closed, and collects the links."""
    EMPTY = {"meta", "link", "input"}

    def __init__(self, text):
        super().__init__()
        self.open, self.links, self.tags = [], [], []
        self.feed(text)
        assert not self.open, self.open

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        if tag not in self.EMPTY:
            self.open.append(tag)
        self.links += [v for k, v in attrs if k in ("href", "action")]

    def handle_endtag(self, tag):
        assert self.open and self.open[-1] == tag, (tag, self.open)
        self.open.pop()


class WebsiteTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.data = pathlib.Path(self.temp.name)
        (self.data / "daily").mkdir()
        # 1 January: first recording. 3 January: no recording at all.
        self.record("2027-01-01T00:17:00Z", {PG: A, APP: A, OLD: A})
        self.record("2027-01-02T00:17:00Z", {PG: A, APP: "error", OLD: A})
        self.record("2027-01-04T00:17:00Z", {PG: B, APP: A, OLD: "missing"})
        self.record("2027-01-05T00:17:00Z", {PG: "error", APP: A, OLD: A})
        self.record("2027-01-06T00:17:00Z", {PG: B, APP: A})
        self.start()

    def start(self, now=NOW):
        self.app = website.create_app(self.data, "https://example.test", lambda: now)

    def record(self, started, answers):
        path = self.data / "daily" / (started.replace(":", "") + ".csv")
        with open(path, "w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle, lineterminator="\n")
            writer.writerow(["checked_at", "image", "status", "digest", "error"])
            for image, answer in answers.items():
                status = "found" if answer.startswith("sha256:") else answer
                writer.writerow([started, image, status, answer if status == "found" else "",
                                 "HTTP 500" if status == "error" else ""])
        return path

    def get(self, address, method="GET"):
        path, _, query = address.partition("?")
        environ = {"SCRIPT_NAME": "", "PATH_INFO": path.encode().decode("latin-1"), "QUERY_STRING": query, "REQUEST_METHOD": method}
        setup_testing_defaults(environ)
        environ["wsgi.errors"] = io.StringIO()
        result = {}

        def start_response(code, headers, exc_info=None):
            result.update(code=int(code[:3]), headers=dict(headers))
            return lambda data: None
        answer = validator(self.app)(environ, start_response)
        body = b"".join(answer)
        answer.close()
        return result["code"], result["headers"], body.decode()

    def json(self, address):
        code, headers, body = self.get(address)
        self.assertEqual(headers["Content-Type"], "application/json; charset=utf-8")
        self.assertEqual(headers["Access-Control-Allow-Origin"], "*")
        return code, json.loads(body)

    # ----- history -----

    def test_same_changes_as_the_recorder(self):
        with contextlib.redirect_stdout(io.StringIO()):
            recorder.rebuild(self.data)
        db = sqlite3.connect(self.data / "history.db")
        expected = {(c["image"], c["last_seen"], c["noticed"], c["old"], c["new"]) for c in recorder.find_changes(db)}
        db.close()
        found = {(c["image"], c["last_seen"], c["noticed"], c["old_digest"] or "missing", c["new_digest"] or "missing")
                 for c in self.app.store.history.changes}
        self.assertEqual(found, expected)
        self.assertEqual(len(found), 3)

    def test_kinds_of_change(self):
        _, answer = self.json("/api/v1/changes")
        self.assertEqual([(c["image"], c["kind"], c["last_digest"]) for c in answer["changes"]],
                         [(OLD, "returned", A), (PG, "changed", A), (OLD, "removed", A)])
        self.assertIn("Tag came back with the same content", self.get("/changes")[2])

    def test_a_tag_that_came_back_is_not_a_content_change(self):
        self.assertIn("The tag was removed 1 time since 1 Jan 2027. It came back with the same content.",
                      self.get("/image/" + OLD)[2])
        self.assertIn("The content changed 1 time since 1 Jan 2027.", self.get("/image/" + PG)[2])
        self.record("2027-01-06T12:17:00Z", {OLD: "missing", APP: "missing"})
        self.record("2027-01-07T00:17:00Z", {OLD: B, "quay.io/a/new:1": "missing"})
        self.record("2027-01-07T12:17:00Z", {OLD: B, "quay.io/a/new:1": A})
        self.start()
        self.assertIn("The content changed 1 time since 1 Jan 2027. The tag was removed 2 times. It came back.",
                      self.get("/image/" + OLD)[2])
        self.assertIn("The tag was removed 1 time since 1 Jan 2027. It did not exist in the last", self.get("/image/" + APP)[2])
        self.assertEqual(self.json("/api/v1/changes")[1]["changes"][0]["kind"], "appeared")
        self.assertIn("1 of 2 versions changed", self.get("/")[2])

    def test_gaps_and_errors_are_shown(self):
        _, answer = self.json("/api/v1/images/postgres:16.4")
        self.assertEqual(answer["days_without_answer"], ["2027-01-03", "2027-01-05"])
        self.assertEqual(answer["checks"], {"found": 4, "missing": 0, "error": 1})
        self.assertEqual([p["checks"] for p in answer["periods"]], [2, 2])
        page = self.get("/image/" + PG)[2]
        self.assertIn("2 days without an answer: 3 Jan 2027, 5 Jan 2027.", page)

    def test_today_is_not_a_gap_yet(self):
        self.start(datetime(2027, 1, 7, 0, 5, tzinfo=timezone.utc))
        _, answer = self.json("/api/v1/images/postgres:16.4")
        self.assertNotIn("2027-01-07", answer["days_without_answer"])
        self.assertIn("not checked yet", self.get("/image/" + PG)[2])

    def test_image_that_left_the_list(self):
        _, answer = self.json("/api/v1/images/" + OLD)
        self.assertFalse(answer["still_checked"])
        self.assertEqual(answer["days_without_answer"], ["2027-01-03"])
        self.assertIn("We no longer check this version.", self.get("/image/" + OLD)[2])
        self.assertIn("(no longer checked)", self.get("/")[2])

    def test_image_with_errors_only(self):
        self.record("2027-01-06T01:17:00Z", {"quay.io/a/b:1": "error"})
        self.start()
        code, _, page = self.get("/image/quay.io/a/b:1")
        self.assertEqual(code, 200)
        self.assertIn("Not one check has worked yet", page)
        self.assertEqual(self.json("/api/v1/images/quay.io/a/b:1")[1]["status"], "unknown")

    def watch(self, last):
        for path, data in (("seen/checks.json", {"ghcr.io/acme/app": last}), ("seen/ghcr.io/acme/app.json", {
                "watched_since": "2027-01-01T00:00:00Z", "known_at_start": ["1.0.0"], "seen": {}, "gone": {}, "contents": {}})):
            (self.data / path).parent.mkdir(parents=True, exist_ok=True)
            (self.data / path).write_text(json.dumps(data), encoding="utf-8")

    def explain_change(self, name, **more):
        path = self.data / "inside" / "2027-01" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"image": PG, "old_digest": A, "new_digest": B, "noticed": "2027-01-04T00:17:00Z", "source": "recorder",
                                    "level": "packages", "marks": ["packages"], "headline": "x", "groups": [], "fixes": [],
                                    "looked_at": "2027-01-04T00:47:00Z", **more}), encoding="utf-8")

    def test_failed_checks_are_shown(self):
        self.assertNotIn("checks failed.", self.get("/")[2])
        self.record("2027-01-06T01:17:00Z", {PG: "error", APP: "error"})
        self.start()
        self.assertEqual(json.loads(self.get("/api/v1/status")[2])["last_recording_checks"], {"found": 0, "missing": 0, "error": 2})
        for page in ("/", "/changes"):
            self.assertIn("In the newest recording, 2 of 2 checks failed.", self.get(page)[2])

    def test_when_we_last_looked_for_new_versions(self):
        for last, late in (("2027-01-06T08:47:00Z", False), ("2027-01-02T08:47:00Z", True)):
            self.watch(last)
            page = self.get("/seen/ghcr.io/acme/app")[2]
            self.assertIn(last, page)
            self.assertEqual("could not look at this image since" in page, late)
            self.assertEqual("(we could not look at it since 2 Jan 2027)" in self.get("/renovate")[2], late)
            self.assertEqual(json.loads(self.get("/api/v1/seen/ghcr.io/acme/app")[2])["last_checked"], last)
        checks = {"ghcr.io/acme/app": "2027-01-02T08:47:00Z", "ghcr.io/acme/b": "2027-01-06T08:47:00Z"}
        for text, newest, oldest in ((json.dumps(checks), "2027-01-06T08:47:00Z", "2027-01-02T08:47:00Z"), (json.dumps(checks)[:50], None, None)):
            (self.data / "seen" / "checks.json").write_text(text, encoding="utf-8")
            numbers = dict(line.split() for line in self.get("/metrics")[2].splitlines() if line.startswith("vtm_clock_"))
            for name, time in (("last", newest), ("oldest", oldest)):  # half a file: 0 raises the alarm
                self.assertEqual(int(numbers[f"vtm_clock_{name}_check_timestamp_seconds"]), int(history.parse_time(time).timestamp()) if time else 0)
        self.assertIn("We cannot see when we last looked at this image.", self.get("/seen/ghcr.io/acme/app")[2])
        (self.data / "seen" / "checks.json").write_text('{"ghcr.io/acme/b": "2027-01-06T08:47:00Z"}', encoding="utf-8")
        self.assertIn("We do not look at this image any more.", self.get("/seen/ghcr.io/acme/app")[2])

    def test_a_removed_version_in_the_answer_for_robots(self):
        self.record("2027-01-06T01:17:00Z", {PG: "missing", APP: A})
        self.start()
        answer = json.loads(self.get(f"/api/v1/check?image={PG}&digest={B}")[2])
        self.assertEqual((answer["status"], answer["last_answer"]), ("missing", "2027-01-06T00:17:00Z"))

    def test_the_day_of_the_look_up(self):
        self.explain_change("x.json")
        self.start()
        self.assertIn("On 4 Jan 2027, we knew of no security fix that it misses.", self.get(f"/image/{PG}?have={A}")[2])
        self.assertEqual(json.loads(self.get(f"/api/v1/check?image={PG}&digest={A}")[2])["looked_at"], "2027-01-04T00:47:00Z")

    def test_the_numbers_of_a_month_name_their_gaps(self):
        self.explain_change("x.json", level="unknown", marks=["unknown"], groups=None)
        self.record("2027-01-06T01:17:00Z", {PG: C, APP: A})
        self.start()
        page = self.get("/")[2]
        self.assertIn("In 1 of these changes, we cannot see every security fix. We have not looked into 1 more change yet. ", page)

    def test_a_list_of_changes_names_only_the_first_parts(self):
        group = {"type": "deb", "kind": "updated", "old": "1", "new": "2", "fixes": 0}
        self.explain_change("x.json", groups=[{**group, "name": f"part-{n}", "packages": [f"part-{n}"]} for n in range(40)])
        self.start()
        for path, most in (("/changes", 6), ("/inside/x", 40)):
            self.assertEqual(len(set(re.findall(r"part-\d+", self.get(path)[2]))), most, path)

    def test_a_damaged_explanation_is_reported(self):
        self.explain_change("x.json")
        (self.data / "inside" / "2027-01" / "bad.json").write_text("{", encoding="utf-8")
        with contextlib.redirect_stderr(io.StringIO()):
            self.start()
        self.assertEqual(json.loads(self.get("/api/v1/status")[2])["damaged_files"], ["bad.json"])
        self.assertIn("vtm_damaged_files 1\n", self.get("/metrics")[2])

    def test_damaged_file_is_skipped_and_reported(self):
        (self.data / "daily" / "2027-01-03T001700Z.csv").write_text("checked_at,image,status,digest,error\nx,y,z,,\n")
        bad_time = self.record("2027-01-03T121700Z", {PG: C})
        bad_time.write_text(bad_time.read_text().replace("2027-01-03T121700Z,", "<b>,"))
        (self.data / "daily" / "2027-01-03T131700Z.csv").write_bytes(b"\xff\xfe\x00")
        with contextlib.redirect_stderr(io.StringIO()):
            self.start()
        _, status = self.json("/api/v1/status")
        self.assertEqual(len(status["damaged_files"]), 3)
        self.assertEqual(status["missing_days"], ["2027-01-03"])
        self.assertEqual(status["recordings"], 5)

    def test_new_file_appears_without_a_restart(self):
        self.record("2027-01-06T12:17:00Z", {PG: C, APP: A})
        self.app.store.checked = time.monotonic() - 100
        self.assertEqual(self.json("/api/v1/images/postgres:16.4")[1]["digest"], C)

    def test_old_data_stays_if_the_files_disappear(self):
        saved = {path: path.read_bytes() for path in (self.data / "daily").glob("*.csv")}
        before = self.json("/api/v1/images/postgres:16.4")
        for path in saved:
            path.unlink()
        with contextlib.redirect_stderr(io.StringIO()):
            self.app.store.refresh()
        self.assertEqual(self.get("/healthz")[0], 200)
        for path, content in saved.items():
            path.write_bytes(content)
        self.app.store.refresh()  # nothing may be counted twice
        self.assertEqual(self.json("/api/v1/images/postgres:16.4"), before)
        self.assertEqual(self.json("/api/v1/status")[1]["recordings"], 5)

    # ----- search -----

    def test_exact_name_opens_the_history(self):
        for text in ("postgres:16.4", "library/postgres:16.4", "docker.io/postgres:16.4", PG, "index.docker.io/library/postgres:16.4"):
            code, headers, _ = self.get("/search?q=" + text)
            self.assertEqual((code, headers["Location"]), (302, "/image/" + PG), text)
        self.assertEqual(self.get("/image/postgres:16.4")[1]["Location"], "/image/" + PG)

    def test_search(self):
        def names(text):
            return [i.name for i in self.app.store.history.search(text)]
        self.assertEqual(names("postgres"), [PG])
        self.assertEqual(names("POSTGRES 16"), [PG])
        self.assertEqual(names("docker.io/postgres"), [PG])
        self.assertEqual(names("acme"), [APP, OLD])
        self.assertEqual(names("nothing"), [])
        self.assertEqual(names(A), [PG, APP, OLD])
        self.assertEqual(names("b" * 12), [PG])
        self.assertEqual(names("postgres:16.4@" + A), [PG])
        self.assertEqual(names("postgres:16.4@" + C), [])

    def test_search_without_a_result(self):
        self.assertIn("These are the versions we check instead", self.get("/search?q=postgres:1.0")[2])
        self.assertIn("We do not check “postgres:16” itself", self.get("/search?q=postgres:16")[2])
        self.assertIn("We do not check “mirror.test/x:1”", self.get("/search?q=mirror.test/x:1@" + A)[2])
        self.assertIn("This digest was never seen", self.get("/search?q=" + C)[2])
        page = self.get("/search?q=ghcr.io/acme/app:v1.0@" + B)[2]
        self.assertIn("never had this digest", page)
        self.assertIn("/image/" + PG, page)

    def test_pasted_text(self):
        for text in ("docker pull postgres:16.4", "docker run -p 80:80 postgres:16.4 sh", "image: postgres:16.4",
                     "- image: 'postgres:16.4'", '"postgres:16.4",', "FROM postgres:16.4", "https://hub.docker.com/_/postgres:16.4",
                     "Postgres:16.4", "`postgres:16.4`", '"RepoTags": ["postgres:16.4"],', "kubectl run x --image=postgres:16.4",
                     "uses: docker://postgres:16.4", "repository: postgres\n  tag: '16.4'",
                     "docker run " + "-e SOME_LONG_NAME=value " * 40 + "postgres:16.4"):
            answer = self.get("/search?" + urlencode({"q": text}))
            self.assertEqual((answer[0], answer[1].get("Location")), (302, "/image/" + PG), text)
            self.assertEqual(self.json("/api/v1/images?" + urlencode({"q": text}))[1]["total"], 1, text)
        for text in ("https://hub.docker.com/_/postgres", "docker pull postgres", B[:19] + "…", "Digest: " + B,
                     "https://hub.docker.com/_/postgres/tags?name=16", "https://hub.docker.com/_/postgres/tags",
                     f"FROM postgres@{B} AS build", f'"Digest": "{B}",', f"[postgres@{B}]", f"docker run postgres@{B}"):
            self.assertIn("1 version", self.get("/search?" + urlencode({"q": text}))[2], text)
        for text in ("docker run -p 80:80 postgres:1.0", "FROM --platform=$BUILDPLATFORM postgres:1.0 AS build"):
            self.assertIn("We do not check “postgres:1.0”", self.get("/search?" + urlencode({"q": text}))[2], text)
        self.assertEqual(self.json("/api/v1/images?q=image:")[1]["total"], 0)

    def test_the_command_on_a_page_can_be_searched(self):
        command = re.search(r"docker pull [^<]+", self.get("/image/" + PG)[2]).group()
        self.assertIn("It points to this digest now.", self.get("/search?" + urlencode({"q": command}))[2])
        self.assertIn("Last seen with this digest on 2 Jan 2027.", self.get("/search?q=postgres:16.4@" + A)[2])

    def test_failed_checks_are_never_hidden(self):
        self.assertIn("1 of 5 checks failed.", self.get("/image/" + PG)[2])
        self.assertIn("Same content in all 4 checks that worked", self.get("/image/" + APP)[2])
        self.record("2027-01-06T01:17:00Z", {PG: "error", APP: "error"})
        self.start()
        page = self.get("/image/" + PG)[2]
        self.assertIn("What it pointed to on 6 Jan 2027", page)
        self.assertNotIn("points to now", page)
        _, answer = self.json("/api/v1/images/postgres:16.4")
        self.assertEqual((answer["last_answer"], answer["last_checked"]), ("2027-01-06T00:17:00Z", "2027-01-06T01:17:00Z"))

    def test_a_tag_that_appeared_later(self):
        new = "quay.io/a/new:1"
        for hour, answer in enumerate(("missing", "missing", A, A), 1):
            self.record(f"2027-01-06T0{hour}:17:00Z", {new: answer})
        self.start()
        page = self.get("/image/" + new)[2]
        self.assertIn("The tag did not exist at first. It was there on 6 Jan 2027. Same content in all 2 checks", page)

    # ----- pages -----

    def test_every_page_and_link_works(self):
        todo, seen = ["/", "/search?q=acme", "/search?q=zzz", "/image/zzz"], set()
        while todo:
            address = todo.pop()
            if address in seen or address.startswith(("https://", "#")):
                continue
            seen.add(address)
            code, headers, body = self.get(address)
            if address == "/image/zzz":
                self.assertEqual(code, 404)
            elif address == "/search":  # the form without any text
                self.assertEqual(code, 302)
            else:
                self.assertEqual(code, 200, address)
            if headers.get("Content-Type", "").startswith("text/html"):
                page = Page(body)
                self.assertEqual(page.tags.count("h1"), 1, address)
                self.assertIn("trademarks of Docker, Inc.", body, address)
                todo += page.links
        self.assertGreater(len(seen), 12)

    def test_text_from_visitors_is_escaped(self):
        attack = "%3Cscript%3Ealert(1)%3C/script%3E%22%27%7Bcode%7D"
        for address in ("/search?q=" + attack, "/search?q=" + attack + ":1"):
            page = self.get(address)[2]
            self.assertNotIn("<script", page)
            self.assertIn("&lt;script&gt;", page)
        self.assertNotIn("<script", self.get('/image/<script>"')[2])
        headers = self.get("/")[1]
        self.assertIn("default-src 'none'", headers["Content-Security-Policy"])

    def test_strange_requests(self):
        for address in ("/search?q=%FF%00", "/changes?page=0", "/changes?page=99", "/changes?page=²", "/image/", "/image/../..",
                        "/image/\u00e9:1", "/api/v1/nothing", "/api/v1/images/", "/x?" + "&".join(f"a{i}=1" for i in range(50))):
            self.assertIn(self.get(address)[0], (200, 404), address)
        self.assertEqual(self.get("/", "POST")[0], 405)
        code, headers, body = self.get("/", "HEAD")
        self.assertEqual((code, body), (200, ""))
        self.assertGreater(int(headers["Content-Length"]), 1000)

    def test_late_recording_is_announced(self):
        self.assertNotIn("No new recording since", self.get("/")[2])
        self.start(datetime(2027, 1, 7, 9, 0, tzinfo=timezone.utc))
        self.assertIn("No new recording since", self.get("/")[2])
        self.assertTrue(self.json("/api/v1/status")[1]["late"])

    def test_metrics(self):
        def numbers():
            code, headers, body = self.get("/metrics")
            self.assertEqual((code, headers["Cache-Control"]), (200, "no-store"))
            lines = body.splitlines()
            named = {line.split()[2] for line in lines if line.startswith("# TYPE ")}
            values = dict(line.rsplit(" ", 1) for line in lines if not line.startswith("#"))
            self.assertEqual({name.partition("{")[0] for name in values}, named)
            return {name: float(value) for name, value in values.items()}
        self.get("/")
        self.get("/nothing")
        self.get("/healthz")
        first = numbers()
        self.assertEqual(first["vtm_recordings"], 5)
        self.assertEqual(first["vtm_last_recording_timestamp_seconds"],
                         datetime(2027, 1, 6, 0, 17, tzinfo=timezone.utc).timestamp())
        self.assertEqual((first["vtm_missing_days"], first["vtm_damaged_files"]), (1, 0))
        self.assertEqual(first["vtm_changes"], self.json("/api/v1/status")[1]["changes"])
        self.assertEqual((first['vtm_answers_total{code="200"}'], first['vtm_answers_total{code="404"}']), (1, 1))
        self.assertEqual(first['vtm_answers_total{code="500"}'], 0)
        self.assertGreater(first["vtm_answer_seconds_total"], 0)
        # OLD left the list, so the newest recording has two images.
        self.assertEqual([first[f'vtm_last_recording_checks{{result="{r}"}}'] for r in ("found", "missing", "error")],
                         [2, 0, 0])
        self.record("2027-01-06T08:17:00Z", {PG: "error", APP: "missing", OLD: A})
        self.start()
        second = numbers()
        self.assertEqual([second[f'vtm_last_recording_checks{{result="{r}"}}'] for r in ("found", "missing", "error")],
                         [1, 1, 1])

    def test_empty_start(self):
        with tempfile.TemporaryDirectory() as folder:
            self.data = pathlib.Path(folder)
            self.start()
            for address in ("/", "/changes", "/search?q=a", "/api", "/api/v1/status", "/changes.atom"):
                self.assertEqual(self.get(address)[0], 200, address)
            self.assertEqual(self.get("/healthz")[0], 503)
            self.assertIn("\nvtm_last_recording_timestamp_seconds 0\n", self.get("/metrics")[2])

    def test_first_page_before_any_change(self):
        for path in list((self.data / "daily").glob("*.csv"))[1:]:
            path.unlink()
        self.start(datetime(2027, 1, 1, 9, 0, tzinfo=timezone.utc))
        self.assertIn("None of 3 versions has changed since 1 Jan 2027", self.get("/")[2])
        self.assertIn("Checked once, on 1 Jan 2027", self.get("/image/" + PG)[2])
        self.assertIn("No changes found yet", self.get("/changes")[2])

    # ----- API and feed -----

    def test_lists_in_the_api(self):
        _, answer = self.json("/api/v1/images?limit=1&offset=1")
        self.assertEqual((answer["total"], [i["image"] for i in answer["images"]]), (3, [APP]))
        self.assertEqual(self.json("/api/v1/images?q=postgres")[1]["total"], 1)
        for bad in ("limit=0", "limit=501", "limit=x", "offset=-1"):
            self.assertEqual(self.json("/api/v1/changes?" + bad)[0], 400, bad)
        self.assertEqual(self.json("/api/v1/images/nginx:1")[0], 404)

    def test_pages_of_changes(self):
        for number in range(120):
            day = datetime(2027, 1, 6, 1, number % 60, number // 60, tzinfo=timezone.utc)
            self.record(day.strftime("%Y-%m-%dT%H:%M:%SZ"), {PG: A if number % 2 else C})
        self.start()
        total = len(self.app.store.history.changes)
        shown = sum(self.get(f"/changes?page={n}")[2].count('class="move"') for n in (1, 2, 3))
        self.assertEqual(shown, total)
        self.assertEqual(self.get("/changes?page=4")[0], 404)

    def test_feed_keeps_a_big_day_complete(self):
        names = [f"quay.io/a/many:{n}" for n in range(80)]
        self.record("2027-01-06T01:17:00Z", dict.fromkeys(names, A))
        self.record("2027-01-06T02:17:00Z", dict.fromkeys(names, B))
        self.start()
        self.assertEqual(self.get("/changes.atom")[2].count("<entry>"), 83)

    def test_feed(self):
        code, headers, body = self.get("/changes.atom")
        space = "{http://www.w3.org/2005/Atom}"
        feed = ElementTree.fromstring(body.encode())
        entries = feed.findall(space + "entry")
        self.assertEqual(len(entries), 3)
        self.assertEqual(len({e.find(space + "id").text for e in entries}), 3)
        self.assertEqual(entries[1].find(space + "link").get("href"), "https://example.test/image/" + PG)
        self.assertTrue(re.match(r"application/atom\+xml", headers["Content-Type"]))


class AddressTest(unittest.TestCase):
    def test_the_address_is_the_same_in_every_file(self):
        site = recorder.SITE
        name = site.removeprefix("https://")
        for path, expected in (
                ("README.md", f"- **Website:** {site}\n"),
                ("deploy/door/Caddyfile", f"\n{name} {{\n"),
                ("deploy/door/Caddyfile", f"\nwww.{name} {{\n\tredir {site}{{uri}} permanent\n}}\n"),
                ("deploy/website/website.yaml", f'{{name: VTM_URL, value: "{site}"}}'),
                # An old link must always lead to the same page.
                ("deploy/public/Caddyfile", f"\nversion-time-machine.duckdns.org {{\n\tredir {site}{{uri}} permanent\n}}\n")):
            with self.subTest(path=path, expected=expected):
                self.assertIn(expected, (website.HERE / path).read_text(encoding="utf-8"))

    def test_the_door_finds_the_website(self):
        def read(path):
            return (website.HERE / path).read_text(encoding="utf-8")
        address = re.search(r"\n  clusterIP: (\S+)\n", read("deploy/website/website.yaml"))[1]
        self.assertIn(f"\n\treverse_proxy {address}:80\n", read("deploy/door/Caddyfile"))
        # The door may open its ports only on its own address. The other one belongs to other programs.
        ports = re.findall(r"hostPort: (\d+)(.*)}", read("deploy/door/door.yaml"))
        self.assertEqual(ports, [("80", ", hostIP: 10.0.0.80"), ("443", ", hostIP: 10.0.0.80")])
        self.assertIn("\nsh setup/door.sh 10.0.0.80\n", read("README.md"))
        # Caddy must find its folder for the certificates, and it must be allowed to write there.
        folder = re.search(r"hostPath: {path: (\S+), type: Directory}", read("deploy/door/door.yaml"))[1]
        user = re.search(r"runAsUser: (\d+)\n", read("deploy/door/door.yaml"))[1]
        self.assertIn(f"\ninstall -d -m 700 -o {user} -g {user} {folder}\n", read("setup/door.sh"))


if __name__ == "__main__":
    unittest.main()

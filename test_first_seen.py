"""Tests for the clock. They need no internet: python3 -m unittest"""
import contextlib
import io
import json
import pathlib
import re
import tempfile
import unittest
import urllib.error
from datetime import datetime, timezone
from email.message import Message
from unittest import mock

import first_seen
import inside
import website

APP = "ghcr.io/shop/app"
DAY = "2027-01-0{}T10:00:00Z".format


class FakeList:
    """A registry that lists versions, two on each page."""

    def __init__(self):
        self.versions, self.broken_page, self.contents, self.slow, self.answered = [], None, {}, None, ""
        self.hidden, self.refused = (), 403  # the registry does not show the content of these versions

    def __call__(self, url, method="GET", token=None):
        headers, body = Message(), b""
        if self.slow:
            self.answered = self.slow()
        if "/manifests/" in url:
            version = url.rpartition("/")[2]
            if version in self.hidden:
                raise urllib.error.HTTPError(url, self.refused, "", headers, io.BytesIO())
            headers["Docker-Content-Digest"] = "sha256:" + self.contents.get(version, "a") * 64
        else:
            start = int(url.partition("last=")[2].partition("&")[0] or 0)
            if start == self.broken_page:
                raise urllib.error.HTTPError(url, 404, "Not Found", headers, io.BytesIO())
            body = json.dumps({"name": "shop/app", "tags": self.versions[start:start + 2]}).encode()
            if start + 2 < len(self.versions):
                headers["Link"] = f'</v2/shop/app/tags/list?last={start + 2}&n=2>; rel="next"'
        answer = io.BytesIO(body)
        answer.headers = headers
        return answer


class Clock(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder, self.server = pathlib.Path(folder.name), FakeList()
        self.addCleanup(setattr, inside.Registry.__init__, "__defaults__", inside.Registry.__init__.__defaults__)
        inside.Registry.__init__.__defaults__ = (self.server,)

    def run_at(self, time, *versions):
        self.server.versions = list(versions)
        with contextlib.redirect_stdout(io.StringIO()) as screen, contextlib.redirect_stderr(io.StringIO()) as errors:
            self.code = first_seen.run(self.folder, [APP], time if callable(time) else lambda: time)
        return screen.getvalue() + errors.getvalue()

    def record(self):
        return first_seen.read_record(self.folder, APP)

    def for_renovate(self):
        """{version: (day, first letter of the digest)}"""
        data = json.loads((self.folder / "renovate" / f"{APP}.json").read_text(encoding="utf-8"))
        return {r["version"]: (r["releaseTimestamp"], r.get("digest", "       -")[7]) for r in data["releases"]}

    def ruled(self):
        rules = json.loads((self.folder / "first-seen.json").read_text(encoding="utf-8"))
        return rules["packageRules"][0]["matchPackageNames"]

    def test_a_new_version(self):
        self.run_at(DAY(1), "1.0", "1.1", "latest", "sha256-abc.sig", "main", "0123abc")
        self.assertEqual(self.record(), {
            "watched_since": DAY(1), "known_at_start": ["1.0", "1.1"], "seen": {}, "gone": {}, "source": "",
            "contents": {"1.0": [["sha256:" + "a" * 64, DAY(1)]], "1.1": [["sha256:" + "a" * 64, DAY(1)]]}})
        self.assertIn("new 1.2", self.run_at(DAY(2), "1.0", "1.1", "latest", "1.2"))
        seen = self.record()["seen"]["1.2"]
        self.assertEqual((seen["time"], seen["not_before"]), (DAY(2), DAY(1)))
        self.assertTrue(inside.DIGEST.fullmatch(seen["digest"]))
        self.run_at(DAY(3), "1.0", "1.1", "1.2")
        self.assertEqual(self.record()["seen"]["1.2"], seen)  # a time never changes

    def test_a_version_that_goes_and_comes_back_starts_to_wait_again(self):
        self.run_at(DAY(1), "1.0.0", "1.1.0")
        self.assertIn("gone 1.1.0", self.run_at(DAY(2), "1.0.0"))
        self.assertEqual(list(self.for_renovate()), ["1.0.0"])
        self.server.contents["1.1.0"] = "b"
        self.run_at(DAY(3), "1.0.0", "1.1.0")
        self.assertEqual(self.for_renovate(), {"1.0.0": (DAY(1), "a"), "1.1.0": (DAY(3), "b")})
        self.assertTrue(self.record()["seen"]["1.1.0"]["came_back"])

    def test_replaced_content_starts_to_wait_again(self):
        """This is what attackers did in 2025 and 2026: they put bad content behind an old and trusted version."""
        self.run_at(DAY(1), "1.0.0", "1.1.0")
        self.server.contents["1.0.0"] = "f"
        self.assertIn("other content 1.0.0", self.run_at(DAY(2), "1.0.0", "1.1.0"))
        self.assertEqual(self.for_renovate(), {"1.0.0": (DAY(2), "f"), "1.1.0": (DAY(1), "a")})

    def follow(self, versions, seen=()):
        return first_seen.choose_followed({"seen": {v: {"time": DAY(1)} for v in seen}}, set(versions), DAY(2))

    def test_which_versions_are_followed(self):
        versions = {f"1.{n}.0" for n in range(20)} | {"1.19.0-alpine", "2.0.0rc1", "2.0.0-rc.1", "1.3.0-debian", "1", "1.2.9"}
        hourly, daily = self.follow(versions, seen=["1.2.9"])
        self.assertEqual(hourly[:3], ["1.19.0", "1.18.0", "1.17.0"])
        self.assertIn("1.2.9", hourly)  # a new version of an older line
        for other in ("1.3.0-debian", "2.0.0rc1", "2.0.0-rc.1"):
            self.assertNotIn(other, hourly + daily)
        self.assertEqual(daily[:3] + daily[-1:], ["1", "1.19.0-alpine", "1.9.0", "1.0.0"])  # the others, once a day
        # Somebody who stays on 3.5 must get its updates, too.
        argo = {f"v3.{line}.{patch}" for line in range(7) for patch in range(9)}
        self.assertEqual(self.follow(argo)[0][:6], ["v3.6.8", "v3.6.7", "v3.5.8", "v3.5.7", "v3.4.8", "v3.4.7"])

    def test_the_newest_versions_of_each_older_major_version(self):
        """Without a digest, Renovate offers nothing to people who stay on 2.x and pin the digest."""
        charts = {f"{major}.{line}.0" for major in range(1, 31) for line in range(30)}
        hourly, daily = self.follow(charts)
        self.assertEqual(hourly[:4], ["30.29.0", "30.28.0", "30.27.0", "30.26.0"])
        self.assertIn("29.28.0", hourly)
        self.assertEqual(daily[:4], ["20.29.0", "20.28.0", "19.29.0", "19.28.0"])
        self.assertIn("1.29.0", daily)
        self.assertEqual(len(daily), first_seen.MOST_DAILY)

    def test_names_of_commits_and_builds_do_not_hide_the_real_versions(self):
        commits = {f"{number:07}-amd64" for number in range(9_950_684, 9_950_784)} | {"9950684"}
        self.assertEqual(self.follow(commits | {"v3.0.1", "v3.0.0"}), (["v3.0.1", "v3.0.0"], []))
        builds = {f"18.7-2026123109{n}-minimal-trixie" for n in range(10, 90)}
        hourly, daily = self.follow(builds | {"18.7-system-trixie", "17.9-system-trixie", "18", "17"})
        self.assertEqual((hourly, daily[:4], len(daily)), ([], ["18", "17", "18.7-system-trixie", "17.9-system-trixie"], first_seen.MOST_OTHERS))
        self.assertEqual(self.follow({"1234567", "7654321"})[1], ["7654321", "1234567"])  # no name has a dot: these are the versions

    def test_the_daily_versions_take_turns(self):
        daily = [f"1.{n}.0" for n in range(200)]
        known = {"contents": dict.fromkeys(daily)}
        turns = [first_seen.whose_turn(known, [f"2.{hour}.0", *daily][:200], f"2027-01-02T{hour:02}:47:00Z") for hour in range(24)]
        asked = sum(turns, [])
        self.assertLessEqual(set(daily[:-1]), set(asked))  # although the list moves each hour
        self.assertEqual(len([v for v in asked if v.startswith("1.")]), len(set(daily) & set(asked)))  # and nobody is asked twice
        self.assertLessEqual(max(map(len, turns)), 20)
        new = first_seen.whose_turn({}, daily, DAY(1))  # nobody knows them yet
        self.assertEqual(len(set(new)), first_seen.MOST_AT_ONCE + len(first_seen.whose_turn(known, daily, DAY(1))))

    def test_very_many_names_come_back_at_once(self):
        """A registry can forget half of the names for an hour. The next run must still end, or this image never gets newer."""
        self.addCleanup(setattr, first_seen, "MOST_QUESTIONS", first_seen.MOST_QUESTIONS)
        first_seen.MOST_QUESTIONS = 30
        names, asked = [f"1.{n}.0" for n in range(200)], []
        self.run_at(DAY(1), *names)
        self.run_at(DAY(2), *names[:5])

        def count(url, method="GET", token=None):
            asked.extend([url] if "/manifests/" in url else [])
            return self.server(url, method, token)
        inside.Registry.__init__.__defaults__ = (count,)
        self.run_at(DAY(3), *names)
        self.assertLessEqual(len(asked), 30)
        self.assertEqual(self.record()["gone"], {})

    def test_a_version_that_returns_to_our_lists_shows_no_old_content(self):
        self.addCleanup(setattr, first_seen, "MOST_DAILY", first_seen.MOST_DAILY)
        names = [f"1.{n}.0" for n in range(40)]
        self.run_at("2027-01-01T10:00:00Z", *names)
        self.assertEqual(self.for_renovate()["1.0.0"][1], "a")
        first_seen.MOST_DAILY = 0
        self.run_at("2027-01-01T11:00:00Z", *names)
        self.assertEqual(self.for_renovate()["1.0.0"][1], "-")
        self.server.contents["1.0.0"] = "b"
        first_seen.MOST_DAILY = 200
        for hour in range(12, 36):  # until it had its turn
            self.run_at(f"2027-01-{1 + hour // 24:02}T{hour % 24:02}:00:00Z", *names)
            self.assertIn(self.for_renovate()["1.0.0"][1], "-b")  # never the old content
        self.assertEqual(self.for_renovate()["1.0.0"][1], "b")

    def test_very_many_new_names_do_not_hide_other_content(self):
        self.addCleanup(setattr, first_seen, "MOST_QUESTIONS", first_seen.MOST_QUESTIONS)
        first_seen.MOST_QUESTIONS = 30
        self.run_at(DAY(1), "1.0.0", "1.1.0")
        self.server.contents["1.1.0"] = "f"
        self.run_at(DAY(2), "1.0.0", "1.1.0", *[f"0.{n}-x" for n in range(100)])
        self.assertEqual(self.for_renovate()["1.1.0"], (DAY(2), "f"))

    def test_a_version_comes_back_and_the_registry_does_not_say_its_digest(self):
        """Its content can be another one. So the old time does not count until we know it."""
        self.run_at(DAY(1), "1.0.0", "1.1.0")
        self.run_at(DAY(2), "1.0.0")
        self.server.contents["1.1.0"] = "?"  # this is no digest
        self.run_at(DAY(3), "1.0.0", "1.1.0")
        self.assertEqual(self.for_renovate()["1.1.0"], (DAY(3), "-"))

    def test_many_versions_come_back_and_one_has_other_content(self):
        names = [f"{major}.{line}.0" for major in range(1, 11) for line in range(30)]
        for hour in range(24):
            self.run_at(f"2026-12-01T{hour:02}:00:00Z", *names)
        old = self.for_renovate()["5.15.0"]
        self.run_at("2026-12-20T00:00:00Z", *names[:50])  # the registry forgets most of them for one hour
        self.server.contents["4.15.0"] = "f"
        self.run_at("2026-12-20T01:00:00Z", *names)
        found = self.for_renovate()
        self.assertEqual((found["5.15.0"], found["4.15.0"]), (old, ("2026-12-20T01:00:00Z", "f")))

    def test_a_file_with_another_shape_is_written_again(self):
        self.run_at(DAY(1), "1.0.0")
        for text in ("", "{}", "[]", "null"):
            (self.folder / "renovate" / f"{APP}.json").write_text(text, encoding="utf-8")
            with self.subTest(text=text):
                self.run_at(DAY(2), "1.0.0")
                self.assertEqual(self.for_renovate()["1.0.0"], (DAY(1), "a"))

    def test_every_version_has_a_time_for_renovate(self):
        """Renovate would hold a version without a time back for ever. And a wrong digest would lead back to old content."""
        first_seen.MOST_DAILY, kept = 0, first_seen.MOST_DAILY
        self.addCleanup(setattr, first_seen, "MOST_DAILY", kept)
        old = [f"1.{n}.{patch}" for n in range(20) for patch in range(5)]
        self.run_at(DAY(1), *old, "1.19", "1.19.4-alpine")
        found = self.for_renovate()
        self.assertEqual(set(found), set(old))  # the rule is only for full versions
        self.assertEqual(found["1.0.0"], (DAY(1), "-"))  # not followed: the time when we started, and no digest
        self.assertEqual(found["1.19.4"], (DAY(1), "a"))
        self.run_at(DAY(2), *old, "1.20.0", "1.20.1")
        found = self.for_renovate()
        self.assertEqual((found["1.20.1"], found["1.10.4"]), ((DAY(2), "a"), (DAY(1), "-")))  # 1.10 is not followed any more

    def test_a_time_is_never_too_early(self):
        """The registry answers slowly. Something could appear while we wait, so only a later time is safe."""
        self.run_at(DAY(1), "1.0.0")
        clock = iter(f"2027-01-02T10:{minute:02}:00Z" for minute in range(60))
        self.server.slow = lambda: next(clock)  # each answer takes one minute
        self.run_at(lambda: next(clock), "1.0.0", "1.1.0")
        last_answer = self.server.answered
        self.assertGreater(self.record()["seen"]["1.1.0"]["time"], last_answer)
        self.assertEqual(self.record()["contents"]["1.1.0"][0][1], self.record()["seen"]["1.1.0"]["time"])

    def test_the_rule_for_renovate(self):
        rules = first_seen.make_rules(["quay.io/a/b", APP])["packageRules"]
        self.assertEqual(rules[0]["matchPackageNames"], [APP])
        pattern = re.compile(rules[0]["matchCurrentValue"].strip("/"))
        self.assertEqual([v for v in ("1.2.3", "v1.2.3.4", "2027.1.0", "1.2", "16", "1.2.3-alpine", "1.2.3rc1", "latest") if pattern.search(v)],
                         ["1.2.3", "v1.2.3.4", "2027.1.0"])
        self.assertEqual([(r["matchDatasources"], r["matchUpdateTypes"], "changelogUrl" in r) for r in rules[1:]],
                         [(["custom.firstseen"], ["digest"], True), (["custom.firstseen"], ["pinDigest"], False)])

    def test_a_registry_that_hides_the_content(self):
        """We saw the names, but nobody looked at the content. So we must not say that we looked. Otherwise, replaced content would
        keep its old time in the rule for Renovate."""
        self.run_at(DAY(1), "1.0.0", "1.1.0")
        self.server.contents["1.1.0"], self.server.hidden = "f", {"1.0.0", "1.1.0", "1.2.0"}
        for day in (2, 4):
            self.assertIn("could not check ghcr.io/shop/app: ValueError: the registry shows the content of only 0 of 3 versions",
                          self.run_at(DAY(day), "1.0.0", "1.1.0", "1.2.0"))
            self.assertEqual(self.code, 1)
            self.assertEqual(self.ruled(), [APP] if day == 2 else [])
        self.assertEqual(self.for_renovate(), {"1.0.0": (DAY(1), "a"), "1.1.0": (DAY(1), "a")})
        self.server.hidden = {"1.0.0"}  # one of them is no reason to stop, but the log must name it
        self.assertIn("could not see the content of 1 of 3 versions of ghcr.io/shop/app: 1.0.0", self.run_at(DAY(5), "1.0.0", "1.1.0", "1.2.0"))
        self.assertEqual((self.code, self.for_renovate()), (0, {"1.0.0": (DAY(1), "a"), "1.1.0": (DAY(5), "f"), "1.2.0": (DAY(5), "a")}))

    def test_a_version_without_content(self):
        """Its makers deleted only the content and left the name. That is an answer, and no reason to stop with this image."""
        self.run_at(DAY(1), "1.0.0")
        self.server.hidden, self.server.refused = {"1.0.0"}, 404
        screen = self.run_at(DAY(2), "1.0.0", "1.0-slim")
        self.assertEqual(self.code, 0)
        self.assertIn("ghcr.io/shop/app: new 1.0-slim\nChecked 1 images, 0 failed.\n", screen)
        self.assertNotIn("could not", screen)
        # But if it has the content of no version at all, something is wrong with the registry, and nobody looked.
        self.server.hidden = {"1.0.0", "1.0-slim", "1.0-other"}
        screen = self.run_at(DAY(3), "1.0.0", "1.0-slim", "1.0-other")
        self.assertIn("could not check ghcr.io/shop/app: ValueError: the registry has the content of no version", screen)
        self.assertEqual((self.code, list(self.record()["seen"])), (1, ["1.0-slim"]))
        self.assertEqual(list(self.record()["seen"]), ["1.0-slim"])

    def test_an_image_that_left_the_rule_is_an_alarm(self):
        """One of many images fails for days. Its users get no waiting time any more, so somebody must hear about it."""
        others = [f"ghcr.io/shop/other{n}" for n in range(9)]
        self.server.versions = ["1.0.0"]
        for day, answer, expected in ((1, {}, 0), (2, {APP}, 0), (4, {APP}, 1), (5, set(), 0)):
            def check(folder, repository, clock, before):
                if repository in answer:
                    raise ValueError("strange")
                return ""
            with mock.patch.object(first_seen, "check", check), contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(first_seen.run(self.folder, [APP, *others], lambda: DAY(day)), expected, day)
            self.assertEqual("Nobody could look at these images for 2 days or more: ghcr.io/shop/app" in errors.getvalue(), expected == 1)

    def test_an_image_with_a_wrong_name_is_an_alarm(self):
        """It never worked, so it never left the rule either. Only the log named it."""
        def check(folder, repository, clock, before):
            if repository.endswith("typo"):
                raise ValueError("no such image")
            return ""
        with mock.patch.object(first_seen, "check", check), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as errors:
            code = first_seen.run(self.folder, ["ghcr.io/a/typo", *(f"ghcr.io/shop/app{n}" for n in range(9))], lambda: DAY(1))
        self.assertEqual(code, 1)
        self.assertIn("Not one look at these images has worked yet: ghcr.io/a/typo\n", errors.getvalue())

    def test_an_alarm_if_the_few_that_had_their_turn_failed(self):
        """Each failure took long, so only one of 10 images had its turn. It failed, and we said that this run was fine."""
        def check(folder, repository, clock, before):
            first_seen.time.passed = first_seen.MOST_SECONDS + 1
            raise ValueError("too slow")
        with mock.patch.object(first_seen, "check", check), mock.patch.object(first_seen, "time") as time, \
                contextlib.redirect_stdout(io.StringIO()) as screen, contextlib.redirect_stderr(io.StringIO()):
            time.passed, time.monotonic = 0, lambda: first_seen.time.passed
            code = first_seen.run(self.folder, [f"ghcr.io/shop/app{n}" for n in range(10)], lambda: DAY(1), workers=1)
        self.assertEqual((code, screen.getvalue()), (1, "Checked 1 images, 1 failed. 9 follow next time.\n"))

    def test_an_empty_list_of_images(self):
        with self.assertRaisesRegex(SystemExit, "The list of images is empty"):
            first_seen.run(self.folder, [], lambda: DAY(1))

    def test_who_is_in_the_rule(self):
        self.run_at(DAY(1), "1.0", "1.1-alpine")
        self.assertEqual(self.ruled(), [])  # it has no full version, so the rule could not do anything
        self.run_at(DAY(2), "1.0", "1.0.0")
        self.assertEqual(self.ruled(), [APP])
        self.server.broken_page = 0
        self.run_at(DAY(3), "1.0", "1.0.0")
        self.assertEqual(self.ruled(), [APP])  # one failure is no problem
        self.run_at(DAY(5), "1.0", "1.0.0")
        self.assertEqual(self.ruled(), [])  # Renovate must update this image in the normal way again

    def test_an_empty_list_is_a_fault_of_the_registry(self):
        self.run_at(DAY(1), "1.0.0")
        self.assertIn("shows no versions", self.run_at(DAY(2), "latest"))
        self.assertEqual(self.record()["gone"], {})

    def test_it_stops_in_time_and_the_oldest_check_comes_first(self):
        names = [f"ghcr.io/shop/app{n}" for n in range(3)]
        first_seen.write_json(self.folder / "seen" / "checks.json", {names[0]: DAY(3), names[1]: DAY(1), names[2]: DAY(2)})
        asked, kept = [], first_seen.check
        self.addCleanup(setattr, first_seen, "check", kept)
        first_seen.check = lambda folder, name, clock, before: asked.append((name, before)) or ""
        with contextlib.redirect_stdout(io.StringIO()):
            first_seen.run(self.folder, names, lambda: DAY(4), workers=1)
        self.assertEqual(asked, [(names[1], DAY(1)), (names[2], DAY(2)), (names[0], DAY(3))])
        self.addCleanup(setattr, first_seen, "MOST_SECONDS", first_seen.MOST_SECONDS)
        first_seen.MOST_SECONDS = -1
        with contextlib.redirect_stdout(io.StringIO()) as screen:
            self.assertEqual(first_seen.run(self.folder, names, lambda: DAY(5), workers=1), 0)
        self.assertIn("Checked 0 images, 0 failed. 3 follow next time.", screen.getvalue())
        self.assertEqual(json.loads((self.folder / "seen" / "checks.json").read_text(encoding="utf-8")), dict.fromkeys(names, DAY(4)))

    def test_a_strange_answer_does_not_stop_the_others(self):
        def strange(url, method="GET", token=None):
            if "/broken/" in url:
                raise TypeError("not one of the errors that we expect")
            return self.server(url, method, token)
        inside.Registry.__init__.__defaults__ = (strange,)
        self.server.versions = ["1.0.0"]
        with contextlib.redirect_stdout(io.StringIO()) as screen, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(first_seen.run(self.folder, ["ghcr.io/broken/app", APP], lambda: DAY(1)), 1)
        self.assertIn("Checked 2 images, 1 failed.", screen.getvalue())
        self.assertEqual(self.ruled(), [APP])

    def test_half_a_list_changes_nothing(self):
        self.run_at(DAY(1), "1", "2", "3", "4")
        before = self.record()
        self.server.broken_page = 2
        self.assertIn("could not check", self.run_at(DAY(2), "1", "2", "3", "4", "5"))
        self.assertEqual(self.record(), before)
        self.server.broken_page = None
        self.run_at(DAY(3), "1", "2", "3", "4", "5")
        self.assertEqual(self.record()["seen"]["5"]["not_before"], DAY(1))  # the failed day proves nothing

    def test_a_registry_cannot_send_us_to_another_place(self):
        def evil(url, method="GET", token=None):
            answer = io.BytesIO(b'{"tags": ["1"]}')
            answer.headers = Message()
            answer.headers["Link"] = '<http://10.0.0.1/v2/other/tags/list?last=1>; rel="next"'
            return answer
        with self.assertRaisesRegex(ValueError, "strange address"):
            first_seen.list_versions(inside.Registry(APP + ":latest", evil))

    def test_names_of_versions(self):
        good = ["1.2.3", "v1.2", "2027.1.0b2", "16-alpine", "1.0_rc1", "8.10.5-trixie", "v1.0.0+build.5", "20261231"]
        bad = ["latest", "main", "sha256-aa.sig", "pr-12", "1234567abcdef", "nightly", "v", "-1"]
        found = first_seen.list_versions(inside.Registry(APP + ":x", self.with_versions(good + bad)))
        self.assertEqual(sorted(found), sorted(good))

    def with_versions(self, versions):
        self.server.versions = versions
        return self.server

    def test_the_website(self):
        self.run_at(DAY(1), "1.0")
        self.run_at(DAY(2), "1.0", "1.1")
        app = website.create_app(self.folder, "https://example.dev", now=lambda: datetime(2027, 1, 4, tzinfo=timezone.utc))

        def get(path):
            result = {}
            body = b"".join(app({"REQUEST_METHOD": "GET", "PATH_INFO": path}, lambda code, headers: result.update(code=code[:3])))
            return result["code"], body.decode()
        self.assertIn("mumernadeem/version-time-machine//renovate/first-seen", get("/renovate")[1])
        self.assertIn("https://example.dev/compare?image={{encodeURIComponent packageName}}&amp;from={{currentDigest}}&amp;to=", get("/renovate")[1])
        self.assertIn("1.1", get(f"/seen/{APP}")[1])
        self.assertNotIn("newest 200", get(f"/seen/{APP}")[1])
        self.assertEqual(json.loads(get(f"/api/v1/seen/{APP}")[1])["watched_since"], DAY(1))
        for text in (APP, "it leaves the rule", "If you pin digests"):
            self.assertIn(text, get("/renovate")[1])
        for path, expected in (("/renovate/ghcr.io/shop/app", "404"), ("/seen/10.0.0.1/x", "404"), ("/seen/../../etc/passwd", "404"), ("/api/v1/seen/ghcr.io/a/../checks", "400"),
                               ("/api/v1/seen/checks", "404")):
            with self.subTest(path=path):
                self.assertEqual(get(path)[0], expected)
        record = self.record()
        record["seen"].update({f"2.{n}": record["seen"]["1.1"] for n in range(200)})
        first_seen.write_json(self.folder / "seen" / f"{APP}.json", record)
        self.assertIn("These are the newest 200 of 201. The JSON has all of them.", get(f"/seen/{APP}")[1])


if __name__ == "__main__":
    unittest.main()

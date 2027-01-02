"""Tests for saving and showing what changed inside. They need no internet: python3 -m unittest"""
import contextlib
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest
import urllib.error
from datetime import datetime, timezone
from unittest import mock

import describe
import explanations
import fixes
import inside
import layers
import report
import website
from test_inside import NEW, OLD, FakeRegistry, Security, deb

IMAGE = "docker.io/library/shop:1.0"
NOW = "2027-01-05T00:30:00Z"


def csv_file(folder, day, digest, image=IMAGE):
    (folder / "daily").mkdir(parents=True, exist_ok=True)
    (folder / "daily" / f"{day}T001700Z.csv").write_text(
        f"checked_at,image,status,digest,error\n{day}T00:17:05Z,{image},found,{digest},\n", encoding="utf-8")


class Base(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = pathlib.Path(folder.name)
        self.server = FakeRegistry()
        self.addCleanup(setattr, inside.Registry.__init__, "__defaults__", inside.Registry.__init__.__defaults__)
        inside.Registry.__init__.__defaults__ = (self.server,)
        self.security = Security("test_debian")
        self.security.setUp()
        self.addCleanup(self.security.doCleanups)
        self.sources = self.security.sources
        self.old, self.new = self.server.build(OLD), self.server.build(NEW, scanner="docker-scout-1.30.0")

    def run_describe(self, most=40, now=NOW):
        screen, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(screen), contextlib.redirect_stderr(errors):
            code = describe.run(self.folder, self.sources, describe.Builds(self.folder / "cache"), most, lambda: now)
        return code, screen.getvalue(), errors.getvalue()

    def saved(self):
        return sorted((self.folder / "inside").glob("*/*.json"))

    def only_others(self, digest):
        """The same content for Intel and AMD under another digest, because another processor type got new content."""
        index = json.loads(self.server.files[digest])
        index["manifests"].append({"digest": "sha256:" + "9" * 64, "platform": {"os": "linux", "architecture": "s390x"}})
        return self.server.add(index)


class Describe(Base):
    def test_a_recorded_change_is_explained_once(self):
        csv_file(self.folder, "2027-01-03", self.old)
        csv_file(self.folder, "2027-01-04", self.new)
        code, screen, _ = self.run_describe()
        self.assertEqual(code, 0)
        self.assertIn("shop:1.0: The updated packages contain fixes for 2 known security problems.", screen)
        change = json.loads(self.saved()[0].read_text(encoding="utf-8"))
        self.assertEqual((change["level"], change["source"], change["looked_at"]), ("security", "recorder", NOW))
        self.assertEqual(self.saved()[0].parent.name, "2027-01")
        asked = len(self.server.asked)
        self.assertIn("Looked inside 0 changes", self.run_describe()[1])
        self.assertEqual(len(self.server.asked), asked)  # nothing is read twice

    def test_a_break_in_the_connection_is_tried_again(self):
        csv_file(self.folder, "2027-01-03", self.old)
        csv_file(self.folder, "2027-01-04", self.new)
        files, self.server.files = self.server.files, {self.old: b"broken"}
        code, _, errors = self.run_describe()
        self.assertEqual((code, self.saved()), (0, []))  # one strange image is no reason for an alarm
        self.assertIn("does not match its digest", errors)
        self.server.files = files
        self.assertEqual(self.run_describe()[0], 0)
        self.assertEqual(len(self.saved()), 1)

    def record_many(self, number, image="docker.io/library/shop"):
        for day, digest in (("2027-01-03", self.old), ("2027-01-04", self.new)):
            (self.folder / "daily").mkdir(exist_ok=True)
            lines = [f"{day}T00:17:05Z,{image}:1.{n},found,{digest}," for n in range(number)]
            (self.folder / "daily" / f"{day}T001700Z.csv").write_text("\n".join(["checked_at,image,status,digest,error", *lines, ""]), encoding="utf-8")

    def test_an_alarm_if_nothing_works(self):
        self.record_many(5)
        self.server.files = {self.old: b"broken"}
        self.assertEqual(self.run_describe()[0], 1)

    def test_no_alarm_if_the_free_requests_are_used_up(self):
        """They come back by themselves after some hours. Until then, we save nothing that is not true."""
        self.record_many(6, "docker.io/maker/shop")
        self.server.left = 3
        code, screen, errors = self.run_describe()
        self.assertEqual((code, self.saved()), (0, []))
        self.assertIn("too few free requests are left at this registry", errors)
        builds = describe.Builds(self.folder / "cache")
        for answer, expected in ((None, 0), (urllib.error.HTTPError("x", 429, "", {}, None), 0), (ValueError("strange"), 1)):
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()), \
                    mock.patch.object(inside, "read_build", side_effect=answer) if answer else contextlib.nullcontext():
                self.assertEqual(describe.collect(self.folder, builds, 10), expected)
        self.server.left = 90
        self.run_describe()
        self.assertEqual(len(self.saved()), 6)

    def test_a_list_that_is_down_does_not_stop_the_others(self):
        """Debian's list is down, and the changes that wait for it come first. Those of other systems must still get their turn."""
        self.record_many(4)
        down = fixes.NotNow("one of the public security lists cannot be read now (debian)")
        with mock.patch.object(self.sources, "between", side_effect=[down, down, [], []]):
            screen = self.run_describe(most=1)[1]
        self.assertIn("The rest follows next time.\nLooked inside 1 change, 2 failed.", screen)
        with mock.patch.object(self.sources, "between", side_effect=RuntimeError("too few free requests left at this registry")):
            self.assertIn("Looked inside 0 changes, 1 failed.", self.run_describe(most=1)[1])  # here, the limit counts

    def test_an_alarm_if_a_change_waits_for_days(self):
        """If the address of a public list changes, one try per hour can fail for ever. Nobody would know why the page stays empty."""
        self.record_many(2)
        down = mock.patch.object(self.sources, "between", side_effect=fixes.NotNow("one of the public security lists cannot be read now"))
        for now, expected in (("2027-01-04T01:00:00Z", 0), ("2027-01-06T00:17:00Z", 0), ("2027-01-06T00:18:00Z", 1)):
            with down:
                code, _, errors = self.run_describe(now=now)
            self.assertEqual((code, "2 changes wait for more than 2 days." in errors), (expected, bool(expected)), now)
        self.assertEqual(self.run_describe(now="2027-01-06T01:00:00Z")[0], 0)

    def test_an_alarm_if_too_many_changes_wait(self):
        """Each of them would work, but they never get their turn."""
        self.record_many(3)
        for now, expected in (("2027-01-06T00:17:00Z", 0), ("2027-01-06T00:18:00Z", 1)):
            code, screen, errors = self.run_describe(most=1, now=now)
            self.assertIn("The rest follows next time.\nLooked inside 1 change, 0 failed.", screen)
            self.assertEqual((code, "1 change waits for more than 2 days." in errors), (expected, bool(expected)), now)

    def test_a_public_list_with_a_new_address(self):
        """The old address then says 404, as for a list that nobody publishes. But this one worked before. So we must wait, and not
        write down for ever that nobody can look up the fixes."""
        self.record_many(1)
        with mock.patch.object(fixes.recorder, "request", side_effect=urllib.error.HTTPError("x", 404, "Not Found", {}, io.BytesIO())):
            with self.assertRaises(OSError) as raised:
                fixes.download(fixes.DEBIAN)
            self.assertNotIsInstance(raised.exception, FileNotFoundError)  # Debian always has a list
            with self.assertRaises(FileNotFoundError):
                fixes.download(fixes.REDHAT.format(version=10))
        self.sources.load(Security.DEBIAN)  # it worked before
        self.security.answers.clear()
        self.security.time += fixes.KEEP_HOURS * 3600 * 10 ** 6
        for err in (OSError("no answer"), FileNotFoundError("404")):
            self.sources.fetch, self.sources.silent = mock.Mock(side_effect=err), {}
            for _ in range(2):
                self.assertIn("one of the public security lists cannot be read now (debian)", self.run_describe()[2])
            self.assertEqual((self.saved(), self.sources.fetch.call_count), ([], 1))  # and we do not ask again at once

    def test_a_list_must_be_newer_than_the_change(self):
        """The makers can build an image again some minutes after a fix came out. A list from this morning does not know it."""
        csv_file(self.folder, "2027-01-03", self.old)
        csv_file(self.folder, "2027-01-04", self.new)
        self.run_describe()
        self.assertEqual(self.sources.after, datetime(2027, 1, 4, 0, 17, 5, tzinfo=timezone.utc).timestamp())

    def test_we_give_up_after_many_tries(self):
        csv_file(self.folder, "2027-01-03", self.old)
        csv_file(self.folder, "2027-01-04", self.new)
        self.server.files[self.old] = b"broken"
        for _ in range(describe.MOST_TRIES - 1):
            self.run_describe()
        self.assertEqual(self.saved(), [])
        self.assertIn("every try failed", self.run_describe()[1])
        self.assertEqual(json.loads(self.saved()[0].read_text(encoding="utf-8"))["marks"], ["unknown"])
        self.assertIn("Looked inside 0 changes, 0 failed.", self.run_describe()[1])

    def test_a_problem_of_the_network_is_no_reason_to_give_up(self):
        builds = describe.Builds(self.folder / "cache")
        for err, counts in ((urllib.error.HTTPError("x", 503, "", {}, None), False), (urllib.error.HTTPError("x", 429, "", {}, None), False),
                            (TimeoutError(), False), (RuntimeError("no list"), False), (ValueError("strange"), True), (TypeError("strange"), True)):
            with self.subTest(err=err):
                for _ in range(describe.MOST_TRIES):
                    answer = builds.give_up(type(err).__name__ + str(err), err)
                self.assertEqual(answer, counts)

    def test_content_that_the_registry_deleted(self):
        csv_file(self.folder, "2027-01-03", self.old)
        csv_file(self.folder, "2027-01-04", self.new)
        del self.server.files[self.old]
        self.assertEqual(self.run_describe()[0], 0)
        self.assertEqual(json.loads(self.saved()[0].read_text(encoding="utf-8"))["headline"],
                         "We cannot look inside, because the registry does not have the old content.")

    def test_the_reason_is_remembered_too(self):
        builds, asked = describe.Builds(self.folder / "cache"), []

        def read():
            asked.append(1)
            raise layers.CannotRead("it has too many packages")
        for _ in range(2):
            with self.assertRaisesRegex(inside.NoList, "it has too many packages"):
                builds.get(self.old, read)
        self.assertEqual(len(asked), 1)

    def test_two_different_processors_are_not_compared(self):
        def read(platform):
            return lambda: {**inside.read_build(inside.Registry(IMAGE), self.old), "image_digest": platform, "platform": platform}
        change = {"image": IMAGE, "old_digest": self.old, "new_digest": self.new}
        found = describe.describe(change, read("linux/arm64"), read(None), self.sources, NOW)
        self.assertEqual((found["marks"], found["headline"]), (["unknown"], "We cannot look inside, because the old content is for linux/arm64 "
                                                               "and the new one for linux/amd64."))

    def test_an_image_without_a_list_is_not_asked_again(self):
        secret = self.server.build(OLD, lists=False)
        csv_file(self.folder, "2027-01-03", secret)
        csv_file(self.folder, "2027-01-04", self.new)
        self.assertEqual(self.run_describe()[0], 0)
        self.assertEqual(json.loads(self.saved()[0].read_text(encoding="utf-8"))["level"], "unknown")

    def test_only_another_processor_type_changed(self):
        csv_file(self.folder, "2027-01-03", self.old)
        csv_file(self.folder, "2027-01-04", self.only_others(self.old))
        self.run_describe()
        change = json.loads(self.saved()[0].read_text(encoding="utf-8"))
        self.assertEqual((change["level"], change["fixes"]), ("nothing", []))
        self.assertIn("Only Windows, other processor types", change["headline"])

    def test_a_version_that_its_makers_upload_step_by_step(self):
        """At first, there is only the image for another processor. So not "this version", only this content has none for us."""
        first = self.server.add({"manifests": [{"digest": "sha256:" + "9" * 64, "platform": {"os": "linux", "architecture": "s390x"}}]})
        for day, digest in (("2027-01-03", first), ("2027-01-04", self.new), ("2027-01-05", first)):
            csv_file(self.folder, day, digest)
        self.run_describe()
        found = {c["noticed"][:10]: c["headline"] for c in (json.loads(p.read_text(encoding="utf-8")) for p in self.saved())}
        self.assertEqual(found, {"2027-01-04": "We cannot look inside, because the old content has no image for linux/amd64.",
                                 "2027-01-05": "We cannot look inside, because the new content has no image for linux/amd64."})

    def test_the_same_change_again(self):
        """The makers went back and then forward again. This is a third change, although its two digests are the first ones."""
        for day, digest in (("01-02", self.old), ("01-03", self.new), ("01-04", self.old), ("01-05", self.new), ("02-06", self.old), ("02-07", self.new)):
            csv_file(self.folder, f"2027-{day}", digest)
        self.run_describe()
        self.assertEqual(sorted(json.loads(p.read_text(encoding="utf-8"))["noticed"][5:10] for p in self.saved()),
                         ["01-03", "01-04", "01-05", "02-06", "02-07"])
        self.assertEqual(len({path.stem for path in self.saved()}), 5)  # each one has its own page
        self.assertIn("Looked inside 0 changes, 0 failed.", self.run_describe()[1])
        self.assertEqual(len(self.saved()), 5)

    def test_a_screen_that_does_not_know_every_letter(self):
        """The arrow in "1.0 → 1.1" stopped the job after the first change, for example with a file on Windows."""
        for module, name in ((layers, "MAX_IMAGE"), (layers, "MAX_TEXT"), (layers, "MAX_SECONDS"), (inside, "MAX_FILE")):
            self.addCleanup(setattr, module, name, getattr(module, name))  # main() allows more than the website
        screen = io.TextIOWrapper(io.BytesIO(), encoding="ascii")
        with contextlib.redirect_stdout(screen), mock.patch.multiple(
                describe, right_time=lambda: None, run=lambda *_: print("shop:1.0: 1.0 → 1.1") or 0):
            self.assertEqual(describe.main(["run", "--data", str(self.folder)]), 0)
        screen.seek(0)
        self.assertEqual(screen.read().strip(), "shop:1.0: 1.0 ? 1.1")

    def test_the_limit(self):
        csv_file(self.folder, "2027-01-03", self.old)
        csv_file(self.folder, "2027-01-04", self.new)
        self.assertIn("The rest follows next time.", self.run_describe(most=0)[1])


@unittest.skipUnless(shutil.which("git"), "needs Git, which the small image of the website does not have")
class Archive(Base):
    """A tiny copy of Docker's archive with three days."""

    PAGE = """## `shop:1.0`

```console
$ docker pull shop@{index}
```

### `shop:1.0` - linux; amd64

```console
$ docker pull shop@{image}
```
-\tImage ID: `{config}`
-\tLayers:
\t-\t`sha256:{layer}`
\t\tMIME: application/vnd.oci.image.layer.v1.tar+gzip

### `shop:1.0` - unknown; unknown

```console
$ docker pull shop@{attached}
```
-\tImage ID: `sha256:{layer}`
-\tLayers:
\t-\t`{sbom}`
\t\tSize: 6.1 MB (6064161 bytes)
\t\tMIME: application/vnd.in-toto+json
\t-\t`{record}`
\t\tSize: 52 KB
\t\tMIME: application/vnd.in-toto+json
"""

    def git(self, *arguments, day=None):
        env = {"GIT_COMMITTER_DATE": f"{day}T05:00:00Z", "GIT_AUTHOR_DATE": f"{day}T05:00:00Z"} if day else {}
        subprocess.run(["git", "-C", str(self.clone), "-c", "user.name=t", "-c", "user.email=t@example.com",
                        "-c", "commit.gpgsign=false", *arguments], check=True, capture_output=True, env={**os.environ, **env})

    def write(self, day, index_digest):
        index = json.loads(self.server.files[index_digest])
        attached = json.loads(self.server.files[index["manifests"][1]["digest"]])
        _, record, sbom = (layer["digest"] for layer in attached["layers"])
        config = json.loads(self.server.files[index["manifests"][0]["digest"]])["config"]["digest"]
        path = self.clone / "repos" / "shop" / "remote"
        path.mkdir(parents=True, exist_ok=True)
        (path / "1.0.md").write_text(self.PAGE.format(
            index=index_digest, image=index["manifests"][0]["digest"], attached=index["manifests"][1]["digest"],
            layer="e" * 64, sbom=sbom, record=record, config=config), encoding="utf-8", newline="\n")
        self.git("add", ".")
        self.git("commit", "-q", "-m", day, day=day)

    def archive_of(self, *days):
        self.clone = self.folder / "repo-info"
        self.clone.mkdir()
        self.git("init", "-q")
        for day, digest in days:
            self.write(day, digest)

    def import_archive(self, since="2026-12-01"):
        with contextlib.redirect_stdout(io.StringIO()) as screen, contextlib.redirect_stderr(screen):
            code = describe.archive(self.folder, self.clone, [IMAGE, "quay.io/x/y:1"], since, self.sources,
                                    describe.Builds(self.folder / "cache"), 0, lambda: NOW)
        return code, screen.getvalue()

    def test_a_fault_of_the_network_does_not_stop_the_import(self):
        self.archive_of(("2026-11-20", self.old), ("2026-12-10", self.new), ("2026-12-20", self.server.build(NEW, commit="d" * 40)))
        attached = json.loads(self.server.files[json.loads(self.server.files[self.old])["manifests"][1]["digest"]])
        sbom = attached["layers"][2]["digest"]
        good, self.server.files[sbom] = self.server.files[sbom], b"half"
        code, screen = self.import_archive()
        self.assertEqual((code, [json.loads(p.read_text(encoding="utf-8"))["noticed"][:10] for p in self.saved()]), (1, ["2026-12-20"]))
        self.assertIn("Looked inside 1 archived change, 1 failed. Start it again to try those again.", screen)
        self.server.files[sbom] = good
        self.assertEqual(self.import_archive(), (0, "2026-12-10 shop:1.0: The updated packages contain fixes for 2 known security problems. "
                                                    "Criminals already use 1 of them. 1 more fix has no public number yet.\n"
                                                    "Looked inside 1 archived change, 0 failed.\n"))

    def test_the_archive_ends_where_our_own_recordings_begin(self):
        """Otherwise one change counts twice, because Docker's archive and we often see different digests of the same content."""
        last = self.server.build(NEW, commit="d" * 40)
        self.archive_of(("2026-11-20", self.old), ("2026-12-10", self.new), ("2026-12-20", last))
        for day, digest, days in (
                ("2026-12-05", self.old, []),                              # we saw both changes ourselves
                ("2026-12-10", self.new, ["2026-12-10"]),                  # the archive was some hours late
                ("2026-12-12", self.new, ["2026-12-10"]),
                ("2026-12-22", last, ["2026-12-10", "2026-12-20"]),
                ("2026-12-22", self.old, ["2026-12-10", "2026-12-20"]),    # old content came back after all that
                ("2026-12-05", self.only_others(last), ["2026-12-10", "2026-12-20"])):  # the archive does not know it
            with self.subTest(day=day, digest=digest[:19]):
                shutil.rmtree(self.folder / "daily", ignore_errors=True)
                shutil.rmtree(self.folder / "inside", ignore_errors=True)
                csv_file(self.folder, day, digest)
                self.import_archive()
                self.assertEqual(sorted(json.loads(p.read_text(encoding="utf-8"))["noticed"][:10] for p in self.saved()), days)

    def test_the_archive_knows_our_first_content_under_another_digest(self):
        self.archive_of(("2026-11-20", self.old), ("2026-12-10", self.new), ("2026-12-20", self.server.build(NEW, commit="d" * 40)))
        csv_file(self.folder, "2026-12-12", self.only_others(self.new))
        with contextlib.redirect_stdout(io.StringIO()):
            describe.collect(self.folder, describe.Builds(self.folder / "cache"), 10)  # hourly.sh does this
        self.import_archive()
        self.assertEqual([json.loads(p.read_text(encoding="utf-8"))["noticed"][:10] for p in self.saved()], ["2026-12-10"])

    def test_a_second_import_from_an_earlier_day(self):
        """It knows an earlier digest of the first content. So the same change would get another name and count twice."""
        self.archive_of(("2026-11-20", self.old), ("2026-12-02", self.only_others(self.old)), ("2026-12-10", self.new))
        self.import_archive("2026-12-05")
        names = self.saved()
        self.assertEqual(self.import_archive("2026-12-01")[1], "Looked inside 0 archived changes, 0 failed.\n")
        self.assertEqual((len(names), self.saved()), (1, names))

    def test_old_changes_from_the_archive(self):
        # The same content for our processor type under another list: not a change, but somebody may have it.
        index = json.loads(self.server.files[self.old])
        index["note"] = "arm changed"
        second = self.server.add(index)
        self.archive_of(("2026-11-20", self.old), ("2026-12-02", second), ("2026-12-10", self.new))
        self.import_archive()
        self.assertEqual([p.name[:8] for p in self.saved()], ["shop-1.0"])
        change = json.loads(self.saved()[0].read_text(encoding="utf-8"))
        self.assertEqual((change["noticed"], change["source"]), ("2026-12-10T05:00:00Z", "docker-archive"))
        self.assertEqual(change["old_digests"], [self.old, second])
        self.assertEqual(len([f for f in change["fixes"] if f["id"]]), 2)
        self.assertEqual((change["settings"], change["marks"]), ([], ["security"]))
        self.assertNotIn(("GET", self.old), self.server.asked)  # the archive knows the files, so no pull is counted


class Pages(Base):
    def setUp(self):
        super().setUp()
        csv_file(self.folder, "2027-01-03", self.old)
        csv_file(self.folder, "2027-01-04", self.new)
        self.run_describe()
        self.app = website.create_app(self.folder, "https://example.dev",
                                      now=lambda: datetime(2027, 1, 4, 12, tzinfo=timezone.utc), check_every=-1)
        self.id = self.saved()[0].stem

    def get(self, path, query=""):
        result = {}

        def start(code, headers):
            result.update(code=code[:3], headers=dict(headers))
        body = b"".join(self.app({"REQUEST_METHOD": "GET", "PATH_INFO": path, "QUERY_STRING": query}, start))
        return result["code"], body.decode(), result["headers"]

    def saved_change(self):
        return next(path for path in self.saved() if path.stem == self.id)

    def test_the_pages(self):
        for path, texts in {
                "/": ["The version number stays the same", "January 2027", "The updated packages contain fixes for 2 known security problems.",
                      "was removed since 3 Jan 2027"],
                "/api": ["Only changes between our own checks", "about once an hour", "/blob/main/data/LICENSE",
                         "So the mark nothing can also mean that only Windows or other processor types, such as ARM, got new content."],
                "/changes": ["1 change found", f"/inside/{self.id}"],
                f"/image/{IMAGE}": ["What changed inside", "Security fixes"],
                f"/inside/{self.id}": ["What changed inside shop:1.0", "openssl", "and 1 more from the same source",
                                       "https://security-tracker.debian.org/tracker/CVE-2026-9002", 'class="attacked"',
                                       "1 more problem without a public number", "in our own recordings", "/blob/main/data/LICENSE",
                                       "published with the images, for Linux on normal Intel and AMD computers."]}.items():
            code, body, _ = self.get(path)
            with self.subTest(path=path):
                self.assertEqual(code, "200")
                for text in texts:
                    self.assertIn(text, body)
        self.assertEqual(self.get("/inside/nothing")[0], "404")
        self.assertNotIn("Changes only for Windows", self.get("/changes")[1])

    def test_your_copy(self):
        code, _, headers = self.get("/search", f"q=shop:1.0@{self.old}")
        self.assertEqual((code, headers["Location"]), ("302", f"/image/{IMAGE}?have={self.old}"))
        self.assertIn("It is old. Its packages lack fixes for 2 known security problems.", self.get(f"/image/{IMAGE}", f"have={self.old}")[1])
        self.assertIn("It has the newest content that we know.", self.get(f"/image/{IMAGE}", f"have={self.new}")[1])
        for strange in ("sha256:" + "7" * 64, "<script>", ""):
            body = self.get(f"/image/{IMAGE}", f"have={strange}")[1]
            self.assertNotIn("Your copy", body)
            self.assertNotIn("<script>", body)

    def test_a_copy_from_before_other_processor_types_got_their_content(self):
        """Docker's archive saw two digests after this change. Between them, only other processor types got new content."""
        first, path = "sha256:" + "7" * 64, self.saved()[0]
        describe.write_json(path, {**json.loads(path.read_text(encoding="utf-8")), "new_digests": [first, self.new]})
        for digest, hint in ((first, True), (self.new, False)):
            body = self.get(f"/image/{IMAGE}", f"have={digest}")[1]
            self.assertIn("It has the newest content that we know.", body)
            self.assertEqual("We looked only at Linux on normal Intel and AMD computers." in body, hint)

    def test_only_other_processor_types_got_new_content(self):
        """About half of the changes that we record are like this. An Intel or AMD computer has nothing new to get."""
        later = self.only_others(self.new)
        csv_file(self.folder, "2027-01-05", later)
        self.run_describe()
        body = self.get(f"/image/{IMAGE}", f"have={self.new}")[1]
        for text in ("It has the newest content that we know.", "We looked only at Linux on normal Intel and AMD computers.",
                     '<span class="level nothing">Other computers</span>', "Nothing changed for Linux on normal Intel and AMD computers."):
            self.assertIn(text, body)
        warning = "Other computers can have newer content, and then the digest changes, too."
        self.assertIn(warning, body)
        body = self.get(f"/image/{IMAGE}", f"have={self.old}")[1]
        self.assertIn("We looked only at Linux on normal Intel and AMD computers.", body)
        self.assertNotIn(warning, body)
        for digest, state, missed in ((self.old, "old", 1), (self.new, "newest", 0), (later, "newest", 0)):
            answer = json.loads(self.get("/api/v1/check", f"image=shop:1.0&digest={digest}")[1])
            self.assertEqual((answer["state"], answer["complete"], len(answer["missed_changes"])), (state, True, missed))
        for start, marks in ((self.old, ["security"]), (self.new, ["nothing"])):
            answer = json.loads(self.get("/api/v1/compare", f"image=shop&from={start}&to={later}")[1])
            self.assertEqual((answer["state"], answer["marks"]), ("done", marks))
        body = self.get("/changes")[1]
        self.assertIn("2 changes found", body)  # nothing is hidden
        self.assertIn("Changes only for Windows or other processor types, such as ARM: 1.", body)
        body = self.get("/api")[1]  # the examples show something
        for example in (f"/api/v1/check?image=shop:1.0&amp;digest={self.old}", f"/api/v1/compare?image=shop&amp;from={self.old}&amp;to={self.new}"):
            self.assertIn(example, body)
        front = self.get("/")[1]
        self.assertIn("<dt>changes without a new version number</dt><dd>1</dd>", front)
        self.assertNotIn("Nothing changed", front)

    def test_nothing_but_other_processor_types(self):
        for path in self.saved():
            path.unlink()
        for day, digest in (("2027-01-03", self.new), ("2027-01-04", self.only_others(self.new))):
            csv_file(self.folder, day, digest)
        self.run_describe()
        front = self.get("/")[1]
        self.assertNotIn("What we found inside", front)
        self.assertNotIn("Newest changes", front)
        self.assertIn("1 of 1 versions changed since 3 Jan 2027", front)
        self.assertIn("1 change found", self.get("/changes")[1])

    def test_the_report_of_a_month(self):
        def read(month="2027-01"):
            screen = io.TextIOWrapper(io.BytesIO(), encoding="ascii")
            with contextlib.redirect_stdout(screen):
                self.assertEqual(report.main([month, "--data", str(self.folder)]), 0)
            return screen.buffer.getvalue().decode("utf-8")
        text = read()
        self.assertIn("We checked 1 such change of 1 version from our list.", text)
        self.assertIn("**At least 1 of the 1 changes brought known security fixes.**", text)
        self.assertNotIn("other processor types", text)
        csv_file(self.folder, "2027-01-05", self.only_others(self.new))
        self.run_describe()
        self.assertEqual(read().replace("- We left out changes that brought nothing new for Linux on normal Intel and AMD computers: 1. They "
                                        "were only for Windows or for other processor types, such as ARM, RISC-V or PowerPC.\n", "")
                         .replace("to 5 January 2027", "to 4 January 2027"), text)
        self.assertNotEqual(read(), text)
        path = next(p for p in self.saved() if p.stem == self.id)
        for source, opened in (("recorder", True), ("docker-archive", False)):  # from the archive, we read only the published lists
            describe.write_json(path, {**json.loads(path.read_text(encoding="utf-8")), "source": source})
            self.assertEqual(("we read the packages from the image itself." in read(), "We did not open an image" in read()), (opened, not opened))
        csv_file(self.folder, "2027-01-06", self.old)  # one change from the archive and one of our own
        self.run_describe()
        self.assertIn("we read the packages from the image itself, but not for changes from Docker's archive.", read())
        with self.assertRaisesRegex(SystemExit, "no explained changes in 2027-02"):
            read("2027-02")

    def test_a_report_says_what_is_missing_in_it(self):
        def read():
            screen = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
            with contextlib.redirect_stdout(screen), contextlib.redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(report.main(["2027-01", "--data", str(self.folder)]), 0)
            return screen.buffer.getvalue().decode("utf-8"), errors.getvalue()
        text, errors = read()
        self.assertIn("- Our own recordings of this month are from 3 January to 4 January 2027. Days without one: 0.\n", text)
        self.assertNotIn("not in this report", text + errors)
        for day, digest in (("2027-01-07", self.old), ("2027-02-01", self.new)):  # nobody looked into these changes yet
            csv_file(self.folder, day, digest)
        text, errors = read()
        self.assertIn("- Our own recordings of this month are from 3 January to 7 January 2027. Days without one: 2.\n", text)
        self.assertIn("- 1 more change of this month is not in this report, because nobody has looked inside yet.\n", text)
        self.assertIn("1 more change of this month is not in this report", errors)

    def test_the_api(self):
        answer = json.loads(self.get("/api/v1/check", f"image=shop:1.0&digest={self.old}")[1])
        self.assertEqual((answer["state"], [f["id"] for f in answer["missing_fixes"]]),
                         ("old", ["CVE-2026-10010", "CVE-2026-9002", None]))
        self.assertTrue(answer["complete"])
        for digest, state in ((self.new, "newest"), ("sha256:" + "7" * 64, "unknown")):
            self.assertEqual(json.loads(self.get("/api/v1/check", f"image=shop:1.0&digest={digest}")[1])["state"], state)
        self.assertEqual(self.get("/api/v1/check", f"image=other:1&digest={self.new}")[0], "404")
        self.assertEqual(self.get("/api/v1/check", "image=shop:1.0&digest=x")[0], "400")
        self.assertEqual(self.get("/api/v1/check")[0], "400")
        self.assertEqual(json.loads(self.get("/api/v1/inside")[1])["total"], 1)
        self.assertEqual(json.loads(self.get(f"/api/v1/inside/{self.id}")[1])["image"], IMAGE)
        self.assertEqual(self.get("/api/v1/inside/x")[0], "404")

    def test_a_copy_is_old_although_nobody_looked_inside_yet(self):
        """The recorder saw a new content some minutes ago. Without this, we would call the old one the newest."""
        newest = self.server.build(NEW, commit="d" * 40)
        csv_file(self.folder, "2027-01-05", newest)
        body = self.get(f"/image/{IMAGE}", f"have={self.new}")[1]  # perhaps nothing is new for this computer, so we do not say "old"
        self.assertIn("There is newer content, but we have not looked inside all of it yet.", body)
        self.assertNotIn("It is old", body)
        body = self.get(f"/image/{IMAGE}", f"have={self.old}")[1]
        self.assertIn("It is old. Its packages lack fixes for 2 known security problems.", body)
        self.assertIn("There can be more security fixes than we see.", body)
        self.assertIn("It has the newest content that we know.", self.get(f"/image/{IMAGE}", f"have={newest}")[1])
        for digest, answer in ((self.new, ("old", False, 0)), (self.old, ("old", False, 3)), (newest, ("newest", True, 0))):
            found = json.loads(self.get("/api/v1/check", f"image=shop:1.0&digest={digest}")[1])
            self.assertEqual((found["state"], found["complete"], len(found["missing_fixes"])), answer)

    def test_a_copy_from_before_a_change_that_we_cannot_see(self):
        secret = self.server.build(OLD, lists=False)
        csv_file(self.folder, "2027-01-05", secret)
        self.run_describe()
        found = json.loads(self.get("/api/v1/check", f"image=shop:1.0&digest={self.new}")[1])
        self.assertEqual((found["state"], found["complete"]), ("old", False))
        self.assertIn("It is old. We do not know which security fixes it misses.", self.get(f"/image/{IMAGE}", f"have={self.new}")[1])

    def test_one_change_in_the_middle_is_not_explained_yet(self):
        """A security list was down. The changes before and after it are only for other computers, but this one is not."""
        for path in self.saved():
            path.unlink()
        second, last = self.only_others(self.old), self.only_others(self.new)
        for day, digest in enumerate((self.old, second, self.new, last), 2):
            csv_file(self.folder, f"2027-01-0{day}", digest)
        with mock.patch.object(self.sources, "between", side_effect=RuntimeError("one of the public security lists cannot be read now")):
            self.assertIn("Looked inside 2 changes, 1 failed.", self.run_describe()[1])

        def ask(digest):
            found = json.loads(self.get("/api/v1/check", f"image=shop:1.0&digest={digest}")[1])
            return found["state"], found["complete"], len(found["missing_fixes"])
        compare = f"image=shop&from={self.old}&to={last}"
        for digest in (self.old, second):
            self.assertEqual(ask(digest), ("old", False, 0))
            self.assertIn("There is newer content, but we have not looked inside all of it yet.", self.get(f"/image/{IMAGE}", f"have={digest}")[1])
        self.assertEqual([ask(digest) for digest in (self.new, last)], [("newest", True, 0)] * 2)
        self.assertEqual(self.get("/api/v1/compare", compare)[0], "502")  # not "nothing changed". Here, looker.py would compare the two
        self.run_describe()
        self.assertEqual([ask(digest) for digest in (self.old, second)], [("old", True, 3)] * 2)
        self.assertEqual(json.loads(self.get("/api/v1/compare", compare)[1])["marks"], ["security"])

    def test_a_version_that_we_no_longer_check(self):
        """On 1 January 2027, 31 versions left our list. Their makers can still change them, and we would not know."""
        path, seen = self.saved()[0], "sha256:" + "7" * 64
        describe.write_json(path, {**json.loads(path.read_text(encoding="utf-8")), "new_digests": [seen, self.new]})
        csv_file(self.folder, "2027-01-05", self.old, image="docker.io/library/another:1.0")
        for digest, state, text in ((self.new, "unknown", "It was the newest content on 4 Jan 2027."), (seen, "unknown", "It was the newest content on 4 Jan 2027."),
                                    (self.old, "old", "It is old."), ("sha256:" + "8" * 64, "unknown", "")):
            with self.subTest(digest=digest[:19]):
                found = json.loads(self.get("/api/v1/check", f"image=shop:1.0&digest={digest}")[1])
                self.assertEqual((found["state"], found["last_answer"], found["complete"]), (state, "2027-01-04T00:17:05Z", state == "old"))
                body = self.get(f"/image/{IMAGE}", f"have={digest}")[1]
                self.assertEqual("Your copy" in body, bool(text))
                self.assertIn(text, body)
                self.assertNotIn("It has the newest content", body)

    def test_a_fix_without_a_public_number(self):
        path = self.saved()[0]
        saved = json.loads(path.read_text(encoding="utf-8"))
        describe.write_json(path, {**saved, "fixes": [f for f in saved["fixes"] if not f["id"]]})
        self.assertIn("It is old. Its packages lack fixes for 1 security problem without a public number.", self.get(f"/image/{IMAGE}", f"have={self.old}")[1])
        last = self.server.build(NEW, commit="d" * 40)
        csv_file(self.folder, "2027-01-05", last)
        self.run_describe()
        self.assertIn("Together they contain fixes for 1 security problem without a public number.",
                      self.get("/compare", f"image=shop&from={self.old}&to={last}")[1])

    def test_a_package_that_went_away_and_came_back(self):
        """No single change shows the fixes between its last old version and its first new one."""
        first, middle, last = (self.server.build([deb("bash", "1"), *parts]) for parts in (
            [deb("openssl", "3.5.9-1~deb13u1")], [], [deb("openssl", "3.5.10-1~deb13u1")]))
        for day, digest in ((5, first), (6, middle), (7, last)):
            csv_file(self.folder, f"2027-01-0{day}", digest)
        self.run_describe()
        for digest, complete in ((first, False), (middle, True)):
            found = json.loads(self.get("/api/v1/check", f"image=shop:1.0&digest={digest}")[1])
            self.assertEqual((found["state"], found["complete"]), ("old", complete))

    def test_older_packages_between_two_changes(self):
        """a -> b -> newer -> b: the last step brought older packages, but they still have the fixes of the first one."""
        newer = self.server.build([part.replace("3.5.10-1", "3.5.11-1") for part in NEW], commit="d" * 40)
        for day, digest in ((5, newer), (6, self.new)):
            csv_file(self.folder, f"2027-01-0{day}", digest)
        self.run_describe()
        found = json.loads(self.get("/api/v1/check", f"image=shop:1.0&digest={self.old}")[1])
        self.assertEqual((found["state"], found["complete"], len(found["missed_changes"])), ("old", False, 3))
        found = json.loads(self.get("/api/v1/check", f"image=shop:1.0&digest={newer}")[1])
        self.assertEqual((found["state"], found["complete"], found["missing_fixes"]), ("old", True, []))

    def test_a_move_to_another_release_is_not_complete(self):
        path = self.saved()[0]
        for marks, complete in ((["security"], True), (["system", "security"], False), (["program", "security"], False)):
            describe.write_json(path, {**json.loads(path.read_text(encoding="utf-8")), "marks": marks})
            with self.subTest(marks=marks):
                found = json.loads(self.get("/api/v1/check", f"image=shop:1.0&digest={self.old}")[1])
                self.assertEqual((found["state"], found["complete"], len(found["missing_fixes"])), ("old", complete, 3))
                self.assertEqual("There can be more security fixes than we see." in self.get(f"/image/{IMAGE}", f"have={self.old}")[1], not complete)

    def test_a_digest_that_only_the_archive_saw(self):
        """Many people paste only the digest, or the name without a version, the way "docker inspect" shows it."""
        path, seen = self.saved()[0], "sha256:" + "7" * 64
        describe.write_json(path, {**json.loads(path.read_text(encoding="utf-8")), "old_digest": seen, "source": "docker-archive"})
        for text in (seen, "shop@" + seen, "docker.io/Shop@" + seen, seen[:19]):
            self.assertEqual(self.get("/search", "q=" + text)[2].get("Location"), f"/image/{IMAGE}?have={seen}")
        for name in ("shop:2.0", "somebody/else:1"):  # not the page of another version without a word
            body = self.get("/search", f"q={name}@{seen}")[1]
            self.assertIn(f"“{name}” never had this digest, as far as we know", body)
            self.assertIn(f'It was the content of <a href="/image/{IMAGE}?have={seen}">shop:1.0</a>.', body)
        self.assertIn("never seen", self.get("/search", "q=sha256:" + "8" * 64)[1])

    def test_such_a_digest_stays_known_after_the_next_change(self):
        """Our recorder writes down only its own digest of the old content. Somebody can still have the other one."""
        path, seen = self.saved()[0], "sha256:" + "7" * 64
        describe.write_json(path, {**json.loads(path.read_text(encoding="utf-8")), "new_digests": [seen, self.new], "source": "docker-archive"})
        for day, digest, state in (("2027-01-05", self.only_others(self.new), "newest"), ("2027-01-06", self.old, "old")):
            csv_file(self.folder, day, digest)
            self.run_describe()
            for copy in (seen, self.new):
                self.assertEqual(json.loads(self.get("/api/v1/check", f"image=shop:1.0&digest={copy}")[1])["state"], state)

    def test_the_front_page_shows_a_full_month(self):
        """On the first day of a month, the page would be almost empty."""
        december = json.loads(self.saved()[0].read_text(encoding="utf-8"))
        describe.write_json(self.folder / "inside" / "2026-12" / "x-1.json", {**december, "noticed": "2026-12-20T00:00:00Z", "image": "docker.io/library/x:1"})
        month, newest = self.get("/")[1].split("<h2>Newest changes</h2>")
        self.assertIn("What we found inside, December 2026", month)
        self.assertNotIn(f"/inside/{self.id}", month)
        self.assertIn(f"/inside/{self.id}", newest)  # with its explanation, not only with two digests
        self.app = website.create_app(self.folder, "https://example.dev", now=lambda: datetime(2027, 2, 1, tzinfo=timezone.utc), check_every=-1)
        month = self.get("/")[1]
        self.assertIn("What we found inside, January 2027", month)
        self.assertIn(f"/inside/{self.id}", month)
        self.assertNotIn("Newest changes", month)  # nothing is newer than this list

    def test_every_line_of_the_instructions_works_alone(self):
        """Somebody copied only the second line and got "No such file", because the first one had changed the folder."""
        folder = website.SOURCE.rpartition("/")[2]  # "git clone" makes it
        lines = f"git clone --depth 1 {website.SOURCE}\nkubectl get pods -A -o json | python3 {folder}/check.py"
        readme = (website.HERE / "README.md").read_text(encoding="utf-8")
        for text, before, after, uses in ((self.get("/")[1], '<pre tabindex="0">', "</pre>", 1), (readme, "```sh\n", "\n```\n", 3)):
            self.assertIn(before + lines + after, text)
            self.assertEqual(re.findall(r"python3 (\S*check\.py)", text), [f"{folder}/check.py"] * uses)

    def test_a_month_in_which_only_other_computers_got_new_content(self):
        csv_file(self.folder, "2027-02-03", self.only_others(self.new))
        self.run_describe()
        self.app = website.create_app(self.folder, "https://example.dev", now=lambda: datetime(2027, 3, 1, tzinfo=timezone.utc), check_every=-1)
        front = self.get("/")[1]
        self.assertIn("What we found inside, January 2027", front)
        self.assertIn("<dt>changes without a new version number</dt><dd>1</dd>", front)

    def test_a_damaged_file_does_not_stop_the_website(self):
        for name, text in (("bad", "{"), ("list", "[]"), ("empty", "{}")):
            (self.folder / "inside" / "2027-01" / f"{name}.json").write_text(text, encoding="utf-8")
        describe.write_json(self.saved_change(), {**json.loads(self.saved_change().read_text(encoding="utf-8")), "groups": None})
        with contextlib.redirect_stderr(io.StringIO()) as errors:
            self.assertIn("1 change found", self.get("/changes")[1])
            for path in ("/", f"/inside/{self.id}", f"/image/{IMAGE}"):
                self.assertEqual(self.get(path)[0], "200", path)
        self.assertIn("Skipped bad.json", errors.getvalue())

    def test_a_change_that_nobody_looked_into_yet(self):
        csv_file(self.folder, "2027-01-05", self.old)
        body = self.get("/changes")[1]
        self.assertIn("2 changes found", body)
        self.assertIn("Content changed", body)
        self.assertLess(body.index("5 Jan 2027, 00:17 UTC"), body.index(f"/inside/{self.id}"))  # the newest first
        month, newest = self.get("/")[1].split("<h2>Newest changes</h2>")
        self.assertIn("Content changed", newest)
        self.assertEqual((month.count(f"/inside/{self.id}"), newest.count(f"/inside/{self.id}")), (1, 0))  # not twice on one page


class Explained(unittest.TestCase):
    @staticmethod
    def change(number, old, new, *ids):
        return {"id": str(number), "image": IMAGE, "old_digest": old, "new_digest": new, "level": "security", "source": "recorder",
                "noticed": f"2027-01-0{number}T00:00:00Z", "headline": "x",
                "fixes": [{"id": i, "package": "openssl", "fixed_in": "1", "attacked": i == "CVE-B"} for i in ids]}

    def test_a_copy_misses_all_later_changes(self):
        found = explanations.Explanations([self.change(1, "a", "b", "CVE-A"), self.change(2, "b", "c", "CVE-A", "CVE-B")])
        self.assertEqual([len(found.missed_by(IMAGE, d)) for d in "abc"], [2, 1, 0])
        self.assertIsNone(found.missed_by(IMAGE, "z"))
        self.assertIsNone(found.missed_by("other", "a"))
        self.assertEqual([f["id"] for f in explanations.missing_fixes(found.missed_by(IMAGE, "a"))], ["CVE-B", "CVE-A"])
        self.assertEqual(found.numbers(), {"changes": 2, "with_fixes": 2, "problems": 2, "systems": 0, "versions": 1})

    def test_a_package_that_became_older_lost_its_fixes(self):
        older = {**self.change(2, "b", "c"), "groups": [{"kind": "older", "packages": ["openssl"]}]}
        found = explanations.Explanations([self.change(1, "a", "b", "CVE-A"), older])
        self.assertEqual(explanations.missing_fixes(found.missed_by(IMAGE, "a")), [])
        self.assertEqual(len(explanations.missing_fixes([older, self.change(3, "c", "d", "CVE-A")])), 1)

    def test_the_archive_comes_before_our_own_recordings(self):
        """The archive was late: it noticed a -> b2 after our second recording, and we had seen b -> b2 (only other computers) already."""
        late = {**self.change(3, "a", "b2", "CVE-A"), "source": "docker-archive"}
        found = explanations.Explanations([late, {**self.change(2, "b", "b2"), "level": "nothing"}])
        self.assertEqual([len(found.missed_by(IMAGE, d)) for d in ("a", "b", "b2")], [1, 0, 0])
        self.assertEqual([c["id"] for c in found.of(IMAGE)], ["2", "3"])

    def test_content_that_came_back(self):
        """a -> b -> a: a copy with "a" is the newest again."""
        found = explanations.Explanations([self.change(1, "a", "b"), self.change(2, "b", "a")])
        self.assertEqual(found.missed_by(IMAGE, "a"), [])


if __name__ == "__main__":
    unittest.main()

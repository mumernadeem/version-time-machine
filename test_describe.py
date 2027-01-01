"""Tests for saving and showing what changed inside. They need no internet: python3 -m unittest"""
import contextlib
import io
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest
import urllib.error
from datetime import datetime, timezone

import describe
import explanations
import inside
import layers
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
        security = Security("test_debian")
        security.setUp()
        self.addCleanup(security.doCleanups)
        self.sources = security.sources
        self.old, self.new = self.server.build(OLD), self.server.build(NEW, scanner="docker-scout-1.30.0")

    def run_describe(self, most=40):
        screen, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(screen), contextlib.redirect_stderr(errors):
            code = describe.run(self.folder, self.sources, describe.Builds(self.folder / "cache"), most, lambda: NOW)
        return code, screen.getvalue(), errors.getvalue()

    def saved(self):
        return sorted((self.folder / "inside").glob("*/*.json"))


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

    def test_an_alarm_if_nothing_works(self):
        for day, digest in (("2027-01-03", self.old), ("2027-01-04", self.new)):
            (self.folder / "daily").mkdir(exist_ok=True)
            lines = [f"{day}T00:17:05Z,docker.io/library/shop:1.{n},found,{digest}," for n in range(5)]
            (self.folder / "daily" / f"{day}T001700Z.csv").write_text("\n".join(["checked_at,image,status,digest,error", *lines, ""]), encoding="utf-8")
        self.server.files = {self.old: b"broken"}
        self.assertEqual(self.run_describe()[0], 1)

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
        index = json.loads(self.server.files[self.old])
        index["manifests"].append({"digest": "sha256:" + "9" * 64, "platform": {"os": "linux", "architecture": "s390x"}})
        csv_file(self.folder, "2027-01-03", self.old)
        csv_file(self.folder, "2027-01-04", self.server.add(index))
        self.run_describe()
        change = json.loads(self.saved()[0].read_text(encoding="utf-8"))
        self.assertEqual((change["level"], change["fixes"]), ("nothing", []))
        self.assertIn("Only other processor types", change["headline"])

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

    def test_old_changes_from_the_archive(self):
        self.clone = self.folder / "repo-info"
        self.clone.mkdir()
        self.git("init", "-q")
        self.write("2026-11-20", self.old)
        # The same content for our processor type under another list: not a change, but somebody may have it.
        index = json.loads(self.server.files[self.old])
        index["note"] = "arm changed"
        second = self.server.add(index)
        self.write("2026-12-02", second)
        self.write("2026-12-10", self.new)
        with contextlib.redirect_stdout(io.StringIO()):
            describe.archive(self.folder, self.clone, [IMAGE, "quay.io/x/y:1"], "2026-12-01", self.sources,
                             describe.Builds(self.folder / "cache"), 0, lambda: NOW)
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

    def test_the_pages(self):
        for path, texts in {
                "/": ["The version number stays the same", "January 2027", "The updated packages contain fixes for 2 known security problems.",
                      "was removed since 3 Jan 2027"],
                "/api": ["Only changes between our own checks", "about once an hour", "/blob/main/data/LICENSE"],
                "/changes": ["1 change found", f"/inside/{self.id}"],
                f"/image/{IMAGE}": ["What changed inside", "Security fixes"],
                f"/inside/{self.id}": ["What changed inside shop:1.0", "openssl", "and 1 more from the same source",
                                       "https://security-tracker.debian.org/tracker/CVE-2026-9002", 'class="attacked"',
                                       "1 more problem without a public number", "in our own recordings", "/blob/main/data/LICENSE"]}.items():
            code, body, _ = self.get(path)
            with self.subTest(path=path):
                self.assertEqual(code, "200")
                for text in texts:
                    self.assertIn(text, body)
        self.assertEqual(self.get("/inside/nothing")[0], "404")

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
            self.assertEqual("Other processor types can have newer content." in body, hint)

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
        self.assertIn("It is old. We do not know which security fixes it misses.", self.get(f"/image/{IMAGE}", f"have={self.new}")[1])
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

    def test_the_front_page_shows_a_full_month(self):
        """On the first day of a month, the page would be almost empty."""
        december = json.loads(self.saved()[0].read_text(encoding="utf-8"))
        describe.write_json(self.folder / "inside" / "2026-12" / "x-1.json", {**december, "noticed": "2026-12-20T00:00:00Z", "image": "docker.io/library/x:1"})
        body = self.get("/")[1]
        self.assertIn("December 2026", body)
        self.assertNotIn(f"/inside/{self.id}", body)
        self.app = website.create_app(self.folder, "https://example.dev", now=lambda: datetime(2027, 2, 1, tzinfo=timezone.utc), check_every=-1)
        self.assertIn(f"/inside/{self.id}", self.get("/")[1])

    def test_a_damaged_file_does_not_stop_the_website(self):
        for name, text in (("bad", "{"), ("list", "[]"), ("empty", "{}")):
            (self.folder / "inside" / "2027-01" / f"{name}.json").write_text(text, encoding="utf-8")
        with contextlib.redirect_stderr(io.StringIO()) as errors:
            self.assertIn("1 change found", self.get("/changes")[1])
        self.assertIn("Skipped bad.json", errors.getvalue())

    def test_a_change_that_nobody_looked_into_yet(self):
        csv_file(self.folder, "2027-01-05", self.old)
        body = self.get("/changes")[1]
        self.assertIn("2 changes found", body)
        self.assertIn("Content changed", body)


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

    def test_content_that_came_back(self):
        """a -> b -> a: a copy with "a" is the newest again."""
        found = explanations.Explanations([self.change(1, "a", "b"), self.change(2, "b", "a")])
        self.assertEqual(found.missed_by(IMAGE, "a"), [])


if __name__ == "__main__":
    unittest.main()

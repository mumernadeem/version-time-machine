"""What can a stranger do to us with an image of his own? These tests need no internet: python3 -m unittest"""
import bz2
import contextlib
import gzip
import io
import json
import pathlib
import sqlite3
import tarfile
import tempfile
import time
import unittest

import check
import inside
import layers
from test_inside import OLD, FakeRegistry, deb
from test_looker import LookerBase


def tar(*files, kind=tarfile.REGTYPE):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as archive:
        for name, content in files:
            member = tarfile.TarInfo(name)
            member.size, member.type = len(content), kind
            archive.addfile(member, io.BytesIO(content))
    return data.getvalue()


class Questions(LookerBase):
    def ask(self, image, old, new):
        self.looker.ask(image, old, new)
        while self.looker.work_once():
            pass
        return self.looker.ask(image, old, new)

    def test_nobody_can_show_his_content_under_the_name_of_another_image(self):
        self.assertEqual(self.ask("docker.io/evil/shop", self.old, self.new)["result"]["marks"], ["security"])
        mine, self.server.files = self.server.files, {}  # the other image does not have these contents
        answer = self.ask("docker.io/library/nginx", self.old, self.new)
        self.server.files = mine
        self.assertEqual(answer["state"], "failed")
        self.assertIn("does not have the content", answer["reason"])

    def test_a_very_long_answer_is_refused(self):
        """The website keeps answers in its memory."""
        new = self.server.build(OLD + [f"pkg:npm/p{number}@1" for number in range(12_000)])
        result = self.ask(self.IMAGE, self.old, new)["result"]
        self.assertEqual((result["marks"], result["headline"]),
                         (["unknown"], "We cannot look inside, because the list of differences is too long."))

    def test_a_very_large_list_is_refused(self):
        """To read a list of 100 MB, we would need more than 2 GB of memory."""
        self.addCleanup(setattr, inside, "MAX_FILE", inside.MAX_FILE)
        self.assertLessEqual(inside.MAX_FILE, 30 * 1024 * 1024)
        inside.MAX_FILE = 20_000
        new = self.server.build(OLD + [f"pkg:npm/p{number}@1" for number in range(1000)])
        self.assertEqual(self.ask(self.IMAGE, self.old, new)["result"]["headline"],
                         "We cannot look inside, because one of its files is too large to read.")

    def test_a_list_that_is_made_to_fill_our_memory(self):
        """30 MB of brackets would need 1.5 GB of memory."""
        self.addCleanup(setattr, inside, "MOST_BRACKETS", inside.MOST_BRACKETS)
        self.assertLessEqual(inside.MOST_BRACKETS, 1_000_000)
        inside.MOST_BRACKETS = 2000
        new = self.server.build(OLD + [f"pkg:npm/p{number}@1" for number in range(1000)])
        self.assertEqual(self.ask(self.IMAGE, self.old, new)["result"]["headline"],
                         "We cannot look inside, because one of its files is too large to read.")


class Lists(unittest.TestCase):
    def test_slow_and_long_addresses(self):
        started = time.perf_counter()
        for text in ("pkg:a/" + "x@/" * 600 + "\n#\n\n", "pkg:a/" + "x@/" * 9000 + "\n#\n\n", deb("chromium", "0" + ".1" * 9000)):
            inside.read_packages({"packages": [{"externalRefs": [{"referenceType": "purl", "referenceLocator": text}]}] * 20})
        self.assertLess(time.perf_counter() - started, 2)
        self.assertEqual(inside.read_packages({"packages": [{"externalRefs": [
            {"referenceType": "purl", "referenceLocator": deb("chromium", "0" + ".1" * 9000)}]}]})[0], {})

    def test_too_many_packages(self):
        self.addCleanup(setattr, layers, "MOST_PACKAGES", layers.MOST_PACKAGES)
        layers.MOST_PACKAGES = 10
        addresses = [{"referenceType": "purl", "referenceLocator": f"pkg:npm/p@{number}"} for number in range(11)]
        self.assertEqual(len(inside.read_packages({"packages": [{"externalRefs": addresses[:10]}]})[0]), 1)
        for entries in ([{"externalRefs": [one]} for one in addresses], [{"externalRefs": addresses}]):
            with self.assertRaisesRegex(inside.NoList, "too many packages"):
                inside.read_packages({"packages": entries})

    def test_an_impossible_day_is_no_time(self):
        self.assertIsNone(inside.read_time("2026-13-45T00:00:00Z"))
        self.assertEqual(inside.read_time("2026-12-16T00:56:14.486Z"), "2026-12-16T00:56:14Z")


class Files(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder, self.server = pathlib.Path(folder.name), FakeRegistry()
        self.registry = inside.Registry("quay.io/shop/app:1", self.server)

    def read(self, packed):
        return layers.read_layer(self.registry, {"digest": self.server.add(packed)}, self.folder)

    MUSL = ("lib/apk/db/installed", b"P:musl\nV:1.2.6-r7\n")
    FOUND = [["apk", "musl", "1.2.6-r7", "musl", "1.2.6-r7"]]

    def test_zeros_do_not_keep_us_busy(self):
        started = time.perf_counter()
        self.assertEqual(self.read(gzip.compress(tar(("big", bytes(150_000_000)), self.MUSL)))["packages"], self.FOUND)
        self.assertLess(time.perf_counter() - started, 10)

    def test_half_a_file_is_read_again(self):
        """A full disk or a power cut can leave half of a file in our memory of layers, or an empty one."""
        packed = gzip.compress(tar(self.MUSL))
        self.read(packed)
        path = next(self.folder.glob("*.json"))
        whole = path.read_text(encoding="utf-8")
        for half in ("", whole[:40], "\0" * len(whole)):
            path.write_text(half, encoding="utf-8")
            with self.subTest(half=half[:5]):
                self.assertEqual(self.read(packed)["packages"], self.FOUND)
                self.assertEqual(path.read_text(encoding="utf-8"), whole)

    def test_several_gzip_parts(self):
        whole = tar(("etc/hostname", b"x"), self.MUSL)
        self.assertEqual(self.read(gzip.compress(whole[:1024]) + gzip.compress(whole[1024:]))["packages"], self.FOUND)

    def test_zstd(self):
        whole = tar(("big", bytes(150_000_000)), self.MUSL)
        try:
            from compression import zstd
        except ImportError:
            with self.assertRaisesRegex(layers.CannotRead, "only Python 3.14 or newer"):
                self.read(layers.ZSTD + b"something")
            return
        self.assertEqual(self.read(zstd.compress(whole))["packages"], self.FOUND)
        self.assertEqual(self.read(zstd.compress(whole[:512]) + zstd.compress(whole[512:]))["packages"], self.FOUND)

    def test_strange_files_are_refused(self):
        for packed in (bz2.compress(tar(self.MUSL)), b"", b"\x1f\x8b", gzip.compress(tar(self.MUSL))[:-20],
                       gzip.compress(tar(("x", bytes(2 << 20)), kind=tarfile.GNUTYPE_LONGNAME) + tar(self.MUSL))):
            with self.subTest(start=packed[:4]), self.assertRaises((OSError, ValueError, EOFError, tarfile.TarError)):
                self.read(packed)
        for digest in ("sha256:../other", "sha256:" + "a" * 64 + "\n", ""):
            with self.subTest(digest=digest), self.assertRaisesRegex(ValueError, "digest"):
                layers.read_layer(self.registry, {"digest": digest}, self.folder)
        path = self.folder / "x"
        with contextlib.closing(sqlite3.connect(path)) as database, database:
            database.execute("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB AS (zeroblob(9000)))")
            database.execute("INSERT INTO Packages (hnum) VALUES (1)")
        with self.assertRaisesRegex(ValueError, "unknown form"):
            layers.read_rpm(path.read_bytes())

    def test_too_many_packages(self):
        self.addCleanup(setattr, layers, "MOST_PACKAGES", layers.MOST_PACKAGES)
        layers.MOST_PACKAGES = 10
        text = "\n\n".join(f"P:a{number}\nV:1" for number in range(11))
        with self.assertRaisesRegex(layers.CannotRead, "too many packages"):
            self.read(gzip.compress(tar(("lib/apk/db/installed", text.encode()))))
        with self.assertRaisesRegex(layers.CannotRead, "unknown form"):
            self.read(gzip.compress(tar(("lib/apk/db/installed", b"P:a\nV:" + b"1" * 501))))


class Screen(unittest.TestCase):
    def test_an_image_cannot_hide_itself(self):
        bad = "2\x1b[2J\nok     postgres:16.16\u202e"
        result = {"state": "old", "image": "shop:1", "note": "", "built": {"yours": None, "newest": None},
                  "story": {"headline": bad, "groups": [{"name": bad, "old": bad, "new": bad, "fixes": 0}]}}
        screen = io.StringIO()
        with contextlib.redirect_stdout(screen):
            check.print_result(result, [bad])
            check.print_result({**result, "state": "unknown", "note": bad}, [])
            check.print_result({**result, "story": None, "note": bad}, [])
        self.assertNotIn("\x1b", screen.getvalue())
        self.assertNotIn("\u202e", screen.getvalue())
        self.assertEqual([line for line in screen.getvalue().splitlines() if line.startswith("ok")], [])


if __name__ == "__main__":
    unittest.main()

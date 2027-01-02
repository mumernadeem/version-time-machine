"""Tests for the "what changed inside" part. They need no internet: python3 -m unittest"""
import bz2
import calendar
import contextlib
import gzip
import hashlib
import io
import json
import os
import pathlib
import sqlite3
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
import urllib.error
from email.message import Message
from unittest import mock

import check
import explain
import fixes
import inside
import layers
import versions

inside.PAUSE = 0  # the tests do not talk to Amazon
IMAGE = "docker.io/library/shop:1.0"
DOCKER_INDEX = "application/vnd.oci.image.index.v1+json"


def digest_of(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


class Versions(unittest.TestCase):
    """Written by hand. The full lists of dpkg, apk and rpm were also checked on 31 December 2026."""

    def check(self, kind, *pairs):
        for old, new in pairs:
            with self.subTest(kind=kind, old=old, new=new):
                self.assertEqual(versions.compare(kind, old, new), -1)
                self.assertEqual(versions.compare(kind, new, old), 1)
                self.assertEqual(versions.compare(kind, old, old), 0)

    def test_debian(self):
        self.check("deb", ("2.41-12+deb13u5", "2.41-12+deb13u6"), ("3.5.9-1~deb13u1", "3.5.10-1~deb13u1"),
                   ("1.5.7+dfsg-1", "1.5.7+dfsg-1+deb13u1"), ("1:4.17.4-2", "1:4.17.5-0+deb13u1"),
                   ("9.9-1", "1:0.1-1"), ("1.0~rc1-1", "1.0-1"), ("1.0-1", "1.0-1+b2"), ("1.0-9", "1.0-10"),
                   ("7.6-0", "7.6p2-4"), ("1.2.2.4-5~", "1.2.2.4-5"), ("2.39-0ubuntu8.9", "2.39-0ubuntu8.12"))
        self.assertEqual(versions.compare("deb", "0:1.0-0", "1.0"), 0)

    def test_alpine(self):
        self.check("apk", ("3.5.9-r0", "3.5.10-r0"), ("1.37.0-r20", "1.38.0-r9"), ("1.0_rc1-r5", "1.0-r0"),
                   ("1.0-r0", "1.0_p1-r0"), ("1.0_alpha2", "1.0_beta1"), ("6.5_p20250503-r0", "6.6_p20261114-r0"),
                   ("1.1a", "1.1b"), ("1.05", "1.1"), ("1.2.5-r9", "1.2.5-r10"), ("1.0", "1.0.1"))

    def test_red_hat(self):
        self.check("rpm", ("3.34.1-11.el9_8", "3.34.1-12.el9_9"), ("2.34-290.el9_9", "2.34-290.el9_9.2"),
                   ("0:9.0-1", "1:1.0-1"), ("1.0~rc1-1", "1.0-1"), ("1.0-1", "1.0^git1-1"), ("1.0a", "1.0.1"),
                   ("4.16.1.3-43.el9_9", "4.16.1.3-45.el9_9"))

    def test_strange_versions_are_refused(self):
        for kind, version in (("apk", "1.0bc"), ("apk", "x"), ("deb", "a:1.0"), ("deb", ""), ("rpm", "")):
            with self.subTest(kind=kind, version=version), self.assertRaises(ValueError):
                versions.compare(kind, version, "1.0")


class FakeRegistry:
    """Answers like a registry, but from memory."""

    def __init__(self):
        self.files, self.tags, self.asked, self.left, self.refused = {}, {}, [], 90, 0

    def add(self, data):
        body = data if isinstance(data, bytes) else json.dumps(data).encode()
        self.files[digest_of(body)] = body
        return digest_of(body)

    def build(self, packages, scanner="docker-scout-1.18.1", commit="a" * 40, base="b" * 64, lists=True, settings=None):
        """Store one image with its package list and its build record, and return its digest."""
        config = self.add({"config": {"Env": ["PATH=/bin", "SHOP_VERSION=1.0"], "Cmd": ["shop"],
                                      "ExposedPorts": {"80/tcp": {}}, **(settings or {})}})
        image = self.add({"schemaVersion": 2, "config": {"digest": config}, "layers": [],
                          "note": sorted(packages) + [commit, base]})
        sbom = self.add({"predicateType": inside.SPDX, "predicate": {
            "name": "sbom",
            "creationInfo": {"creators": ["Organization: Docker, Inc", f"Tool: {scanner}", "Tool: buildkit-0.16"]},
            "packages": [{"name": "root"}] + [{"externalRefs": [
                {"referenceType": "purl", "referenceLocator": p}]} for p in packages]}})
        record = self.add({"predicateType": "https://slsa.dev/provenance/v0.2", "predicate": {
            "invocation": {"configSource": {"uri": f"https://github.com/shop/image.git#{commit}:1.0/debian"},
                           "parameters": {"args": {"context:debian:trixie-slim": f"docker-image://x:y@sha256:{base}"}}},
            "metadata": {"buildStartedOn": "2026-12-16T00:56:14.486704717Z"}}})
        manifests = [{"digest": image, "platform": {"os": "linux", "architecture": "amd64"}}]
        if lists:
            stage = self.add({"predicateType": inside.SPDX, "predicate": {"name": "sbom-builder", "packages": [{"externalRefs": [
                {"referenceType": "purl", "referenceLocator": deb("compiler", "99")}]}]}})
            attached = self.add({"layers": [
                {"digest": stage, "annotations": {"in-toto.io/predicate-type": inside.SPDX}},
                {"digest": record, "annotations": {"in-toto.io/predicate-type": "https://slsa.dev/provenance/v0.2"}},
                {"digest": sbom, "annotations": {"in-toto.io/predicate-type": inside.SPDX}}]})
            manifests.append({"digest": attached, "platform": {"os": "unknown", "architecture": "unknown"},
                              "annotations": {"vnd.docker.reference.digest": image,
                                              "vnd.docker.reference.type": "attestation-manifest"}})
        return self.add({"mediaType": DOCKER_INDEX, "manifests": manifests})

    def __call__(self, url, method="GET", token=None):
        self.asked.append((method, url.rpartition("/")[2]))
        name, headers = url.rpartition("/")[2], Message()
        if method == "HEAD" and self.refused:
            raise urllib.error.HTTPError(url, self.refused, "No", headers, io.BytesIO())
        if url.startswith("https://registry-1.docker.io/"):
            if "/manifests/" in url and method == "GET":
                self.left -= 1
            if "/grafana/" not in url:  # Docker sets no limit for some makers, and then this line is missing
                headers["ratelimit-remaining"] = f"{self.left};w=3600"
        if name in self.tags:
            headers["Docker-Content-Digest"] = self.tags[name]
            name = self.tags[name]
        if name not in self.files:
            raise urllib.error.HTTPError(url, 404, "Not Found", headers, io.BytesIO())
        answer = io.BytesIO(b"" if method == "HEAD" else self.files[name])
        answer.headers = headers
        return answer


def deb(name, version, more=""):
    return f"pkg:deb/debian/{name}@{version}?os_distro=trixie&os_name=debian&os_version=13{more}"


OLD = [deb("openssl", "3.5.9-1~deb13u1"), deb("libssl3t64", "3.5.9-1~deb13u1"), deb("linux-libc-dev", "6.12.1-1"),
       deb("linux", "6.12.1-1"), deb("bash", "5.2.37-2%2Bb5"), "pkg:golang/golang.org/x/sys@0.1.0",
       "pkg:golang/github.com/moby/sys@0.4.1#user", "pkg:generic/shop@1.0", "pkg:generic/empty"]
NEW = [deb("openssl", "3.5.10-1~deb13u1"), deb("libssl3t64", "3.5.10-1~deb13u1", "&arch=amd64&upstream=openssl"),
       deb("linux-libc-dev", "6.12.9-1"), deb("linux", "6.12.9-1"), deb("bash", "5.2.37-2%2Bb5"),
       "pkg:golang/golang.org/x/sys@v0.1.0", "pkg:golang/github.com/moby/sys/user@v0.4.1", "pkg:npm/new@1.0.0",
       "pkg:generic/shop@1.0"]


class Compare(unittest.TestCase):
    def setUp(self):
        self.server = FakeRegistry()
        self.registry = inside.Registry(IMAGE, self.server)

    def compare(self, old, new):
        return inside.compare(inside.read_build(self.registry, old), inside.read_build(self.registry, new))

    def test_only_real_changes_are_shown(self):
        old = self.server.build(OLD)
        change = self.compare(old, self.server.build(NEW, scanner="docker-scout-1.30.0"))
        self.assertEqual([(p["name"], p["kind"]) for p in change["packages"]], [
            ("libssl3t64", "updated"), ("linux", "updated"), ("linux-libc-dev", "updated"), ("openssl", "updated")])
        self.assertFalse(change["same_scanner"])  # so the new npm package proves nothing
        self.assertIsNone(change["system"])

    def test_the_same_scanner_makes_additions_trustworthy(self):
        change = self.compare(self.server.build(OLD), self.server.build(OLD + ["pkg:npm/new@1.0.0"]))
        self.assertEqual([(p["name"], p["kind"]) for p in change["packages"]], [("new", "added")])

    def test_a_list_without_the_main_program(self):
        """The same scanner names Traefik twice in one list and once in the next one. So it was not removed."""
        go = "pkg:golang/github.com/traefik/traefik/v3@"
        old, new = self.server.build([go + "3.7.23", "pkg:generic/traefik@3.7.23"]), self.server.build([go + "3.8.3"])
        for change in (self.compare(old, new), self.compare(new, old)):
            self.assertEqual([(p["type"], p["kind"]) for p in change["packages"]], [("golang", "updated")])
        # Here the program is really gone, or really new. A library with the same name has another version.
        client = "pkg:golang/github.com/go-redis/redis/v8@8.11.5"
        old, new = self.server.build([client, "pkg:generic/redis@8.0.1"]), self.server.build([client])
        for change, text in ((self.compare(old, new), "redis 8.0.1 \u2192 (removed)."), (self.compare(new, old), "redis (new) \u2192 8.0.1.")):
            self.assertIn("A program inside changed: " + text, explain.story(change, [])["headline"])

    def test_the_reason_for_the_rebuild(self):
        old = self.server.build(OLD)
        change = self.compare(old, self.server.build(OLD, commit="c" * 40))
        self.assertEqual(change["recipe"]["link"], f"https://github.com/shop/image/compare/{'a' * 40}...{'c' * 40}")
        self.assertEqual(change["bases"][0]["changed"], False)
        change = self.compare(old, self.server.build(OLD, base="d" * 64))
        self.assertEqual((change["recipe"]["changed"], change["bases"][0]["changed"]), (False, True))
        self.assertIn("debian:trixie-slim", explain.reasons(change)[0]["text"])

    def test_we_do_not_say_that_the_recipe_changed(self):
        """Another commit can be for other images of the same makers, or for the program itself."""
        recipe = {"repository": "shop/image", "commit": "a" * 40, "folder": "1.0/bookworm"}
        for other, text in (({"commit": "c" * 40}, "It was built from another commit of its makers' repository."),
                            ({"repository": "stranger/copy", "commit": "c" * 40}, "It was built from another repository."),
                            ({"repository": "stranger/copy"}, "It was built from another repository."),
                            ({"folder": "1.0/trixie"}, "It was built with another recipe.")):
            change = {"recipe": inside.compare_recipe(recipe, {**recipe, **other}), "bases": [], "packages": []}
            self.assertEqual([r["text"] for r in explain.reasons(change)], [text])

    def test_another_image_below_it(self):
        """alpine:3.22 went away and alpine:3.25 came. So we do not say that 3.25 was updated."""
        bases = [{"name": "alpine:3.22", "old": "a", "new": None, "changed": True}, {"name": "alpine:3.25", "old": None, "new": "b", "changed": True}]
        found = explain.reasons({"recipe": None, "bases": bases, "packages": []})
        self.assertEqual([r["text"] for r in found], ["The image below it is now alpine:3.25."])

    def test_a_build_time_that_is_none(self):
        """Many build programs write a fixed day on purpose, so that two builds are equal."""
        for text in ("1970-01-01T00:00:00Z", "1980-01-01T00:00:01Z", "0001-01-01T00:00:00Z"):
            self.assertIsNone(inside.read_time(text))

    def test_a_signed_chart(self):
        """The signature of a Helm chart is no archive."""
        signature = {"mediaType": "application/vnd.cncf.helm.chart.provenance.v1.prov", "digest": "sha256:" + "1" * 64, "size": 30}
        self.assertEqual(inside.layers.read_layers(None, {"layers": [signature]}, None), (None, None))

    def test_a_new_operating_system(self):
        old = self.server.build(["pkg:apk/alpine/python3@3.14.10-r2?os_name=alpine&os_version=3.24"])
        new = self.server.build(["pkg:apk/alpine/python3@3.14.10-r1?os_name=alpine&os_version=3.25"])
        change = self.compare(old, new)
        self.assertEqual(change["system"], {"old": "Alpine 3.24", "new": "Alpine 3.25"})
        self.assertEqual(change["packages"][0]["kind"], "updated")  # each Alpine counts its own builds
        self.assertTrue(explain.story(change, [])["headline"].startswith("The system inside is a newer release: Alpine 3.24 → Alpine 3.25."))

    def test_the_program_itself(self):
        old = self.server.build(OLD + ["pkg:generic/oraclelinux/openjdk@21.0.13"])
        change = self.compare(old, self.server.build(OLD + ["pkg:generic/oraclelinux/openjdk@21.0.14"],
                                                     settings={"Env": ["PATH=/bin", "SHOP_VERSION=1.0-2"]}))
        found = explain.story(change, [])
        self.assertEqual(found["marks"], ["program"])
        self.assertEqual(found["headline"], "A program inside changed: openjdk 21.0.13 → 21.0.14, shop 1.0 → 1.0-2.")

    def test_settings(self):
        old = self.server.build(OLD)
        self.assertEqual(self.compare(old, self.server.build(OLD, commit="d" * 40))["settings"], [])
        change = self.compare(old, self.server.build(OLD, settings={"ExposedPorts": {"8080/tcp": {}}, "User": "shop"}))
        self.assertEqual(change["settings"], [{"name": "ports", "old": "80/tcp", "new": "8080/tcp"},
                                              {"name": "user", "old": "root", "new": "shop"}])
        found = explain.story(change, [])
        self.assertEqual((found["level"], found["headline"]), ("settings", "Settings changed: ports, user."))
        self.assertIsNone(inside.compare_settings(None, {}))

    def test_an_older_package_is_reported(self):
        change = self.compare(self.server.build([deb("bash", "5.3-1")]), self.server.build([deb("bash", "5.2-1")]))
        self.assertEqual(change["packages"][0]["kind"], "older")
        found = explain.story(change, [])
        self.assertEqual((found["level"], found["marks"]), ("older", ["older"]))
        self.assertEqual(found["headline"], "Careful: 1 part inside is older than before: bash 5.3-1 → 5.2-1. Old security problems can come back.")

    def test_an_older_system_is_not_called_newer(self):
        for old, new, words in (("Alpine 3.24", "Alpine 3.25", "a newer release"), ("Alpine 3.9", "Alpine 3.10", "a newer release"),
                                ("Debian 13", "Debian 12", "an older release"), ("Debian 13", "Ubuntu 24.04", "another one")):
            with self.subTest(old=old, new=new):
                self.assertEqual(explain.step(old, new), words)

    def test_the_list_of_another_scanner(self):
        """Syft writes the system in another way."""
        for given, expected in (("debian-13.2", ("debian", "13", "trixie")), ("ubuntu-24.04", ("ubuntu", "24.04", "noble")),
                                ("alpine-3.25.1", ("alpine", "3.25", "")), ("rhel-9.7", ("redhatlinux", "9", ""))):
            build = inside.read_build(self.registry, self.server.build([f"pkg:deb/x/libssl3t64@1?arch=amd64&distro={given}&upstream=openssl"]))
            self.assertEqual(tuple(build["system"].values()), expected)
            self.assertIn(("deb", "openssl"), build["packages"])

    def test_changed_files_are_refused(self):
        digest = self.server.build(OLD)
        self.server.files[digest] = self.server.files[digest].replace(b"amd64", b"arm64")
        with self.assertRaisesRegex(ValueError, "does not match"):
            inside.read_build(self.registry, digest)

    def test_the_list_of_a_build_stage_is_never_used(self):
        """RabbitMQ publishes such lists. They show tools that are not in the finished image."""
        build = inside.read_build(self.registry, self.server.build(OLD))
        self.assertNotIn(("deb", "compiler"), build["packages"])
        only_stage = {"predicate": {"name": "sbom-builder"}}
        self.assertIsNone(inside.choose_list([only_stage], 1))
        self.assertIsNone(inside.choose_list([only_stage, {"predicate": {"name": "x"}}], 2))
        self.assertEqual(inside.choose_list([{"predicate": {"name": "x"}}], 1), {"predicate": {"name": "x"}})
        self.assertIsNone(inside.choose_list([], 0))

    def test_no_package_list(self):
        with self.assertRaises(inside.NoList):
            inside.read_build(self.registry, self.server.build(OLD, lists=False))
        with self.assertRaises(inside.NoList):
            inside.read_build(self.registry, self.server.build(OLD), "linux/s390x")

    def test_it_stops_before_the_free_requests_are_used_up(self):
        """Each image used to ask Docker Hub once more, also when nothing was left."""
        digest = self.server.build(OLD)
        inside.read_build(inside.Registry("docker.io/maker/shop:1.0", self.server), digest)
        self.assertEqual((self.server.left, [method for method, _ in self.server.asked[:2]]), (87, ["HEAD", "GET"]))
        self.server.left, self.server.asked = inside.KEEP_PULLS - 1, []
        with self.assertRaisesRegex(RuntimeError, "too few free requests are left"):
            inside.read_build(inside.Registry("docker.io/maker/shop:1.0", self.server), digest)
        self.assertEqual(self.server.asked, [("HEAD", digest)])  # this question is free
        self.server.asked = []
        inside.read_build(inside.Registry("docker.io/grafana/shop:1.0", self.server), digest)
        self.assertEqual([method for method, _ in self.server.asked].count("HEAD"), 1)

    def test_docker_refuses_only_the_free_question(self):
        digest = self.server.build(OLD)
        for self.server.refused, works in ((404, True), (403, True), (405, True), (429, False), (503, False)):
            with self.subTest(code=self.server.refused), mock.patch.object(inside.recorder.time, "sleep"), \
                    contextlib.nullcontext() if works else self.assertRaises(urllib.error.HTTPError):
                inside.read_build(inside.Registry("docker.io/maker/shop:1.0", self.server), digest)
        inside.read_build(self.registry, digest)  # Amazon still answers for the official images

    def test_the_newer_format_of_the_build_record(self):
        record = {"predicate": {"buildDefinition": {"externalParameters": {
            "configSource": {"uri": f"https://github.com/shop/image.git#{'a' * 40}"},
            "request": {"args": {"context:base": f"docker-image://x@sha256:{'b' * 64}"}}}},
            "runDetails": {"metadata": {"startedOn": "2026-12-16T01:02:03Z"}}}}
        result = inside.read_record(record)
        self.assertEqual((result["built"], result["recipe"]["repository"]), ("2026-12-16T01:02:03Z", "shop/image"))
        self.assertEqual(result["bases"], {"base": "sha256:" + "b" * 64})


def layer(files):
    """Make one layer of an image: a packed archive with some files."""
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as archive:
        for name, content in files.items():
            member = tarfile.TarInfo(name)
            member.size = len(content)
            archive.addfile(member, io.BytesIO(content))
    return data.getvalue()


def rpm_file(*packages):
    """Make a small RPM database, the way Red Hat 9 has it."""
    with tempfile.TemporaryDirectory() as folder:
        path = pathlib.Path(folder) / "rpmdb.sqlite"
        with contextlib.closing(sqlite3.connect(path)) as database, database:
            database.execute("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB)")
            for name, epoch, version, release, source in packages:
                store, entries = b"", b""
                for tag, value in ((1000, name), (1001, version), (1002, release), (1003, epoch), (1044, source)):
                    if value is None:
                        continue
                    number = isinstance(value, int)
                    store += b"\0" * (-len(store) % 4)
                    entries += struct.pack(">IIiI", tag, 4 if number else 6, len(store), 1)
                    store += struct.pack(">I", value) if number else value.encode() + b"\0"
                database.execute("INSERT INTO Packages (blob) VALUES (?)",
                                 (struct.pack(">II", len(entries) // 16, len(store)) + entries + store,))
        return path.read_bytes()


class Layers(unittest.TestCase):
    """Images without a package list."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder, self.server = pathlib.Path(folder.name), FakeRegistry()
        self.registry = inside.Registry("quay.io/shop/app:1", self.server)

    def image(self, *parts, labels=None):
        config = self.server.add({"config": {"Labels": labels or {}}, "created": "2026-12-21T08:33:27.5Z"})
        return self.server.add({"schemaVersion": 2, "config": {"digest": config}, "layers": [
            {"digest": self.server.add(part), "size": len(part)} for part in parts]})

    def read(self, digest):
        return inside.read_build(self.registry, digest, folder=self.folder)

    DEBIAN = b'PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\nID=debian\nVERSION_ID="13"\nVERSION_CODENAME=trixie\n'

    def test_debian(self):
        status = ("Package: libc6\nStatus: install ok installed\nSource: glibc\nVersion: 2.41-12\nDescription: x\n more\n\n"
                  "Package: old\nStatus: deinstall ok config-files\nVersion: 1\n\n"
                  "Package: bash\nStatus: install ok installed\nSource: bash (5.2.37-2)\nVersion: 5.2.37-2+b5\n")
        base = layer({"usr/lib/os-release": self.DEBIAN, "var/lib/dpkg/status": b"Package: gone\nVersion: 1\n"})
        build = self.read(self.image(base, layer({"./var/lib/dpkg/status": status.encode()}), layer({"app/run": b"x"}), labels={
            "org.opencontainers.image.source": "https://github.com/shop/app", "org.opencontainers.image.revision": "a" * 40}))
        self.assertEqual(build["packages"], {("deb", "libc6"): {"2.41-12"}, ("deb", "bash"): {"5.2.37-2+b5"},
                                             ("deb", "glibc"): {"2.41-12"}})
        self.assertEqual(build["system"], {"name": "debian", "version": "13", "code": "trixie"})
        self.assertEqual((build["recipe"]["repository"], build["built"]), ("shop/app", "2026-12-21T08:33:27Z"))
        asked = len(self.server.asked)
        self.read(self.image(base))
        self.assertEqual(len([a for a in self.server.asked[asked:] if a[1] == digest_of(base)]), 0)  # remembered

    def test_distroless(self):
        build = self.read(self.image(
            layer({"etc/os-release": self.DEBIAN, "var/lib/dpkg/status.d/tzdata": b"Package: tzdata\nVersion: 2026e-0\n",
                   "var/lib/dpkg/status.d/tzdata.md5sums": b"0000 usr/share\n"}),
            layer({"var/lib/dpkg/status.d/openssl": b"Package: libssl3t64\nSource: openssl\nVersion: 3.5.9-1\n"})))
        self.assertEqual(sorted(name for _, name in build["packages"]), ["libssl3t64", "openssl", "tzdata"])

    def test_alpine(self):
        build = self.read(self.image(layer({
            "etc/os-release": b"ID=alpine\nVERSION_ID=3.25.1\n",
            "lib/apk/db/installed": b"C:Q1\nP:libcrypto3\nV:3.5.10-r0\no:openssl\nF:usr\n\nP:musl\nV:1.2.6-r7\no:musl\n"})))
        self.assertEqual(build["packages"], {("apk", "libcrypto3"): {"3.5.10-r0"}, ("apk", "openssl"): {"3.5.10-r0"},
                                             ("apk", "musl"): {"1.2.6-r7"}})
        self.assertEqual(build["system"]["version"], "3.25")

    def test_red_hat(self):
        build = self.read(self.image(layer({
            "etc/os-release": b'ID="rhel"\nVERSION_ID="9.7"\n', "var/lib/rpm/rpmdb.sqlite": rpm_file(
                ("openssl-libs", 1, "3.5.10", "1.el9_9", "openssl-3.5.10-1.el9_9.src.rpm"),
                ("sqlite-libs", None, "3.34.1", "13.el9_9", "sqlite-3.34.1-13.el9_9.src.rpm"),
                ("gpg-pubkey", None, "fd431d51", "4ae0493b", None))})))
        self.assertEqual(build["packages"], {
            ("rpm", "openssl-libs"): {"1:3.5.10-1.el9_9"}, ("rpm", "openssl"): {"3.5.10-1.el9_9"},
            ("rpm", "sqlite-libs"): {"3.34.1-13.el9_9"}, ("rpm", "sqlite"): {"3.34.1-13.el9_9"}})
        self.assertEqual(build["system"], {"name": "redhatlinux", "version": "9", "code": ""})

    def test_the_program_itself_is_in_no_list(self):
        """From the layers, we read only the packages of the system."""
        def image(version):
            return self.read(self.image(layer({"etc/os-release": self.DEBIAN, "app": version,
                                               "var/lib/dpkg/status.d/tzdata": b"Package: tzdata\nVersion: 2026" + version})))
        warning = " We see only the packages of the system here. Other parts can have changed, too."
        for new, marks, headline in (
                (b"f-0\n", ["packages", "unknown"], "1 part inside was updated. None of the updates is a known security fix."),
                (b"e-0\n", ["nothing", "unknown"], "The packages and the settings are the same.")):
            with self.subTest(new=new):
                found = explain.story(inside.compare(image(b"e-0\n"), image(new)), [])
                self.assertEqual((found["marks"], found["headline"]), (marks, headline + warning))
                self.assertFalse(explain.complete(found["marks"], found["groups"]))

    def test_nothing_to_read(self):
        build = self.read(self.image(layer({"app": b"x"})))  # no packages, but its settings still tell something
        self.assertEqual((build["scanner"], build["packages"], build["settings"]["user"]), (inside.NOTHING, {}, "root"))
        found = explain.story(inside.compare(build, build), [])
        self.assertEqual(found["marks"], ["unknown"])
        self.assertIn("We see only a part", found["headline"])
        with self.assertRaises(inside.NoList):  # without a folder, nothing may be downloaded
            inside.read_build(self.registry, self.image(layer({"etc/os-release": self.DEBIAN})))

    def test_a_changed_layer_is_refused(self):
        good = layer({"etc/os-release": self.DEBIAN})
        digest = self.image(good)
        self.server.files[digest_of(good)] = layer({"etc/os-release": self.DEBIAN + b"X=1\n"})
        with self.assertRaisesRegex(ValueError, "does not match"):
            self.read(digest)

    def test_attacks_with_strange_files(self):
        """A stranger can send us any image. None of these may use up our memory or our time."""
        bomb = layer({"var/lib/dpkg/status": b"x" * 200_000})
        self.addCleanup(setattr, layers, "MAX_UNPACKED", layers.MAX_UNPACKED)
        layers.MAX_UNPACKED = 100_000
        with self.assertRaisesRegex(ValueError, "too large"):
            self.read(self.image(bomb))
        self.addCleanup(setattr, layers, "MAX_IMAGE", layers.MAX_IMAGE)
        layers.MAX_IMAGE = 50  # the manifest says that the layer has 0 bytes
        config = self.server.add({"config": {}})
        liar = self.server.add({"config": {"digest": config}, "layers": [{"digest": self.server.add(bomb), "size": 0}]})
        with self.assertRaisesRegex(ValueError, "too large"):
            self.read(liar)
        started = time.perf_counter()
        layers.read_dpkg(b"Package: a\nVersion: 1" + b" " * 300_000 + b"\n")
        self.assertLess(time.perf_counter() - started, 1)
        with tempfile.TemporaryDirectory() as folder:
            path = pathlib.Path(folder) / "x"
            with contextlib.closing(sqlite3.connect(path)) as database, database:
                database.execute("CREATE VIEW Packages AS WITH RECURSIVE n(blob) AS (SELECT 1 UNION ALL SELECT blob FROM n) SELECT blob FROM n")
            with self.assertRaisesRegex(ValueError, "unknown form"):
                layers.read_rpm(path.read_bytes())

    def test_the_first_bytes_show_how_a_layer_is_packed(self):
        """The manifest of some images names the wrong kind. Docker reads them, so we must read them, too."""
        musl = {"lib/apk/db/installed": b"P:musl\nV:1.2.6-r7\n"}
        plain = gzip.decompress(layer(musl))
        for number, packed in enumerate((layer(musl), plain)):
            for kind in ("gzip", "zstd", ""):
                with self.subTest(number=number, kind=kind), tempfile.TemporaryDirectory() as folder:
                    found = layers.read_layer(self.registry, {"digest": self.server.add(packed), "mediaType": f"x.tar+{kind}"}, pathlib.Path(folder))
                    self.assertEqual(found["packages"], [["apk", "musl", "1.2.6-r7", "musl", "1.2.6-r7"]])

    def test_the_names_of_files_do_not_fill_our_memory(self):
        kept = []

        class Archive(tarfile.TarFile):
            def next(self):
                kept.append(len(self.members))
                return super().next()
        self.addCleanup(setattr, tarfile, "open", tarfile.open)
        tarfile.open = Archive.open
        self.read(self.image(layer({f"file-{n}": b"x" for n in range(200)})))
        self.assertGreater(len(kept), 200)
        self.assertLessEqual(max(kept), 1)

    def test_a_very_slow_image(self):
        self.addCleanup(setattr, layers, "MAX_SECONDS", layers.MAX_SECONDS)
        layers.MAX_SECONDS = -1
        with self.assertRaisesRegex(ValueError, "takes too long"):
            self.read(self.image(layer({"app": b"x"})))

    def test_an_image_for_one_processor_says_which_one(self):
        part = layer({"etc/os-release": self.DEBIAN})
        config = self.server.add({"os": "linux", "architecture": "arm64", "config": {}})
        digest = self.server.add({"config": {"digest": config}, "layers": [{"digest": self.server.add(part), "size": len(part)}]})
        self.assertEqual(self.read(digest)["platform"], "linux/arm64")
        self.assertIsNone(self.read(self.image(part))["platform"])  # a Helm chart, for example, has no processor

    def test_a_very_large_image_is_refused(self):
        digest = self.server.add({"config": {"digest": ""}, "layers": [{"digest": "", "size": layers.MAX_IMAGE + 1}]})
        with self.assertRaisesRegex(ValueError, "too large"):
            self.read(digest)


def ubuntu_file():
    return bz2.compress(b"""
<definition id="1"><title>CVE-2026-9001 on Ubuntu</title>
 <criterion comment="openssl source package in noble, is affected and has been fixed (note: '3.0.13-0ubuntu3.17')." />
 <criterion comment="gcc source package in noble, might be affected and may need fixing." />
</definition>
<definition id="2"><title>CVE-2026-9002 on Ubuntu</title>
 <criterion comment="'linux' kernel in noble was vulnerable but has been fixed (note: '6.8.0-35.35')." />
</definition>""")


def redhat_file():
    return bz2.compress(b"""
<definition class="patch" id="1">
 <reference ref_id="RHSA-2026:1" source="RHSA"/>
 <reference ref_id="CVE-2026-9001" source="CVE"/>
 <criterion comment="sqlite is earlier than 0:3.34.1-12.el9_9" test_ref="1"/>
 <criterion comment="sqlite-libs is earlier than 0:3.34.1-12.el9_9" test_ref="2"/>
 <criterion comment="openssl-libs is earlier than 1:3.5.10-1.el9_9" test_ref="3"/>
</definition>
<definition class="patch" id="2">
 <reference ref_id="CVE-2026-9077" source="CVE"/>
</definition>
<rpminfo_test comment="sqlite is earlier than 0:3.34.1-12.el9_9" id="1"/>""")


class Security(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.answers = {
            fixes.DEBIAN: json.dumps({
                "openssl": {"CVE-2026-9002": {"releases": {"trixie": {"status": "resolved", "fixed_version": "3.5.10-1~deb13u1"}}},
                            "CVE-2026-10010": {"releases": {"trixie": {"status": "resolved", "fixed_version": "3.5.10-1~deb13u1"}}},
                            "CVE-2025-9001": {"releases": {"trixie": {"status": "resolved", "fixed_version": "3.5.1-1"}}},
                            "CVE-2025-9002": {"releases": {"trixie": {"status": "resolved", "fixed_version": "0"}}},
                            "CVE-2027-9001": {"releases": {"trixie": {"status": "open"}}},
                            "TEMP-0000000-ABC123": {"releases": {"trixie": {
                                "status": "resolved", "fixed_version": "3.5.10-1~deb13u1"}}}},
                "linux": {"CVE-2026-9009": {"releases": {"trixie": {"status": "resolved", "fixed_version": "6.12.5-1"}}}},
            }).encode(),
            fixes.ATTACKED[0]: json.dumps({"vulnerabilities": [{"cveID": "CVE-2026-10010"}]}).encode(),
            fixes.UBUNTU.format(code="noble"): ubuntu_file(), fixes.REDHAT.format(version="9"): redhat_file(),
            fixes.ALPINE.format(version="3.24", part="main"): self.alpine({"3.5.9-r3": ["CVE-2026-9001"]}),
            fixes.ALPINE.format(version="3.25", part="main"): self.alpine(
                {"3.5.10-r0": ["CVE-2026-9001", "CVE-2026-9002 GHSA-aaaa-bbbb-cccc"], "0": ["CVE-2026-9003"]}),
            fixes.ALPINE.format(version="3.24", part="community"): b'{"packages": []}',
            fixes.ALPINE.format(version="3.25", part="community"): b'{"packages": []}'}
        self.asked = []
        self.time = 0
        self.folder = pathlib.Path(folder.name)
        self.sources = self.new_sources()

    def new_sources(self):
        def fetch(url):
            self.asked.append(url)
            if url not in self.answers:
                raise OSError("no answer")
            return self.answers[url]
        return fixes.Fixes(self.folder, fetch, clock=lambda: self.time)

    def with_an_older_list(self):
        """Our saved copy of Debian's list is from midnight. The fixes came out at 00:30, and our new build is from 00:56. Now it is 08:00."""
        today, midnight = self.answers[fixes.DEBIAN], calendar.timegm((2026, 12, 16, 0, 0, 0))
        self.answers[fixes.DEBIAN], self.time = today.replace(b"3.5.10-1~deb13u1", b"3.5.99-1"), midnight
        self.sources.load(self.DEBIAN)
        os.utime(self.folder / "debian.json", (midnight, midnight))
        self.answers[fixes.DEBIAN], self.time = today, midnight + 8 * 3600
        return self.new_sources()

    @staticmethod
    def alpine(fixed):
        return json.dumps({"packages": [{"pkg": {"name": "openssl", "secfixes": fixed}}]}).encode()

    @staticmethod
    def update(kind, name, old, new, what="updated"):
        return [{"type": kind, "name": name, "kind": what, "old": [old], "new": [new]}]

    def ids(self, old, new, packages):
        return [f["id"] for f in self.sources.between(old, new, packages)]

    DEBIAN = {"name": "debian", "version": "13", "code": "trixie"}
    UBUNTU = {"name": "ubuntu", "version": "24.04", "code": "noble"}
    REDHAT = {"name": "redhatlinux", "version": "9.7", "code": ""}

    def test_debian(self):
        openssl = self.update("deb", "openssl", "3.5.9-1~deb13u1", "3.5.10-1~deb13u1")
        # First the one that criminals use, then by number, and last the one without a number.
        self.assertEqual(self.ids(self.DEBIAN, self.DEBIAN, openssl), ["CVE-2026-10010", "CVE-2026-9002", None])

    def test_the_kernel_does_not_run_in_a_container(self):
        self.assertEqual(self.ids(self.DEBIAN, self.DEBIAN, self.update("deb", "linux", "6.12.1-1", "6.12.9-1")), [])

    def test_a_build_from_the_future(self):
        """Its time is wrong. No list can be newer than that, so without a limit we would read all lists again and again."""
        self.time = 1_800_000_000
        for built in ("2026-12-16T00:56:14Z", "2099-01-01T00:00:00Z", "2026-12-16T00:56:14Z"):
            self.sources.know_all_until(built)
            self.assertEqual(self.sources.after, 1_797_382_574 if not self.asked else self.time - fixes.FRESH)
            self.asked.append(built)

    def test_a_build_without_a_time(self):
        """Debian and distroless write none. So we do not know if our list is newer, and use one that is at most an hour old."""
        self.time = 1_800_000_000
        self.sources.know_all_until(None)
        self.assertEqual(self.sources.after, self.time - fixes.FRESH)

    def test_going_back_is_never_a_fix(self):
        self.assertEqual(self.ids(self.DEBIAN, self.DEBIAN, self.update(
            "deb", "openssl", "3.5.10-1~deb13u1", "3.5.9-1~deb13u1", "older")), [])

    def test_ubuntu(self):
        self.assertEqual(self.ids(self.UBUNTU, self.UBUNTU, self.update(
            "deb", "openssl", "3.0.13-0ubuntu3.16", "3.0.13-0ubuntu3.17")), ["CVE-2026-9001"])

    def test_red_hat_counts_one_update_once(self):
        both = (self.update("rpm", "sqlite", "3.34.1-11.el9_8", "3.34.1-12.el9_9")
                + self.update("rpm", "sqlite-libs", "3.34.1-11.el9_8", "3.34.1-12.el9_9"))
        self.assertEqual(self.ids(self.REDHAT, self.REDHAT, both), ["CVE-2026-9001"])

    def test_red_hat_with_a_missing_epoch(self):
        self.assertEqual(self.ids(self.REDHAT, self.REDHAT, self.update(
            "rpm", "openssl-libs", "3.5.9-1.el9_9", "3.5.10-1.el9_9")), ["CVE-2026-9001"])

    def test_a_fix_that_the_old_system_already_had(self):
        systems = [{"name": "alpine", "version": v, "code": ""} for v in ("3.24", "3.25")]
        already = self.update("apk", "openssl", "3.5.9-r3", "3.5.10-r0")
        self.assertEqual(self.ids(*systems, already), [])
        still_open = self.update("apk", "openssl", "3.5.9-r2", "3.5.10-r0")
        self.assertEqual(self.ids(*systems, still_open), ["CVE-2026-9001"])  # only this one is in the lists of both releases

    def test_a_newer_ubuntu_does_not_fix_what_the_old_one_never_had(self):
        """Ubuntu's list leaves out the problems that a release never had."""
        lists = {"jammy": {"glibc": {"CVE-2024-2961": "2.35-0ubuntu3.7"}},
                 "noble": {"glibc": {"CVE-2024-2961": "2.39-0ubuntu8.1", "CVE-2023-6246": "2.39-0ubuntu1"}}}
        self.sources.load = lambda system: lists[system["code"]]
        jammy, noble = ({"name": "ubuntu", "version": v, "code": c} for v, c in (("22.04", "jammy"), ("24.04", "noble")))
        for system, old, ids in ((jammy, "2.35-0ubuntu3.6", ["CVE-2024-2961"]), (noble, "2.39-0ubuntu0", ["CVE-2023-6246", "CVE-2024-2961"])):
            self.assertEqual(self.ids(system, noble, self.update("deb", "glibc", old, "2.39-0ubuntu8.7")), ids)

    def test_a_newer_alpine_does_not_fix_what_the_old_one_never_had(self):
        """OpenSSL 3.3 never had CVE-2025-4575. Alpine's list for 3.21 does not say this, it leaves the problem out."""
        lists = {"3.21": {"openssl": {"CVE-2025-9230": "3.3.5-r0"}},
                 "3.25": {"openssl": {"CVE-2025-9230": "3.5.4-r0", "CVE-2025-4575": "3.5.1-r0"}}}
        self.sources.load = lambda system: lists[system["version"]]
        old, new = ({"name": "alpine", "version": version, "code": ""} for version in lists)
        self.assertEqual(self.ids(old, new, self.update("apk", "openssl", "3.3.3-r0", "3.5.10-r0")), ["CVE-2025-9230"])

    def test_debian_says_if_the_old_release_never_had_the_problem(self):
        self.answers[fixes.DEBIAN] = json.dumps({"openssl": {f"CVE-2026-900{n}": {"releases": {"bookworm": old, "trixie": {
            "status": "resolved", "fixed_version": "3.5.10-1~deb13u1"}}} for n, old in enumerate((
                {"status": "resolved", "fixed_version": "0"}, {"status": "open"}))}}).encode()
        bookworm = {"name": "debian", "version": "12", "code": "bookworm"}
        update = self.update("deb", "openssl", "3.0.17-1~deb12u2", "3.5.10-1~deb13u1")
        self.assertEqual(self.ids(bookworm, self.DEBIAN, update), ["CVE-2026-9001"])

    def test_an_unknown_system_is_not_the_same_as_no_fixes(self):
        self.assertIsNone(self.sources.between({"name": "photon", "version": "5", "code": ""}, self.DEBIAN, []))
        self.assertIsNone(self.sources.between(None, None, []))

    def test_lists_are_read_once_and_an_old_one_is_never_used(self):
        """On 1 January 2027, Debian's list was down. A copy from before does not know the fixes of today."""
        openssl = self.update("deb", "openssl", "3.5.9-1~deb13u1", "3.5.10-1~deb13u1")

        def asked():
            return self.asked.count(fixes.DEBIAN)
        self.ids(self.DEBIAN, self.DEBIAN, openssl)
        self.time = (self.folder / "debian.json").stat().st_mtime + 60
        for _ in range(2):  # from the file, then from memory
            self.sources = self.new_sources()
            self.assertEqual(len(self.ids(self.DEBIAN, self.DEBIAN, openssl)), 3)
        self.assertEqual(asked(), 1)
        self.time += fixes.KEEP_HOURS * 3600
        answer = self.answers.pop(fixes.DEBIAN)
        for sources, number in ((self.sources, 2), (self.sources, 2), (self.new_sources(), 3)):  # the second time, it does not even ask
            with self.assertRaisesRegex(RuntimeError, r"one of the public security lists cannot be read now \(debian\)"):
                sources.between(self.DEBIAN, self.DEBIAN, openssl)
            self.assertEqual(asked(), number)
        self.answers[fixes.DEBIAN] = answer
        self.time += fixes.ASK_AGAIN
        self.assertEqual((len(self.ids(self.DEBIAN, self.DEBIAN, openssl)), asked()), (3, 4))
        for self.sources.after, number in ((self.time - 1, 4), (self.time + 1, 5)):  # a change that is newer than the list
            self.time += 2
            self.assertEqual((len(self.ids(self.DEBIAN, self.DEBIAN, openssl)), asked()), (3, number))

    def test_two_versions_inside(self):
        """Some images have a package twice. Only the safest pair proves something."""
        def both(old, new):
            return [{"type": "deb", "name": "openssl", "kind": "updated", "old": old, "new": new}]
        bad, good, better = "3.5.9-1~deb13u1", "3.5.10-1~deb13u1", "3.5.11-1~deb13u1"
        self.assertEqual(len(self.ids(self.DEBIAN, self.DEBIAN, both([bad], [good]))), 3)
        self.assertEqual(self.ids(self.DEBIAN, self.DEBIAN, both([bad, good], [better])), [])  # one of the old ones had the fixes already
        self.assertEqual(self.ids(self.DEBIAN, self.DEBIAN, both(["3.5.8-1"], [bad, good])), [])  # one of the new ones has no fix
        self.assertEqual(len(self.ids(self.DEBIAN, self.DEBIAN, both([bad, good], [good]))), 0)  # only the bad one went away
        # If we cannot prove a fix, but there can be one, we must say so.
        for old, new, unsure in (([bad], [good], False), ([bad, good], [better], True), ([bad, good], [good], True), (["3.4.1-1", bad], ["3.4.1-2", good], True),
                                 ([good], [better], False), ([good, "3.5.10-2"], ["3.5.10-3", better], False), ([bad], [bad, good], False),
                                 # Red Hat builds nss and nspr from one source. So nss is always there as 3.124 and as 4.39.
                                 (["3.4.1-1", better], ["3.4.1-2", "3.5.12-1"], False)):
            self.ids(self.DEBIAN, self.DEBIAN, both(old, new))
            self.assertEqual(self.sources.unsure, unsure, (old, new))
        proven = self.update("deb", "openssl", bad, good)  # another package with this name already proves the same fixes
        self.assertEqual(len(self.ids(self.DEBIAN, self.DEBIAN, proven + both(["3.4.1-1", bad], ["3.4.1-2", good]))), 3)
        self.assertFalse(self.sources.unsure)
        self.ids(self.DEBIAN, self.DEBIAN, self.update("deb", "bash", "5.1", "5.2"))
        self.assertFalse(self.sources.unsure)  # it belongs only to the last question

    def test_a_stranger_names_one_package_in_very_many_versions(self):
        """On our website, everybody can ask about his own image. One question must not hold up all others."""
        many = [{"type": "deb", "name": "openssl", "kind": "updated", "old": [f"0.{n}-1" for n in range(3000)], "new": [f"0.{n}-2" for n in range(3000)]}]
        with mock.patch.object(fixes.versions, "compare", wraps=versions.compare) as compare:
            self.ids(self.DEBIAN, self.DEBIAN, many)
        self.assertLess(compare.call_count, 5 * 3000)
        self.assertFalse(self.sources.unsure)

    def test_a_system_that_never_had_the_problem(self):
        systems = [{"name": "alpine", "version": v, "code": ""} for v in ("3.24", "3.25")]
        self.answers[fixes.ALPINE.format(version="3.24", part="main")] = self.alpine({"0": ["CVE-2026-9002"], "3.5.9-r3": ["CVE-2026-9001"]})
        self.assertEqual(self.ids(*systems, self.update("apk", "openssl", "3.5.9-r2", "3.5.10-r0")), ["CVE-2026-9001"])

    def test_a_system_without_a_list(self):
        """Nobody publishes this list, so the answer is "unknown". That is not the same as a list that does not answer now."""
        def fetch(url):
            raise FileNotFoundError(url) if "RHEL10" in url else OSError("no answer")
        sources, rpm = fixes.Fixes(self.folder, fetch), self.update("rpm", "openssl-libs", "1-1", "2-1")
        ten = {"name": "redhatlinux", "version": "10", "code": ""}
        self.assertIsNone(sources.between(ten, ten, rpm))
        with self.assertRaisesRegex(RuntimeError, "one of the public security lists cannot be read now"):
            sources.between(self.REDHAT, self.REDHAT, rpm)

    def test_the_second_address_of_the_list_of_attacks(self):
        self.answers[fixes.ATTACKED[1]] = self.answers.pop(fixes.ATTACKED[0])
        self.assertEqual(self.sources.attacked(), {"CVE-2026-10010"})

    def test_an_error_of_a_list_does_not_look_like_an_answer_of_the_registry(self):
        self.addCleanup(setattr, fixes.recorder, "request", fixes.recorder.request)
        for url, code, kind in (("https://x.example/list", 404, FileNotFoundError), ("https://x.example/list", 403, OSError), (fixes.ATTACKED[0], 404, OSError)):
            def refuse(address, code=code):
                raise urllib.error.HTTPError(address, code, "no", Message(), io.BytesIO())
            fixes.recorder.request = refuse
            with self.subTest(url=url, code=code), self.assertRaises(OSError) as caught:
                fixes.download(url)
            self.assertIs(type(caught.exception), kind)

    def test_an_incomplete_list_is_refused(self):
        for text, cause in ((b"{}", "incomplete"), (b'{"openssl": {"CVE-2026-9002"', ""), (b'{"openssl": []}', "")):
            self.answers[fixes.DEBIAN] = text
            with self.subTest(text=text), self.assertRaisesRegex(RuntimeError, "cannot be read now") as caught:
                self.new_sources().load(self.DEBIAN)
            self.assertIn(cause, str(caught.exception.__cause__))


class Words(unittest.TestCase):
    CHANGE = {"system": None, "recipe": None, "bases": [], "packages": [], "same_scanner": True}

    def headline(self, packages=(), found=(), **more):
        return explain.story({**self.CHANGE, "packages": list(packages), **more}, found)["headline"]

    def test_headlines(self):
        update = Security.update("deb", "openssl", "1", "2")
        fix = {"id": "CVE-2026-9001", "package": "openssl", "fixed_in": "2", "attacked": False}
        self.assertEqual(self.headline(update, [fix]), "The updated packages contain fixes for 1 known security problem.")
        self.assertEqual(self.headline(update, [fix, {**fix, "package": "other"}]), "The updated packages contain fixes for 1 known security problem.")
        self.assertEqual(self.headline(update, [fix, {**fix, "id": None}]),
                         "The updated packages contain fixes for 1 known security problem. 1 more fix has no public number yet.")
        self.assertIn("Criminals already use this.", self.headline(update, [{**fix, "attacked": True}]))
        self.assertEqual(self.headline(update, []),
                         "1 part inside was updated. None of the updates is a known security fix.")
        self.assertEqual(self.headline(update, None), "1 part inside was updated. We cannot look up security fixes for this system yet.")
        # The warning stays, whatever else there is to say. Otherwise it looks as if we had found nothing.
        self.assertEqual(self.headline(update, None, settings=[{"name": "user", "old": "root", "new": "app"}]),
                         "Settings changed: user. We cannot look up security fixes for this system yet.")
        gone = {"type": "deb", "name": "curl", "kind": "removed", "old": ["1"], "new": []}
        self.assertEqual(self.headline([gone], []), "1 part inside was removed. None of the updates is a known security fix.")
        self.assertIn("2 parts inside were changed.", self.headline([*update, gone], []))
        self.assertEqual(explain.story({**self.CHANGE, "packages": update}, None)["marks"], ["packages", "unknown"])
        self.assertIn("We look up security fixes only for the packages of the system, and we found none.",
                      self.headline(Security.update("golang", "x", "1", "2"), []))
        self.assertIn("The list of packages is the same.", self.headline())
        self.assertIn("The packages and the settings are the same.", self.headline(settings=[]))

    def test_packages_of_one_source_are_one_update(self):
        packages = (Security.update("deb", "libc6", "2.41-1", "2.41-2") + Security.update("deb", "glibc", "2.41-1", "2.41-2")
                    + Security.update("deb", "bash", "5.1", "5.2") + Security.update("npm", "a", "1", "2")
                    + Security.update("npm", "b", "1", "2"))
        fix = {"id": "CVE-2026-9001", "package": "glibc", "fixed_in": "2.41-2", "attacked": False}
        groups = explain.group_packages(packages, [fix])
        self.assertEqual([(g["name"], g["fixes"], len(g["packages"])) for g in groups],
                         [("glibc", 1, 2), ("a", 0, 1), ("b", 0, 1), ("bash", 0, 1)])


class Check(unittest.TestCase):
    def setUp(self):
        self.server = FakeRegistry()
        self.old, self.new = self.server.build(OLD), self.server.build(NEW, scanner="docker-scout-1.30.0")
        self.server.tags["1.0"] = self.new
        self.addCleanup(setattr, inside.Registry.__init__, "__defaults__", inside.Registry.__init__.__defaults__)
        inside.Registry.__init__.__defaults__ = (self.server,)
        self.security = Security("test_debian")
        self.security.setUp()
        self.addCleanup(self.security.doCleanups)
        self.sources = self.security.sources

    def test_a_saved_list_from_before_the_newest_build(self):
        """Otherwise we would say that the update brings no fix, for up to 12 hours."""
        self.sources = self.security.with_an_older_list()
        self.assertEqual([self.check(self.old)["story"]["marks"] for _ in range(2)], [["security"]] * 2)
        self.assertEqual(self.security.asked.count(fixes.DEBIAN), 2)  # and not once for every image

    def test_an_old_copy(self):
        result = check.check(IMAGE, self.old, self.sources, "linux/amd64")
        self.assertEqual((result["state"], result["image"]), ("old", "shop:1.0"))
        self.assertEqual(result["story"]["headline"], "The updated packages contain fixes for 2 known security problems. Criminals already use 1 "
                                                      "of them. 1 more fix has no public number yet.")
        screen = io.StringIO()
        with contextlib.redirect_stdout(screen):
            check.print_result(result, ["shop/web-1"])
        self.assertIn("OLD    shop:1.0   (shop/web-1)", screen.getvalue())
        self.assertRegex(screen.getvalue(), r"openssl +3\.5\.9-1~deb13u1 -> 3\.5\.10-1~deb13u1   3 fixes")

    def test_the_newest_copy_needs_only_one_question(self):
        self.assertEqual(self.check(self.new)["state"], "newest")
        self.assertEqual(self.server.asked, [("HEAD", "1.0")])

    def check(self, digest, platform="linux/amd64", **more):
        return check.check(IMAGE, digest, self.sources, platform, **more)

    def images(self, digest):
        return [entry["digest"] for entry in json.loads(self.server.files[digest])["manifests"]]

    def test_a_copy_that_nobody_has_any_more(self):
        result = self.check("sha256:" + "0" * 64)
        self.assertEqual((result["state"], result["note"]), ("old", "the registry does not have your old copy any more"))
        result = check.check(IMAGE + ".9", self.old, self.sources, "linux/amd64")
        self.assertEqual((result["state"], result["note"]), ("unknown", "the registry does not have this version"))

    def test_some_systems_report_the_image_for_one_processor(self):
        self.assertEqual(self.check(self.images(self.new)[0])["state"], "newest")
        self.assertEqual(self.check(self.images(self.new)[0], "linux/arm64")["state"], "newest")  # whatever the user typed
        result = self.check(self.images(self.old)[0])  # only the whole version knows where its package list is
        self.assertEqual((result["state"], result["note"]), ("old", "we find no package list for a digest that stands for one processor type only"))

    def test_only_the_image_for_another_processor_is_new(self):
        index = json.loads(self.server.files[self.new])
        index["manifests"].append({"digest": "sha256:" + "9" * 64, "platform": {"os": "linux", "architecture": "s390x"}})
        self.server.tags["1.0"] = self.server.add(index)
        self.assertEqual(self.check(self.new)["state"], "newest")
        self.assertEqual(self.check(self.new, "linux/arm64")["state"], "unknown")
        self.assertEqual(self.check(self.new, "linux/arm64")["note"], "this version has no image for linux/arm64")
        self.assertEqual(self.check(self.new, "linux/s390x")["note"], "your copy has no image for linux/s390x, but the newest content has one")

    def test_several_images_for_one_platform(self):
        """Windows has one image for each of its releases, and linux/arm means v5 and v7. Perhaps only one of them is new."""
        def index(system, processor, name, first, second):
            images = [{"digest": self.server.add({"config": {}, "layers": [], "note": text}),
                       "platform": {"os": system, "architecture": processor, name: part}} for text, part in (first, second)]
            return self.server.add({"mediaType": DOCKER_INDEX, "manifests": images})
        old, new = (index("windows", "amd64", "os.version", ("same", "10.0.26100"), (text, "10.0.20348")) for text in ("old", "new"))
        self.server.tags["1.0"] = new
        self.assertEqual(self.check(old, "windows/amd64")["state"], "old")
        old, new = (index("linux", "arm", "variant", ("same", "v5"), (text, "v7")) for text in ("old", "new"))
        self.server.tags["1.0"] = new
        self.assertEqual([self.check(old, "linux/arm" + part)["state"] for part in ("/v5", "/v7", "")], ["newest", "old", "old"])
        with mock.patch.object(inside, "read_without_list", lambda registry, digest, image, *_: {"digest": digest, "image_digest": image}):
            self.assertEqual(self.check(old, "linux/arm")["note"], "only some of its images for linux/arm are new")
        entries = [{"digest": part or "normal", "platform": {"os": "linux", "architecture": "amd64", **({"variant": part} if part else {})}}
                   for part in ("v3", "")]
        self.assertEqual([inside.find_platform(entries, "linux/amd64" + part)["digest"] for part in ("", "/v3")], ["normal", "v3"])
        with self.assertRaisesRegex(inside.NoList, "no image for linux/amd64/v4"):
            inside.find_platform(entries, "linux/amd64/v4")

    def test_we_do_not_say_old_if_we_could_not_look(self):
        def broken(url, method="GET", token=None):
            if method == "HEAD":
                return self.server(url, method, token)
            raise TypeError("a strange answer")
        inside.Registry.__init__.__defaults__ = (broken,)
        result = self.check(self.old)
        self.assertEqual((result["state"], result["note"]), ("unknown", "TypeError: a strange answer"))
        self.assertEqual(check.check("Not/A Name:1", self.old, self.sources, "linux/amd64")["note"], "this is not the name of an image in a registry")

    def test_a_list_that_does_not_answer(self):
        with tempfile.TemporaryDirectory() as folder:
            def fetch(url):
                raise OSError("no answer")
            result = check.check(IMAGE, self.old, fixes.Fixes(pathlib.Path(folder), fetch), "linux/amd64")
        self.assertEqual((result["state"], result["note"], result["complete"]),
                         ("old", "one of the public security lists cannot be read now (debian)", False))

    def test_the_sum_says_what_we_do_not_know(self):
        """"0 fixes missing" would be wrong if nobody could look them up."""
        nothing = [{"id": None, "package": "openssl", "fixed_in": "3.5.10-1", "attacked": False}]
        for answer, text in ((fixes.NotNow("a list is down"), "1 old under the same version name. We do not know which security fixes are missing.\n"
                              "For 1 of the 1 old ones, more fixes can be missing than we see."),
                             ([], "1 old under the same version name. 0 different security fixes missing.\n"),
                             (nothing, "1 old under the same version name. Security fixes without a public number are missing.\n")):
            with self.subTest(text=text), mock.patch.object(self.sources, "between", side_effect=[answer]):
                self.assertIn(text, self.run_main(f"shop:1.0@{self.old}")[1])

    def test_we_do_not_see_the_fixes_of_other_programs(self):
        """A new version of the program itself can be a security fix, too."""
        for name, parts, complete in (("the program is a part of its own", ("pkg:generic/shop@1.0", "pkg:generic/shop@1.1"), False),
                                      ("it is written in Go", ("pkg:golang/shop@1.0", "pkg:golang/shop@1.1"), False),
                                      ("only Debian", (deb("bash", "1"), deb("bash", "2")), True)):
            old, self.server.tags["1.0"] = (self.server.build([deb("x", "1"), part]) for part in parts)
            with self.subTest(name=name):
                self.assertEqual((self.check(old)["fixes"], self.check(old)["complete"]), ([], complete))
        # nginx comes as a package of its makers, so only the variable shows that it is another version.
        old, self.server.tags["1.0"] = (self.server.build([deb("nginx", v)], settings={"Env": ["NGINX_VERSION=" + v]}) for v in ("1.31.10", "1.31.11"))
        self.assertFalse(self.check(old)["complete"])

    def test_after_a_move_to_another_release_there_can_be_more(self):
        """We count only the problems that the lists of both releases name."""
        self.sources.between = lambda *_: []
        for name, kind, releases, complete in (("ubuntu", "deb", ("24.04", "24.04"), True), ("ubuntu", "deb", ("24.04", "26.04"), False),
                                               ("alpine", "apk", ("3.24", "3.25"), False), ("debian", "deb", ("12", "13"), False)):
            old, self.server.tags["1.0"] = (self.server.build([f"pkg:{kind}/{name}/x@{n}?os_name={name}&os_version={release}"])
                                            for n, release in enumerate(releases, 1))
            with self.subTest(name=name, releases=releases):
                result = self.check(old)
                self.assertEqual((result["state"], result["fixes"], result["complete"]), ("old", [], complete))
                self.assertEqual(self.run_main(f"shop:1.0@{old}", "--fail")[0], 0 if complete else 1)

    def test_a_copy_that_lost_its_version_name(self):
        """After "docker pull", the old copy has no version name any more, but the container still uses it."""
        for row in (f"shop:<none>@{self.old}", "<none>:<none>@<none>"):  # the older and the newer image store of Docker
            screen = self.run_main(f"shop:1.0@{self.new}\n{row}\n")[1]
            self.assertIn("1 copy without a version name left out.", screen)
        self.assertNotIn("left out", self.run_main(f"shop:1.0@{self.new}\n")[1])

    def run_main(self, text, *arguments):
        screen, self.errors = io.StringIO(), io.StringIO()
        self.addCleanup(setattr, check.sys, "stdin", check.sys.stdin)
        self.addCleanup(setattr, fixes, "Fixes", fixes.Fixes)
        check.sys.stdin, fixes.Fixes = io.StringIO(text), lambda folder: self.sources
        with contextlib.redirect_stdout(screen), contextlib.redirect_stderr(self.errors):
            try:
                code = check.main(list(arguments))
            except SystemExit as stop:  # Python then shows the words as an error and ends with 1
                code = 1
                print(stop.code, file=self.errors)
        return code, screen.getvalue()

    def test_a_whole_cluster(self):
        def pod(name, image, image_id):
            return {"metadata": {"name": name}, "spec": {"containers": [{"name": "a", "image": image}]},
                    "status": {"containerStatuses": [{"name": "a", "image": image, "imageID": image_id}]}}
        secret = self.server.build(OLD, lists=False)
        self.server.tags.update(latest=self.new, secret=self.new)
        pods = json.dumps({"items": [
            pod("old", "shop:1.0", f"shop@{self.old}"), pod("newest", "shop:1.0", f"shop@{self.new}"), pod("secret", "shop:secret", f"shop@{secret}"),
            pod("gone", "shop:2.0", f"shop@{self.old}"),
            pod("loaded-by-hand", "shop:1.0", "sha256:" + "5" * 64),  # no registry knows this number
            pod("only-a-digest", f"shop@{self.old}", f"shop@{self.old}")]})
        code, screen = self.run_main("\ufeff" + pods)
        self.assertEqual(code, 0)
        self.assertIn("3 images checked for linux/amd64. 2 old under the same version name. 2 different security fixes missing.\n"
                      "For 1 of the 2 old ones, more fixes can be missing than we see.\n1 image could not be checked.\n"
                      "Left out, because the pods name only a digest and no version: shop.\n", screen)
        self.assertNotIn("loaded-by-hand", screen)
        self.assertTrue(screen.endswith("For ARM servers, add --platform linux/arm64.\n"))
        self.assertNotIn("For ARM servers", self.run_main(pods, "--platform", "linux/amd64")[1])
        for name, image, digest, expected in (("secret", "shop:secret", secret, 1), ("gone", "shop:2.0", self.old, 1), ("newest", "shop:1.0", self.new, 0)):
            with self.subTest(name=name):  # old, but nobody can look inside. Not checked at all. Newest
                self.assertEqual(self.run_main(json.dumps({"items": [pod(name, image, f"shop@{digest}")]}), "--fail")[0], expected)
        some = json.dumps({"items": [pod("gone", "shop:2.0", f"shop@{self.old}"), pod("newest", "shop:1.0", f"shop@{self.new}")]})
        self.assertEqual(self.run_main(some, "--fail")[0], 0)  # one could not be checked, but the other one could
        code, screen = self.run_main(pods, "--fail", "--json")
        self.assertEqual(code, 1)
        self.assertEqual({r["used_by"][0]: (r["state"], r["complete"]) for r in json.loads(screen)}, {
            "default/old": ("old", True), "default/newest": ("newest", True), "default/gone": ("unknown", False),
            "default/secret": ("old", False)})

    def test_nothing_was_checked(self):
        """On a worker of K3s, "kubectl" has no key. It wrote an error, and we said "0 old, 0 fixes missing"."""
        digest = "sha256:" + "1" * 64
        deployment = {"metadata": {"name": "web"}, "spec": {"template": {"spec": {"containers": [{"name": "a", "image": "shop:1.0"}]}}}, "status": {}}
        starting = {"metadata": {"name": "web"}, "spec": {"containers": [{"name": "a", "image": "shop:1.0"}]}, "status": {"phase": "Pending"}}
        pinned = {"metadata": {"name": "web"}, "spec": {"containers": [{"name": "a", "image": f"shop@{digest}"}]},
                  "status": {"containerStatuses": [{"name": "a", "image": f"shop@{digest}", "imageID": f"shop@{digest}"}]}}
        for text, words in (("", "Nothing arrived"), ("\n", "Nothing arrived"), ("\ufeff\r\n", "Nothing arrived"),
                            (json.dumps({"items": [pinned]})[:-9], "This is not one complete list of pods"),
                            (json.dumps({"items": [pinned]}) * 2, "This is not one complete list of pods"),
                            (json.dumps({"items": []}), "we found no image with both a version name and a digest"), (json.dumps({"items": [deployment]}), "we found no image with both a version name and a digest"),
                            (json.dumps({"items": [starting]}), "we found no image with both a version name and a digest"), (json.dumps({"items": [pinned]}), "we found no image with both a version name and a digest"),
                            ("made-here:1.0@<none>\n", "we found no image with both a version name and a digest"), (f"<none>:<none>@{digest}\n", "we found no image with both a version name and a digest")):
            for arguments in ((), ("--fail",), ("--json",)):
                with self.subTest(text=text[:60], arguments=arguments):
                    code, screen = self.run_main(text, *arguments)
                    self.assertEqual(code, 1)
                    self.assertIn(words, self.errors.getvalue())
                    self.assertIn("nothing was checked", self.errors.getvalue().lower())
                    self.assertNotIn("0 old", screen)
        self.assertIn("name only a digest and no version: shop.", self.run_main(json.dumps({"items": [pinned]}))[1])
        self.assertNotIn("kubectl", self.errors.getvalue())
        self.run_main(json.dumps({"items": [deployment]}))
        self.assertIn('Send the answer of "kubectl get pods -A -o json".', self.errors.getvalue())

    def test_nothing_is_left_out_without_a_word(self):
        """Images that somebody built or loaded by hand have no digest from a registry. They vanished, and the sum said "0 old"."""
        digest, by_hand = self.new, "sha256:" + "5" * 64
        def pod(name, image, image_id):
            return {"metadata": {"name": name}, "spec": {"containers": [{"name": "a", "image": image}]},
                    "status": {"containerStatuses": [{"name": "a", "image": image, "imageID": image_id}]} if image_id is not None else {}}
        pods = json.dumps({"items": [pod("good", "shop:1.0", f"shop@{digest}"), pod("by-hand", "my/own:1.0", by_hand),
                                     pod("pulls-now", "slow:2.0", ""), pod("waits", "late:3.0", None)]})
        # A pod of the same version can wait, or it was thrown out. We checked this version in the other pod, so nothing is missing.
        self.server.tags["latest"] = digest
        more = [pod("waits-too", "shop:1.0", None), pod("pulls-too", "shop:1.0", ""), pod("good-2", "shop", f"shop@{digest}"), pod("waits-3", "shop", None)]
        names = check.read_pods({"items": json.loads(pods)["items"] + more})[2]
        self.assertEqual(names, {"late:3.0", "my/own:1.0", "slow:2.0"})
        # But if it waits for another content than the one that we checked, we must name it.
        for waits in (pod("waits", f"shop:1.0@{self.old}", None), pod("pulls", f"shop:1.0@{self.old}", ""),
                      {**pod("runs", "shop:1.0", ""), "status": {"containerStatuses": [{"name": "a", "imageID": "", "state": {"running": {}}}]}}):
            self.assertEqual(check.read_pods({"items": [pod("good", "shop:1.0", f"shop@{digest}"), waits]})[2], {"shop:1.0"})
        for text, names in ((pods, "late:3.0, my/own:1.0, slow:2.0"), (f"shop:1.0@{digest}\nmy/own:1.0@<none>\n<none>:<none>@<none>\n", "my/own:1.0")):
            words = f"Left out, because they have no digest from a registry: {names}. They were built or loaded by hand, or they have not started.\n"
            code, screen = self.run_main(text, "--fail")
            self.assertEqual((code, self.errors.getvalue()), (0, ""))
            self.assertIn("1 image checked for linux/amd64. 0 old", screen)
            self.assertIn(words, screen)
            code, screen = self.run_main(text, "--fail", "--json")  # other programs read only the JSON, so people must see it in the log
            self.assertEqual([r["image"] for r in json.loads(screen)], ["shop:1.0"])
            self.assertIn(words, self.errors.getvalue())
            self.assertNotIn("ARM", self.errors.getvalue())

    def test_two_versions_that_both_change(self):
        """Ubuntu 26.04 has two packages with the name coreutils. If both change, we cannot tell which one became which."""
        bad, good = ([deb("openssl", v), deb("openssl", w)] for v, w in (("3.4.1-1", "3.5.9-1~deb13u1"), ("3.4.1-2", "3.5.10-1~deb13u1")))
        old, self.server.tags["1.0"] = self.server.build(bad), self.server.build(good)
        result = self.check(old)
        self.assertEqual((result["fixes"], result["complete"], result["story"]["marks"]), ([], False, ["packages", "unknown"]))
        self.assertIn("One of them is inside in several versions, so we cannot tell if it brought a security fix.", result["story"]["headline"])
        self.assertNotIn("None of the updates", result["story"]["headline"])
        code, screen = self.run_main(f"shop:1.0@{old}\n", "--fail")
        self.assertEqual(code, 1)
        self.assertIn("We do not know which security fixes are missing.", screen)
        # The next image must not inherit this.
        only_itself, self.server.tags["1.0"] = (self.server.build([f"pkg:generic/shop@{version}"]) for version in ("1.0", "1.1"))
        with mock.patch.object(explain, "story", wraps=explain.story) as story:
            self.check(only_itself)
        self.assertEqual((story.call_args[0][0]["partial"], story.call_args[0][0]["unsure"]), (True, False))

    def test_nobody_answers(self):
        """Without the internet, "0 old" would be wrong, too."""
        code, screen = self.run_main(f"shop:2.0@{self.old}\nshop:3.0@{self.old}\n")
        self.assertEqual(code, 0)
        self.assertIn("Nothing was checked, so we do not know if a copy is old.\n2 images could not be checked.\n", screen)
        self.assertNotIn("0 old", screen)
        self.assertEqual(self.run_main(f"shop:2.0@{self.old}\n", "--fail", "--json")[0], 1)

    def test_from_another_folder(self):
        """This is how people use it: as a program of its own, and not in our folder."""
        with tempfile.TemporaryDirectory() as folder:
            done = subprocess.run([sys.executable, pathlib.Path(check.__file__).resolve(), "--fail"], cwd=folder, input=b"", capture_output=True)
        self.assertEqual((done.returncode, done.stdout), (1, b""))
        self.assertIn(b"Nothing arrived", done.stderr)
        self.assertNotIn(b"Traceback", done.stderr)

    def test_pods(self):
        digest = "sha256:" + "1" * 64
        pods = {"items": [{"metadata": {"namespace": "shop", "name": f"web-{n}"},
                           "spec": {"containers": [{"name": "web", "image": "nginx"},
                                                   {"name": "db", "image": f"quay.io/x/db:2@{digest}"}]},
                           "status": {"containerStatuses": [
                               {"name": "web", "image": "docker.io/library/nginx:latest",
                                "imageID": f"docker-pullable://nginx@{digest}"},
                               {"name": "db", "image": "sha256:abc", "imageID": f"quay.io/x/db@{digest}"},
                               {"name": "starting", "image": "x", "imageID": ""}]}} for n in (1, 2)]}
        self.assertEqual(check.read_pods(pods), ({
            ("docker.io/library/nginx:latest", digest): ["shop/web-1", "shop/web-2"],
            ("quay.io/x/db:2", digest): ["shop/web-1", "shop/web-2"]}, set(), {"x"}))

    def test_names(self):
        digest = "sha256:" + "1" * 64
        self.assertEqual(check.read_names([f"postgres:16.16@{digest}", "", "<none>:<none>@<none>", "my/own:1.0@<none>", f"x:<none>@{digest}"]),
                         ({("docker.io/library/postgres:16.16", digest): []}, {"my/own:1.0"}))
        with self.assertRaises(SystemExit):
            check.read_names(["postgres:16.16"])


if __name__ == "__main__":
    unittest.main()

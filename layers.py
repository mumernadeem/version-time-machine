"""Read the installed packages from the layers of an image that has no package list.

This needs a download, so it is only used when the makers publish no list. What
was found in a layer is remembered, because many images share the same layers.

Anybody can publish an image that is made to keep us busy or to fill our memory.
So everything here has a limit.
"""
import contextlib
import gzip
import hashlib
import json
import pathlib
import re
import shlex
import sqlite3
import struct
import tarfile
import tempfile
import time

MAX_IMAGE = 400 * 1024 * 1024  # do not download more than this for one image
DATABASES = {"var/lib/dpkg/status": "deb", "lib/apk/db/installed": "apk", "usr/lib/apk/db/installed": "apk",
             "var/lib/rpm/rpmdb.sqlite": "rpm", "usr/lib/sysimage/rpm/rpmdb.sqlite": "rpm", "usr/share/rpm/rpmdb.sqlite": "rpm"}
MAX_UNPACKED = 300 * 1024 * 1024  # a small download can unpack to a very large file
MAX_TEXT = 20 * 1024 * 1024  # for the lists of Debian and Alpine: to read one, we need 20 times as much memory
MAX_SECONDS = 120  # for all layers of one image
MOST_PACKAGES = 50000
MOST_LETTERS = 500  # in a name or a version
LONG_NAMES = (tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE, tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK)
SINGLE = "var/lib/dpkg/status.d/"  # "distroless" images have one file for each package
RELEASE = ("etc/os-release", "usr/lib/os-release")
SYSTEMS = {"rhel": "redhatlinux", "redhat": "redhatlinux"}
CODES = {("debian", "11"): "bullseye", ("debian", "12"): "bookworm", ("debian", "13"): "trixie", ("debian", "14"): "forky",
         ("ubuntu", "20.04"): "focal", ("ubuntu", "22.04"): "jammy", ("ubuntu", "24.04"): "noble", ("ubuntu", "26.04"): "resolute"}
SOURCE_RPM = re.compile(r"^(.+)-([^-]+-[^-]+)\.(?:no)?src\.rpm$")
LAYER = re.compile(r"sha256:[0-9a-f]{64}")
# The first bytes of a packed file. The names in the manifest are not always right, so Docker looks at the bytes, too.
GZIP, ZSTD, ZSTD_NOTE = b"\x1f\x8b", b"\x28\xb5\x2f\xfd", b"\x2a\x4d\x18"


class CannotRead(ValueError):
    """Trying this image again would not help: it is too large or too strange, or this Python cannot unpack it."""


class Checked:
    """A download that counts its bytes and can prove at the end that nothing was changed on the way."""

    def __init__(self, stream, end):
        self.stream, self.end, self.hash, self.size = stream, end, hashlib.sha256(), 0
        self.start = stream.read(4)  # shows how the file is packed

    def look_at_the_clock(self):
        if time.monotonic() > self.end:
            raise ValueError("this image takes too long to read")

    def read(self, size=-1):
        self.look_at_the_clock()
        data, self.start = self.start, b""
        if 0 <= size < len(data):
            data, self.start = data[:size], data[size:]
        else:
            data += self.stream.read(size - len(data) if size >= 0 else -1)
        self.hash.update(data)
        self.size += len(data)
        if self.size > MAX_IMAGE:  # count what really arrives. The size in the manifest can be false.
            raise CannotRead("the image is too large to read")
        return data

    def finish(self, digest):
        while self.read(1 << 20):
            pass
        if "sha256:" + self.hash.hexdigest() != digest:
            raise ValueError("the content does not match its digest")


class Unpacked:
    """Unpack in small steps and look at the clock. If tarfile unpacks by itself, one layer of 1 MB can take minutes."""

    def __init__(self, checked):
        self.checked, self.stream = checked, checked
        if checked.start == ZSTD or checked.start[1:] == ZSTD_NOTE:
            try:
                from compression import zstd
            except ImportError:
                raise CannotRead("it is packed with zstd, and only Python 3.14 or newer can unpack that") from None
            self.stream = zstd.ZstdFile(checked)
        elif checked.start.startswith(GZIP):
            self.stream = gzip.GzipFile(fileobj=checked)

    def read(self, size=-1):
        self.checked.look_at_the_clock()
        return self.stream.read(size)


class Member(tarfile.TarInfo):
    """One file of a layer. Python reads long names and the maps of files with holes at once, whatever their size."""

    def _proc_member(self, archive):
        if self.type in LONG_NAMES and self.size > 1024 * 1024 or self.type == tarfile.GNUTYPE_SPARSE:
            raise CannotRead("one of its files has a strange form")
        return super()._proc_member(archive)

    def _proc_gnusparse_10(self, *_):
        raise CannotRead("one of its files has a strange form")


def read_layers(registry, manifest, folder):
    """Return (packages, system) like inside.read_packages(), or (None, None) if the image has no package database."""
    size = sum(layer.get("size", 0) for layer in manifest["layers"])
    if size > MAX_IMAGE:
        raise CannotRead(f"the image is too large to read ({size // 2 ** 20} MB)")
    packages, system, singles, end = None, None, {}, time.monotonic() + MAX_SECONDS
    for layer in reversed(manifest["layers"]):  # the newest layer comes last, and its files replace older ones
        if "tar" not in layer.get("mediaType", "tar"):  # not the files of an image, but for example the signature of a Helm chart
            continue
        found = read_layer(registry, layer, folder, end)
        system = system or found["system"]
        if packages is None and found["packages"]:
            packages = found["packages"]
        for name, entry in found["singles"].items():
            singles.setdefault(name, entry)
    result, entries = {}, packages or list(singles.values())
    for kind, name, version, _, _ in entries:
        result.setdefault((kind, name), set()).add(version)
    installed = set(result)
    for kind, _, _, source, source_version in entries:  # security lists often use the name of the source
        if (kind, source) not in installed:
            result.setdefault((kind, source), set()).add(source_version)
    return (result, system) if result else (None, None)


def read_layer(registry, layer, folder, end=float("inf")):
    if not LAYER.fullmatch(layer["digest"]):  # it becomes the name of a file
        raise CannotRead("one of its layers has no valid digest")
    path = folder / (layer["digest"].partition(":")[2] + ".json")
    with contextlib.suppress(FileNotFoundError, ValueError):  # a full disk can leave half a file. Then read the layer again
        return json.loads(path.read_text(encoding="utf-8"))
    found = {"system": None, "packages": [], "singles": {}}
    with registry.open("blobs", layer["digest"]) as answer:
        stream = Checked(answer, end)
        with tarfile.open(fileobj=Unpacked(stream), mode="r|", tarinfo=Member) as archive:
            for member in archive:
                archive.members = []  # Python would keep the names of all files in memory
                name = member.name[2:] if member.name.startswith("./") else member.name.lstrip("/")
                if not member.isfile() or not (name in DATABASES or name in RELEASE or name.startswith(SINGLE)):
                    continue
                if member.size > (MAX_UNPACKED if DATABASES.get(name) == "rpm" else min(MAX_TEXT, MAX_UNPACKED)):
                    raise CannotRead("one of its files is too large to read")
                data = archive.extractfile(member).read()
                if name in RELEASE:
                    found["system"] = read_release(data) or found["system"]
                elif name.startswith(SINGLE):
                    for entry in read_dpkg(data):
                        found["singles"][entry[1]] = entry
                else:
                    found["packages"] = {"deb": read_dpkg, "apk": read_apk, "rpm": read_rpm}[DATABASES[name]](data)
                if len(found["packages"]) + len(found["singles"]) > MOST_PACKAGES:
                    raise CannotRead("it has too many packages")
        stream.finish(layer["digest"])
    if any(len(part) > MOST_LETTERS for entry in (*found["packages"], *found["singles"].values()) for part in entry):
        raise CannotRead("its package database has an unknown form")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(found, separators=(",", ":")), encoding="utf-8")
    return found


def read_release(data):
    values = {}
    for line in data.decode("utf-8", "replace").splitlines():
        name, equals, value = line.partition("=")
        if equals and not name.startswith("#"):
            with contextlib.suppress(ValueError):
                values[name.strip()] = " ".join(shlex.split(value))
    if not values.get("ID"):
        return None
    return make_system(values["ID"], values.get("VERSION_ID", ""), values.get("VERSION_CODENAME", ""))


def make_system(name, version, code=""):
    """Write a system always in the same way. 3.25.1 and 3.25.2 are the same Alpine with newer packages."""
    name, parts = SYSTEMS.get(name, name), {"alpine": 2, "debian": 1, "redhatlinux": 1}
    version = ".".join(version.split(".")[:parts.get(name, 9)])
    return {"name": name, "version": version, "code": code or CODES.get((name, version), "")}


def read_dpkg(data):
    """Debian and Ubuntu: https://www.debian.org/doc/debian-policy/ch-controlfields.html"""
    result = []
    for block in data.decode("utf-8", "replace").split("\n\n"):
        about = {}
        for line in block.splitlines():
            name, colon, value = line.partition(":")
            if colon and name in ("Package", "Version", "Status", "Source") and value.strip():
                about[name] = value.strip()
        if "Package" in about and "Version" in about and about.get("Status", "installed").split()[-1] == "installed":
            source = re.match(r"(\S+)(?:\s+\((.+)\))?", about.get("Source") or about["Package"])
            result.append(["deb", about["Package"], about["Version"], source[1], source[2] or about["Version"]])
    return result


def read_apk(data):
    """Alpine: P is the package, V the version and o the source."""
    result = []
    for block in data.decode("utf-8", "replace").split("\n\n"):
        about = dict(re.findall(r"^([PVo]):(.+)$", block, re.M))
        if "P" in about and "V" in about:
            result.append(["apk", about["P"], about["V"], about.get("o", about["P"]), about["V"]])
    return result


def read_rpm(data):
    """Red Hat: a small SQLite database with one binary header for each package."""
    result = []
    with tempfile.TemporaryDirectory() as folder:
        path = pathlib.Path(folder) / "rpmdb.sqlite"
        path.write_bytes(data)
        with contextlib.closing(sqlite3.connect(path)) as database:
            # A stranger's file could hide an endless query behind this name. So accept only a real table, and stop
            # after many steps.
            steps = iter(range(20000))
            database.set_progress_handler(lambda: next(steps, None) is None, 10000)
            # A second "(" would be a column that SQLite calculates. It can have any size.
            if not database.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'Packages' "
                                    "AND sql LIKE 'CREATE TABLE %' AND sql NOT LIKE '%(%(%'").fetchone():
                raise CannotRead("its package database has an unknown form")
            for (header,) in database.execute("SELECT blob FROM Packages"):
                about = read_header(header)
                if about.get("name") and about["name"] != "gpg-pubkey":
                    version = f"{about['version']}-{about['release']}"
                    if about.get("epoch"):
                        version = f"{about['epoch']}:{version}"
                    source = SOURCE_RPM.match(about.get("source") or "")
                    result.append(["rpm", about["name"], version, *(source.groups() if source else (about["name"], version))])
    return result


def read_header(header):
    """Read some fields of an RPM header: https://rpm-software-management.github.io/rpm/manual/format_header.html"""
    wanted = {1000: "name", 1001: "version", 1002: "release", 1003: "epoch", 1044: "source"}
    count, _ = struct.unpack_from(">II", header)
    start, result = 8 + 16 * count, {}
    for number in range(count):
        tag, kind, offset, _ = struct.unpack_from(">IIiI", header, 8 + 16 * number)
        if tag in wanted:
            if kind == 4:  # a number
                result[wanted[tag]] = struct.unpack_from(">I", header, start + offset)[0]
            else:
                result[wanted[tag]] = header[start + offset:header.index(b"\0", start + offset)].decode("utf-8", "replace")
    return result

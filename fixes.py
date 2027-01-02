"""Find out which known security problems an update fixed.

The answers come from the makers of each system, not from guesses: Debian,
Ubuntu, Alpine and Red Hat publish which package version fixed which problem. A
problem counts only if the old version was still open and the new version has
the fix.
"""
import bz2
import functools
import io
import json
import os
import re
import time
import urllib.error
from http.client import HTTPException

import history
import recorder
import versions

DEBIAN = "https://security-tracker.debian.org/tracker/data/json"
ALPINE = "https://secdb.alpinelinux.org/v{version}/{part}.json"
UBUNTU = "https://security-metadata.canonical.com/oval/com.ubuntu.{code}.cve.oval.xml.bz2"
REDHAT = "https://security.access.redhat.com/data/oval/v2/RHEL{version}/rhel-{version}.oval.xml.bz2"
# CISA keeps a copy of its list on GitHub. We ask there if the first address refuses our server.
ATTACKED = ("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json")
PROBLEM = re.compile(r"^(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3}|XSA-\d+|TEMP-\d+-[0-9A-F]+)$")
# Ubuntu and Red Hat publish long XML files. Only these lines matter, so we read them line by line.
TITLE = re.compile(rb"<title>(CVE-\d{4}-\d{4,})")
UBUNTU_FIX = re.compile(rb"comment=\"(\S+) source package in \S+, is affected and has been fixed \(note: '([^' ]+)'\)")
REDHAT_FIX = re.compile(rb'comment="(\S+) is earlier than ([^" ]+)"')
REDHAT_PROBLEM = re.compile(rb'<reference ref_id="(CVE-\d{4}-\d{4,})"')
KEEP_HOURS = 12
MOST_PAIRS = 5  # so many versions of one package are compared one by one. Real images have two or three
FRESH = 3600  # seconds. A list that is not older than this is good enough for every build
ASK_AGAIN = 600  # seconds after a list could not be read
# The Linux kernel does not run inside a container. Images only carry its header files.
NOT_IN_A_CONTAINER = {"linux", "linux-libc-dev", "linux-headers", "kernel-headers"}


class NotNow(RuntimeError):
    """A public list cannot be read at the moment. That is not the fault of an image or of its registry."""


class Fixes:
    """Keeps a small copy of the public lists in a folder and answers questions about them."""

    def __init__(self, folder, fetch=None, clock=time.time):
        self.folder, self.fetch, self.clock = folder, fetch or download, clock
        self.loaded, self.silent = {}, {}
        self.after = 0  # do not use a list from before this time. The newest fix can be as new as the change that we explain
        self.unsure = False  # can the last answer of between() miss a fix, because a package is inside in several versions?

    def know_all_until(self, built):
        """A list from before this build does not know the fixes that the build brought. So use only a newer one from now on.

        Some makers write no time, and a build can also say that it is from next year. Without a limit, strangers could make us
        read the big lists for each of their questions.
        """
        when = history.parse_time(built).timestamp() if built else self.clock()
        self.after = max(self.after, min(when, self.clock() - FRESH))

    def between(self, old_system, new_system, packages):
        """Return the problems that were fixed by these package changes, worst first.

        packages: the "packages" of inside.compare(). None means that this system is not supported.
        "id" is None if the problem has no public number yet. Debian lists such problems, too.
        """
        self.unsure = False
        try:
            new_list, old_list = self.load(new_system), self.load(old_system)
        except FileNotFoundError:  # nobody publishes such a list, for example for Red Hat 10
            return None
        if new_list is None or old_list is None:
            return None
        attacked, found, perhaps = self.attacked(), {}, set()
        for change in packages:
            if change["type"] not in ("deb", "apk", "rpm") or change["kind"] != "updated" or (
                    change["name"] in NOT_IN_A_CONTAINER):
                continue
            kind, order = change["type"], functools.cmp_to_key(functools.partial(versions.compare, change["type"]))
            gone, come = set(change["old"]) - set(change["new"]), set(change["new"]) - set(change["old"])
            if not gone:
                continue
            try:  # Several versions can be inside. Only the safest pair counts: the newest old one and the oldest new one.
                old, new = max(gone if come else change["old"], key=order), min(come or change["new"], key=order)
                # Which one became which? With equal numbers, the order tells it. Otherwise, take the longest step. So we do in the
                # list of a stranger, too: with thousands of versions, one question would hold up all others for many minutes.
                steps = (list(zip(sorted(gone, key=order), sorted(come, key=order))) if len(gone) == len(come) <= MOST_PAIRS else
                         [(min(gone, key=order), max(change["new"], key=order))])
            except ValueError:
                continue
            before = old_list.get(change["name"], {})
            for problem, fixed_in in new_list.get(change["name"], {}).items():
                if kind == "rpm" and ":" not in new:  # some lists leave out the epoch, the number before ":"
                    fixed_in = fixed_in.partition(":")[2] or fixed_in
                try:
                    if not (versions.compare(kind, old, fixed_in) < 0 <= versions.compare(kind, new, fixed_in)):
                        if any(versions.compare(kind, a, fixed_in) < 0 <= versions.compare(kind, b, fixed_in) for a, b in steps):
                            perhaps.add(problem)
                        continue
                    # The old system may have had the same fix under another version number.
                    if problem in before and versions.compare(kind, old, before[problem]) >= 0:
                        continue
                    # Only Debian always says that a release never had a problem. Alpine says it sometimes, Ubuntu and Red Hat
                    # leave it out. So after a move to another release, we cannot know whether the old one was open.
                    if problem not in before and old_system["name"] != "debian":
                        continue
                except ValueError:
                    continue  # never guess with a version that we cannot read
                # Red Hat lists every package. sqlite and sqlite-libs are one update, so count it once.
                found.setdefault((problem, old, new), {
                    "id": None if problem.startswith("TEMP-") else problem, "package": change["name"],
                    "fixed_in": fixed_in, "attacked": problem in attacked})
        self.unsure = bool(perhaps - {problem for problem, _, _ in found})
        return sorted(found.values(), key=lambda f: (not f["attacked"], f["id"] is None, f["package"],
                                                     problem_order(f["id"] or "")))

    def load(self, system):
        """Return {package: {problem: first fixed version}} for one system."""
        if not system:
            return None
        if system["name"] == "debian":
            code = system.get("code") or {"11": "bullseye", "12": "bookworm", "13": "trixie"}.get(system["version"], "")
            return self.keep("debian", self.read_debian).get(code)
        if system["name"] == "alpine":
            version = ".".join(system["version"].split(".")[:2])
            if re.fullmatch(r"\d+\.\d+", version):
                return self.keep(f"alpine-{version}", lambda: self.read_alpine(version))
        if system["name"] == "ubuntu" and re.fullmatch("[a-z]+", system.get("code") or ""):
            return self.keep(f"ubuntu-{system['code']}", lambda: self.read_ubuntu(system["code"]))
        if system["name"] in ("redhatlinux", "redhat", "rhel"):
            version = system["version"].partition(".")[0]
            if version.isdigit():
                return self.keep(f"redhat-{version}", lambda: self.read_redhat(version))
        return None

    def attacked(self):
        """Problems that criminals already use, according to the US agency CISA."""
        return set(self.keep("attacked", self.read_attacked))

    def read_attacked(self):
        for address in ATTACKED:
            try:
                return [v["cveID"] for v in json.loads(self.fetch(address))["vulnerabilities"]]
            except (OSError, HTTPException) as err:
                failure = err
        raise failure

    def keep(self, name, read):
        """Read a list at most twice a day.

        If its source is down, do not use an older copy. Many images are built again on the day when a fix comes out, and
        an older list does not know this fix. We would say that the update brought none, and that would stay so for ever.
        """
        oldest = max(self.clock() - KEEP_HOURS * 3600, self.after)
        if name in self.loaded and self.loaded[name][0] > oldest:
            return self.loaded[name][1]
        path = self.folder / f"{name}.json"
        when = path.stat().st_mtime if path.exists() else None
        if when is None or when <= oldest:
            later = NotNow(f"one of the public security lists cannot be read now ({name})")
            if name in self.silent and self.clock() - self.silent[name] < ASK_AGAIN:
                raise later
            try:
                data = read()
            except FileNotFoundError as err:  # nobody publishes this list
                if when is None:
                    raise
                self.silent[name] = self.clock()
                raise later from err  # but we could read it before, so it only has another address now
            except Exception as err:  # its source is down, it is incomplete, or somebody changed its format
                self.silent[name] = self.clock()
                raise later from err
            self.folder.mkdir(parents=True, exist_ok=True)
            draft = path.with_suffix(".part")
            draft.write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
            os.replace(draft, path)
            when = self.clock()
        self.loaded[name] = when, json.loads(path.read_text(encoding="utf-8"))
        return self.loaded[name][1]

    def read_debian(self):
        """Make the list of 100 MB small: {"trixie": {"openssl": {"CVE-2026-1": "3.5.10-1~deb13u1"}}}"""
        result = {}
        for package, problems in read_one_by_one(self.fetch(DEBIAN)):
            for problem, about in problems.items():
                for code, state in (about.get("releases") or {}).items():
                    # "0" means that this system never had the problem. We need that, too: if somebody moves from here to a
                    # newer system, the fix there brings nothing new.
                    fixed_in = state.get("fixed_version")
                    if state.get("status") == "resolved" and fixed_in and PROBLEM.match(problem):
                        result.setdefault(code, {}).setdefault(package, {})[problem] = fixed_in
        if "openssl" not in result.get("trixie", {}):
            raise ValueError("Debian's list looks incomplete")
        return result

    def read_alpine(self, version):
        result = {}
        for part in ("main", "community"):
            for entry in json.loads(self.fetch(ALPINE.format(version=version, part=part)))["packages"]:
                for fixed_in, problems in (entry["pkg"].get("secfixes") or {}).items():  # "0": it never had the problem
                    for problem in " ".join(problems or []).split():
                        if PROBLEM.match(problem):
                            result.setdefault(entry["pkg"]["name"], {})[problem] = fixed_in
        if not result:
            raise ValueError("Alpine's list looks incomplete")
        return result

    def read_ubuntu(self, code):
        result, problem = {}, None
        with bz2.open(io.BytesIO(self.fetch(UBUNTU.format(code=code)))) as lines:
            for line in lines:
                if b"<definition " in line or b"</definition>" in line:
                    problem = None
                if b"<title>" in line:
                    title = TITLE.search(line)
                    problem = title.group(1).decode() if title else None
                elif problem and b"has been fixed" in line:
                    fix = UBUNTU_FIX.search(line)
                    if fix:
                        result.setdefault(fix.group(1).decode(), {})[problem] = fix.group(2).decode()
        if "openssl" not in result:
            raise ValueError("Ubuntu's list looks incomplete")
        return result

    def read_redhat(self, version):
        result, problems = {}, []
        with bz2.open(io.BytesIO(self.fetch(REDHAT.format(version=version)))) as lines:
            for line in lines:
                if b"<definition " in line or b"</definition>" in line:
                    problems = []  # the same words come again later in the file, outside any definition
                if b"<reference " in line:
                    problem = REDHAT_PROBLEM.search(line)
                    if problem:
                        problems.append(problem.group(1).decode())
                elif b" is earlier than " in line:
                    fix = REDHAT_FIX.search(line)
                    for problem in problems if fix else []:
                        package, fixed_in = fix.group(1).decode(), fix.group(2).decode()
                        known = result.setdefault(package, {}).get(problem)
                        # The same problem can be fixed twice. The first fixed version counts.
                        if not known or versions.compare_rpm(fixed_in, known) < 0:
                            result[package][problem] = fixed_in
        if "openssl-libs" not in result:
            raise ValueError("Red Hat's list looks incomplete")
        return result


def read_one_by_one(data):
    """Read {"name": {...}, ...} one entry at a time. The whole list at once would need about 1 GB of memory."""
    text, decoder, space = data.decode("utf-8"), json.JSONDecoder(), re.compile(r"[\s,:]*")
    position = space.match(text, text.index("{") + 1).end()
    while text[position:position + 1] != "}":
        name, position = decoder.raw_decode(text, position)
        value, position = decoder.raw_decode(text, space.match(text, position).end())
        yield name, value
        position = space.match(text, position).end()


def problem_order(problem):
    """Sort CVE-2026-9 before CVE-2026-10."""
    return [int(part) if part.isdigit() else part for part in re.split(r"(\d+)", problem)]


def download(url):
    try:
        with recorder.with_retries(lambda: recorder.request(url)) as answer:
            return answer.read()
    except urllib.error.HTTPError as err:  # not an answer of a registry, so it must not look like one
        kind = FileNotFoundError if err.code == 404 and url not in (*ATTACKED, DEBIAN) else OSError
        raise kind(f"{url} answered with error {err.code}") from err

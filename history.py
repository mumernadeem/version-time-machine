"""Read the saved recordings and answer questions about them.

The website uses this file. It only reads data/daily and never writes there, so
a problem in the website cannot damage the history.
"""
import copy
import csv
import re
import sys
import threading
import time
from datetime import date, datetime, timedelta, timezone

import recorder

TIME = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
DIGEST_PART = re.compile(r"(?:sha256:)?([0-9a-f]{7,64})")
# Text around a name when people paste a command, a line of YAML or a link.
PASTED = re.compile(r"(?:-\s*)?(?:image:|from\s|(?:docker|podman|nerdctl|crictl)\s+(?:image\s+)?pull\s)\s*", re.I)
LINK = re.compile(r"(?:https?://)?hub\.docker\.com/(?:_|r)/|(?:https?|docker-pullable|docker)://")
HELM = re.compile(r"\brepository:\s*[\"']?([^\s\"']+)[\"']?\s+tag:\s*[\"']?([^\s\"']+)")
AROUND = re.compile(r"[\"'`,;…=()<>{}\[\]]+")
FULL_DIGEST = re.compile(r"(?:^|@)sha256:[0-9a-f]{7,64}$", re.I)
HUB_NAMES = {"index.docker.io", "registry-1.docker.io", "registry.hub.docker.com"}
LATE_AFTER = timedelta(hours=26)  # two recordings a day, so this means two were missed


def full_name(text):
    """Write a name the way images.txt does: postgres:16 -> docker.io/library/postgres:16"""
    first, slash, rest = text.partition("/")
    if slash and ("." in first or ":" in first or first == "localhost"):
        registry, path = first, rest
    else:
        registry, path = "docker.io", text
    if registry in HUB_NAMES:
        registry = "docker.io"
    if registry == "docker.io" and "/" not in path:
        path = "library/" + path
    return f"{registry}/{path}"


def short_name(name):
    """Write a name the way people type it: docker.io/library/postgres:16 -> postgres:16"""
    for start in ("docker.io/library/", "docker.io/"):
        if name.startswith(start):
            return name[len(start):]
    return name


class Image:
    """Everything that was recorded about one tag."""

    def __init__(self, name):
        self.name = name
        self.short = short_name(name)
        self.registry, self.repository, self.tag = recorder.IMAGE.match(name).groups()
        self.periods = []  # one entry for each time without a change, oldest first
        self.changes = []  # oldest first
        self.days = {}     # "2026-12-31" -> "same", "changed", "missing" or "error"
        self.counts = {"found": 0, "missing": 0, "error": 0}
        self.first_checked = self.last_checked = None
        self.watched = False  # is it part of the newest recording?

    def add(self, checked_at, status, digest):
        self.first_checked = self.first_checked or checked_at
        self.last_checked = checked_at
        self.counts[status] += 1
        day = checked_at[:10]
        if status == "error":  # we learned nothing, so this can never be a change
            self.days.setdefault(day, "error")
            return
        last = self.periods[-1] if self.periods else None
        if last and (last["status"], last["digest"]) == (status, digest):
            last["last_seen"] = checked_at
            last["checks"] += 1
            if self.days.get(day) != "changed":
                self.days[day] = "same" if status == "found" else "missing"
            return
        if last:
            self.changes.append({
                "image": self.name, "kind": self.kind_of_change(status),
                "last_seen": last["last_seen"], "noticed": checked_at,
                "old_digest": last["digest"], "new_digest": digest,
                # The newest digest known before the change, also when the tag was gone in between.
                "last_digest": next((p["digest"] for p in reversed(self.periods) if p["digest"]), None)})
            self.days[day] = "changed"
        else:
            self.days[day] = "same" if status == "found" else "missing"
        self.periods.append({"status": status, "digest": digest, "first_seen": checked_at,
                             "last_seen": checked_at, "checks": 1})

    def kind_of_change(self, status):
        if status == "missing":
            return "removed"
        if self.periods[-1]["status"] == "found":
            return "changed"
        return "returned" if any(p["status"] == "found" for p in self.periods) else "appeared"

    @property
    def status(self):
        return self.periods[-1]["status"] if self.periods else "unknown"

    @property
    def content_changes(self):
        """How often the content became different. A tag that only went away and came back does not count."""
        digests = [p["digest"] for p in self.periods if p["digest"]]
        return sum(old != new for old, new in zip(digests, digests[1:]))

    @property
    def removals(self):
        return sum(c["kind"] == "removed" for c in self.changes)

    @property
    def changed(self):
        """Did a version that existed change or go away? A new tag that appears does not count."""
        return bool(self.content_changes or self.removals)

    @property
    def digest(self):
        return self.periods[-1]["digest"] if self.periods else None

    @property
    def last_answer(self):
        """When the status and the digest were last seen. Later checks may have failed."""
        return self.periods[-1]["last_seen"] if self.periods else None

    @property
    def last_found(self):
        """When the newest content was last seen. Later the tag can be gone, or the checks can have failed."""
        return next((p["last_seen"] for p in reversed(self.periods) if p["digest"]), None)

    def day_list(self, today):
        """Return (day, result) for every day since the first check, gaps included."""
        end = today if self.watched else date.fromisoformat(self.last_checked[:10])
        result = []
        for day in days_between(self.first_checked[:10], end):
            result.append((day, self.days.get(day) or ("waiting" if day == today.isoformat() else "gap")))
        return result

    def days_without_answer(self, today):
        return [day for day, result in self.day_list(today)
                if result in ("gap", "error") and day != today.isoformat()]


def days_between(first, last):
    day = date.fromisoformat(first)
    while day <= last:
        yield day.isoformat()
        day += timedelta(days=1)


class History:
    """All recordings that were loaded. Give the files in the order of their time."""

    def __init__(self, paths):
        self.images = {}
        self.recordings = []  # start times, oldest first
        self.damaged = []     # names of files that could not be read
        self.changes = []     # newest first
        self.add(paths)

    def plus(self, paths):
        """Return a new history with more recordings. Pages being made keep the old one."""
        new = copy.deepcopy(self)
        new.add(paths)
        return new

    def add(self, paths):
        newest = []
        for path in paths:
            try:
                started, rows = read_recording(path)
            except (SystemExit, OSError, ValueError, csv.Error) as err:
                # A damaged day is shown as a gap. It must not stop the website.
                print(f"Skipped {path.name}: {err}", file=sys.stderr)
                self.damaged.append(path.name)
                continue
            self.recordings.append(started)
            newest = rows
            for row in rows:
                if row["image"] not in self.images:
                    self.images[row["image"]] = Image(row["image"])
                self.images[row["image"]].add(row["checked_at"], row["status"], row["digest"] or None)
        if newest:
            names = {row["image"] for row in newest}
            for image in self.images.values():
                image.watched = image.name in names
        self.changes = sorted((c for i in self.images.values() for c in i.changes),
                              key=lambda c: c["image"])
        self.changes.sort(key=lambda c: c["noticed"], reverse=True)

    def find(self, text):
        """Return the image with this exact name, short or full. Only a tag can have capital letters."""
        path, colon, tag = text.rpartition(":")
        return self.images.get(text) or self.images.get(full_name(path.lower() + colon + tag))

    def clean(self, query):
        """Find the name in a pasted command, link or line of YAML."""
        words = []
        for word in HELM.sub(r"\1:\2", query).split():
            word = word.strip("\"',;….")
            if "hub.docker.com/" in word or "quay.io/repository/" in word:
                word = re.split("[?#]", word)[0].rstrip("/")
                word = word[:-len("/tags")] if word.endswith("/tags") else word
            words.append(LINK.sub("", word).rstrip("/").replace("quay.io/repository/", "quay.io/"))
        parts = [LINK.sub("", part) for word in words for part in AROUND.split(word)]
        # First a version on our list, then a digest, then an unknown version of an image on our list.
        for part in parts:
            if self.find(part.partition("@")[0]):
                return part
        for part in parts:
            if FULL_DIGEST.search(part):
                return part
        known = self.repositories()
        for part in parts:
            if full_name(part.rpartition(":")[0].lower()) in known:
                return part
        return PASTED.sub("", " ".join(words), count=1) or query.strip()

    def search(self, query):
        """Return images that match every word, best matches first."""
        name, digest = split_query(query)
        words = name.lower().split()
        if not words and not digest:
            return []
        found = []
        for image in self.images.values():
            if digest and not any((p["digest"] or "")[7:].startswith(digest) for p in image.periods):
                continue
            lower = image.name.lower()
            if all(word in lower or full_name(word) in lower for word in words):
                found.append(image)
        first = words[0].split(":")[0] if words else ""

        def rank(image):  # sorted() keeps the order of images.txt for equal ranks
            last = image.repository.rsplit("/", 1)[-1]
            return 0 if last == first or image.short.startswith(first + ":") else (
                1 if last.startswith(first) else 2)
        return sorted(found, key=rank)

    def repositories(self):
        """Group the images: {"docker.io/library/postgres": [Image, ...], ...}"""
        groups = {}
        for image in self.images.values():
            groups.setdefault(f"{image.registry}/{image.repository}", []).append(image)
        return groups

    def missing_days(self, today):
        """Days without any usable recording. Today does not count until it is over."""
        if not self.recordings:
            return []
        done = {started[:10] for started in self.recordings}
        return [day for day in days_between(self.recordings[0][:10], today - timedelta(days=1))
                if day not in done]

    def is_late(self, now):
        return bool(self.recordings) and now - parse_time(self.recordings[-1]) > LATE_AFTER


def split_query(query):
    """Split "postgres:16@sha256:abc..." into a name and the start of a digest."""
    name, at, digest = query.strip().partition("@")
    match = DIGEST_PART.fullmatch(digest.strip().lower())
    if at and match:
        return name, match.group(1)
    match = DIGEST_PART.fullmatch(query.strip().lower())
    # Without "sha256:" ask for 12 characters, so that a word is not taken for a digest.
    if match and (query.strip().lower().startswith("sha256:") or len(match.group(1)) >= 12):
        return "", match.group(1)
    return query.replace("@", " "), None


def parse_time(text):
    return datetime.fromisoformat(text[:-1]).replace(tzinfo=timezone.utc)


def read_recording(path):
    """Read one file with the recorder's own checks, and check the times as well."""
    started, rows = recorder.read_file(path)
    for number, row in enumerate(rows, 2):
        if not TIME.match(row["checked_at"]):
            raise ValueError(f"line {number} has a damaged time")
        parse_time(row["checked_at"])
    return started, rows


class Store:
    """Keep the history in memory and load it again when the files change."""

    def __init__(self, folder, check_every=30):
        self.folder = folder
        self.check_every = check_every
        self.lock = threading.Lock()
        self.files = self.list_files()
        self.history = History(self.paths(self.files))
        self.checked = time.monotonic()

    def paths(self, files):
        return [self.folder / name for name, *_ in files]

    def list_files(self):
        result = []
        for path in sorted(self.folder.glob("*.csv")):
            try:
                info = path.stat()
            except OSError:  # it disappeared while we were looking
                continue
            # ctime also changes when somebody corrects the rights of a file.
            result.append((path.name, info.st_size, info.st_mtime_ns, info.st_ctime_ns))
        return result

    def refresh(self):
        """Load the files again if they changed."""
        files = self.list_files()
        if files == self.files:
            return
        known = len(self.files)
        if files[:known] == self.files:  # nearly always: only new files at the end
            new = self.history.plus(self.paths(files[known:]))
        else:
            new = History(self.paths(files))
        if new.recordings or not self.history.recordings:
            self.history, self.files = new, files  # always together: the files describe the history
        else:
            print("The recordings disappeared. Still showing the old ones.", file=sys.stderr)

    def current(self):
        """Return the history. One visitor waits for a due check, the others get the old data meanwhile."""
        if time.monotonic() - self.checked > self.check_every and self.lock.acquire(blocking=False):
            self.checked = time.monotonic()
            try:
                self.refresh()
            finally:
                self.lock.release()
        return self.history

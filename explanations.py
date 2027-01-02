"""Read the files in data/inside, where describe.py saves what changed inside each image.

The website uses this file. It only reads and never writes.
"""
import json
import sys
import threading
import time

NEEDED = ("image", "old_digest", "new_digest", "noticed", "level", "headline", "source")


def only_others(change):
    """Did only other computers get new content: Windows, or another processor type such as RISC-V?

    Then nothing is new for Linux on normal Intel and AMD computers. describe.py compares nothing in this case, so the
    days of the two builds are not there.
    """
    return change.get("level") == "nothing" and "built" not in change


def digests(change, side):
    """All digests of the "old" or the "new" content. Docker's archive often saw the same content under several ones."""
    return {change[side + "_digest"], *change.get(side + "_digests", ())}


def without_gap(changes):
    """Does each change begin with the content that the one before it brought? If not, one between them is not explained yet."""
    return all(digests(before, "new") & digests(after, "old") for before, after in zip(changes, changes[1:]))


class Explanations:
    """All explained changes, newest first."""

    def __init__(self, changes=()):
        self.damaged = []  # names of files that could not be read
        self.all = sorted(changes, key=lambda c: c["id"])
        self.all.sort(key=lambda c: c["noticed"], reverse=True)
        self.counted = [c for c in self.all if not only_others(c)]
        self.by_id = {c["id"]: c for c in self.all}
        self.saved = {(c["image"], c["noticed"]) for c in self.all}  # which changes do we have? The same content can come again
        self.by_image = {}
        # Oldest first. The archive ends where our own recordings begin, even if it noticed its last change some hours after us.
        for change in sorted(reversed(self.all), key=lambda c: c["source"] != "docker-archive"):
            self.by_image.setdefault(change["image"], []).append(change)

    def of(self, image):
        return list(reversed(self.by_image.get(image, [])))

    def find(self, image, digest):
        """Return the newest change with this content and all later changes, and on which side of it the content is."""
        changes = self.by_image.get(image, [])
        for number in range(len(changes) - 1, -1, -1):  # the newest first, because an old content can come back
            for side in ("new", "old"):
                if digest in digests(changes[number], side):
                    return changes[number:], side
        return [], None

    def missed_by(self, image, digest):
        """Return the changes that a copy with this digest has not got, oldest first. None: we do not know this copy.

        This is for Linux on normal Intel and AMD computers. The makers build the others at other times.
        """
        changes, side = self.find(image, digest)
        return [c for c in changes[side == "new":] if not only_others(c)] if side else None

    def knows_all_since(self, image, digest):
        """Is every change after this content explained? Only then can we say that a copy misses nothing."""
        changes, side = self.find(image, digest)
        return bool(side) and without_gap(changes)

    def between(self, repository, old, new):
        """Return the saved changes that lead from one content to another, oldest first, or None."""
        best = None
        for image, changes in self.by_image.items():
            if image.rpartition(":")[0] != repository:
                continue
            starts = [n for n, c in enumerate(changes) if old in digests(c, "old")]
            ends = [n for n, c in enumerate(changes) if new in digests(c, "new")]
            for way in (changes[first:last + 1] for first in starts for last in ends if last >= first):
                if without_gap(way) and (best is None or len(way) < len(best)):
                    best = way
        return best

    def numbers(self, month=None):
        """Count for the start page. A security problem counts once, however many images had it."""
        chosen = [c for c in self.counted if not month or c["noticed"].startswith(month)]
        fixes = [{f["id"] for f in c.get("fixes") or [] if f["id"]} for c in chosen]
        return {"changes": len(chosen), "with_fixes": sum(map(bool, fixes)), "problems": len(set().union(*fixes)),
                "systems": sum("system" in c.get("marks", ()) for c in chosen),
                "versions": len({c["image"] for c in chosen})}


def missing_fixes(changes):
    """All security problems that these changes fixed together, each one once."""
    found = {}
    for change in changes:
        # A package that became older again has lost its fixes.
        older = {name for g in change.get("groups") or [] if g["kind"] == "older" for name in g["packages"]}
        found = {key: fix for key, fix in found.items() if fix["package"] not in older}
        for fix in change.get("fixes") or []:
            found.setdefault((fix["id"] or (fix["package"], fix["fixed_in"], len(found)), fix["package"]), fix)
    return sorted(found.values(), key=lambda f: (not f["attacked"], f["id"] is None))


class ExplanationStore:
    """Keep the explanations in memory and read new files when they arrive."""

    def __init__(self, folder, check_every=30):
        self.folder, self.check_every = folder, check_every
        self.lock, self.files, self.loaded = threading.Lock(), {}, {}
        self.explanations, self.checked = Explanations(), 0
        self.refresh()

    def refresh(self):
        self.checked = time.monotonic()
        files = {}
        for path in self.folder.glob("*/*.json"):
            try:
                info = path.stat()
            except OSError:
                continue
            files[path] = (info.st_size, info.st_mtime_ns)
        if files == self.files:
            return
        loaded, damaged = {}, []
        for path, state in files.items():
            if self.files.get(path) == state and path in self.loaded:
                loaded[path] = self.loaded[path]
                continue
            try:
                change = json.loads(path.read_text(encoding="utf-8"))
                missing = [name for name in NEEDED if not change.get(name)]
                if missing:
                    raise ValueError(f"without {missing[0]}")
            except (OSError, ValueError, AttributeError) as err:
                print(f"Skipped {path.name}: {err}", file=sys.stderr)  # one bad file must not stop the website
                damaged.append(path.name)
                continue
            loaded[path] = {**change, "id": path.stem}
        explanations = Explanations(loaded.values())
        explanations.damaged = sorted(damaged)
        self.explanations, self.files, self.loaded = explanations, files, loaded

    def current(self):
        if time.monotonic() - self.checked > self.check_every and self.lock.acquire(blocking=False):
            try:
                self.refresh()
            finally:
                self.lock.release()
        return self.explanations

"""Read the files in data/inside, where describe.py saves what changed inside each image.

The website uses this file. It only reads and never writes.
"""
import json
import sys
import threading
import time

NEEDED = ("image", "old_digest", "new_digest", "noticed", "level", "headline", "source")


class Explanations:
    """All explained changes, newest first."""

    def __init__(self, changes=()):
        self.all = sorted(changes, key=lambda c: c["id"])
        self.all.sort(key=lambda c: c["noticed"], reverse=True)
        self.by_id = {c["id"]: c for c in self.all}
        self.by_pair = {(c["image"], c["old_digest"], c["new_digest"]): c for c in self.all}
        self.by_image = {}
        for change in reversed(self.all):  # oldest first
            self.by_image.setdefault(change["image"], []).append(change)

    def of(self, image):
        return list(reversed(self.by_image.get(image, [])))

    def missed_by(self, image, digest):
        """Return the changes that a copy with this digest has not got, oldest first. None: we do not know this copy."""
        changes = self.by_image.get(image, [])
        # Look at the newest content first, because an old content can come back.
        if changes and (digest == changes[-1]["new_digest"] or digest in changes[-1].get("new_digests", ())):
            return []
        for number in range(len(changes) - 1, -1, -1):
            if digest == changes[number]["old_digest"] or digest in changes[number].get("old_digests", ()):
                return changes[number:]
        return None

    def between(self, repository, old, new):
        """Return the saved changes that lead from one content to another, oldest first, or None."""
        best = None
        for image, changes in self.by_image.items():
            if image.rpartition(":")[0] != repository:
                continue
            starts = [n for n, c in enumerate(changes) if old == c["old_digest"] or old in c.get("old_digests", ())]
            ends = [n for n, c in enumerate(changes) if new == c["new_digest"] or new in c.get("new_digests", ())]
            ways = [changes[first:last + 1] for first in starts for last in ends if last >= first]
            for way in ways:
                if best is None or len(way) < len(best):
                    best = way
        return best

    def numbers(self, month=None):
        """Count for the start page. A security problem counts once, however many images had it."""
        chosen = [c for c in self.all if not month or c["noticed"].startswith(month)]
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
        loaded = {}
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
                continue
            loaded[path] = {**change, "id": path.stem}
        self.explanations, self.files, self.loaded = Explanations(loaded.values()), files, loaded

    def current(self):
        if time.monotonic() - self.checked > self.check_every and self.lock.acquire(blocking=False):
            try:
                self.refresh()
            finally:
                self.lock.release()
        return self.explanations

#!/usr/bin/env python3
"""Look inside every change and save what we found.

    python3 describe.py run                 new changes from our own recordings
    python3 describe.py collect             remember what is inside the versions of today. Some registries delete old
                                            content within hours, and then nobody can look inside any more
    python3 describe.py archive FOLDER --since 2026-12-01
                                            older changes from Docker's public archive. FOLDER is a copy of a
                                            part of https://github.com/docker-library/repo-info. README.md has
                                            the command, because the whole archive can fill your disk

Each result is one small file in data/inside. The website shows these files. This
program only reads from the internet. It downloads an image only if its makers
publish no package list.
"""
import argparse
import itertools
import json
import os
import pathlib
import random
import re
import subprocess
import sys
import time
import urllib.error
from datetime import datetime, timedelta, timezone
from http.client import HTTPException

import explain
import explanations
import fixes
import history
import inside
import layers
import recorder

HERE = pathlib.Path(__file__).resolve().parent
PLATFORM = "linux/amd64"  # the computers that most people use
ARCHIVE = re.compile(r"^docker\.io/library/([a-z0-9._-]+):([\w.-]+)$")
LISTS = re.compile(r"`(sha256:[0-9a-f]{64})`[^`]*?MIME: application/vnd\.in-toto\+json", re.S)
MAX_ANSWER = 1_000_000  # letters. The website keeps every answer in its memory. The longest one so far has 9000
MOST_TRIES = 20  # then we give up, so that one strange image does not keep us busy every hour
MOST_SECONDS = 200  # after this time, one run starts nothing new


class Builds:
    """Remembers builds that were already read. The new content of one change is the old one of the next."""

    def __init__(self, folder):
        self.folder, self.layers = folder, folder / "layers"

    def path(self, name):
        return self.folder / (name.partition(":")[2] + ".json")

    def read(self, registry, digest):
        """Return a function that reads what is inside a digest, or remembers it."""
        return lambda: self.get(digest, lambda: inside.read_build(registry, digest, PLATFORM, self.layers))

    def get(self, name, read):
        path = self.path(name)
        if path.exists():
            build = json.loads(path.read_text(encoding="utf-8"))
            if "refused" in build:
                raise inside.NoList(build["refused"])
            build["packages"] = {(kind, package): set(found) for kind, package, found in build["packages"]}
            return build
        try:
            build = read()
        except (inside.NoList, layers.CannotRead) as err:
            self.refuse(name, str(err))
            raise inside.NoList(str(err)) from err
        packed = {**build, "packages": [[*key, sorted(found)] for key, found in build["packages"].items()]}
        write_json(path, packed)
        return build

    def image_digest(self, name):
        """The digest of only the part for our platform, or None if nobody could read this build."""
        path = self.path(name)
        return json.loads(path.read_text(encoding="utf-8")).get("image_digest") if path.exists() else None

    def refuse(self, name, reason):
        """Remember that nobody can read this build, so that we do not ask again."""
        write_json(self.path(name), {"refused": reason})

    def give_up(self, name, err):
        """Count a failure. Return True after too many. Problems of the network do not count, because they go away."""
        again = (err.code >= 500 or err.code == 429) if isinstance(err, urllib.error.HTTPError) else (
            isinstance(err, (OSError, RuntimeError, HTTPException)))
        if again:
            return False
        path = self.folder / "tries.json"
        tries = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
        tries[name] = tries.get(name, 0) + 1
        write_json(path, tries)
        return tries[name] >= MOST_TRIES


def describe(change, read_old, read_new, sources, looked_at):
    """Return everything that we can say about one change."""
    side = "old"
    try:
        old, side = read_old(), "new"
        new = read_new()
    except (inside.NoList, layers.CannotRead) as err:
        # Some makers upload a new version step by step. Then only its first content has no image for our platform.
        return cannot_look(change, str(err).replace("this version", f"the {side} content"), looked_at)
    except urllib.error.HTTPError as err:
        if err.code != 404:
            raise
        return cannot_look(change, f"the registry does not have the {side} content", looked_at)
    processors = [build.get("platform") or PLATFORM for build in (old, new)]
    if processors[0] != processors[1]:
        return cannot_look(change, f"the old content is for {processors[0]} and the new one for {processors[1]}", looked_at)
    result = {**change, "platform": processors[1], "looked_at": looked_at}
    if old["image_digest"] == new["image_digest"]:
        return {**result, "level": "nothing", "headline": "Nothing changed for Linux on normal Intel and AMD computers. "
                "Only Windows, other processor types or the record of the build changed.", "marks": ["nothing"], "reasons": [],
                "groups": [], "fixes": [], "settings": []}
    difference = inside.compare(old, new)
    sources.know_all_until(new["built"])
    found = [] if difference["partial"] else sources.between(old["system"], new["system"], difference["packages"])
    difference["unsure"] = not difference["partial"] and sources.unsure  # it belongs to the last answer of between()
    result = {**result, **explain.story(difference, found), "fixes": found,
              "system": {"old": old["system"], "new": new["system"]},
              "built": {"old": old["built"], "new": new["built"]}, "same_scanner": difference["same_scanner"],
              "settings": difference["settings"], "partial": difference["partial"]}
    if len(json.dumps(result)) > MAX_ANSWER:
        return cannot_look(change, "the list of differences is too long", looked_at)
    return result


def cannot_look(change, reason, looked_at):
    return {**change, "platform": PLATFORM, "looked_at": looked_at, "level": "unknown", "marks": ["unknown"],
            "headline": f"We cannot look inside, because {reason}."}


def file_name(change):
    """data/inside/2026-12/postgres-16.16-ce8115080264-8c56a5f8982c.json"""
    name = re.sub(r"[^\w.]+", "-", history.short_name(change["image"]))
    return f"{change['noticed'][:7]}/{name}-{change['old_digest'][7:19]}-{change['new_digest'][7:19]}.json"


def place(folder, change, saved):
    """Where do we save this change? None: we have it already, perhaps under another name.

    The name of a file contains the first digest that we know of a content. An import of the archive from an earlier day
    knows an earlier one. The time is always the same.
    """
    if (change["image"], change["noticed"]) in saved:
        return None
    first = path = folder / "inside" / file_name(change)
    for number in itertools.count(2):
        if not any((folder / "inside").glob(f"*/{path.name}")):  # the address of its page has no month
            return path
        path = first.with_name(f"{first.stem}-{number}.json")  # the same two contents came again


def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    draft = path.with_suffix(".part")
    draft.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8", newline="\n")
    os.replace(draft, path)


def recorded_changes(folder):
    """Changes from our own recordings, oldest first."""
    for change in reversed(history.History(sorted((folder / "daily").glob("*.csv"))).changes):
        old, new = change["last_digest"], change["new_digest"]
        if old and new and old != new:
            yield {"image": change["image"], "old_digest": old, "new_digest": new, "last_seen": change["last_seen"],
                   "noticed": change["noticed"], "source": "recorder"}


def waits_too_long(change, now):
    return history.parse_time(now) - history.parse_time(change["noticed"]) > timedelta(days=2)


def used_up(err):
    """Are the free requests of a registry used up? They come back by themselves, so this is no reason for an alarm."""
    return isinstance(err, inside.NoneLeft) or getattr(err, "code", None) == 429


def enough(number, most, started):
    if number < most and time.monotonic() - started < MOST_SECONDS:
        return False
    print("The rest follows next time.")
    return True


def run(folder, sources, builds, most, now):
    """Look inside the changes that are new. Stop early if a registry asks for a break."""
    registries, done, failed, serious, waiting, late, started = {}, 0, 0, 0, 0, 0, time.monotonic()
    saved = explanations.ExplanationStore(folder / "inside").current().saved
    for change in recorded_changes(folder):
        path = place(folder, change, saved)
        if not path:
            continue
        if enough(done + failed - waiting, most, started):
            late += waits_too_long(change, now())  # the oldest one that has to wait
            break
        registry = registries.setdefault(change["image"], inside.Registry(change["image"]))
        sources.after = history.parse_time(change["noticed"]).timestamp()
        try:
            result = describe(change, builds.read(registry, change["old_digest"]),
                              builds.read(registry, change["new_digest"]), sources, now())
        except Exception as err:  # one strange image must not stop the others
            failed += 1
            serious += not used_up(err)
            waiting += isinstance(err, fixes.NotNow)  # this run does not ask for that list again. So the others get their turn
            print(f"  could not look inside {change['image']}: {type(err).__name__}: {err}"
                  f"{f' ({err.__cause__})' if err.__cause__ else ''}", file=sys.stderr)
            if not builds.give_up(path.stem, err):
                late += waits_too_long(change, now())
                continue  # no file is written, so the next run tries it again
            result = cannot_look(change, "every try failed", now())
        else:
            done += 1
        write_json(path, result)
        print(f"{history.short_name(change['image'])}: {result['headline']}")
    print(f"Looked inside {explain.many(done, 'change')}, {failed} failed.")
    if late:  # perhaps the address of a public list is another one now. That does not go away by itself
        print(f"{explain.many(late, 'change waits', 'changes wait')} for more than 2 days.", file=sys.stderr)
    return 1 if late or (serious >= 5 and not done) else 0  # one strange image is no reason for an alarm


def collect(folder, builds, most):
    """Read what is inside the newest content of each version, a few in each run."""
    images = [image for image in history.History(sorted((folder / "daily").glob("*.csv"))).images.values()
              if image.watched and image.status == "found" and not builds.path(image.digest).exists()]
    random.shuffle(images)  # if some need all the time of one run, the others get their turn in the next one
    done, failed, serious, started = 0, 0, 0, time.monotonic()
    for image in images:
        if enough(done + failed, most, started):
            break
        try:
            builds.read(inside.Registry(image.name), image.digest)()
            done += 1
        except inside.NoList:
            done += 1  # remembered, too
        except Exception as err:  # one strange image must not stop the others
            failed += 1
            serious += not used_up(err)
            print(f"  could not read {image.short}: {type(err).__name__}: {err}", file=sys.stderr)
            if builds.give_up(image.digest, err):
                builds.refuse(image.digest, "every try failed")
    print(f"Remembered {explain.many(done, 'version')}, {failed} failed.")
    return 1 if serious >= 5 and not done else 0


def right_time():
    """Return a function that tells the time, corrected if this computer's clock is wrong."""
    try:
        error = recorder.clock_error()
    except RuntimeError:
        sys.exit("Nothing done: could not check the clock.")
    return lambda: datetime.fromtimestamp(time.time() - error, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# Docker's public archive of its official images

def git(folder, *arguments, text=None):
    return subprocess.run(["git", "-C", str(folder), *arguments], input=text, capture_output=True, check=True).stdout


def archive_builds(folder, images, since):
    """Return {image: [build, ...]} with every content since a day, oldest first."""
    files = {}
    for image in images:
        parts = ARCHIVE.match(image)
        if parts:
            files[f"repos/{parts[1]}/remote/{parts[2]}.md"] = image
    first = git(folder, "rev-list", "--first-parent", "-1", f"--before={since}T00:00:00Z", "HEAD").decode().strip()
    if not first:  # this copy starts later
        first = git(folder, "rev-list", "--first-parent", "HEAD").decode().split()[-1]
    seen = {image: [] for image in files.values()}
    for line in git(folder, "ls-tree", "-r", first, "repos").decode().splitlines():
        about, _, path = line.partition("\t")
        if path in files:
            seen[files[path]].append((first, about.split()[2]))
    log = git(folder, "log", "--first-parent", "--reverse", "--format=commit %H", "--raw", "--no-abbrev", "--no-renames",
              f"{first}..HEAD", "--", "repos").decode()
    commit = None
    for line in log.splitlines():
        if line.startswith("commit "):
            commit = line[7:]
        elif line.startswith(":"):
            about, _, path = line.partition("\t")
            if path in files and about.split()[4] != "D":
                seen[files[path]].append((commit, about.split()[3]))
    times = dict(line.split() for line in git(folder, "log", "--first-parent", "--format=%H %ct").decode().splitlines())
    pages = read_blobs(folder, sorted({blob for found in seen.values() for _, blob in found}))
    result = {}
    for image, found in seen.items():
        result[image] = []
        for commit, blob in found:
            build = read_page(pages[blob])
            if not build:
                continue
            before = result[image][-1] if result[image] else None
            if before and before["image_digest"] == build["image_digest"]:
                # Only another platform changed. Remember the digest, because somebody may have this copy.
                if build["digest"] not in before["digests"]:
                    before["digests"].append(build["digest"])
                continue
            when = datetime.fromtimestamp(int(times[commit]), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            result[image].append({**build, "digests": [build["digest"]], "commit": commit, "seen": when})
    return result


def read_blobs(folder, blobs):
    listed = "\n".join(blobs).encode() + b"\n"
    try:  # get everything that is missing in one request
        git(folder, "fetch", "-q", "origin", "--no-tags", "--no-write-fetch-head", "--filter=blob:none", "--stdin", text=listed)
    except subprocess.CalledProcessError:
        pass  # git then gets the missing files one by one
    data, pages, position = git(folder, "cat-file", "--batch", text=listed), {}, 0
    while position < len(data):
        end = data.index(b"\n", position)
        name, _, size = data[position:end].split()
        pages[name.decode()] = data[end + 1:end + 1 + int(size)].decode()
        position = end + 2 + int(size)
    return pages


def read_page(page):
    """Read one page of the archive: the digests of the whole list, of our processor type and of its package list."""
    whole = re.search(r"docker pull \S+@(sha256:[0-9a-f]{64})", page)
    parts = re.split(r"^### `[^`]+` - ", page, flags=re.M)[1:]
    for number, part in enumerate(parts):
        if whole and part.startswith(PLATFORM.replace("/", "; ") + "\n"):
            after = parts[number + 1] if number + 1 < len(parts) else ""
            lists = LISTS.findall(after.partition("Layers:")[2]) if after.startswith("unknown; unknown") else []
            settings = re.search(r"Image ID: `(sha256:[0-9a-f]{64})`", part)
            return {"digest": whole.group(1), "lists": lists, "settings": settings and settings.group(1),
                    "image_digest": re.search(r"docker pull \S+@(sha256:[0-9a-f]{64})", part).group(1)}
    return None


def read_archived(registry, build):
    """Read the package list of an archived build. The archive already told us where it is."""
    files = [registry.read("blobs", digest) for digest in build["lists"]]
    lists = [content for content in files if content.get("predicateType") == inside.SPDX]
    sbom = inside.choose_list(lists, len(lists))
    record = next((content for content in files if content.get("predicateType", "").startswith(inside.PROVENANCE)), None)
    settings = registry.read("blobs", build["settings"]) if build["settings"] else None
    if not sbom:  # the settings and the build record still show something
        return {"digest": build["digest"], "image_digest": build["image_digest"], "system": None, "packages": {},
                "scanner": inside.NOTHING, "settings": inside.read_settings(settings), **inside.read_record(record)}
    return inside.make_build(build["digest"], build["image_digest"], sbom, record, settings)


def archive(folder, clone, images, since, sources, builds, delay, now):
    done, failed, recorded = 0, 0, history.History(sorted((folder / "daily").glob("*.csv"))).images
    saved = explanations.ExplanationStore(folder / "inside").current().saved
    for image, found in archive_builds(clone, images, since).items():
        registry, own = inside.Registry(image), recorded.get(image)
        ours = {period["digest"] for period in own.periods if period["digest"]} if own else set()
        ours |= {builds.image_digest(digest) for digest in ours}  # the archive can know the same content under another digest

        def read(build, registry=registry):
            return lambda: builds.get(build["image_digest"], lambda: read_archived(registry, build))
        for old, new in zip(found, found[1:]):
            if new["seen"][:10] < since:
                continue
            if ours & {old["image_digest"], *old["digests"]} and new["seen"] > own.first_checked:
                break  # we recorded the old content, so we saw this change and all later ones, too. They must not count twice
            change = {"image": image, "old_digest": old["digest"], "new_digest": new["digest"],
                      "old_digests": old["digests"], "new_digests": new["digests"], "last_seen": None,
                      "noticed": new["seen"], "source": "docker-archive", "commit": new["commit"]}
            path = place(folder, change, saved)
            if not path:
                continue
            try:
                result = describe(change, read(old), read(new), sources, now())
            except Exception as err:  # a short fault of the network must not stop the others
                failed += 1
                print(f"  could not look inside {image}: {type(err).__name__}: {err}", file=sys.stderr)
                continue
            write_json(path, result)
            done += 1
            print(f"{new['seen'][:10]} {history.short_name(image)}: {result['headline']}")
            time.sleep(delay)
    print(f"Looked inside {explain.many(done, 'archived change')}, {failed} failed.{' Start it again to try those again.' if failed else ''}")
    return 1 if failed else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="Look inside every change and save what we found.")
    parser.add_argument("command", choices=["run", "collect", "archive"])
    parser.add_argument("clone", nargs="?", type=pathlib.Path, help="a copy of docker-library/repo-info")
    parser.add_argument("--since", default="2026-12-01", help="first day, for example 2026-12-01")
    parser.add_argument("--data", type=pathlib.Path, default=HERE / "data")
    parser.add_argument("--images", type=pathlib.Path, default=HERE / "images.txt")
    parser.add_argument("--most", type=int, default=40, help="read at most so many changes or versions in one run")
    parser.add_argument("--delay", type=float, default=0.5, help="seconds between two changes")
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")  # some terminals do not know every character
    # The images on our own list may be large. A stranger's question may not (see looker.py).
    layers.MAX_IMAGE, layers.MAX_TEXT, layers.MAX_SECONDS, inside.MAX_FILE = 2 ** 31, layers.MAX_UNPACKED, 180, 100 * 1024 * 1024
    sources, builds = fixes.Fixes(args.data / "cache" / "fixes"), Builds(args.data / "cache" / "builds")
    if args.command == "run":
        return run(args.data, sources, builds, args.most, right_time())
    if args.command == "collect":
        return collect(args.data, builds, args.most)
    if not args.clone or not re.fullmatch(r"\d{4}-\d\d-\d\d", args.since):
        parser.error("archive needs the folder with Docker's archive, and a day such as 2026-12-01")
    return archive(args.data, args.clone, recorder.read_images(args.images), args.since, sources, builds, args.delay,
                   right_time())


if __name__ == "__main__":
    sys.exit(main())

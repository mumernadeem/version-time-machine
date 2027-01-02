#!/usr/bin/env python3
"""Write down when each version of an image first appeared.

    python3 first_seen.py run            look for new versions of every image in repositories.txt
    python3 first_seen.py show ghcr.io/home-assistant/home-assistant

Most registries do not say when a version was published, and a date inside an
image can be false. So this program looks once an hour and writes down what is
new. Such a time can be a little late, but never too early. That is the safe side
for everybody who waits some days before an update.

It also follows the content: of the newest full versions every time, and of many
others once a day. If somebody replaces the content of a version, the time starts
again, because nobody knows the new content yet.
"""
import argparse
import concurrent.futures
import functools
import json
import pathlib
import re
import sys
import time
import urllib.parse
import zlib
from datetime import datetime, timedelta
from http.client import HTTPException

import inside
import recorder
from describe import write_json
from history import full_name

HERE = pathlib.Path(__file__).resolve().parent
# Versions such as 1.2.3, v1.2, 2027.1.0b2 or 16-alpine. Names such as latest or main are meant to move.
# Do not change these two rules for a running record: old versions that match later would look new.
VERSION = re.compile(r"v?\d+(?:\.\d+)*(?:[._+-]?[A-Za-z0-9][\w.+-]*)?")
NOT_VERSIONS = re.compile(r"sha256-|(?=[0-9]*[a-f])[0-9a-f]{7,64}$")  # signatures and names of commits
MOST_PAGES = 200
FINISHED = re.compile(r"v?\d+(?:\.\d+)*")  # without the letters of a test version
FULL = re.compile(r"v?\d+(?:\.\d+){2,}")  # such as 1.2.3. Our rule for Renovate is only for these
COMMIT = re.compile(r"v?[0-9a-f]{7,40}(?![\w.])")  # some names of commits have only numbers: 9950684-amd64
BUILD = re.compile(r"[-._+](?:g?[0-9a-f]{7,40}|\d{8,}|alpha|beta|canary|dev|next|nightly|pre|rc)", re.I)  # test versions, too
LINES = 10            # so many of the newest lines, such as 3.6, 3.5 and 3.4. Many people stay on an older one
IN_EACH_LINE = 2      # the newest versions of each line
MOST_HOURLY, MOST_DAILY = 60, 200  # names in one repository
MOST_OTHERS = 60      # so many of the daily ones can be names such as 1.2.3-alpine or 1.2
MOST_AT_ONCE = 60     # so many of the daily ones in one hour, until we know them all
MOST_QUESTIONS = 500  # for one image in one run, so that it always ends in time
MOST_SECONDS = 420    # after this time, one run starts with no other image
FOLLOW_DAYS = 45      # a new version of an older line is followed every hour for so long
LEAVE_DAYS = 2        # if we cannot look at an image for so long, it leaves the rule for Renovate
SITE = "https://version-time-machine.com"  # our website. Other files have it, too, see "Make it public" in README.md
COMPARE = SITE + "/compare?image={{encodeURIComponent packageName}}&from={{currentDigest}}&to={{newDigest}}"
PAGES = "https://mumernadeem.github.io/version-time-machine"  # plain files, so they do not depend on our server


def list_versions(registry):
    """Return every version name of a repository. Fail if one page is missing, because a part would mislead."""
    found, query = set(), "n=1000"
    for _ in range(MOST_PAGES):
        body, headers = registry.get("tags", "list?" + query)
        found |= {tag for tag in json.loads(body).get("tags") or []
                  if VERSION.fullmatch(tag) and not NOT_VERSIONS.match(tag)}
        following = re.match(r'\s*<([^>]+)>;\s*rel="?next"?', headers.get("Link") or "")
        if not following:
            if not found:  # a fault of the registry. Otherwise every version would look removed
                raise ValueError("the registry shows no versions")
            return found
        address = urllib.parse.urlsplit(following.group(1))
        if not address.path.endswith(f"/v2/{registry.repository}/tags/list") or address.query == query:
            raise ValueError("the registry sent a strange address for the next page")
        query = address.query
    raise ValueError("this image has too many versions")


def update(record, versions, now, before, digest_of):
    """Compare the versions of now with the record, and return the new record. The old one is not changed."""
    if record is None:
        return {"watched_since": now, "known_at_start": sorted(versions), "seen": {}, "gone": {}}
    record = {**record, "seen": dict(record["seen"]), "gone": dict(record["gone"])}
    known = set(record["known_at_start"]) | set(record["seen"])
    for version in sorted(versions - known):
        record["seen"][version] = {"time": now, "not_before": before, "digest": digest_of(version)}
    for version in sorted(known - versions - set(record["gone"])):
        record["gone"][version] = now
    for version in sorted(versions & set(record["gone"])):  # it came back, so its content may be another one
        del record["gone"][version]
        record["seen"][version] = {"time": now, "not_before": before, "digest": digest_of(version), "came_back": True}
    return record


def number(version):
    return tuple(int(part) for part in re.match(r"v?(\d+(?:\.\d+)*)", version).group(1).split("."))


def choose_followed(record, versions, now):
    """Choose the versions whose content we look at: a list for every hour and a list for once a day.

    Every hour: the newest full versions of each line, and those that appeared lately. Our rule for Renovate needs them.
    Once a day: the newest full versions of each older major version, because people stay on them, then other names of the
    newest versions, such as 1.2.3-alpine, and then older full versions.
    """
    if any("." in v for v in versions):  # then a name such as 9950684 is a commit, and not the newest version
        versions = {v for v in versions if not COMMIT.match(v)}
    # Some makers publish only names such as 18.7-system-trixie, without a plain 18.7.
    finished = {number(v) for v in versions if FINISHED.fullmatch(v.partition("-")[0]) and not BUILD.search(v)}
    lines, majors = {}, {}
    for found in sorted(finished or {number(v) for v in versions}, reverse=True):
        for groups, key in ((lines, found[:2] if len(found) > 2 else found[:1]), (majors, (len(found), found[0]))):
            group = groups.setdefault(key, [])
            if len(group) < IN_EACH_LINE:
                group.append(found)
    newest = {found for groups in (lines, majors) for group in list(groups.values())[:LINES] for found in group}
    of_each_major = {found for group in majors.values() for found in group}
    first_day = (datetime.fromisoformat(now[:10]) - timedelta(days=FOLLOW_DAYS)).isoformat()
    full = {v for v in versions if FULL.fullmatch(v)}
    hourly = sorted((v for v in full if number(v) in newest or record["seen"].get(v, {}).get("time", "") > first_day),
                    key=lambda v: (number(v) not in newest, newest_first(v)))[:MOST_HOURLY]
    others = sorted((v for v in versions - full if number(v) in newest),
                    key=lambda v: (bool(BUILD.search(v)), not FINISHED.fullmatch(v), newest_first(v)))[:MOST_OTHERS]
    older = sorted(full - set(hourly), key=newest_first)
    of_majors = [v for v in older if number(v) in of_each_major]
    return hourly, list(dict.fromkeys(of_majors + others + older))[:MOST_DAILY]


def newest_first(version):
    return [-part for part in number(version)], version


def whose_turn(record, daily, now):
    """Each version of the daily list has its own hour. If we do not know its content yet, it does not wait for that hour.

    The hour comes from the name. The place in the list would be wrong: it moves with each new version, so some versions
    would miss their turn for days.
    """
    turn = [version for version in daily if zlib.crc32(version.encode()) % 24 == int(now[11:13])
            or record.get("seen", {}).get(version, {}).get("time") == now]  # it is new, or it came back with perhaps other content
    return turn + [v for v in daily if v not in record.get("contents", {}) and v not in turn][:MOST_AT_ONCE]


def follow(record, followed, now, digest_of):
    """Add a line for each version whose content is new: [digest, when we first saw it there]."""
    contents = {version: list(lines) for version, lines in record.get("contents", {}).items()}
    for version in followed:
        seen, lines = record["seen"].get(version), contents.setdefault(version, [])
        digest = seen["digest"] if seen and seen["time"] == now else digest_of(version)
        if digest and (not lines or lines[-1][0] != digest):
            lines.append([digest, now])
    return {**record, "contents": {version: lines for version, lines in contents.items() if lines}}


def find_source(registry, digest):
    """Find the address of the source code, which Renovate needs to show release notes. Return "" if nobody says it."""
    try:
        content = registry.read("manifests", digest)
        if "manifests" in content:
            content = registry.read("manifests", inside.find_platform(content["manifests"], "linux/amd64")["digest"])
        config = registry.read("blobs", content["config"]["digest"])
        labels = (config.get("config") or {}).get("Labels") or {}
        found = labels.get("org.opencontainers.image.source") or (config.get("sources") or [""])[0]  # a Helm chart
        return found if re.fullmatch(r"https://(?:github|gitlab)\.com/[\w./-]+", str(found)) else ""
    except (OSError, ValueError, KeyError, IndexError, AttributeError, RuntimeError, inside.NoList):
        return ""


def path_of(folder, repository):
    return folder / "seen" / (repository + ".json")


def read_record(folder, repository):
    try:
        return json.loads(path_of(folder, repository).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None


def check(folder, repository, clock, before):
    """Look at one image. Return a line for the log, or raise an error."""
    registry, questions, deleted = inside.Registry(repository + ":latest"), [], set()

    @functools.cache
    def digest_of(version):
        if len(questions) >= MOST_QUESTIONS:
            return None  # very many new names at once. The next hours ask for those that we follow
        questions.append(version)
        try:
            found = registry.get("manifests", version, "HEAD")[1].get("Docker-Content-Digest", "")
            return found if inside.DIGEST.fullmatch(found) else None
        except (OSError, HTTPException) as err:
            if getattr(err, "code", None) == 404:  # only the name is still there. That is an answer, too
                deleted.add(version)
            return None  # the time is what counts
    old, versions, now = read_record(folder, repository), list_versions(registry), clock()
    draft = update(old, versions, now, before, lambda version: None)
    hourly, daily = choose_followed(draft, versions, now)
    asked = hourly + whose_turn(draft, daily, now)
    for version in asked:  # first the versions that we follow, so that very many new names cannot use up the questions
        digest_of(version)
    if deleted and not any(map(digest_of, asked + daily[:5])):
        raise ValueError("the registry has the content of no version")
    hidden = [version for version in hourly if not digest_of(version) and version not in deleted]
    if len(hidden) * 2 > len(hourly):  # then we did not look. Otherwise, replaced content would keep its old and trusted time
        raise ValueError(f"the registry shows the content of only {len(hourly) - len(hidden)} of {len(hourly)} versions")
    if hidden:
        print(f"  could not see the content of {len(hidden)} of {len(hourly)} versions of {repository}: {' '.join(hidden[:8])}", file=sys.stderr)
    update(old, versions, now, before, digest_of)  # then the other new names
    now = clock()  # later than every answer, so that no time is too early
    new = follow(update(old, versions, now, before, digest_of), asked, now, digest_of)
    newest = next(iter(hourly + daily), None)
    if "source" not in new and newest in new["contents"]:
        new["source"] = find_source(registry, new["contents"][newest][-1][0])
    # A version that comes back into our lists still has its old content in the record. So first we must look at it again.
    looked = with_digest(folder, repository) | {version for version in asked if digest_of(version)}
    write_json(folder / "renovate" / (repository + ".json"), for_renovate(new, {*hourly, *daily} & looked))
    if new == old:
        return ""
    write_json(path_of(folder, repository), new)
    if old is None:
        return f"{repository}: started with {len(new['known_at_start'])} versions"
    fresh = [v for v, about in new["seen"].items() if about["time"] == now]
    gone = [v for v, when in new["gone"].items() if when == now]
    replaced = [v for v, lines in new["contents"].items() if len(lines) > 1 and lines[-1][1] == now]
    news = ", ".join(f"{what} {' '.join(found[:8])}" for what, found in (
        ("new", fresh), ("gone", gone), ("other content", replaced)) if found)
    return news and f"{repository}: {news}"  # often we only got to know the content of some older versions


def read_repositories(path):
    names = []
    for line in path.read_text(encoding="utf-8").splitlines():
        name = line.split("#")[0].strip()
        if name:
            names.append(inside.read_repository(name))
    return list(dict.fromkeys(names))


def run(folder, repositories, now, workers=6):
    if not repositories:
        sys.exit("The list of images is empty.")
    path = folder / "seen" / "checks.json"
    checks = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    checks = {name: checks[name] for name in repositories if name in checks}
    failed, late, never, end = 0, 0, [], time.monotonic() + MOST_SECONDS

    def look(repository):
        if time.monotonic() > end:
            return None, ""
        started = now()  # before we ask, because later we say: at this time, it was still not there
        return started, check(folder, repository, now, checks.get(repository))
    with concurrent.futures.ThreadPoolExecutor(workers) as pool:
        # The oldest check comes first. So if the time is not enough, the others get their turn in the next hour.
        waiting = {pool.submit(look, name): name for name in sorted(repositories, key=lambda name: checks.get(name, ""))}
        for done in concurrent.futures.as_completed(waiting):
            try:
                started, line = done.result()
                if not started:
                    late += 1
                    continue
                checks[waiting[done]] = started
                write_json(path, dict(sorted(checks.items())))
                if line:
                    print(line)
            except Exception as err:  # one strange answer must not stop the others
                failed += 1
                never += [waiting[done]] * (waiting[done] not in checks)
                print(f"  could not check {waiting[done]}: {type(err).__name__}: {err}", file=sys.stderr)
    first_day = (datetime.fromisoformat(now()[:10]) - timedelta(days=LEAVE_DAYS)).isoformat()
    useful = [name for name in repositories if checks.get(name, "") > first_day and has_full_versions(folder, name)]
    rules = HERE / "renovate" / "first-seen.json" if folder == HERE / "data" else folder / "first-seen.json"
    rules.parent.mkdir(parents=True, exist_ok=True)
    draft = rules.with_suffix(".part")
    draft.write_text(json.dumps(make_rules(useful), indent=2) + "\n", encoding="utf-8", newline="\n")
    draft.replace(rules)
    print(f"Checked {len(repositories) - late} images, {failed} failed." + (f" {late} follow next time." if late else ""))
    lost = [name for name in repositories if name in checks and checks[name] <= first_day]  # nobody waits for their new versions now
    if lost:
        print(f"Nobody could look at these images for {LEAVE_DAYS} days or more: {' '.join(lost)}", file=sys.stderr)
    if never:  # perhaps somebody wrote its name with a mistake
        print(f"Not one look at these images has worked yet: {' '.join(sorted(never))}", file=sys.stderr)
    # Count only the images that had their turn. If each failure takes long, only a few have one, and all of them can fail.
    return 1 if lost or never or failed > (len(repositories) - late) * 0.2 else 0


def with_digest(folder, repository):
    """The versions that have a digest in our last file for Renovate."""
    try:
        last = json.loads((folder / "renovate" / (repository + ".json")).read_text(encoding="utf-8"))
        return {release["version"] for release in last["releases"] if "digest" in release}
    except (OSError, ValueError, KeyError, TypeError):
        return set()


def has_full_versions(folder, repository):
    try:
        return bool(json.loads((folder / "renovate" / (repository + ".json")).read_text(encoding="utf-8"))["releases"])
    except (OSError, ValueError, KeyError, TypeError):
        return False


def for_renovate(record, followed):
    """Write the full versions in the format that Renovate reads from other sources.

    The time belongs to the content, not to the name. If somebody replaces the content, Renovate waits again. If we do not
    know the content, it is the time when we first saw the name. Every version needs a time: Renovate would hold one without
    a time back for ever. A digest is there only while we follow the version, because an old one would lead back to old
    content. Empty fields are left out, because one makes the whole file invalid.
    """
    releases = []
    for version in sorted((set(record["known_at_start"]) | set(record["seen"])) - set(record["gone"])):
        if FULL.fullmatch(version):
            lines, seen = record.get("contents", {}).get(version), record["seen"].get(version)
            # It can come back with other content. Until we have looked, the old time does not count.
            sure = lines and (not seen or version in followed or seen["time"] <= lines[-1][1] or seen["digest"] == lines[-1][0])
            releases.append({"version": version,
                             "releaseTimestamp": lines[-1][1] if sure else seen["time"] if seen else record["watched_since"],
                             **({"digest": lines[-1][0]} if lines and version in followed else {})})
    return {**({"sourceUrl": record["source"]} if record.get("source") else {}), "releases": releases}


def make_rules(repositories):
    """The rule file that other people use with one line: "extends": ["github>.../...//renovate/first-seen"]

    Quay is not in it, because Renovate is getting the dates of Quay itself: https://github.com/renovatebot/renovate/pull/47353
    """
    repositories = [name for name in repositories if not name.startswith("quay.io/")]
    return {
        "$schema": "https://docs.renovatebot.com/renovate-schema.json",
        "description": "Wait 3 days before new versions of images outside Docker Hub. The dates come from Version time machine.",
        "customDatasources": {"firstseen": {"defaultRegistryUrlTemplate": PAGES + "/{{packageName}}.json", "format": "json"}},
        "packageRules": [
            {"description": "Only images that we watch, and only full versions such as 1.2.3. All other names stay as they are.",
             "matchDatasources": ["docker"], "matchPackageNames": repositories,
             "matchCurrentValue": "/^v?\\d+(\\.\\d+){2,}$/", "overrideDatasource": "custom.firstseen",
             "versioning": "docker", "minimumReleaseAge": "3 days", "minimumReleaseAgeBehaviour": "timestamp-required",
             "internalChecksFilter": "strict"},
            # Without "timestamp-optional", a fault in Renovate (issue 45236) keeps such pull requests waiting forever.
            {"description": "New content of the same version: add a link that explains what changed.",
             "matchDatasources": ["custom.firstseen"], "matchUpdateTypes": ["digest"],
             "minimumReleaseAgeBehaviour": "timestamp-optional", "changelogUrl": COMPARE},
            {"description": "The first digest of a version. There is no old content to compare with.",
             "matchDatasources": ["custom.firstseen"], "matchUpdateTypes": ["pinDigest"],
             "minimumReleaseAgeBehaviour": "timestamp-optional"}]}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Write down when each version of an image first appeared.")
    parser.add_argument("command", choices=["run", "show"])
    parser.add_argument("image", nargs="?")
    parser.add_argument("--data", type=pathlib.Path, default=HERE / "data")
    parser.add_argument("--list", type=pathlib.Path, default=HERE / "repositories.txt")
    args = parser.parse_args(argv)
    if args.command == "run":
        recorder.check_clock()
        return run(args.data, read_repositories(args.list), recorder.now)
    record = read_record(args.data, inside.read_repository(args.image or ""))
    if not record:
        sys.exit("We do not watch this image yet. Add it to repositories.txt.")
    print(f"Watched since {record['watched_since']}. {len(record['known_at_start'])} versions existed before.")
    for version, about in sorted(record["seen"].items(), key=lambda item: item[1]["time"]):
        print(about["time"], version, about["digest"] or "")
    return 0


if __name__ == "__main__":
    sys.exit(main())

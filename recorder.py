#!/usr/bin/env python3
"""Record which content each container image tag points to.

    python3 recorder.py run              check every image in images.txt
    python3 recorder.py changes          list every change found so far
    python3 recorder.py show IMAGE       history of one image, for example
                                         docker.io/library/postgres:16.4

A digest is the fingerprint of an image's exact content. This program only asks
for digests. It never downloads an image. It needs Python 3.9 or newer and no
other packages.
"""
import argparse
import csv
import json
import os
import pathlib
import re
import sqlite3
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

HERE = pathlib.Path(__file__).resolve().parent
USER_AGENT = "version-time-machine/0.1"
ACCEPT = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])
IMAGE = re.compile(r"^([a-z0-9.-]+(?::\d+)?)/([a-z0-9._/-]+):([\w][\w.-]{0,127})$")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
RETRY_CODES = {429, 500, 502, 503, 504}
MAX_WAIT = 60

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY, started_at TEXT NOT NULL, finished_at TEXT);
CREATE TABLE IF NOT EXISTS checks (
    run_id INTEGER NOT NULL REFERENCES runs(id),
    checked_at TEXT NOT NULL, image TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('found', 'missing', 'error')),
    digest TEXT, error TEXT,
    PRIMARY KEY (image, run_id));
"""


class KeepHead(urllib.request.HTTPRedirectHandler):
    """Follow redirects with HEAD, so no image data is ever downloaded."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None:
            new.method = req.get_method()
        return new


OPENER = urllib.request.build_opener(KeepHead)


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def request(url, method="GET", token=None):
    req = urllib.request.Request(
        url, method=method, headers={"User-Agent": USER_AGENT, "Accept": ACCEPT})
    if token:
        # "Unredirected": the token is not passed on if the server redirects us.
        req.add_unredirected_header("Authorization", f"Bearer {token}")
    return OPENER.open(req, timeout=20)


def with_retries(action, tries=4):
    for attempt in range(1, tries + 1):
        try:
            return action()
        except urllib.error.HTTPError as err:
            if err.code not in RETRY_CODES or attempt == tries:
                raise
            asked = err.headers.get("Retry-After", "")
            wait = int(asked) if asked.isdigit() else 2 ** attempt
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            if attempt == tries:
                raise
            wait = 2 ** attempt
        time.sleep(min(wait, MAX_WAIT))


def get_token(challenge):
    """Get the free anonymous token that a registry asks for."""
    if not challenge.lower().startswith("bearer "):
        raise ValueError("this registry needs a login")
    parts = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
    realm = parts.pop("realm", "")
    if not allowed_url(realm):
        raise ValueError("the registry sent an unsafe token address")
    query = urllib.parse.urlencode({k: parts[k] for k in ("service", "scope") if k in parts})
    with with_retries(lambda: request(f"{realm}?{query}")) as answer:
        data = json.load(answer)
    return data.get("token") or data["access_token"]


def allowed_url(url):
    parts = urllib.parse.urlsplit(url)
    return parts.scheme == "https" or (
        parts.scheme == "http" and parts.hostname == "127.0.0.1")  # tests only


def look_up(image, tokens):
    """Return (status, digest, error) for one image."""
    registry, repository, tag = IMAGE.match(image).groups()
    host = "registry-1.docker.io" if registry == "docker.io" else registry
    scheme = "http" if host.startswith("127.0.0.1:") else "https"
    url = f"{scheme}://{host}/v2/{repository}/manifests/{tag}"
    key = (registry, repository)
    try:
        for second_try in (False, True):
            try:
                with with_retries(lambda: request(url, "HEAD", tokens.get(key))) as answer:
                    digest = answer.headers.get("Docker-Content-Digest", "")
                if not DIGEST.match(digest):
                    return "error", None, "no valid digest in the answer"
                return "found", digest, None
            except urllib.error.HTTPError as err:
                if err.code == 404:
                    return "missing", None, None
                if err.code != 401 or second_try:
                    return "error", None, f"HTTP {err.code}"
                tokens[key] = get_token(err.headers.get("WWW-Authenticate", ""))
    except Exception as err:  # one bad image must never stop the whole run
        return "error", None, f"{type(err).__name__}: {err}"[:200]


def read_images(path):
    images, bad = [], []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        name = line.split("#")[0].strip()
        if name:
            (images if IMAGE.match(name) else bad).append(name if IMAGE.match(name) else f"line {number}: {name}")
    if bad:
        sys.exit("Cannot read these images (use registry/name:tag):\n  " + "\n  ".join(bad))
    return list(dict.fromkeys(images))


def open_database(folder):
    folder.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(folder / "history.db", timeout=30)
    db.executescript(SCHEMA)
    return db


def find_changes(db, image=None):
    """Compare each certain answer with the one before it. Errors are skipped."""
    where, values = ("AND image = ?", (image,)) if image else ("", ())
    rows = db.execute(
        f"SELECT image, checked_at, status, digest FROM checks "
        f"WHERE status != 'error' {where} ORDER BY image, run_id", values)
    previous = None
    for row in rows:
        if previous and previous[0] == row[0] and previous[2:] != row[2:]:
            yield {"image": row[0], "last_seen": previous[1], "noticed": row[1],
                   "old": previous[3] or "missing", "new": row[3] or "missing"}
        previous = row


def run(folder, images_file, delay):
    images = read_images(images_file)
    if not images:
        sys.exit("The image list is empty.")
    db = open_database(folder)
    started = now()
    with db:
        run_id = db.execute("INSERT INTO runs (started_at) VALUES (?)", (started,)).lastrowid
    tokens, results = {}, []
    for number, image in enumerate(images, 1):
        status, digest, error = look_up(image, tokens)
        row = (run_id, now(), image, status, digest, error)
        with db:
            db.execute("INSERT INTO checks VALUES (?, ?, ?, ?, ?, ?)", row)
        results.append(row)
        if status == "error":
            print(f"  could not check {image}: {error}", file=sys.stderr)
        if number % 100 == 0:
            print(f"  {number} of {len(images)} checked")
        time.sleep(delay)
    with db:
        db.execute("UPDATE runs SET finished_at = ? WHERE id = ?", (now(), run_id))
    save_file(folder, started, results)
    counts = {s: sum(r[3] == s for r in results) for s in ("found", "missing", "error")}
    print(f"Checked {len(images)}: {counts['found']} found, "
          f"{counts['missing']} missing, {counts['error']} could not be checked")
    times = {(r[2], r[1]) for r in results}
    changes = [c for c in find_changes(db) if (c["image"], c["noticed"]) in times]
    print(f"Changes since the last check: {len(changes)}")
    for change in changes:
        print_change(change)
    db.close()
    # A non-zero exit code lets cron or a monitor raise an alarm.
    return 1 if counts["error"] > len(images) * 0.05 else 0


def save_file(folder, started, results):
    """Save the run as its own file, so the history also lives outside the database."""
    out = folder / "daily"
    out.mkdir(exist_ok=True)
    path = out / (started.replace(":", "") + ".csv")
    draft = path.with_suffix(".part")
    with open(draft, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["checked_at", "image", "status", "digest", "error"])
        writer.writerows(row[1:] for row in results)
    os.replace(draft, path)


def print_change(change):
    print(f"{change['image']}\n  between {change['last_seen']} and {change['noticed']}"
          f"\n  old {change['old']}\n  new {change['new']}")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Record what container image tags point to.")
    parser.add_argument("command", choices=["run", "changes", "show"])
    parser.add_argument("image", nargs="?")
    parser.add_argument("--images", type=pathlib.Path, default=HERE / "images.txt")
    parser.add_argument("--data", type=pathlib.Path, default=HERE / "data")
    parser.add_argument("--delay", type=float, default=0.25, help="seconds between checks")
    args = parser.parse_args(argv)
    if args.command == "run":
        return run(args.data, args.images, args.delay)
    db = open_database(args.data)
    if args.command == "changes":
        changes = list(find_changes(db))
        for change in changes:
            print_change(change)
        print(f"{len(changes)} change(s) found so far")
        return 0
    if not args.image:
        parser.error("show needs an image name")
    rows = db.execute("SELECT checked_at, status, digest, error FROM checks "
                      "WHERE image = ? ORDER BY run_id", (args.image,)).fetchall()
    for checked_at, status, digest, error in rows:
        print(checked_at, status, digest or error or "")
    if not rows:
        print("This image has not been recorded.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

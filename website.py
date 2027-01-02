#!/usr/bin/env python3
"""Show the recorded history as a website and a JSON API.

    python3 website.py                   open http://127.0.0.1:8321 to see it
    gunicorn "website:create_app()"      run it on a server

It only reads the files in data/daily, data/inside and data/seen. The recorder does not
need it, so if the website stops, the recording goes on. It needs Python 3.9 or newer and
no other packages. Gunicorn is needed only on a server.
"""
import argparse
import hashlib
import html
import json
import os
import pathlib
import string
import sys
import threading
import time
import traceback
import urllib.error
import urllib.request
import uuid
from datetime import date, datetime, timedelta, timezone
from http.client import HTTPException
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs, quote, urlencode
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

import explain
import first_seen
import inside
import recorder
from explanations import ExplanationStore, missing_fixes, only_others
from history import Store, full_name, parse_time, short_name, split_query

HERE = pathlib.Path(__file__).resolve().parent
STYLE = (HERE / "style.css").read_bytes()
STYLE_URL = "/style.css?v=" + hashlib.sha256(STYLE).hexdigest()[:10]
SOURCE = "https://github.com/mumernadeem/version-time-machine"
REGISTRIES = {"docker.io": "Docker Hub", "ghcr.io": "GitHub", "quay.io": "Quay",
              "registry.k8s.io": "Kubernetes registry"}
NAME = "Version time machine"
PAGE_SIZE = 50
MAX_RESULTS = 100
MAX_PASTE = 4000  # a long command can be pasted into the search box
MAX_QUERY = 300   # the part that is shown and searched
SHOWN_DAYS = 90
UNCOUNTED = ("/healthz", "/metrics")  # only Kubernetes and Prometheus ask for these
TEXT = "text/plain; charset=utf-8"
PULL_POLICY = "https://kubernetes.io/docs/concepts/containers/images/#image-pull-policy"
ARCHIVE = "https://github.com/docker-library/repo-info"
LEVELS = {"older": "Older parts", "system": "Other system release", "program": "Program changed", "settings": "Settings changed",
          "security": "Security fixes", "packages": "Packages changed", "nothing": "Same packages", "unknown": "Cannot look inside"}
# Where the makers of each system explain a security problem
PROBLEMS = {"debian": "https://security-tracker.debian.org/tracker/", "ubuntu": "https://ubuntu.com/security/",
            "alpine": "https://security.alpinelinux.org/vuln/", "redhatlinux": "https://access.redhat.com/security/cve/"}
FEED_ID = uuid.UUID("5f0c3c5e-3a56-4a3b-9d53-0f8f5a0f6f11")  # never change this

HEADERS = [
    ("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; "
     "form-action 'self'; base-uri 'none'; frame-ancestors 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
]
ICON = (b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><rect width="16" height="16" '
        b'rx="3" fill="#17191c"/><path d="M3 4h2v8H3zM7 4h2v8H7z" fill="#e9eaec"/>'
        b'<path d="M11 4h2v8h-2z" fill="#ff5a14"/></svg>')


# ---------- writing HTML safely ----------

class Safe(str):
    """HTML that this program wrote itself. All other text gets escaped."""


class Escaper(string.Formatter):
    def format_field(self, value, spec):
        if isinstance(value, Safe):
            return str(value)
        return html.escape(format(value, spec))


def fill(template, **values):
    return Safe(Escaper().vformat(template, (), values))


def join(parts):
    return Safe("".join(part if isinstance(part, Safe) else html.escape(str(part)) for part in parts))


# ---------- small pieces ----------

def show_day(day):
    day = date.fromisoformat(day[:10])
    return f"{day.day} {day:%b %Y}"


def show_time(text):
    return fill('<time datetime="{iso}">{day}, {time} UTC</time>', iso=text, day=show_day(text), time=text[11:16])


def many(number, word):
    return f"{number:,} {word}" + ("" if number == 1 else "s")


def image_url(name):
    return "/image/" + quote(name, safe="/:")


def image_link(image):
    return fill('<a href="{url}">{name}</a>', url=image_url(image.name), name=image.short)


def show_digest(digest, long=False):
    if not digest:
        return Safe('<span class="none">no such tag</span>')
    return fill('<code title="{all}">{text}</code>', all=digest, text=digest if long else digest[:19] + "…")


def sum_up(image):
    """One sentence about an image. Every word must be true for the recorded checks."""
    if not image.periods:
        return "Not one check has worked yet, so nothing is known."
    since, last = show_day(image.periods[0]["first_seen"]), image.periods[-1]["last_seen"]
    if image.changed:
        facts = []
        if image.content_changes:
            facts.append(f"The content changed {many(image.content_changes, 'time')} since {since}.")
        if image.removals:
            facts.append(f"The tag was removed {many(image.removals, 'time')}" + (
                "." if image.content_changes else f" since {since}.") + (
                (" It does not exist now." if image.watched and image.last_answer == image.last_checked else
                 " It did not exist in the last check that worked.") if image.status == "missing" else
                " It came back." if image.content_changes else " It came back with the same content."))
        return " ".join(facts)
    if image.status == "missing":
        return f"This tag has not existed in any check that worked since {since}."
    start = ""
    if len(image.periods) > 1:  # the only possible story here: first missing, then found
        since = show_day(image.periods[-1]["first_seen"])
        start = f"The tag did not exist at first. It was there on {since}. "
    checks, until = image.periods[-1]["checks"], show_day(last)
    if sum(image.counts.values()) == 1:
        return f"Checked once, on {since}. A change can be seen from the second check on."
    if checks == 1:
        return start + f"Only one check has found it, on {since}."
    worked = " that worked" if image.counts["error"] else ""
    return start + f"Same content in all {checks:,} checks{worked} " + (
        f"on {since}." if since == until else f"from {since} to {until}.")


def search_form(query="", big=False):
    return fill(
        '<form class="search{size}" action="/search" role="search"><label for="q">Image name or digest</label>'
        '<div><input id="q" name="q" type="search" value="{query}" placeholder="postgres:16.16" maxlength="{most}" '
        'autocapitalize="none" autocorrect="off" spellcheck="false" autocomplete="off" required>'
        '<button>Search</button></div></form>', size=" big" if big else "", query=query, most=MAX_PASTE)


KINDS = {"changed": "Content changed", "removed": "Tag removed", "appeared": "Tag appeared"}


def change_label(change):
    if change["kind"] == "returned":
        return "Tag came back with " + (
            "the same content" if change["last_digest"] == change["new_digest"] else "different content")
    return KINDS[change["kind"]]


def change_list(history, changes):
    rows = [fill(
        '<li><div><strong>{link}</strong> <span class="kind {kind}">{label}</span></div>'
        '<p>Between {before} and {after}</p><p class="move">{old} <span aria-label="became">→</span> {new}</p></li>',
        link=image_link(history.images[c["image"]]), kind=c["kind"], label=change_label(c),
        before=show_time(c["last_seen"]), after=show_time(c["noticed"]),
        old=show_digest(c["old_digest"]), new=show_digest(c["new_digest"])) for c in changes]
    return fill('<ul class="changes">{rows}</ul>', rows=join(rows))


def inside_url(change):
    return "/inside/" + quote(change["id"])


def inside_list(changes):
    """A list of explained changes. Each one says in one sentence what it brought."""
    rows = [fill('<li><div><strong><a href="{url}">{name}</a></strong> <span class="level {level}">{label}</span> '
                 '<span class="when">{day}</span></div><p>{headline}</p>{parts}</li>',
                 url=inside_url(c), name=short_name(c["image"]), level=c["level"],
                 label="Other computers" if only_others(c) else LEVELS.get(c["level"], ""),
                 day=show_day(c["noticed"]), headline=c["headline"], parts=fill(
                     '<p class="parts">{parts}</p>', parts=join(fill(
                         '<span>{name}{count}</span> ', name=g["name"], count=fill(" <b>{n}</b>", n=g["fixes"]) if g["fixes"] else "")
                         for g in (c.get("groups") or [])[:6])) if c.get("groups") else "") for c in changes]
    return fill('<ul class="changes inside">{rows}</ul>', rows=join(rows))


def count_problems(fixes):
    """"2 known security problems", or those without a number, or an empty text."""
    numbered = {f["id"] for f in fixes if f["id"]}
    return many(len(numbered), "known security problem") if numbered else (
        many(len(fixes), "security problem") + " without a public number" if fixes else "")


def problem_link(fix, system):
    """Link a security problem to the people who fixed it."""
    start = PROBLEMS.get((system or {}).get("name"))
    if not start or not fix["id"].startswith("CVE-"):
        return fill("{id}", id=fix["id"])
    return fill('<a href="{url}">{id}</a>', url=start + fix["id"], id=fix["id"])


WAITING = threading.BoundedSemaphore(3)  # so many visitors may wait for looker.py. The other threads stay free for the pages


def ask_looker(url, image, old, new):
    """Ask the program that looks inside on request. It answers at once, even if the work is not done yet."""
    question = urlencode({"image": image, "from": old, "to": new})
    if not WAITING.acquire(timeout=0.2):
        return {"state": "busy"}
    try:
        with urllib.request.urlopen(f"{url}/look?{question}", timeout=5) as answer:
            return json.load(answer)
    except (OSError, ValueError, HTTPException):
        return {"state": "failed", "reason": "The part of this website that looks inside does not answer. Please try again later."}
    finally:
        WAITING.release()


def page(title, body, site, code="200 OK", search=True, wait=False):
    document = fill("""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}{name}</title>
<meta name="description" content="What changed inside container images although the version number stayed the same. A public record, checked twice a day.">
<link rel="stylesheet" href="{style}">
<link rel="icon" href="/icon.svg" type="image/svg+xml">
<link rel="alternate" type="application/atom+xml" title="Changes" href="/changes.atom">{wait}
</head>
<body>
<a class="skip" href="#main">Skip to the content</a>
<header><nav aria-label="Main"><a class="name" href="/">Version time machine</a>
<a href="/changes">Changes</a> <a href="/compare">Compare</a> <a href="/renovate">Renovate</a> <a href="/api">API</a> <a href="{source}">Source</a></nav>{search}</header>
<main id="main">
{late}{body}
</main>
<footer><p>{status} <a href="{source}/tree/main/reports">Read the reports</a></p>
<p>Free and open source. Not connected with Docker, GitHub, Quay or the Kubernetes project. Docker and Docker Hub are
trademarks or registered trademarks of Docker, Inc. in the United States and/or other countries. All other names belong to their
owners.</p></footer>
</body>
</html>
""", title=title, name="" if title == NAME else f" - {NAME}", style=STYLE_URL, source=SOURCE, search=search_form() if search else Safe(""),
        wait=Safe('\n<meta http-equiv="refresh" content="4">') if wait else "", late=site.late_notice(), body=body, status=site.status_line())
    return code, "text/html; charset=utf-8", document.encode()


# ---------- the website ----------

class Site:
    """One request. It keeps the same history from start to end."""

    def __init__(self, history, now, url, visits, explained, looker=None, folder=None):
        self.history, self.now, self.url, self.visits, self.explained = history, now, url, visits, explained
        self.looker, self.folder = looker, folder
        self.today = now.date()

    def status_line(self):
        h = self.history
        if not h.recordings:
            return "Nothing has been recorded yet."
        gaps = len(h.missing_days(self.today))
        return join([many(len(h.recordings), "recording"), " since ", show_day(h.recordings[0]), ". Newest: ",
                     show_time(h.recordings[-1]), f". Days without a recording: {gaps}."])

    def newest_checks(self):
        """The results of the newest recording."""
        checks = {"found": 0, "missing": 0, "error": 0}
        for image in self.history.images.values():
            if image.watched:  # it was part of the newest recording
                checks[image.status if image.last_answer == image.last_checked else "error"] += 1
        return checks

    def late_notice(self):
        if not self.history.is_late(self.now):
            checks = self.newest_checks()
            if checks["error"] <= 0.05 * sum(checks.values()):  # the same limit as in recorder.py and in the alarm
                return Safe("")
            return fill('<p class="notice" role="status">In the newest recording, {failed} of {all} failed. '
                        'We do not know if these versions changed.</p>', failed=f"{checks['error']:,}", all=many(sum(checks.values()), "check"))
        return fill('<p class="notice" role="status">No new recording since {time}. '
                    'Anything after that is not known here.</p>', time=show_time(self.history.recordings[-1]))

    # ----- pages -----

    def home(self, query):
        h = self.history
        if not h.recordings:
            return page(NAME, Safe(
                "<h1>Nothing has been recorded yet</h1><p>The first recording will appear here.</p>"), self)
        now = [i for i in h.images.values() if i.watched]  # without versions that left the list
        changed = sum(i.changed for i in now)
        since = show_day(h.recordings[0])
        title = (f"{changed:,} of {len(now):,} versions changed since {since}" if changed
                 else f"None of {len(now):,} versions has changed since {since}")
        month, listed = self.month_to_show()
        looked = self.looked_inside(month, listed) if month else Safe("")
        if month:
            title = "The version number stays the same. What is inside does not."
        last = listed[0]["noticed"] if listed else ""  # the list of the month shows everything up to here
        newest = [c for c in self.all_changes() if c["noticed"] > last and not only_others(c)][:5]
        recent = (fill('<section><h2>Newest changes</h2>{list}<p><a href="/changes">See every change</a></p></section>',
                       list=self.show_changes(newest)) if newest else Safe(""))
        rows = [fill('<li><h3>{name} <small>{registry}</small></h3><p>{tags}</p></li>',
                     name=images[0].short.rsplit(":", 1)[0],
                     registry=REGISTRIES.get(images[0].registry, images[0].registry),
                     tags=join(self.tag_link(i) for i in images)) for images in h.repositories().values()]
        body = fill("""<h1>{title}</h1>
<p class="lead">A version such as <code>postgres:16.16</code> is only a name. Its owner can put different content
behind it at any time. We write down what is behind {count} names twice a day, so you can look back.</p>
{form}
{looked}
{recent}
<section><h2>All versions</h2>
<p>Orange means that the content changed or the tag was removed since {since}. Choose a version to see its history.</p>
<ul class="all">{rows}</ul></section>
<section class="how"><h2>How to read this</h2>
<ul><li><strong>A change alone does not mean an attack.</strong> Most changes are normal rebuilds, for example with
security fixes. For many changes we can show what is different and why.</li>
<li><strong>Times are a range.</strong> We know only that the content changed between two checks.</li>
<li><strong>A digest is a fingerprint.</strong> It covers the content for all processor types, so a change for one of
them changes the digest.</li>
<li><strong>Gaps stay visible.</strong> If a check failed or a day is missing, we say so. We never guess.</li></ul></section>""",
                    title=title, count=f"{len(now):,}", form=search_form(big=True), looked=looked, recent=recent, rows=join(rows),
                    since=since)
        return page(NAME, body, self, search=False)

    def month_to_show(self):
        """The newest full month with explained changes, and its newest changes for the front page."""
        months = {c["noticed"][:7] for c in self.explained.counted}
        if not months:
            return None, []
        # This month is not over yet, so show the one before.
        month = max((m for m in months if m < self.today.isoformat()[:7]), default=max(months))
        return month, [c for c in self.explained.counted if c["noticed"].startswith(month)][:6]

    def looked_inside(self, month, listed):
        """The start of the front page: what the changes of one month brought."""
        n = self.explained.numbers(month)
        name = f"{date.fromisoformat(month + '-01'):%B %Y}"
        hidden = sum(not sees_all([c]) for c in self.explained.counted if c["noticed"].startswith(month))
        waiting = sum(c["noticed"].startswith(month) and bool(c["new_digest"] and c["last_digest"]) and c["new_digest"] != c["last_digest"]
                      and (c["image"], c["noticed"]) not in self.explained.saved for c in self.history.changes)
        gaps = [f"In {hidden:,} of these changes, we cannot see every security fix."] * bool(hidden) + [
            f"We have not looked into {many(waiting, 'more change')} yet."] * bool(waiting)
        facts = [(n["changes"], "changes without a new version number"), (n["with_fixes"], "of them brought security fixes"),
                 (n["problems"], "known security problems that these updates are listed as fixing"),
                 (n["systems"], "moved to another release of the system, as far as the lists show")]
        return fill("""<section><h2>What we found inside, {month}</h2>
<dl class="numbers">{facts}</dl>
<p>We found them in {versions} on our list. {gaps}We count only what is new for Linux on normal Intel and AMD computers. The makers of official images promise such rebuilds, and most are good news. But <strong>a copy from before the change stays old</strong>, and it shows the same version number. Kubernetes and Docker <a href="{policy}">do not download it again</a> by themselves.</p>
{list}
<p><a href="/changes">See every change</a></p></section>
<section><h2>Check your own copies</h2>
<p>Search for a version together with its digest, such as <code>postgres:16.16@sha256:…</code>. Or check everything that
runs in your cluster with <a href="{source}/blob/main/check.py">check.py</a> from our repository. Run it where
<code>kubectl</code> works. It only reads. On ARM servers, add <code class="whole">--platform linux/arm64</code>.</p>
<pre tabindex="0">git clone --depth 1 {source}
kubectl get pods -A -o json | python3 version-time-machine/check.py</pre></section>""", month=name, versions=many(n["versions"], "version"), gaps=" ".join(gaps + [""]),
                    facts=join(fill("<div><dt>{text}</dt><dd>{number}</dd></div>", number=f"{number:,}", text=text)
                               for number, text in facts), policy=PULL_POLICY, source=SOURCE,
                    list=inside_list(listed))

    def tag_link(self, image):
        state = "changed" if image.changed else "missing" if image.status == "missing" else ""
        note = {"changed": ", changed", "missing": ", does not exist"}.get(state, "")
        return fill('<a class="tag {state}" href="{url}">{tag}{old}<span class="hidden">{note}</span></a> ',
                    state=state, url=image_url(image.name), tag=image.tag, note=note,
                    old="" if image.watched else " (no longer checked)")

    def search(self, query):
        text = self.history.clean(query.get("q", "")[:MAX_PASTE])[:MAX_QUERY]
        if not text:
            return redirect("/")
        exact = self.history.find(text)
        if exact:
            return redirect(image_url(exact.name))
        name, digest = split_query(text)
        copy = self.history.find(name) if digest and len(digest) == 64 else None
        if copy and self.explained.of(copy.name) and self.about_copy(copy, "sha256:" + digest)[0] != "unknown":
            return redirect(image_url(copy.name) + "?have=sha256:" + digest)
        found = self.history.search(text)
        name, digest = split_query(text)
        ask = fill('<a href="{url}">Ask for it on GitHub</a>',
                   url=f"{SOURCE}/issues/new?" + urlencode({"title": f"Please add {text}"}))
        if found and not digest and " " not in text and ":" in text.rsplit("/", 1)[-1]:
            # An exact match was opened already, so this is only the start of other names.
            title = f"We do not check “{text}” itself"
            intro = fill("<p>These versions start the same way. {ask}.</p>", ask=ask)
        elif found:
            title = (f"{many(len(found), 'version')} had the digest {digest[:12]}…" if digest
                     else f"{many(len(found), 'version')} found for “{text}”")
            intro = Safe("")
        elif digest and self.history.search("sha256:" + digest):
            known = self.history.search(name)
            title = f"“{name}” never had this digest in our recordings" if known else f"We do not check “{name}”"
            found = self.history.search("sha256:" + digest)
            intro = Safe("<p>These versions on our list had this digest:</p>")
        elif digest and (known := [(c["image"], d) for c in self.explained.all for side in ("old_digest", "new_digest")
                                   for d in (c[side], *c.get(side + "s", ())) if d.startswith("sha256:" + digest)]):
            # Only Docker's archive saw it.
            right = [k for k in known if not name or k[0].startswith(full_name(name.strip().lower()))]
            image, whole = (right or known)[0]
            address = image_url(image) + "?have=" + whole
            if right:
                return redirect(address)
            title = f"“{name}” never had this digest, as far as we know"
            intro = fill('<p>It was the content of <a href="{url}">{name}</a>.</p>', url=address, name=short_name(image))
        elif digest:
            title = "This digest was never seen"
            intro = Safe("<p>None of the versions we check pointed to it in any recording. We check only the "
                         "versions on our list, so this does not mean that the content is bad.</p>")
        else:
            title = f"We do not check “{text}”"
            found = self.history.search(name.rsplit(":", 1)[0]) if ":" in name else []
            intro = fill("<p>{more} {ask}.</p>", ask=ask, more="These are the versions we check instead."
                         if found else "Check the spelling, or try a shorter name.")
        rows = [fill('<li><strong>{link}</strong> <small>{registry}</small><p>{text}</p></li>', link=image_link(i),
                     registry=REGISTRIES.get(i.registry, i.registry),
                     text=self.digest_age(i, digest) if digest else sum_up(i)) for i in found[:MAX_RESULTS]]
        more = (fill("<p>Showing the first {most}. Type more of the name to see fewer.</p>", most=MAX_RESULTS)
                if len(found) > MAX_RESULTS else "")
        body = fill('<h1>{title}</h1>{form}{intro}<ul class="results">{rows}</ul>{more}', title=title,
                    form=search_form(text), intro=intro, rows=join(rows), more=more)
        return page(f"Search: {text}", body, self, search=False)

    def digest_age(self, image, digest):
        """Is this digest what the tag points to now, or an old one?"""
        period = next(p for p in reversed(image.periods) if (p["digest"] or "")[7:].startswith(digest))
        if period is image.periods[-1] and image.watched and image.last_answer == image.last_checked:
            return "It points to this digest now."
        return f"Last seen with this digest on {show_day(period['last_seen'])}."

    def about_copy(self, image, digest):
        """Is a copy with this digest old? Return (state, the changes that it has not got, do we see all that it misses)."""
        # A version that left our list can have newer content by now.
        newest_state = ("newest", [], True) if image.watched else ("unknown", [], False)
        changes, missed = self.explained.of(image.name), self.explained.missed_by(image.name, digest)
        newest = next((p["digest"] for p in reversed(image.periods) if p["digest"]), None)  # also if the tag is gone now
        if changes and (not newest or image.last_answer < changes[0]["noticed"]):
            newest = changes[0]["new_digest"]  # Docker's archive was faster than our recordings
        if digest == newest:
            return newest_state
        if missed is None and digest not in {p["digest"] for p in image.periods}:
            return "unknown", [], False
        # Did somebody look inside the newest content, and inside everything between this copy and the newest one?
        explained = self.explained.missed_by(image.name, newest) == [] and self.explained.knows_all_since(image.name, digest)
        if missed == [] and explained:
            return newest_state
        return "old", missed or [], bool(missed) and explained and sees_all(missed)

    def your_copy(self, image, digest):
        """Answer the question: does my copy of this version miss something?"""
        state, missed, complete = self.about_copy(image, digest) if inside.DIGEST.fullmatch(digest) else ("unknown", [], False)
        if state == "unknown":
            if image.watched or not (digest == image.digest or self.explained.missed_by(image.name, digest) is not None):
                return Safe("")
            return fill('<section class="copy"><h2>Your copy</h2><p class="verdict">It was the newest content on {day}.</p>'
                        '<p>{digest} We no longer check this version. So there can be newer content now.</p></section>',
                        day=show_day(image.last_found or image.last_answer), digest=show_digest(digest, long=True))
        only_linux = fill(' We looked only at Linux on normal Intel and AMD computers. {more}For others, use '
                          '<a href="{source}/blob/main/check.py">check.py</a> with <code class="whole">--platform</code>.', source=SOURCE,
                          more="Other computers can have newer content, and then the digest changes, too. " if state == "newest" else "")
        if state == "newest":
            return fill('<section class="copy"><h2>Your copy</h2><p class="verdict">It has the newest content that we know.</p>'
                        '<p>{digest}{note}</p></section>', digest=show_digest(digest, long=True),
                        note="" if digest in [p["digest"] for p in image.periods if p["digest"]][-1:] else only_linux)
        problems = count_problems(missing_fixes(missed))
        text = (f"It is old. Its packages lack fixes for {problems}." if problems else
                f"It is old. On {show_day(looked_at(missed))}, we knew of no security fix that it misses." if complete and looked_at(missed) else
                "It is old, but we know of no security fix that it misses." if complete else
                "It is old. We do not know which security fixes it misses." if missed else
                "There is newer content, but we have not looked inside all of it yet.")
        return fill('<section class="copy"><h2>Your copy</h2><p class="verdict changed">{text}</p><p>{digest}{note}</p>'
                    '<p>Get the new content with <code>docker pull {name}</code>, then create the container again. '
                    'In Kubernetes, <a href="{policy}">a restart alone may keep the old copy</a>.{more}{came}</p>{list}</section>',
                    text=text, digest=show_digest(digest, long=True), name=image.short, policy=PULL_POLICY,
                    note=only_linux if missed else " Perhaps nothing changed for your computer. Please look again later.",
                    more=" There can be more security fixes than we see." if problems and not complete else "",
                    came=" These changes came after your copy:" if missed else "", list=inside_list(reversed(missed)) if missed else "")

    def find_comparison(self, query):
        """Find out what is between two contents: in the saved changes, or by looking inside now."""
        given = [query.get(name, "")[:MAX_QUERY].strip() for name in ("image", "from", "to")]
        try:
            repository = inside.read_question(*given)
        except ValueError as err:
            return {"state": "refused", "reason": str(err)}
        saved = self.explained.between(repository, *given[1:])
        if saved:
            return {"state": "saved", "changes": saved}
        if not self.looker:
            return {"state": "failed", "reason": "We have not saved this comparison. This website runs without looker.py, so it cannot look inside now."}
        return ask_looker(self.looker, repository, *given[1:])

    def compare(self, query):
        """The page that links in pull requests lead to."""
        if not any(query.get(name) for name in ("image", "from", "to")):
            return page("Compare two contents", self.compare_form(query), self)
        answer = self.find_comparison(query)
        if answer["state"] == "saved":
            changes = answer["changes"]
            if len(changes) == 1:
                return redirect(inside_url(changes[0]))
            problems = count_problems(missing_fixes(changes))
            return page("Compare two contents", fill(
                "<h1>{number} between these two contents of {name}</h1><p class=\"verdict\">{text}</p>{list}",
                number=many(len(changes), "change"), name=short_name(changes[0]["image"]), list=inside_list(changes),
                text=(f"Together they contain fixes for {problems}." if problems else
                      f"On {show_day(looked_at(changes))}, we knew of no security fix in them." if looked_at(changes) else
                      "We know of no security fix in them.") + ("" if sees_all(changes) else " There can be more than we see.")), self)
        if answer["state"] == "done":
            return self.inside_page({**answer["result"], "id": ""})
        if answer["state"] == "working":
            return page("Looking inside", fill(
                '<h1>We are looking inside</h1><p class="verdict">This can take some minutes. The page loads again by itself.</p>'
                "<p>We read the package lists of both contents and compare them.{line}</p>",
                line=f" {many(answer['before_you'], 'question')} came before yours." if answer.get("before_you") else ""),
                self, "202 Accepted", wait=True)
        if answer["state"] == "busy":
            return page("Please wait", fill("<h1>Many people ask at the moment</h1><p>Please load this page again in a minute.</p>"),
                        self, "503 Service Unavailable")
        return page("Compare two contents", self.compare_form(query, answer["reason"]), self,
                    "400 Bad Request" if answer["state"] == "refused" else "502 Bad Gateway")

    def compare_form(self, query, reason=""):
        fields = join(fill('<p><label for="{key}">{label}</label><input id="{key}" name="{key}" value="{value}" placeholder="{example}" '
                           'autocapitalize="none" autocorrect="off" spellcheck="false" autocomplete="off" required></p>',
                           key=key, label=label, example=example, value=query.get(key, "")[:MAX_QUERY])
                      for key, label, example in (("image", "Image", "postgres"), ("from", "Old digest", "sha256:…"),
                                                  ("to", "New digest", "sha256:…")))
        return fill("""<h1>What is different between two digests?</h1>
{reason}
<form class="compare" action="/compare">{fields}<button>Compare</button></form>
<section><h2>Get this link in your pull requests</h2>
<p>If you use Renovate, <a href="/renovate">one rule</a> adds a link to this explanation to each update that changes only
the content. Your robots can read the same answer as JSON from <a href="/api">the API</a>. We say what changed. We never say that an update is safe, because
nobody can know that for your program.</p></section>""", fields=fields,
                    reason=fill('<p class="notice" role="alert">{reason}</p>', reason=reason) if reason else "")

    # ----- when did a version appear? -----

    def clock_checks(self):
        """When did we last look at each image?"""
        try:
            return json.loads((self.folder / "seen" / "checks.json").read_text(encoding="utf-8"))
        except (OSError, ValueError, TypeError):
            return {}

    def find_seen(self, name):
        """Return (full name, record). The record is None if we do not watch this image."""
        try:
            repository = inside.read_repository(name[:MAX_QUERY])
            return repository, first_seen.read_record(self.folder, repository)
        except (ValueError, OSError) as err:
            return None, str(err)

    def api_seen(self, name):
        repository, record = self.find_seen(name)
        if not repository or not record:
            return as_json({"error": record or "We do not watch this image yet."}, "404 Not Found" if repository else "400 Bad Request")
        return as_json({"image": repository, "last_checked": self.clock_checks().get(repository), **record})

    def seen(self, name):
        """A page for people: when did we first see each version?"""
        repository, record = self.find_seen(name)
        if not repository or not record:
            return self.not_found("We do not watch this image", name)
        last = self.clock_checks().get(repository)
        late = not last or self.now - parse_time(last) > timedelta(hours=3)  # the same limit as in the alarm
        newest = sorted(record["seen"].items(), key=lambda item: item[1]["time"], reverse=True)
        replaced = join(fill('<li><strong>{version}</strong> {time}: {old} <span aria-label="became">→</span> {new}</li>', version=version,
                             time=show_time(new[1]), old=show_digest(old[0]), new=show_digest(new[0]))
                        for version, lines in record.get("contents", {}).items() for old, new in zip(lines, lines[1:]))
        rows = join(fill('<tr><td data-label="Version">{version}{gone}</td><td data-label="First seen">{time}</td>'
                         '<td data-label="Not there">{before}</td><td data-label="Content">{digest}</td></tr>', version=version,
                         gone=" (removed)" if version in record["gone"] else " (came back)" if about.get("came_back") else "",
                         time=show_time(about["time"]),
                         before=show_time(about["not_before"]) if about.get("not_before") else "",
                         digest=show_digest(about["digest"]) if about["digest"] else "") for version, about in newest[:200])
        table = fill("<table><thead><tr><th>Version</th><th>First seen</th><th>Still not there</th><th>Content</th></tr></thead>"
                     "<tbody>{rows}</tbody></table>{more}", rows=rows, more=fill(
                         "<p>These are the newest 200 of {all}. The JSON has all of them.</p>", all=f"{len(newest):,}")
                     if len(newest) > 200 else "") if rows else Safe("<p>No new version had appeared when we last looked.</p>")
        return page(f"When did {repository} appear?", fill("""<h1>When did each version of {name} appear?</h1>{late}
<p class="lead">We look about once an hour since {since}. {number} versions already existed on that day, so we only know that they are
at least that old.{last}</p>
<p>These are our own times. The real time is between “Still not there” and “First seen”. Nobody can change them in secret,
because <a href="{source}/commits/main/data/seen/{name}.json">every change is public</a>.</p>
{table}{replaced}<p><a href="/api/v1/seen/{name}">The same data as JSON</a></p>""", name=repository,
                    last=fill(" Our last look was on {time}.", time=show_time(last)) if last else "",
                    late=fill('\n<p class="notice" role="status">{text} Newer versions are not known here.</p>', text=fill(
                        "We could not look at this image since {time}.", time=show_time(last)) if last else
                        "We do not look at this image any more." if self.clock_checks() else
                        "We cannot see when we last looked at this image.") if late else "", since=show_time(record["watched_since"]),
                    number=f"{len(record['known_at_start']):,}", source=SOURCE, table=table, replaced=fill(
                        '<h2>Content that was replaced</h2><ul class="changes">{rows}</ul>', rows=replaced) if replaced else ""), self)

    def renovate(self, query):
        """How to use this project in Renovate."""
        line = json.dumps({"extends": ["config:recommended", f"github>{SOURCE.partition('github.com/')[2]}//renovate/first-seen"]}, indent=2)
        link = json.dumps({"packageRules": [{"matchDatasources": ["docker"], "matchUpdateTypes": ["digest"], "changelogUrl":
                          first_seen.COMPARE.replace(recorder.SITE, self.url)}]}, indent=2)
        # We do not say that such an image left the rule. If nobody runs first_seen.py, the rule stays as it is.
        first_day = (self.today - timedelta(days=first_seen.LEAVE_DAYS)).isoformat()
        watched = join(fill('<li><a href="/seen/{name}">{name}</a>{late}</li>', name=name, late="" if last > first_day else
                            f" (we could not look at it since {show_day(last)})") for name, last in sorted(self.clock_checks().items()))
        return page("For Renovate", fill("""<h1>Give your update robot the two facts it is missing</h1>
<p class="lead">When only the content of a version changes, the pull request of Renovate does not say why. And for many images
outside Docker Hub, Renovate cannot wait some days before it trusts a new version, because their registries do not say when a
version appeared.</p>
<h2>1. A link that explains the change</h2><p>This adds a link to our explanation to each pull request that changes only the
digest. It changes nothing else. We can read public images from these registries: {registries}.</p>
<pre tabindex="0">{link}</pre>
<h2>2. Wait before new versions</h2><p class="notice"><strong>In test. Please do not use this part for real work yet.</strong>
<a href="{source}/actions/workflows/renovate-test.yml">A test on GitHub</a> runs the real Renovate with it every day.</p>
<p>Add one line to your <code>renovate.json</code>:</p><pre tabindex="0">{line}</pre>
<ul class="how"><li>It changes only full versions such as <code>1.2.3</code> of the images in the list below, without those from
Quay. Names such as <code>1.2</code> or <code>1.2.3-alpine</code> and all other images stay as they are.</li>
<li>Renovate then waits 3 days before each new version of these images, even if your own setting is longer.</li>
<li>We look about once an hour and write down when we first saw each version. This time can be late, but never too early. If
somebody replaces the content of one of the newest versions, the waiting starts again.</li>
<li>In the first 3 days after we start with an image, Renovate offers nothing new for it.</li>
<li>Renovate reads plain files from GitHub, not from this server. If our hourly check stops, Renovate sees no new versions of
these images and does not warn you.</li>
<li>If we cannot look at one image for more than 2 days, it leaves the rule. Renovate then takes its new versions without our
waiting time again.</li>
<li>Your own rules for <code>docker</code> images must also name <code>custom.firstseen</code>, or they no longer match these
images.</li>
<li>If you pin digests: of images with very many versions, we know only the digests of about the newest 200. If you use an older
one, Renovate warns that it could not look up a dependency, until you update it.</li>
<li><strong>Try it in one repository first.</strong> If the files cannot be read, Renovate stops updating these images and may
close its open pull requests for them.</li></ul>
<section><h2>Images that we watch</h2>{list}<p>Yours is missing? <a href="{source}/issues/new">Ask for it on GitHub</a>.</p></section>""",
                    line=line, link=link, source=SOURCE, registries=", ".join(sorted(inside.REGISTRIES)), list=fill('<ul class="watched">{w}</ul>', w=watched) if watched else
                    Safe("<p>We have not started yet.</p>")), self)

    def inside(self, name):
        """One saved change."""
        c = self.explained.by_id.get(name)
        return self.inside_page(c) if c else self.not_found("We do not know this change")

    def inside_page(self, c):
        """What is different, why, and which security problems were fixed."""
        short, system = short_name(c["image"]), (c.get("system") or {}).get("new")
        reasons = join(fill("<li>{text}{link}</li>", text=r["text"], link=fill(
            ' <a href="{url}">See the change</a>', url=r["link"]) if r["link"] else "") for r in c.get("reasons", []))
        rows = join(fill('<tr><td data-label="Part">{name}{also}</td><td data-label="Before">{old}</td>'
                         '<td data-label="After">{new}</td><td data-label="Fixes">{fixes}</td></tr>', name=g["name"],
                         also=fill(' <small title="{all}">and {n} more from the same source</small>', n=len(g["packages"]) - 1,
                                   all=", ".join(g["packages"])) if len(g["packages"]) > 1 else "",
                         old=fill("<code>{v}</code>", v=g["old"]) if g["old"] else "not there",
                         new=fill("<code>{v}</code>", v=g["new"]) if g["new"] else "removed", fixes=g["fixes"] or "")
                    for g in c.get("groups") or [])
        problems = {}
        for fix in c.get("fixes") or []:
            problems.setdefault(fix["package"], []).append(fix)
        fixes = join(fill('<h3>{package}</h3><p class="problems">{list}{more}</p>', package=package, list=join(
            fill('<span{hot}>{link}</span> ', link=problem_link(f, system),
                 hot=Safe(' class="attacked" title="Criminals already use this"') if f["attacked"] else "")
            for f in found if f["id"]), more=(lambda n: f"{many(n, 'more problem')} without a public number" if n else "")(
                sum(f["id"] is None for f in found))) for package, found in problems.items())
        when = {"docker-archive": "First seen {time} in {archive}. The version number stayed the same.",
                "recorder": "First seen {time} in our own recordings. The version number stayed the same."}.get(
                    c["source"], "You asked us to compare two contents. We looked inside them {time}.")
        built = c.get("built") or {}
        settings = join(fill('<tr><td data-label="Setting">{name}</td><td data-label="Before"><code>{old}</code></td>'
                             '<td data-label="After"><code>{new}</code></td></tr>', name=x["name"].replace("variable ", ""),
                             old=str(x["old"] or "not set")[:200], new=str(x["new"] or "not set")[:200]) for x in c.get("settings") or [])
        body = fill("""<p class="facts">{link}</p>
<h1>What changed inside {name}</h1>
<p class="verdict">{headline}</p>
<p class="facts">{when}{built}</p>
{why}{settings}{table}{fixes}
<section><h2>Do you have the old copy?</h2>
<p>Look at the digest of your copy. If it is the old one, nothing on your screen tells you, because the name is the same.</p>
<dl><dt>Old content</dt><dd>{old}</dd><dt>New content</dt><dd>{new}</dd></dl></section>
<section class="how"><h2>Read this carefully</h2>
<ul><li>A fixed problem in a package does not prove that your program could be attacked through it.</li>
<li>We compare the package lists that are published with the images, for {computers}. If there is no list, we read the
packages from the image, but not for changes from Docker's archive.</li>
<li>We look up security fixes only for packages of the system. A new version of another program can be a security update too.</li>
<li>If the system inside is another release, we count only the problems that the lists of both releases name. There can be more.</li>
<li>Security data, looked up {looked}: Debian Security Tracker; Ubuntu OVAL, © Canonical Ltd., CC BY-SA 4.0; Alpine secdb, CC BY-SA
4.0; Red Hat Security Data, CC BY 4.0; CISA KEV. We selected and combined it. The result is under CC BY-SA 4.0:
<a href="{source}/blob/main/data/LICENSE">all licences and links</a>.</li></ul></section>
{json}""", name=short, headline=c["headline"], source=SOURCE,
                    computers="Linux on normal Intel and AMD computers" if c.get("platform", "linux/amd64") == "linux/amd64" else c["platform"],
                    link=fill('<a href="{url}">{name}</a>', url=image_url(c["image"]), name=short) if c["id"] else "",
                    when=fill(when, time=show_time(c["noticed"]), archive=fill(
                        '<a href="{url}">Docker\'s public archive</a>', url=f"{ARCHIVE}/commit/{c.get('commit')}")),
                    built=(f" Old content built on {show_day(built['old'])}, new content on {show_day(built['new'])}."
                           if built.get("old") and built.get("new") else ""),
                    settings=fill("<h2>Settings that changed</h2><table><thead><tr><th>Setting</th><th>Before</th><th>After</th>"
                                  "</tr></thead><tbody>{rows}</tbody></table>", rows=settings) if settings else "",
                    json=fill('<p><a href="/api/v1/inside/{id}">The same data as JSON</a></p>', id=c["id"]) if c["id"] else "",
                    why=fill("<h2>Why it was built again</h2><ul class=\"reasons\">{r}</ul>", r=reasons) if reasons else "",
                    table=fill("<h2>What is different</h2><table><thead><tr><th>Part</th><th>Before</th><th>After</th>"
                               "<th>Security fixes</th></tr></thead><tbody>{rows}</tbody></table>", rows=rows) if rows else "",
                    fixes=fill("<h2>Security problems that the new packages fix</h2><p>The makers of the system list these for the whole package. Some can be in a part that this image does not contain.</p>{fixes}", fixes=fixes) if fixes else "",
                    old=show_digest(c["old_digest"], long=True), new=show_digest(c["new_digest"], long=True),
                    looked=show_time(c["looked_at"]) if c.get("looked_at") else "earlier")
        return page(f"What changed inside {short}", body, self)

    def image(self, name, query):
        name = name.partition("@")[0]
        image = self.history.find(name)
        if not image:
            return self.not_found("No version with exactly this name is on our list", name)
        if image.name != name:
            return redirect(image_url(image.name))
        now = Safe("")
        if image.status == "found":
            repository = image.short.rsplit(":", 1)[0]
            sure = image.watched and image.last_answer == image.last_checked
            now = fill('<h2>What it {when}</h2><p class="digest">{digest}</p>'
                       '<p>To always get exactly this content, use the digest as well:</p>'
                       '<pre tabindex="0">docker pull {repository}:{tag}@{raw}</pre>',
                       when="points to now" if sure else f"pointed to on {show_day(image.last_answer)}",
                       digest=show_digest(image.digest, long=True), repository=repository, tag=image.tag, raw=image.digest)
        rows = [fill('<tr><td data-label="First seen">{first}</td><td data-label="Last seen">{last}</td>'
                     '<td data-label="Checks">{checks}</td><td data-label="Content">{digest}</td></tr>',
                     first=show_time(p["first_seen"]), last=show_time(p["last_seen"]), checks=f"{p['checks']:,}",
                     digest=show_digest(p["digest"], long=True)) for p in reversed(image.periods)]
        table = fill("""<h2>Full history</h2>
<table><thead><tr><th>First seen</th><th>Last seen</th><th>Checks</th><th>Content</th></tr></thead>
<tbody>{rows}</tbody></table>
{note}""", rows=join(rows), note=Safe(
            "<p>Each change happened between the “last seen” time of one row and the “first seen” time of the row above. "
            "A change alone does not mean an attack. Most are normal rebuilds.</p>") if image.changes else "") if rows else ""
        others = [i for i in self.history.repositories()[f"{image.registry}/{image.repository}"] if i is not image]
        body = fill("""<h1>{name}</h1>
<p class="verdict {state}">{verdict}</p>
<p class="facts">{registry}. First check {first}. Last check {last}.{failed}{stopped}</p>
{copy}{inside}{days}{now}{table}{others}
<p><a href="{api}">The same data as JSON</a></p>""", name=image.short,
                    copy=self.your_copy(image, query.get("have", "")),
                    inside=fill("<h2>What changed inside</h2>{list}", list=inside_list(self.explained.of(image.name)))
                    if self.explained.of(image.name) else "",
                    state="changed" if image.changed else "missing" if image.status == "missing" else "",
                    verdict=sum_up(image), registry=REGISTRIES.get(image.registry, image.registry),
                    first=show_time(image.first_checked), last=show_time(image.last_checked),
                    failed=(f" {image.counts['error']:,} of {many(sum(image.counts.values()), 'check')} failed."
                            if image.counts["error"] else ""),
                    stopped="" if image.watched else " We no longer check this version.",
                    days=self.day_strip(image), now=now, table=table,
                    others=fill('<h2>Other versions</h2><p class="tags">{tags}</p>',
                                tags=join(self.tag_link(i) for i in others)) if others else "",
                    api="/api/v1/images/" + quote(image.name, safe="/:"))
        return page(image.short, body, self)

    def day_strip(self, image):
        words = {"same": "no change seen", "changed": "changed", "missing": "tag did not exist",
                 "error": "check failed", "gap": "not checked", "waiting": "not checked yet"}
        days = image.day_list(self.today)
        shown = days[-SHOWN_DAYS:]
        unsure = image.days_without_answer(self.today)
        cells = join(fill('<li class="{result}" title="{day}: {words}"><span class="hidden">{day}: {words}</span></li>',
                          result=result, day=show_day(day), words=words[result]) for day, result in shown)
        used = [r for r in words if r in {result for _, result in shown}]
        key = join(fill('<span><i class="{r}"></i>{words}</span> ', r=r, words=words[r]) for r in used)
        gaps = "Every day has an answer."
        if unsure:
            listed = ", ".join(show_day(d) for d in unsure[-10:])
            gaps = f"{many(len(unsure), 'day')} without an answer: {'the last 10 are ' if len(unsure) > 10 else ''}{listed}."
        elif len(days) == 1 and days[0][0] == self.today.isoformat():
            gaps = "This is the first day."
        elif days[-1][0] == self.today.isoformat() and days[-1][1] in ("error", "waiting"):
            gaps = "Every day before today has an answer."
        return fill('<h2>Day by day{part}</h2><ol class="days">{cells}</ol><p class="key" aria-hidden="true">{key}</p>'
                    '<p>{gaps}</p>', part=f", last {SHOWN_DAYS} days" if len(days) > SHOWN_DAYS else "",
                    cells=cells, key=key, gaps=gaps)

    def all_changes(self):
        """Newest first: changes with an explanation, and those that nobody has looked into yet."""
        open_ones = [c for c in self.history.changes if (c["image"], c["noticed"]) not in self.explained.saved]
        return sorted(self.explained.all + open_ones, key=lambda c: c["noticed"], reverse=True)

    def show_changes(self, changes):
        return join(inside_list([c]) if "headline" in c else change_list(self.history, [c]) for c in changes)

    def changes(self, query):
        h = self.history
        number = whole_number(query.get("page", "1"), 1, 10 ** 6)
        if number is None:
            return self.not_found("This page does not exist")
        start = (number - 1) * PAGE_SIZE
        everything = self.all_changes()
        shown = everything[start:start + PAGE_SIZE]
        if number > 1 and not shown:
            return self.not_found("This page does not exist")
        if shown:
            content = self.show_changes(shown)
        elif len(h.recordings) > 1:
            content = fill("<p>We compared {runs} recordings since {since} and found no change.</p>", runs=len(h.recordings), since=show_day(h.recordings[0]))
        else:
            content = Safe("<p>A change can be seen from the second recording on.</p>")
        newer = fill('<a href="/changes?page={n}">Newer</a> ', n=number - 1) if number > 1 else ""
        older = (fill('<a href="/changes?page={n}">Older</a>', n=number + 1)
                 if len(everything) > start + PAGE_SIZE else "")
        others = len(self.explained.all) - len(self.explained.counted)
        body = fill('<h1>{title}</h1><p>A change alone does not mean an attack. Most are normal rebuilds. '
                    'New changes also come as a feed: <a href="/changes.atom">Atom feed</a>.{others}</p>'
                    '{content}<p class="pages">{newer}{older}</p>',
                    others=f" Changes only for Windows or other processor types, such as ARM: {others:,}. The start page and the reports do not count "
                    "them." if others else "",
                    title=many(len(everything), "change") + " found" if everything else "No changes found yet",
                    content=content, newer=newer, older=older)
        return page("Changes", body, self)

    def feed(self, query):
        """The newest changes as an Atom feed."""
        # A feed reader must not miss changes when one recording finds very many of them.
        week = (self.now - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
        most = max(PAGE_SIZE, sum(c["noticed"] > week for c in self.history.changes))
        entries = join(fill("""<entry><id>{id}</id><title>{name}: {kind}</title><updated>{time}</updated>
<link href="{url}"/><content type="text">Between {before} and {time}. Old: {old}. New: {new}. \
A change alone does not mean an attack. Most changes are normal rebuilds.</content></entry>
""", id=uuid.uuid5(FEED_ID, c["image"] + " " + c["noticed"]).urn, name=self.history.images[c["image"]].short,
                            kind=change_label(c).lower(), time=c["noticed"], before=c["last_seen"],
                            url=self.url + image_url(c["image"]), old=c["old_digest"] or "no such tag",
                            new=c["new_digest"] or "no such tag") for c in self.history.changes[:most])
        updated = self.history.recordings[-1] if self.history.recordings else "2026-12-31T00:00:00Z"
        text = fill("""<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom"><id>{id}</id><title>Version time machine: changes</title>
<updated>{updated}</updated><author><name>Version time machine</name></author>
<link rel="self" href="{url}/changes.atom"/><link href="{url}/changes"/>
{entries}</feed>
""", id=FEED_ID.urn, updated=updated, url=self.url, entries=entries)
        return "200 OK", "application/atom+xml; charset=utf-8", text.encode()

    def check_example(self):
        """An address that works: an old copy if we know one, otherwise any version on the list."""
        known = [c for c in self.explained.counted if c["image"] in self.history.images]
        image = self.history.images[known[0]["image"]] if known else next(iter(self.history.images.values()), None)
        name = image.short if image else "postgres:16.16"
        digest = known[0]["old_digest"] if known else image.digest if image and image.digest else "sha256:" + "0" * 64
        return f"/api/v1/check?image={quote(name, safe='/:')}&digest={digest}"

    def seen_example(self):
        names = sorted(self.clock_checks())
        return "/api/v1/seen/" + names[0] if names else "/api/v1/status"

    def compare_example(self):
        change = next((c for c in self.explained.counted if c["level"] != "unknown"), None)
        if not change:
            return "/api/v1/status"
        name = short_name(change["image"]).rpartition(":")[0]
        return f"/api/v1/compare?image={quote(name, safe='')}&from={change['old_digest']}&to={change['new_digest']}"

    def api_page(self, query):
        example = next(iter(self.history.images), "docker.io/library/postgres:16.16")
        parts = [
            ("One image and its whole history", f"/api/v1/images/{example}",
             "Short names work too, such as postgres:16.16."),
            ("Search", "/api/v1/images?q=postgres",
             "Search by a part of the name or by digest. For one exact version, use the address above. Leave out q to get every image. Use limit (1 to 500) and offset for more."),
            ("Changes, newest first", "/api/v1/changes", "Only changes between our own checks. What we found in Docker's archive "
             "is in the next answer. Use limit (1 to 500) and offset for more."),
            ("What changed inside", "/api/v1/inside", "Packages, security fixes and the reason for each change that we looked into. "
             "Use limit (1 to 500) and offset for more."),
            ("Does my copy miss security fixes?", self.check_example(),
             "Give the version and the digest of your copy. The state is newest, old or unknown. It is also unknown if we no longer "
             "check this version. last_answer is the time when we last saw the newest content. "
             "If status is missing, this version does not exist any more. looked_at is the time when we looked up the security fixes of the "
             "missed changes. Problems that became known later are not in the answer. If complete is false, there can "
             "be more security fixes than we see, for example because the program itself has another version. If the state is old "
             "without missed changes, there is newer content that we have not looked into yet. The answer is for Linux on normal "
             "Intel and AMD computers. For other computers, use check.py with --platform."),
            ("What is between two digests?", self.compare_example(),
             "For robots in pull requests. Ask again while the answer is 202. The marks are older, system, program, settings, "
             "security, packages, nothing and unknown. The answer is for Linux on normal Intel and AMD computers. So the mark nothing "
             "can also mean that only Windows or other processor types, such as ARM, got new content. No mark proves that the program is the same: \"packages\" can also be a new "
             "version of the program itself, and we do not see a change in a file that is in no package list."),
            ("When did a version appear?", self.seen_example(), "The time when we first saw each version of an image. last_checked is "
             "the time of our last look. Newer versions are not in the answer."),
            ("Is the recording healthy?", "/api/v1/status",
             "Shows the newest recording and the results of its checks, the missing days, and saved files that could not be read.")]
        body = fill("""<h1>Use the data in your own programs</h1>
<p>The API is free, read-only and needs no key. Answers are JSON. All times are UTC. New data arrives twice a day, and the
times of new versions about once an hour. So asking more than once an hour gives you nothing new.</p>
{parts}
<section><h2>What the words mean</h2>
<dl><dt><code>periods</code></dt><dd>Times in which every check that worked gave the same answer, oldest first.</dd>
<dt><code>status</code>, <code>digest</code>, <code>last_answer</code></dt><dd>What the last check that worked saw, and
when. If <code>last_checked</code> is later, the checks after it failed.</dd>
<dt><code>last_seen</code>, <code>noticed</code></dt><dd>The last check with the old content and the first check with the
new content. The change happened between them.</dd>
<dt><code>kind</code></dt><dd><code>changed</code>, <code>removed</code>, <code>returned</code> or
<code>appeared</code>. For a tag that returned, compare <code>last_digest</code> with <code>new_digest</code> to see
if the content is different.</dd>
<dt><code>days_without_answer</code></dt><dd>Days on which nothing certain is known. A change can hide there.</dd></dl>
<p>The answers about security fixes contain data of other projects and are under CC BY-SA 4.0. Name the sources if you
publish them again: <a href="{source}/blob/main/data/LICENSE">all licences and links</a>.</p>
<p>For the full raw data, copy the <a href="{source}/tree/main/data/daily">daily files from GitHub</a>.</p></section>""",
                    source=SOURCE, parts=join(fill(
                        '<section><h2>{title}</h2><pre tabindex="0">curl "{url}{path}"</pre><p>{text} '
                        '<a href="{path}">Try it</a></p></section>', title=title, url=self.url, path=path, text=text)
                        for title, path, text in parts))
        return page("API", body, self)

    def not_found(self, title="This page does not exist", text=""):
        body = fill('<h1>{title}</h1>{text}<p>Search for an image, or go to the <a href="/">start page</a>.</p>',
                    title=title, text=fill('<p><code>{t}</code></p><p><a href="/search?{q}">Show similar names</a></p>',
                                           t=text[:MAX_QUERY], q=urlencode({"q": text[:MAX_QUERY]})) if text else "")
        return page("Not found", body, self, "404 Not Found")

    # ----- API -----

    def api_image(self, name):
        name = name.partition("@")[0]
        image = self.history.find(name)
        if not image:
            return as_json({"error": "No version with exactly this name is on our list. "
                            "Use a name with a tag, or search with /api/v1/images?q=", "image": full_name(name)[:MAX_QUERY]},
                           "404 Not Found")
        return as_json({**self.summary(image), "checks": image.counts, "changes": image.changes,
                        "periods": image.periods, "days_without_answer": image.days_without_answer(self.today)})

    def summary(self, image):
        return {"image": image.name, "short_name": image.short, "status": image.status, "digest": image.digest,
                "change_count": len(image.changes), "first_checked": image.first_checked,
                "last_checked": image.last_checked, "last_answer": image.last_answer,
                "still_checked": image.watched, "url": self.url + image_url(image.name)}

    def api_images(self, query):
        text = self.history.clean(query.get("q", "")[:MAX_PASTE])[:MAX_QUERY]
        found = self.history.search(text) if text else list(self.history.images.values())
        return self.api_list("images", found, query, self.summary)

    def api_changes(self, query):
        return self.api_list("changes", self.history.changes, query, lambda change: change)

    def api_inside(self, query):
        return self.api_list("inside", self.explained.all, query, lambda change: change)

    def api_one_inside(self, name):
        change = self.explained.by_id.get(name)
        return as_json(change) if change else as_json({"error": "We do not know this change. See /api/v1/inside."}, "404 Not Found")

    def api_compare(self, query):
        """For robots: ask until the state is "done". The marks say what kind of change it is."""
        answer = self.find_comparison(query)
        if answer["state"] == "saved":
            changes = answer["changes"]
            marks = {m for c in changes for m in c.get("marks", [c["level"]])}
            answer = {"state": "done", "marks": sorted(marks - {"nothing"} or marks),  # "nothing" is only right if it is alone
                      "fixed": missing_fixes(changes), "changes": changes}
        elif answer["state"] == "done":
            result = answer["result"]
            answer = {"state": "done", "marks": result.get("marks", []), "fixed": result.get("fixes") or [], "changes": [result]}
        code = {"done": "200 OK", "working": "202 Accepted", "refused": "400 Bad Request", "busy": "503 Service Unavailable"}
        return as_json(answer, code.get(answer["state"], "502 Bad Gateway"))

    def api_check(self, query):
        """Does this copy miss security fixes? The answer comes from the saved changes only."""
        name, digest = query.get("image", "").partition("@")[0][:MAX_QUERY], query.get("digest", "")
        image = self.history.find(name) if name else None
        if not image or not inside.DIGEST.fullmatch(digest):
            return as_json({"error": "Use image=postgres:16.16 and digest=sha256:... with a version from our list."},
                           "400 Bad Request" if image or not name else "404 Not Found")
        state, missed, complete = self.about_copy(image, digest)
        return as_json({"image": image.name, "digest": digest, "platform": "linux/amd64", "status": image.status,
                        "last_answer": image.last_found, "state": state, "complete": complete, "looked_at": looked_at(missed),
                        "missing_fixes": missing_fixes(missed), "missed_changes": [
                            {key: c[key] for key in ("id", "noticed", "level", "headline")} for c in missed]})

    def api_list(self, name, items, query, show):
        limit = whole_number(query.get("limit", "100"), 1, 500)
        offset = whole_number(query.get("offset", "0"), 0, 10 ** 9)
        if limit is None or offset is None:
            return as_json({"error": "limit must be 1 to 500, and offset must be 0 or more."}, "400 Bad Request")
        return as_json({"total": len(items), "limit": limit, "offset": offset,
                        name: [show(item) for item in items[offset:offset + limit]]})

    def api_status(self, query):
        h = self.history
        return as_json({
            "recordings": len(h.recordings), "first_recording": h.recordings[0] if h.recordings else None,
            "last_recording": h.recordings[-1] if h.recordings else None, "late": h.is_late(self.now),
            "last_recording_checks": self.newest_checks(),
            "images": len(h.images), "images_changed": sum(i.changed for i in h.images.values()),
            "changes": len(h.changes), "missing_days": h.missing_days(self.today), "damaged_files": h.damaged + self.explained.damaged})

    def health(self, query):
        good = bool(self.history.recordings)
        return "200 OK" if good else "503 Service Unavailable", TEXT, b"ok\n" if good else b"no data\n"

    def metrics(self, query):
        """Numbers for Prometheus: is the collection healthy, and is the website?"""
        h = self.history
        numbers = [
            ("vtm_recordings", "gauge", "Recordings that were loaded.", {"": len(h.recordings)}),
            ("vtm_last_recording_timestamp_seconds", "gauge", "Start of the newest recording. 0 means none.",
             {"": int(parse_time(h.recordings[-1]).timestamp()) if h.recordings else 0}),
            ("vtm_last_recording_checks", "gauge", "Results of the newest recording.",
             {f'{{result="{result}"}}': number for result, number in self.newest_checks().items()}),
            ("vtm_changes", "gauge", "Changes in the whole history.", {"": len(h.changes)}),
            ("vtm_missing_days", "gauge", "Days without any usable recording.", {"": len(h.missing_days(self.today))}),
            ("vtm_explained_changes", "gauge", "Changes that we looked into.", {"": len(self.explained.all)}),
            ("vtm_clock_images", "gauge", "Images whose new versions we write down.", {"": len(self.clock_checks())}),
            ("vtm_clock_last_check_timestamp_seconds", "gauge", "Newest check for new versions. 0 means none.",
             {"": max((int(parse_time(t).timestamp()) for t in self.clock_checks().values()), default=0)}),
            ("vtm_clock_oldest_check_timestamp_seconds", "gauge", "Last check of the image that waits longest. 0 means none.",
             {"": min((int(parse_time(t).timestamp()) for t in self.clock_checks().values()), default=0)}),
            ("vtm_damaged_files", "gauge", "Saved files that could not be read.", {"": len(h.damaged) + len(self.explained.damaged)})]
        return "200 OK", "text/plain; version=0.0.4; charset=utf-8", write_metrics(numbers + self.visits.numbers())

    # ----- choosing the page -----

    def answer(self, path, query):
        pages = {"/": self.home, "/search": self.search, "/changes": self.changes, "/changes.atom": self.feed,
                 "/api": self.api_page, "/api/v1/images": self.api_images, "/api/v1/changes": self.api_changes,
                 "/api/v1/status": self.api_status, "/healthz": self.health, "/metrics": self.metrics,
                 "/api/v1/inside": self.api_inside, "/api/v1/check": self.api_check,
                 "/compare": self.compare, "/api/v1/compare": self.api_compare, "/renovate": self.renovate}
        if path in pages:
            return pages[path](query)
        if path.startswith("/image/"):
            return self.image(path[len("/image/"):], query)
        for start, show in (("/seen/", self.seen), ("/api/v1/seen/", self.api_seen)):
            if path.startswith(start):
                return show(path[len(start):])
        if path.startswith("/inside/"):
            return self.inside(path[len("/inside/"):])
        if path.startswith("/api/v1/inside/"):
            return self.api_one_inside(path[len("/api/v1/inside/"):])
        if path.startswith("/api/v1/images/"):
            return self.api_image(path[len("/api/v1/images/"):])
        if path == "/style.css":
            return "200 OK", "text/css; charset=utf-8", STYLE
        if path in ("/icon.svg", "/favicon.ico"):
            return "200 OK", "image/svg+xml", ICON
        if path.startswith("/api/"):
            return as_json({"error": "This address does not exist. See /api."}, "404 Not Found")
        return self.not_found()


class Visits:
    """Count the answers and the time they took. Nothing about the visitors is kept."""

    def __init__(self):
        self.lock = threading.Lock()
        self.codes = {"200": 0, "500": 0}  # start at 0, so that the first error is seen as a rise
        self.seconds = 0.0

    def add(self, code, seconds):
        with self.lock:
            self.codes[code] = self.codes.get(code, 0) + 1
            self.seconds += seconds

    def numbers(self):
        with self.lock:
            codes, seconds = dict(self.codes), self.seconds
        return [("vtm_answers_total", "counter", "Answers by status code, without health checks.",
                 {f'{{code="{code}"}}': number for code, number in sorted(codes.items())}),
                ("vtm_answer_seconds_total", "counter", "Time spent on these answers.", {"": round(seconds, 6)})]


def write_metrics(numbers):
    """Write numbers in the text format of Prometheus."""
    lines = []
    for name, kind, text, values in numbers:
        lines += [f"# HELP {name} {text}", f"# TYPE {name} {kind}"]
        lines += [f"{name}{labels} {value}" for labels, value in values.items()]
    return ("\n".join(lines) + "\n").encode()


def looked_at(changes):
    """When did we look up the security fixes of these changes? The oldest time counts, because we do not look again."""
    return min((c["looked_at"] for c in changes if c.get("looked_at")), default=None)


def sees_all(changes):
    """Do we see every security fix in these changes?"""
    gone = set()
    for group in (group for change in changes for group in change.get("groups") or []):
        if group["kind"] == "added" and gone.intersection(group["packages"]):
            return False  # it went away and came back with another version. No change shows the fixes between the two
        if group["kind"] == "removed":
            gone.update(group["packages"])
    # If one of several changes brought older packages, we cannot add up the fixes exactly.
    return all(explain.complete(c.get("marks", ["unknown"]), c.get("groups") or []) for c in changes) and not (
        len(changes) > 1 and any("older" in c.get("marks", ()) for c in changes))


def whole_number(text, least, most):
    if not (text.isascii() and text.isdigit() and len(text) < 12):
        return None
    return int(text) if least <= int(text) <= most else None


def as_json(data, code="200 OK"):
    return code, "application/json; charset=utf-8", (json.dumps(data, indent=2) + "\n").encode()


def redirect(url):
    return "302 Found", TEXT, url.encode()  # app() copies the address into the Location header


def create_app(data=None, url=None, now=lambda: datetime.now(timezone.utc), check_every=30, looker=None):
    """Make the web application. The settings can also come from the environment."""
    folder = pathlib.Path(data or os.environ.get("VTM_DATA") or HERE / "data")
    site_url = (url or os.environ.get("VTM_URL") or "http://127.0.0.1:8321").rstrip("/")
    looker = (looker or os.environ.get("VTM_LOOKER") or "").rstrip("/") or None
    store, visits, saved = Store(folder / "daily", check_every), Visits(), ExplanationStore(folder / "inside", check_every)

    def app(environ, start_response):
        started = time.perf_counter()
        method = environ["REQUEST_METHOD"]
        path = environ.get("PATH_INFO", "").encode("latin-1").decode("utf-8", "replace") or "/"
        if method not in ("GET", "HEAD"):
            start_response("405 Method Not Allowed", HEADERS + [
                ("Allow", "GET, HEAD"), ("Content-Type", TEXT), ("Content-Length", "0")])
            return [b""]
        try:
            query = {k: v[0] for k, v in parse_qs(environ.get("QUERY_STRING", ""), max_num_fields=20).items()}
        except ValueError:
            query = {}
        try:
            code, kind, body = Site(store.current(), now(), site_url, visits, saved.current(), looker, folder).answer(path, query)
        except Exception:  # show visitors a short message and keep the details in the log
            traceback.print_exc(file=sys.stderr)
            code, kind, body = "500 Internal Server Error", TEXT, b"Something went wrong.\n"
        headers = HEADERS + [("Content-Type", kind), ("Content-Length", str(len(body)))]
        if code.startswith("302"):
            headers.append(("Location", body.decode()))
        if code.startswith("200"):
            age = 86400 if path in ("/style.css", "/icon.svg", "/favicon.ico") else 0 if path in UNCOUNTED else 60
            headers.append(("Cache-Control", f"public, max-age={age}" if age else "no-store"))
        if path.startswith("/api/") or path == "/changes.atom":
            headers.append(("Access-Control-Allow-Origin", "*"))
        if path not in UNCOUNTED:
            visits.add(code[:3], time.perf_counter() - started)
        start_response(code, headers)
        return [b"" if method == "HEAD" else body]

    app.store = store
    return app


class Server(ThreadingMixIn, WSGIServer):
    daemon_threads = True


class Handler(WSGIRequestHandler):
    timeout = 20


def main():
    parser = argparse.ArgumentParser(description="Show the recorded history as a website.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8321)
    parser.add_argument("--data", type=pathlib.Path, default=HERE / "data")
    parser.add_argument("--url", help="the public address, for example https://example.dev")
    parser.add_argument("--looker", help="the address of looker.py, for example http://127.0.0.1:8322")
    args = parser.parse_args()
    app = create_app(args.data, args.url or f"http://{args.host}:{args.port}", looker=args.looker)
    print(f"Open http://{args.host}:{args.port} (stop with Ctrl+C)")
    with make_server(args.host, args.port, app, Server, Handler) as server:
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()

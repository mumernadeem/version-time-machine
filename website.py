#!/usr/bin/env python3
"""Show the recorded history as a website and a JSON API.

    python3 website.py                   open http://127.0.0.1:8321 to see it
    gunicorn "website:create_app()"      run it on a server

It only reads the files in data/daily. The recorder does not need it, so if the
website stops, the recording goes on. It needs Python 3.9 or newer and no other
packages. Gunicorn is needed only on a server.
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
import uuid
from datetime import date, datetime, timedelta, timezone
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs, quote, urlencode
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

from history import Store, full_name, parse_time, split_query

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


def page(title, body, site, code="200 OK", search=True):
    document = fill("""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}{name}</title>
<meta name="description" content="A public record of which content popular container image versions point to, checked twice a day.">
<link rel="stylesheet" href="{style}">
<link rel="icon" href="/icon.svg" type="image/svg+xml">
<link rel="alternate" type="application/atom+xml" title="Changes" href="/changes.atom">
</head>
<body>
<a class="skip" href="#main">Skip to the content</a>
<header><nav aria-label="Main"><a class="name" href="/">Version time machine</a>
<a href="/changes">Changes</a> <a href="/api">API</a> <a href="{source}">Source</a></nav>{search}</header>
<main id="main">
{late}{body}
</main>
<footer><p>{status} <a href="{source}/tree/main/reports">Read the reports</a></p>
<p>Free and open source. Not connected with Docker, GitHub, Quay or the Kubernetes project.</p></footer>
</body>
</html>
""", title=title, name="" if title == NAME else f" - {NAME}", style=STYLE_URL, source=SOURCE, search=search_form() if search else Safe(""),
        late=site.late_notice(), body=body, status=site.status_line())
    return code, "text/html; charset=utf-8", document.encode()


# ---------- the website ----------

class Site:
    """One request. It keeps the same history from start to end."""

    def __init__(self, history, now, url, visits):
        self.history, self.now, self.url, self.visits = history, now, url, visits
        self.today = now.date()

    def status_line(self):
        h = self.history
        if not h.recordings:
            return "Nothing has been recorded yet."
        gaps = len(h.missing_days(self.today))
        return join([many(len(h.recordings), "recording"), " since ", show_day(h.recordings[0]), ". Newest: ",
                     show_time(h.recordings[-1]), f". Days without a recording: {gaps}."])

    def late_notice(self):
        if not self.history.is_late(self.now):
            return Safe("")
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
        recent = (fill('<section><h2>Newest changes</h2>{list}<p><a href="/changes">See every change</a></p></section>',
                       list=change_list(h, h.changes[:5])) if h.changes else Safe(""))
        rows = [fill('<li><h3>{name} <small>{registry}</small></h3><p>{tags}</p></li>',
                     name=images[0].short.rsplit(":", 1)[0],
                     registry=REGISTRIES.get(images[0].registry, images[0].registry),
                     tags=join(self.tag_link(i) for i in images)) for images in h.repositories().values()]
        body = fill("""<h1>{title}</h1>
<p class="lead">A version such as <code>postgres:16.16</code> is only a name. Its owner can put different content
behind it at any time. We write down what is behind {count} names twice a day, so you can look back.</p>
{form}
{recent}
<section><h2>All versions</h2>
<p>Orange means that the content changed or the tag was removed. Choose a version to see its history.</p>
<ul class="all">{rows}</ul></section>
<section class="how"><h2>How to read this</h2>
<ul><li><strong>A change alone does not mean an attack.</strong> Most changes are normal rebuilds, for example with
security fixes. We cannot see why something changed.</li>
<li><strong>Times are a range.</strong> We know only that the content changed between two checks.</li>
<li><strong>A digest is a fingerprint.</strong> It covers the content for all processor types, so a change for one of
them changes the digest.</li>
<li><strong>Gaps stay visible.</strong> If a check failed or a day is missing, we say so. We never guess.</li></ul></section>""",
                    title=title, count=f"{len(now):,}", form=search_form(big=True), recent=recent, rows=join(rows))
        return page(NAME, body, self, search=False)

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

    def image(self, name):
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
{days}{now}{table}{others}
<p><a href="{api}">The same data as JSON</a></p>""", name=image.short,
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

    def changes(self, query):
        h = self.history
        number = whole_number(query.get("page", "1"), 1, 10 ** 6)
        if number is None:
            return self.not_found("This page does not exist")
        start = (number - 1) * PAGE_SIZE
        shown = h.changes[start:start + PAGE_SIZE]
        if number > 1 and not shown:
            return self.not_found("This page does not exist")
        if shown:
            content = change_list(h, shown)
        elif len(h.recordings) > 1:
            content = fill("<p>We compared {runs} recordings since {since} and found no change.</p>", runs=len(h.recordings), since=show_day(h.recordings[0]))
        else:
            content = Safe("<p>A change can be seen from the second recording on.</p>")
        newer = fill('<a href="/changes?page={n}">Newer</a> ', n=number - 1) if number > 1 else ""
        older = (fill('<a href="/changes?page={n}">Older</a>', n=number + 1)
                 if len(h.changes) > start + PAGE_SIZE else "")
        body = fill('<h1>{title}</h1><p>A change alone does not mean an attack. Most are normal rebuilds. '
                    'Follow this list in a feed reader: <a href="/changes.atom">Atom feed</a>.</p>'
                    '{content}<p class="pages">{newer}{older}</p>',
                    title=many(len(h.changes), "change") + " found" if h.changes else "No changes found yet",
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

    def api_page(self, query):
        example = next(iter(self.history.images), "docker.io/library/postgres:16.16")
        parts = [
            ("One image and its whole history", f"/api/v1/images/{example}",
             "Short names work too, such as postgres:16.16."),
            ("Search", "/api/v1/images?q=postgres",
             "Search by a part of the name or by digest. For one exact version, use the address above. Leave out q to get every image. Use limit (1 to 500) and offset for more."),
            ("Changes, newest first", "/api/v1/changes", "Use limit (1 to 500) and offset for more."),
            ("Is the recording healthy?", "/api/v1/status",
             "Shows the newest recording, the missing days and files that could not be read.")]
        body = fill("""<h1>Use the data in your own programs</h1>
<p>The API is free, read-only and needs no key. Answers are JSON. All times are UTC. New data arrives twice a day, so
asking more than once an hour gives you nothing new.</p>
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
            "images": len(h.images), "images_changed": sum(i.changed for i in h.images.values()),
            "changes": len(h.changes), "missing_days": h.missing_days(self.today), "damaged_files": h.damaged})

    def health(self, query):
        good = bool(self.history.recordings)
        return "200 OK" if good else "503 Service Unavailable", TEXT, b"ok\n" if good else b"no data\n"

    def metrics(self, query):
        """Numbers for Prometheus: is the collection healthy, and is the website?"""
        h = self.history
        checks = {"found": 0, "missing": 0, "error": 0}
        for image in h.images.values():
            if image.watched:  # it was part of the newest recording
                checks[image.status if image.last_answer == image.last_checked else "error"] += 1
        numbers = [
            ("vtm_recordings", "gauge", "Recordings that were loaded.", {"": len(h.recordings)}),
            ("vtm_last_recording_timestamp_seconds", "gauge", "Start of the newest recording. 0 means none.",
             {"": int(parse_time(h.recordings[-1]).timestamp()) if h.recordings else 0}),
            ("vtm_last_recording_checks", "gauge", "Results of the newest recording.",
             {f'{{result="{result}"}}': number for result, number in checks.items()}),
            ("vtm_changes", "gauge", "Changes in the whole history.", {"": len(h.changes)}),
            ("vtm_missing_days", "gauge", "Days without any usable recording.", {"": len(h.missing_days(self.today))}),
            ("vtm_damaged_files", "gauge", "Recordings that could not be read.", {"": len(h.damaged)})]
        return "200 OK", "text/plain; version=0.0.4; charset=utf-8", write_metrics(numbers + self.visits.numbers())

    # ----- choosing the page -----

    def answer(self, path, query):
        pages = {"/": self.home, "/search": self.search, "/changes": self.changes, "/changes.atom": self.feed,
                 "/api": self.api_page, "/api/v1/images": self.api_images, "/api/v1/changes": self.api_changes,
                 "/api/v1/status": self.api_status, "/healthz": self.health, "/metrics": self.metrics}
        if path in pages:
            return pages[path](query)
        if path.startswith("/image/"):
            return self.image(path[len("/image/"):])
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


def whole_number(text, least, most):
    if not (text.isascii() and text.isdigit() and len(text) < 12):
        return None
    return int(text) if least <= int(text) <= most else None


def as_json(data, code="200 OK"):
    return code, "application/json; charset=utf-8", (json.dumps(data, indent=2) + "\n").encode()


def redirect(url):
    return "302 Found", TEXT, url.encode()  # app() copies the address into the Location header


def create_app(data=None, url=None, now=lambda: datetime.now(timezone.utc), check_every=30):
    """Make the web application. The settings can also come from the environment."""
    folder = pathlib.Path(data or os.environ.get("VTM_DATA") or HERE / "data") / "daily"
    site_url = (url or os.environ.get("VTM_URL") or "http://127.0.0.1:8321").rstrip("/")
    store, visits = Store(folder, check_every), Visits()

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
            code, kind, body = Site(store.current(), now(), site_url, visits).answer(path, query)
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
    args = parser.parse_args()
    app = create_app(args.data, args.url or f"http://{args.host}:{args.port}")
    print(f"Open http://{args.host}:{args.port} (stop with Ctrl+C)")
    with make_server(args.host, args.port, app, Server, Handler) as server:
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()

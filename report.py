#!/usr/bin/env python3
"""Write the monthly report about what was inside the silent changes.

    python3 report.py 2026-12 > reports/2026-12-inside.md

Every number comes from the files in data/inside. Read the text before you
publish it, and add one or two stories in your own words.
"""
import argparse
import pathlib
import re
import sys
from datetime import date

import describe
import explain
import explanations
from first_seen import SITE
from history import short_name

HERE = pathlib.Path(__file__).resolve().parent
WHAT = {"security": "security fixes", "older": "older parts than before", "system": "another release of the system",
        "program": "another version of a program inside",
        "settings": "changed settings", "packages": "only ordinary changes", "nothing": "same packages and settings",
        "unknown": "only partly visible"}
SAME = {"sqlite3": "sqlite"}  # Debian and Ubuntu use another name for the same program


def problems(change):
    return {fix["id"] for fix in change.get("fixes") or [] if fix["id"]}


def numbers(changes):
    """All numbers of the report, so that the tests can check them."""
    versions, packages = {}, {}
    for change in changes:
        version = versions.setdefault(change["image"], {"changes": 0, "problems": set(), "marks": set()})
        version["changes"] += 1
        version["problems"] |= problems(change)
        version["marks"] |= set(change["marks"])
        for fix in change.get("fixes") or []:
            if fix["id"]:
                found, images = packages.setdefault(SAME.get(fix["package"], fix["package"]), (set(), set()))
                found.add(fix["id"])
                images.add(change["image"])
    return {"versions": versions, "packages": packages,
            "with_fixes": sum(bool(problems(c)) for c in changes),
            "problems": set().union(*(problems(c) for c in changes)) if changes else set(),
            "attacked": {f["id"] for c in changes for f in c.get("fixes") or [] if f["attacked"]},
            "marks": {mark: sum(mark in c["marks"] for c in changes) for mark in WHAT},
            "archive": sum(c["source"] == "docker-archive" for c in changes)}


def write(month, changes, notes="", left_out=0, own="", waiting=""):
    n = numbers(changes)
    name = f"{date.fromisoformat(month + '-01'):%B %Y}"
    fixed = [v for v in n["versions"].values() if v["problems"]]
    most = max(len(v["problems"]) for v in n["versions"].values())
    not_opened = ", but not for changes from Docker's archive" if n["archive"] else ""
    biggest = " and ".join(f"`{short_name(image)}`" for image, v in sorted(n["versions"].items()) if len(v["problems"]) == most)
    lines = [
        f"# {name}: what was inside the silent updates?", "",
        "An image such as `postgres:16.16` can get new content while its version number stays the same. We checked "
        f"{explain.many(len(changes), 'such change')} of {explain.many(len(n['versions']), 'version')} from our list.", "",
        f"**At least {n['with_fixes']} of the {len(changes)} changes brought known security fixes.** The updated packages are listed "
        f"as fixing {len(n['problems'])} different security problems (CVE numbers). The version numbers did not show any of this.", "",
        "That is mostly good news. Docker [promises](https://github.com/docker-library/official-images#library-definition-files) to "
        "build its official images again for security fixes. But a copy from before the change stays old. Kubernetes "
        "[keeps a copy that it already has](https://kubernetes.io/docs/concepts/containers/images/#image-pull-policy) "
        "unless you tell it something else, and so does `docker run`. You see the difference only with a tool, or if you compare "
        "the digests.", "", *([notes.strip(), ""] if notes else []),
        "## The numbers", "", "| What the change brought | Changes |", "| --- | --- |"]
    lines += [f"| {text[0].upper() + text[1:]} | {n['marks'][mark]} |" for mark, text in WHAT.items() if n["marks"][mark]]
    lines += ["", "One change can be in more than one row.", "",
              f"{len(fixed)} of the {len(n['versions'])} versions got at least one security fix. The most: "
              f"{explain.many(most, 'listed problem')} in {biggest}, without a new version number.", "",
              (f"Criminals already use {len(n['attacked'])} of these problems, according to CISA." if n["attacked"] else
               "None of these problems was on CISA's list of problems that criminals already use when we looked."), ""]
    systems = [c for c in changes if "system" in c["marks"]]
    if systems:
        lines += ["## Another release of the system, the same number", "", "| Version | First seen (UTC) | What changed |", "| --- | --- | --- |"]
        lines += [f"| [`{short_name(c['image'])}`]({SITE}/inside/{c['id']}) | {c['noticed'][:10]} | {first_sentence(c['headline'])} |"
                  for c in systems]
        lines += ["", "System libraries are replaced in such a change, so it can surprise you after an update. Some makers also publish names with "
                  "the release in them, such as `5.3.20-alpine3.25`. Those do not jump to another release.", ""]
    others = [c for c in changes if {"program", "settings"} & set(c["marks"])]
    if others:
        lines += ["## Another program or other settings", "", "| Version | First seen (UTC) | What changed |", "| --- | --- | --- |"]
        lines += [f"| [`{short_name(c['image'])}`]({SITE}/inside/{c['id']}) | {c['noticed'][:10]} | {only_programs(c['headline'])} |"
                  for c in others]
        lines += ["", "We look up security fixes only for packages of the system. So these can be security updates that we did not count.", ""]
    lines += ["## Where the fixes were", "", "| Package | Listed problems | In how many versions |", "| --- | --- | --- |"]
    top = sorted(n["packages"].items(), key=lambda item: (-len(item[1][0]), item[0]))[:10]
    lines += [f"| {package} | {len(found)} | {len(images)} |" for package, (found, images) in top]
    lines += ["", "## All versions", "", "| Version | Changes | Listed problems | What the changes brought |", "| --- | --- | --- | --- |"]
    for image, version in sorted(n["versions"].items(), key=lambda item: (-len(item[1]["problems"]), item[0])):
        what = ", ".join(WHAT[mark] for mark in WHAT if mark in version["marks"])
        lines.append(f"| `{short_name(image)}` | {version['changes']} | {len(version['problems']) or '-'} | {what} |")
    lines += ["", "## How we counted", "",
              "- We compared the package lists (SBOM) that are published with each image, for `linux/amd64`. " + (
                  "We did not open an image." if n["archive"] == len(changes) else
                  f"If an image has no list, we read the packages from the image itself{not_opened}."),
              *([f"- We left out changes that brought nothing new for Linux on normal Intel and AMD computers: {left_out}. They were only "
                 "for Windows or for other processor types, such as ARM, RISC-V or PowerPC."] if left_out else []),
              "- The lists of security problems count whole source packages. Some problems are in a part that an image does not "
              "contain.", "- Many of these changes have the same cause, a new image below them. They are not independent events.",
              "- A security problem counts only if Debian, Ubuntu, Alpine or Red Hat says that the new package version fixed it, "
              "and the old version did not have the fix.",
              "- If the system inside is another release, we count only the problems that the lists of both releases name. There can be more.",
              "- One problem counts once in the total, even if many images had it.",
              "- We left out the Linux kernel. Some images contain its header files, but a container does not run it.",
              (f"- {n['archive']} of the changes come from [Docker's public archive](https://github.com/docker-library/repo-info)"
               + (". The others come from our own recordings." if n["archive"] < len(changes) else ".")) if n["archive"] else
              "- All changes come from our own recordings.",
              *([f"- {own}"] if own else []), *([f"- {waiting}"] if waiting else []), "",
              "## What this does not say", "",
              "- A fixed problem in a package does not prove that anybody could attack your program through it.",
              "- A running container does not change by itself. Only the next download gets the new content.",
              "- These versions are only examples from our list, not all images.", "", "## Sources", "",
              "Debian Security Tracker; Ubuntu OVAL, © Canonical Ltd., CC BY-SA 4.0; Alpine secdb, CC BY-SA 4.0; Red Hat Security "
              "Data, CC BY 4.0; CISA KEV. We selected and combined the data. Links are in [data/LICENSE](../data/LICENSE).", ""]
    return "\n".join(lines)


def only_programs(text):
    """Take the sentences about programs and settings out of a headline."""
    found = re.findall(r"(?:A program inside changed|Settings changed): (.+?)\.(?= [A-Z0-9]|$)", text)
    return "; ".join(found)


def first_sentence(text):
    """The operating system inside changed from Alpine 3.22 to Alpine 3.25. 15 known ... -> the first sentence."""
    for position, char in enumerate(text):
        if char == "." and text[position + 1:position + 2] in (" ", "") and not text[position + 2:position + 3].islower():
            return text[:position].replace("The system inside is a newer release: ", "")
    return text


def main(argv=None):
    parser = argparse.ArgumentParser(description="Write the monthly report.")
    parser.add_argument("month", help="for example 2026-12")
    parser.add_argument("--data", type=pathlib.Path, default=HERE / "data")
    args = parser.parse_args(argv)
    notes = HERE / "reports" / f"{args.month}-notes.md"  # your own words, if there are any
    found = explanations.ExplanationStore(args.data / "inside").current()
    everything = [c for c in reversed(found.all) if c["noticed"].startswith(args.month)]
    changes = [c for c in everything if not explanations.only_others(c)]
    if not changes:
        sys.exit(f"There are no explained changes in {args.month}.")
    days = sorted({date.fromisoformat(path.name[:10]) for path in (args.data / "daily").glob(f"{args.month}-*.csv")})
    own = (f"Our own recordings of this month are from {days[0].day} {days[0]:%B} to {days[-1].day} {days[-1]:%B %Y}. Days without one: "
           f"{(days[-1] - days[0]).days + 1 - len(days)}." if days else "")
    open_ones = sum(c["noticed"].startswith(args.month) and (c["image"], c["noticed"]) not in found.saved for c in describe.recorded_changes(args.data))
    waiting = (f"{explain.many(open_ones, 'more change')} of this month {'is' if open_ones == 1 else 'are'} not in this report, because nobody "
               "has looked inside yet." if open_ones else "")
    if waiting:
        print(waiting, file=sys.stderr)
    text = write(args.month, changes, notes.read_text(encoding="utf-8") if notes.exists() else "", len(everything) - len(changes), own, waiting)
    sys.stdout.buffer.write(text.encode("utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main())

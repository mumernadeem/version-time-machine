"""Turn a comparison of two builds into sentences that everybody can read."""
import re

import inside


def story(change, fixes):
    """Say what changed and why.

    change: the result of inside.compare(). fixes: the result of Fixes.between(), or None if unknown.
    """
    groups = group_packages(change["packages"], fixes or [])
    marks = find_marks(change, fixes)
    return {"level": marks[0], "marks": marks, "headline": headline(change, fixes, groups, marks),
            "reasons": reasons(change), "groups": groups}


def find_marks(change, fixes):
    """Everything that matters about a change, the most important first.

    "packages" alone means: some packages have another version. That can also be the program itself, if it is written in
    Go or Java, for example. "nothing" means: not even that.
    """
    marks = ["older"] if any(p["kind"] == "older" for p in change["packages"]) else []
    if change["system"]:
        marks.append("system")
    if programs(change):
        marks.append("program")
    if [s for s in change.get("settings") or [] if not is_version(s)]:
        marks.append("settings")
    if any(f["id"] for f in fixes or []):
        marks.append("security")
    if change.get("partial"):  # robots must know that there can be more
        return marks + ["unknown"]
    marks = marks or (["packages"] if change["packages"] else ["nothing"])
    # Nobody lists the fixes of this system, or we see only the packages of the system and not the program itself, or a package
    # is inside in several versions and we cannot tell which one became which.
    return marks + ["unknown"] if fixes is None and change["packages"] or change.get("only_system") or change.get("unsure") else marks


def complete(marks, groups):
    """Do we see every security fix in this change? If not, there can be more.

    We look up fixes only for the packages of the system. After a move to another release of the system, we count only the
    problems that the lists of both releases name.
    """
    return not {"program", "system", "unknown"} & set(marks) and all(g["type"] in inside.SYSTEM_TYPES for g in groups)


def is_version(setting):
    return setting["name"].startswith("variable ") and setting["name"].endswith("_VERSION")


def programs(change):
    """The main programs that changed: from the package list, or from a variable such as PG_VERSION."""
    found = [(p["name"], " / ".join(p["old"]), " / ".join(p["new"])) for p in change["packages"] if p["type"] == "program"]
    for setting in change.get("settings") or []:
        name = setting["name"][len("variable "):-len("_VERSION")].lower().replace("_", "-")
        if is_version(setting) and setting["old"] and setting["new"] and name not in {n for n, _, _ in found}:
            found.append((name, setting["old"], setting["new"]))
    return found


def headline(change, fixes, groups, marks):
    numbered = {f["id"]: f for f in fixes or [] if f["id"]}.values()  # one problem can be in two packages
    others = sum(f["id"] is None for f in fixes or [])
    sentences, older = [], [g for g in groups if g["kind"] == "older"]
    if older:
        sentences.append(f"Careful: {many(len(older), 'part')} inside {'is' if len(older) == 1 else 'are'} older than before"
                         f"{'' if len(older) == 1 else ', for example'}: {older[0]['name']} {older[0]['old']} → {older[0]['new']}. "
                         "Old security problems can come back.")
    if change["system"]:
        sentences.append(f"The system inside is {step(**change['system'])}: {change['system']['old']} → {change['system']['new']}.")
    changed = programs(change)
    if changed:
        listed = ", ".join(f"{name} {old or '(new)'} → {new or '(removed)'}" for name, old, new in changed[:3])
        sentences.append(f"A program inside changed: {listed}{' and more' if len(changed) > 3 else ''}.")
    if "settings" in marks:
        names = [s["name"].replace("variable ", "") for s in change["settings"] if not is_version(s)]
        sentences.append(f"Settings changed: {', '.join(names[:3])}{' and more' if len(names) > 3 else ''}.")
    if numbered:
        sentences.append(f"The updated packages contain fixes for {many(len(numbered), 'known security problem')}.")
        attacked = sum(f["attacked"] for f in numbered)
        if attacked:
            sentences.append(f"Criminals already use {attacked} of them." if attacked < len(numbered)
                             else "Criminals already use this." if attacked == 1 else "Criminals already use them.")
        if others:
            sentences.append(f"{many(others, 'more fix', 'more fixes')} {'has' if others == 1 else 'have'} no public number yet.")
    elif others:
        sentences.append(f"The updated packages contain fixes for {many(others, 'security problem')} without a public number.")
    elif change.get("partial"):
        changed_bases = [(b["name"], b["old"], b["new"]) for b in change["bases"] if b["changed"]]
        gone, come = [n for n, _, new in changed_bases if not new], [n for n, old, _ in changed_bases if not old]
        if gone and come:
            sentences.append(f"The image below it changed from {gone[0]} to {come[0]}.")
        sentences.append("We see only a part, because its package list is missing or names only the program itself.")
    elif groups and not sentences:
        kinds = {g["kind"] for g in groups}
        sentences.append(f"{many(len(groups), 'part')} inside {was(len(groups))} {kinds.pop() if len(kinds) == 1 else 'changed'}.")
        if fixes is not None:
            sentences.append("One of them is inside in several versions, so we cannot tell if it brought a security fix." if change.get("unsure") else
                             "None of the updates is a known security fix." if all(g["type"] in inside.SYSTEM_TYPES for g in groups)
                             else "We look up security fixes only for the packages of the system, and we found none.")
    elif not sentences:
        same, rest = (("The list of packages is the same.", "Only files, settings or the build itself changed.")
                      if change.get("settings") is None else
                      ("The packages and the settings are the same.", "Only files or the build itself changed."))
        sentences += [same] if change.get("only_system") else [same, rest]
    if fixes is None and groups:
        sentences.append("We cannot look up security fixes for this system yet.")
    if change.get("only_system"):
        sentences.append("We see only the packages of the system here. Other parts can have changed, too.")
    return " ".join(sentences)


def reasons(change):
    """Say why the image was built again, as far as its build record tells."""
    recipe, bases, result = change["recipe"], [b for b in change["bases"] if b["changed"] and b["new"]], []
    if recipe and recipe["changed"]:
        # A new commit can also be for other images of the same makers, so we do not say that the recipe changed.
        result.append({"text": "It was built from another repository." if recipe["moved"] else
                       "It was built from another commit of its makers' repository." if recipe["old"] != recipe["new"] else
                       "It was built with another recipe.", "link": recipe["link"]})
    for base in bases:
        result.append({"text": f"The image below it, {base['name']}, was updated." if base["old"] else
                       f"The image below it is now {base['name']}.", "link": None})
    if not result and recipe and change["bases"]:
        result.append({"text": "The recipe and the image below it are the same. It was only built again, "
                               "and then the newest packages came in." if change["packages"] else
                       "The recipe and the image below it are the same. It was only built again.", "link": None})
    return result


def group_packages(packages, fixes):
    """Put packages together that come from the same source and changed in the same way.

    glibc, libc6, libc-bin and locales are four packages, but only one update.
    """
    counts, groups = {}, {}
    for fix in fixes:
        counts[fix["package"]] = counts.get(fix["package"], 0) + 1
    for package in packages:
        key = (package["type"], package["kind"], tuple(package["old"]), tuple(package["new"]))
        groups.setdefault(key, []).append(package["name"])
    result = []
    for (kind, change, old, new), names in groups.items():
        # The same version number can be a coincidence, so only system packages are put together.
        for some in [names] if kind in inside.SYSTEM_TYPES else [[name] for name in names]:
            title = max(some, key=lambda name: (counts.get(name, 0), -len(name)))
            result.append({"name": title, "type": kind, "kind": change, "old": " / ".join(old), "new": " / ".join(new),
                           "packages": some, "fixes": sum(counts.get(name, 0) for name in some)})
    return sorted(result, key=lambda g: (-g["fixes"], g["kind"] != "updated", g["name"].lower()))


def short_version(version):
    """Shorten a version for a headline: 1:3.5.10-1~deb13u1 -> 3.5.10"""
    return re.split(r"[-+~]", version.partition(":")[2] or version)[0]


def many(number, word, words=None):
    return f"{number:,} {word if number == 1 else words or word + 's'}"


def step(old, new):
    """Alpine 3.24 and Alpine 3.25 -> a newer release"""
    (name, _, before), (other, _, after) = old.rpartition(" "), new.rpartition(" ")
    before, after = ([int(n) for n in re.findall(r"\d+", version)] for version in (before, after))
    return "another one" if name != other else "a newer release" if before <= after else "an older release"


def was(number):
    return "was" if number == 1 else "were"

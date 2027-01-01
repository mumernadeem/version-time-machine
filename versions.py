"""Compare version numbers the way Debian, Alpine and Red Hat do it.

A wrong comparison would claim a security fix that is not there. That is why
these rules follow the original programs (dpkg, apk and rpm) step by step, and
why the tests use the examples of those programs.
"""
import re
from itertools import zip_longest

APK_SUFFIXES = {"alpha": -4, "beta": -3, "pre": -2, "rc": -1, "cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5}
APK_FIRST = re.compile(r"[0-9]+")
# After the first number, each part has its own shape. The order of the kinds decides when they differ.
APK_PARTS = re.compile(
    r"\.(?P<digit>[0-9]+)|(?P<letter>[a-z])(?![a-z])|_(?P<suffix>alpha|beta|pre|rc|cvs|svn|git|hg|p)(?P<number>[0-9]*)"
    r"|~(?P<hash>[0-9a-f]+)|-r(?P<revision>[0-9]+)$")
APK_RANK = {"digit": 1, "letter": 2, "suffix": 3, "number": 4, "hash": 5, "revision": 6, "end": 7}
RPM_PART = re.compile(r"[0-9]+|[a-zA-Z]+|~|\^")


def compare(kind, first, second):
    """Return -1, 0 or 1. The kind is the package type: "deb", "apk" or "rpm"."""
    return {"deb": compare_deb, "apk": compare_apk, "rpm": compare_rpm}[kind](first, second)


def sign(first, second):
    return (first > second) - (first < second)


# Debian and Ubuntu: https://www.debian.org/doc/debian-policy/ch-controlfields.html#version

def compare_deb(first, second):
    (epoch_a, upstream_a, revision_a), (epoch_b, upstream_b, revision_b) = split_deb(first), split_deb(second)
    return (sign(epoch_a, epoch_b) or compare_deb_part(upstream_a, upstream_b)
            or compare_deb_part(revision_a, revision_b))


def split_deb(version):
    epoch, colon, rest = version.strip().partition(":")
    if not colon:
        epoch, rest = "0", version.strip()
    upstream, dash, revision = rest.rpartition("-")
    if not epoch.isdigit() or not rest:
        raise ValueError(f"not a Debian version: {version!r}")
    return int(epoch), upstream if dash else rest, revision if dash else ""


def deb_order(char):
    if char == "~":
        return -1  # "~" comes before everything, even before the end
    return ord(char) if char.isalpha() else ord(char) + 256


def compare_deb_part(first, second):
    parts = zip_longest(*(re.findall(r"([^0-9]*)([0-9]*)", text) for text in (first, second)), fillvalue=("", ""))
    for (text_a, number_a), (text_b, number_b) in parts:
        for char_a, char_b in zip_longest(map(deb_order, text_a), map(deb_order, text_b), fillvalue=0):
            if char_a != char_b:
                return sign(char_a, char_b)
        if int(number_a or 0) != int(number_b or 0):
            return sign(int(number_a or 0), int(number_b or 0))
    return 0


# Alpine: https://gitlab.alpinelinux.org/alpine/apk-tools/-/blob/master/doc/apk-package.5.scd

def split_apk(version):
    match = APK_FIRST.match(version)
    if not match:
        raise ValueError(f"not an Alpine version: {version!r}")
    parts, position = [("first", match.group())], match.end()
    while position < len(version):
        match = APK_PARTS.match(version, position)
        if not match:
            raise ValueError(f"not an Alpine version: {version!r}")
        parts += [(kind, text) for kind, text in match.groupdict().items() if text]
        position = match.end()
    ranks = [APK_RANK.get(kind, 0) for kind, _ in parts]
    for (kind, _), before, rank in zip(parts[1:], ranks, ranks[1:]):
        # The parts have a fixed order. Only numbers and suffixes can repeat.
        if rank < before and not (kind == "suffix" and before == APK_RANK["number"]) or (
                rank == before and kind not in ("digit", "suffix")):
            raise ValueError(f"not an Alpine version: {version!r}")
    return parts + [("end", "")]


def compare_apk(first, second):
    for (kind_a, text_a), (kind_b, text_b) in zip(split_apk(first), split_apk(second)):
        if kind_a != kind_b:
            # "1.0_rc1" is older than "1.0", but "1.0_p1" is newer.
            if kind_a == "suffix" and APK_SUFFIXES[text_a] < 0:
                return -1
            if kind_b == "suffix" and APK_SUFFIXES[text_b] < 0:
                return 1
            return sign(APK_RANK[kind_b], APK_RANK[kind_a])
        if kind_a == "suffix":
            result = sign(APK_SUFFIXES[text_a], APK_SUFFIXES[text_b])
        elif kind_a in ("letter", "hash", "end") or (kind_a == "digit" and "0" in (text_a[0], text_b[0])):
            result = sign(text_a, text_b)  # numbers with a zero in front count like decimals: 1.05 < 1.1
        else:
            result = sign(int(text_a), int(text_b))
        if result:
            return result
    return 0


# Red Hat and Fedora: https://rpm-software-management.github.io/rpm/man/rpm-version.7

def compare_rpm(first, second):
    (epoch_a, version_a, release_a), (epoch_b, version_b, release_b) = split_rpm(first), split_rpm(second)
    return (sign(epoch_a, epoch_b) or compare_rpm_part(version_a, version_b)
            or (compare_rpm_part(release_a, release_b) if release_a and release_b else 0))


def split_rpm(version):
    epoch, colon, rest = version.strip().partition(":")
    if not colon:
        epoch, rest = "0", version.strip()
    if not epoch.isdigit() or not rest:
        raise ValueError(f"not an RPM version: {version!r}")
    number, _, release = rest.partition("-")
    return int(epoch), number, release


def compare_rpm_part(first, second):
    if first == second:
        return 0
    for a, b in zip_longest(RPM_PART.findall(first), RPM_PART.findall(second)):
        if a == b:
            continue
        if "~" in (a, b):  # "~" comes before everything, even before the end
            return -1 if a == "~" else 1
        if "^" in (a, b):  # "^" comes after the end, but before everything else
            other = b if a == "^" else a
            return (1 if other is None else -1) * (1 if a == "^" else -1)
        if a is None or b is None:
            return -1 if a is None else 1
        if a[0].isdigit() != b[0].isdigit():
            return 1 if a[0].isdigit() else -1  # a number is newer than letters
        result = sign(int(a), int(b)) if a[0].isdigit() else sign(a, b)
        if result:
            return result
    return 0

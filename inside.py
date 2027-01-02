"""Find out what changed inside an image when its version name did not change.

When a modern image is built, two small files are stored next to it: a list of
everything inside (SBOM) and a build record (provenance). This file reads both
for the old and the new content and compares them, without downloading the image.
Only if the makers publish no list, layers.py reads the packages from the image.
Every file is checked against its own fingerprint, so it cannot be changed on the
way.
"""
import hashlib
import itertools
import json
import re
import time
import urllib.error
import urllib.parse
from datetime import datetime

import layers
import recorder
import versions
from history import full_name

INDEX_TYPES = {"application/vnd.oci.image.index.v1+json",
               "application/vnd.docker.distribution.manifest.list.v2+json"}
NOTHING = "no list"  # we know the settings of this build, but not its packages
SPDX = "https://spdx.dev/Document"
PROVENANCE = "https://slsa.dev/provenance/"
MAX_FILE = 30 * 1024 * 1024  # the largest list seen so far has about 20 MB
MOST_BRACKETS = 1_000_000  # in one file. 30 MB with only "[[[" would need 1.5 GB of memory. Real lists have about 8,000 in each MB
MOST_LISTS = 8
BUILT = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d")
PAUSE = 1.0  # Amazon asks for at most one request in a second
KEEP_PULLS = 10  # stop before the last free requests of a registry are used up
# The address of one package. Without re.S, a line break in it would keep us busy for hours.
PURL = re.compile(r"^pkg:([a-z0-9.+-]+)/(?:(.+)/)?([^/@?#]+)(?:@([^?#]*))?(?:\?([^#]*))?(?:#(.*))?$", re.S)
MOST_LETTERS = 2000  # in such an address. Real ones are much shorter
SYSTEM_TYPES = ("deb", "apk", "rpm")
GIT = re.compile(r"^(?:git\+)?https://github\.com/([\w.-]+/[\w.-]+?)(?:\.git)?(?:#|@)([0-9a-f]{40})(?::(.*))?$")
# Packages that only describe the running system or the build. They have no effect in a container.
HEADERS_ONLY = {"linux", "linux-libc-dev", "linux-headers", "kernel-headers"}
SYSTEM_NAMES = {"redhatlinux": "Red Hat", "debian": "Debian", "ubuntu": "Ubuntu", "alpine": "Alpine", "wolfi": "Wolfi"}

# Only public registries. Without this list, a visitor could make us call any computer, also a private one.
REGISTRIES = {"docker.io", "ghcr.io", "quay.io", "registry.k8s.io", "gcr.io", "public.ecr.aws", "mcr.microsoft.com",
              "registry.access.redhat.com", "registry.gitlab.com", "lscr.io", "cgr.dev", "docker.elastic.co", "nvcr.io"}
# Use these two with fullmatch(). With "$", a line break at the end would slip through.
REPOSITORY = re.compile(r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


class NoList(Exception):
    """This image has no package list, so nobody can say what is inside without downloading it."""


def read_repository(image):
    """Return the full name of an image without its version, or raise ValueError with a clear text."""
    name = full_name(image.strip().partition("@")[0])
    registry, _, repository = name.partition("/")
    if ":" in repository:
        repository = repository.partition(":")[0]
    if registry not in REGISTRIES:
        raise ValueError(f"We can read only these registries: {', '.join(sorted(REGISTRIES))}.")
    if len(repository) > 200 or not REPOSITORY.fullmatch(repository):
        raise ValueError("This is not the name of an image.")
    return f"{registry}/{repository}"


def read_question(image, old, new):
    """Check what a visitor sent. Return the full name without a version, or raise ValueError with a clear text."""
    name = read_repository(image)
    if not (DIGEST.fullmatch(old) and DIGEST.fullmatch(new)):
        raise ValueError("Both contents need a full digest: sha256: and 64 letters or numbers.")
    if old == new:
        raise ValueError("Both digests are the same, so nothing changed.")
    return name


class NoneLeft(RuntimeError):
    """The free requests of a registry are used up. They come back by themselves after some hours."""


class Registry:
    """Reads small files from one repository, without a login."""

    def __init__(self, image, opener=recorder.request):
        registry, self.repository, self.tag = recorder.IMAGE.match(image).groups()
        self.host = "registry-1.docker.io" if registry == "docker.io" else registry
        self.scheme = "http" if self.host.startswith("127.0.0.1:") else "https"
        self.opener, self.token, self.pulls_left, self.mirror = opener, None, None, None
        if registry == "docker.io" and self.repository.startswith("library/"):
            # Amazon keeps the same official images. Using it saves Docker's limited free requests. This is safe,
            # because the digest proves that the content is the same.
            self.mirror = Registry(f"public.ecr.aws/docker/{self.repository}:{self.tag}", opener)

    def get(self, kind, name, method="GET"):
        url = f"{self.scheme}://{self.host}/v2/{self.repository}/{kind}/{name}"
        for second_try in (False, True):
            try:
                with recorder.with_retries(lambda: self.opener(url, method, self.token)) as answer:
                    left = answer.headers.get("ratelimit-remaining", "").split(";")[0]
                    if left.isdigit():
                        self.pulls_left = int(left)
                    body = b"" if method == "HEAD" else answer.read(MAX_FILE + 1)
                    return body, answer.headers
            except urllib.error.HTTPError as err:
                if err.code != 401 or second_try:
                    raise
                self.token = recorder.get_token(err.headers.get("WWW-Authenticate", ""))

    def open(self, kind, digest):
        """Open a large file. The caller must check its content."""
        url = f"{self.scheme}://{self.host}/v2/{self.repository}/{kind}/{digest}"
        for second_try in (False, True):
            try:
                return recorder.with_retries(lambda: self.opener(url, "GET", self.token))
            except urllib.error.HTTPError as err:
                if err.code != 401 or second_try:
                    raise
                self.token = recorder.get_token(err.headers.get("WWW-Authenticate", ""))

    def current_digest(self):
        """Ask which content the tag has now. This does not count as a download."""
        digest = self.get("manifests", self.tag, "HEAD")[1].get("Docker-Content-Digest", "")
        if not DIGEST.fullmatch(digest):
            raise ValueError("the registry sent no valid digest")
        return digest

    def read(self, kind, digest):
        """Read a JSON file by its fingerprint and refuse it if the content does not match."""
        if not DIGEST.fullmatch(digest):
            raise ValueError(f"not a digest: {digest!r}")
        if self.mirror:
            try:
                return self.mirror.read(kind, digest)
            except (OSError, ValueError):
                pass  # Amazon does not have it, so ask Docker
        if self.host == "public.ecr.aws":
            time.sleep(PAUSE)
        if kind == "manifests":
            if self.pulls_left is None and self.host == "registry-1.docker.io":
                self.pulls_left = float("inf")  # some images have no limit. Then the answer says nothing about it
                try:
                    self.get(kind, digest, "HEAD")  # this is free, and the answer says how many free requests are left
                except urllib.error.HTTPError as err:
                    if err.code == 429 or err.code >= 500:
                        raise
                    # Docker refused only this question. The real one comes now, and its answer counts.
            if self.pulls_left is not None and self.pulls_left < KEEP_PULLS:
                raise NoneLeft("too few free requests are left at this registry")
        body, _ = self.get(kind, digest)
        if len(body) > MAX_FILE or body.count(b"[") + body.count(b"{") > MOST_BRACKETS:
            raise layers.CannotRead("one of its files is too large to read")
        if "sha256:" + hashlib.sha256(body).hexdigest() != digest:
            raise ValueError("the content does not match its digest")
        return json.loads(body)


def read_build(registry, digest, platform="linux/amd64", folder=None):
    """Read what is inside one digest, for one processor type.

    folder: where layers.py may remember what it found. Without it, an image without a list is not downloaded.
    """
    index = registry.read("manifests", digest)
    if index.get("mediaType") not in INDEX_TYPES and "manifests" not in index:
        return read_without_list(registry, digest, digest, index, folder)
    image = find_platform(index["manifests"], platform)
    lists = [m for m in index["manifests"]
             if (m.get("annotations") or {}).get("vnd.docker.reference.digest") == image["digest"]
             and m["annotations"].get("vnd.docker.reference.type") == "attestation-manifest"]
    if not lists:
        return read_without_list(registry, digest, image["digest"], registry.read("manifests", image["digest"]), folder)
    files = [((layer.get("annotations") or {}).get("in-toto.io/predicate-type", ""), layer["digest"])
             for layer in registry.read("manifests", lists[0]["digest"])["layers"]]
    names = [name for kind, name in files if kind == SPDX]
    sbom = choose_list((registry.read("blobs", name) for name in names), len(names))
    if not sbom:
        return read_without_list(registry, digest, image["digest"], registry.read("manifests", image["digest"]), folder)
    record = next((name for kind, name in files if kind.startswith(PROVENANCE)), None)
    settings = registry.read("manifests", image["digest"])["config"]["digest"]
    return make_build(digest, image["digest"], sbom,
                      registry.read("blobs", record) if record else None, registry.read("blobs", settings))


def choose_list(lists, number):
    """Return the list of the finished image.

    Some makers also publish lists of the stages in which they built it, such as "sbom-erlang-builder". Those show
    tools that no user ever gets.
    """
    for content in itertools.islice(lists, MOST_LISTS):
        name = str(content["predicate"].get("name"))
        if name == "sbom" or number == 1 and not name.startswith("sbom-"):
            return content
        content = None  # never keep two of them in memory
    return None


def read_without_list(registry, digest, image_digest, manifest, folder):
    """Read the packages from the image itself, because its makers publish no list."""
    if folder is None:
        raise NoList("we find no package list for a digest that stands for one processor type only" if digest == image_digest
                     else "the makers of this image do not publish a package list with it")
    packages, system = layers.read_layers(registry, manifest, folder)
    config = registry.read("blobs", manifest["config"]["digest"])
    labels = (config.get("config") or {}).get("Labels") or {}
    recipe = GIT.match(f"{labels.get('org.opencontainers.image.source', '').rstrip('/')}#"
                       f"{labels.get('org.opencontainers.image.revision', '')}")
    return {"digest": digest, "image_digest": image_digest, "system": system, "packages": packages or {},
            "scanner": "layers" if packages else NOTHING, "settings": read_settings(config), "built": read_time(config.get("created")),
            "recipe": {"repository": recipe.group(1), "commit": recipe.group(2), "folder": ""} if recipe else None, "bases": {},
            # A digest without a list of processor types belongs to one type only.
            "platform": f"{config['os']}/{config.get('architecture')}" if digest == image_digest and config.get("os") else None}


def images_of(content, digest, platform):
    """One digest often stands for several images. Return the digests of those for one platform."""
    return {entry["digest"] for entry in find_platforms(content["manifests"], platform)} if "manifests" in content else {digest}


def find_platforms(manifests, platform):
    """Find the images for a platform such as linux/amd64 or linux/arm/v7. Windows has one for each of its releases."""
    system, _, rest = platform.partition("/")
    processor, _, variant = rest.partition("/")
    found = [entry for entry in manifests if entry.get("platform") and
             (entry["platform"].get("os"), entry["platform"].get("architecture")) == (system, processor)]
    exact = [entry for entry in found if (entry["platform"].get("variant") or "") == variant]
    if not exact and (variant or not found):
        raise NoList(f"this version has no image for {platform}")
    return exact or found  # "linux/arm" alone means v5, v6 and v7


def find_platform(manifests, platform):
    return find_platforms(manifests, platform)[0]


def make_build(digest, image_digest, sbom, record, config=None):
    if sbom.get("predicateType") != SPDX:
        raise NoList("the package list has an unknown format")
    packages, system = read_packages(sbom["predicate"])
    tools = [c for c in sbom["predicate"].get("creationInfo", {}).get("creators", []) if c.startswith("Tool:")]
    return {"digest": digest, "image_digest": image_digest, "system": system, "packages": packages,
            "scanner": next((t[5:].strip() for t in tools if "buildkit" not in t), ""),
            "settings": read_settings(config),
            **read_record(record)}


def read_packages(document):
    """Return {(type, name): {version, ...}} and the name of the operating system."""
    packages, systems, count = {}, {}, 0
    for entry in document.get("packages", []):
        for reference in entry.get("externalRefs") or []:
            if reference.get("referenceType") != "purl":
                continue
            count += 1  # one entry, or one name, can have any number of them
            if count > layers.MOST_PACKAGES:
                raise NoList("it has too many packages")
            address = reference.get("referenceLocator") or ""
            parts = PURL.match(address) if len(address) < MOST_LETTERS else None
            if not parts:
                continue
            kind, space, name, version, more, below = (urllib.parse.unquote(p or "") for p in parts.groups())
            if not version:
                continue
            if kind == "generic":  # the main programs, which were not installed as a package: python, openjdk, erlang
                kind, space = "program", ""
            about = dict(urllib.parse.parse_qsl(parts.group(5) or ""))
            if kind in SYSTEM_TYPES:
                full = name
                other, _, number = about.get("distro", "").partition("-")  # the way Syft writes it: distro=debian-13
                system = (about.get("os_name") or other or space, about.get("os_version") or number, about.get("os_distro") or "")
                systems[system] = systems.get(system, 0) + 1
                source, _, source_version = about.get("upstream", "").partition("@")
                file = layers.SOURCE_RPM.match(source)  # the way Syft writes it: openssl-3.5.9-1.el9_9.src.rpm
                if file:
                    source, source_version = file.groups()
                if source and source != name:
                    packages.setdefault((kind, source), set()).add(source_version or version)
            else:
                full, version = same_spelling(kind, f"{space}/{name}" if space else name, version, below)
            packages.setdefault((kind, full), set()).add(version)
    system = max(systems, key=systems.get) if systems else None
    return packages, layers.make_system(*system) if system else None


def same_spelling(kind, name, version, below):
    """Two versions of the same scanner write some names differently. That is not a change."""
    if kind == "golang":
        return f"{name}/{below}" if below else name, version[1:] if re.match(r"v\d", version) else version
    return name, version


def read_settings(config):
    """Read how the image starts a program: command, user, ports, folders and variables."""
    if not config:
        return None
    found = config.get("config") or {}
    settings = {"start command": " ".join(map(str, [*(found.get("Entrypoint") or []), *(found.get("Cmd") or [])])),
                "user": str(found.get("User") or "root"), "folder": str(found.get("WorkingDir") or "/"),
                "ports": ", ".join(sorted(found.get("ExposedPorts") or {})),
                "data folders": ", ".join(sorted(found.get("Volumes") or {}))}
    for variable in found.get("Env") or []:
        name, _, value = str(variable).partition("=")
        settings["variable " + name] = value
    return settings


def read_time(text):
    """2026-12-16T00:56:14.486Z -> 2026-12-16T00:56:14Z. Anything strange is no time."""
    found = BUILT.match(str(text or ""))
    try:
        when = datetime.fromisoformat(found.group()) if found else None
        # Many build programs write 1970 or 1980 on purpose, so that two builds are equal. Docker began in 2013.
        return when.strftime("%Y-%m-%dT%H:%M:%SZ") if when and when.year >= 2013 else None
    except ValueError:  # the 45th day of a month
        return None


def read_record(record):
    """Read who built it from what: the recipe (Dockerfile) and the image below it."""
    result = {"built": None, "recipe": None, "bases": {}}
    if not record:
        return result
    data = record.get("predicate") or {}
    if "buildDefinition" in data:  # format 1
        settings = data["buildDefinition"].get("externalParameters") or {}
        source, arguments = settings.get("configSource") or {}, (settings.get("request") or {}).get("args") or {}
        result["built"] = ((data.get("runDetails") or {}).get("metadata") or {}).get("startedOn")
    else:  # format 0.2
        settings = data.get("invocation") or {}
        source, arguments = settings.get("configSource") or {}, (settings.get("parameters") or {}).get("args") or {}
        result["built"] = (data.get("metadata") or {}).get("buildStartedOn")
    result["built"] = read_time(result["built"])
    recipe = GIT.match(source.get("uri") or "")
    if recipe:
        result["recipe"] = {"repository": recipe.group(1), "commit": recipe.group(2), "folder": recipe.group(3) or ""}
    for key, value in arguments.items():
        digest = re.search(r"@(sha256:[0-9a-f]{64})$", str(value))
        if key.startswith("context:") and digest:
            result["bases"][key[len("context:"):]] = digest.group(1)
    return result


# Comparing two builds

def compare(old, new):
    """Return everything that is different between two builds."""
    same_scanner = old["scanner"] == new["scanner"]
    # Without a list, or with one that names only the program itself (busybox), we see only a part.
    partial = any(build["scanner"] == NOTHING or not build["system"] for build in (old, new))
    result = {"system": None, "packages": [], "same_scanner": same_scanner, "partial": partial,
              # From the layers, we read only the packages of the system. We do not see the program itself.
              "only_system": "layers" in (old["scanner"], new["scanner"]) and not partial,
              "settings": compare_settings(old.get("settings"), new.get("settings")),
              "recipe": compare_recipe(old["recipe"], new["recipe"]), "bases": []}
    if old["system"] and new["system"] and old["system"] != new["system"]:
        result["system"] = {"old": system_name(old["system"]), "new": system_name(new["system"])}
    for name in sorted(set(old["bases"]) | set(new["bases"])):
        before, after = old["bases"].get(name), new["bases"].get(name)
        result["bases"].append({"name": name, "old": before, "new": after, "changed": before != after})
    if partial and not result["system"]:  # the name of the image below can still tell us the system
        gone, come = ([b["name"] for b in result["bases"] if b[side] and not b[other]] for side, other in (("old", "new"), ("new", "old")))
        names = [name.partition(":") for name in (*gone[:1], *come[:1])]
        if len(names) == 2 and names[0][0] == names[1][0] and names[0][0] in SYSTEM_NAMES:
            result["system"] = {"old": f"{SYSTEM_NAMES[names[0][0]]} {names[0][2]}", "new": f"{SYSTEM_NAMES[names[1][0]]} {names[1][2]}"}
    old_go, new_go = go_programs(old), go_programs(new)
    for key in sorted(set(old["packages"]) | set(new["packages"])):
        before, after = old["packages"].get(key, set()), new["packages"].get(key, set())
        if before == after or key[1].startswith("."):  # ".bash-rundeps" is only a note of the build
            continue
        if not same_scanner and key[0] not in SYSTEM_TYPES and not (before and after):
            continue  # a newer scanner finds more. That does not mean that something was added.
        if key[0] == "program" and not (before and after) and key[1] in old_go and key[1] in new_go and (
                before <= old_go[key[1]] and after <= new_go[key[1]]):  # only with the same version, it is the same program
            continue  # some lists name it twice, as traefik and as github.com/traefik/traefik/v3, and others only once
        result["packages"].append({"type": key[0], "name": key[1],
                                   "kind": kind_of_change(key[0], before, after, result["system"] is None),
                                   "old": sorted(before), "new": sorted(after)})
    return result


def go_programs(build):
    """github.com/traefik/traefik/v3 -> {"traefik": {"3.8.3"}}"""
    found = {}
    for (kind, name), numbers in build["packages"].items():
        if kind == "golang":
            found.setdefault(re.sub(r"/v\d+$", "", name).rpartition("/")[2], set()).update(numbers)
    return found


def kind_of_change(kind, before, after, same_system):
    if not before or not after:
        return "added" if after else "removed"
    if kind in SYSTEM_TYPES and len(before) == len(after) == 1:
        old, new = *before, *after
        if not same_system:  # each system counts its own builds, so compare only the real version
            old, new = without_build(kind, old), without_build(kind, new)
        try:
            if versions.compare(kind, old, new) > 0:
                return "older"
        except ValueError:
            pass
    return "updated"


def without_build(kind, version):
    """Take away the build number of the system: 3.14.10-r2 -> 3.14.10"""
    if kind == "rpm":
        return version.partition("-")[0]
    return version.rpartition("-")[0] or version


def compare_settings(old, new):
    """Return the settings that are different, or None if we do not know them."""
    if old is None or new is None:
        return None
    return [{"name": name, "old": old.get(name), "new": new.get(name)}
            for name in sorted(set(old) | set(new)) if old.get(name) != new.get(name)]


def compare_recipe(old, new):
    if not old or not new:
        return None
    result = {"repository": new["repository"], "folder": new["folder"], "old": old["commit"], "new": new["commit"],
              "changed": old != new, "moved": old["repository"] != new["repository"], "link": None}
    if not result["moved"] and old["commit"] != new["commit"]:
        result["link"] = f"https://github.com/{new['repository']}/compare/{old['commit']}...{new['commit']}"
    return result


def system_name(system):
    name = SYSTEM_NAMES.get(system["name"], system["name"].capitalize())
    return f"{name} {system['version']}".strip()


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

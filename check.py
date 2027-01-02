#!/usr/bin/env python3
"""Is your copy of a version old, although the version number is the same?

    python3 check.py postgres:16.16@sha256:e8a7...        one image, or several
    kubectl get pods -A -o json | python3 check.py        everything that runs in a cluster
    docker image ls -a --digests --format '{{.Repository}}:{{.Tag}}@{{.Digest}}' | python3 check.py

Kubernetes and Docker keep using the copy they already have. When the makers of
an image publish security fixes under the same version number, the number does
not show it. This program compares your copy with the newest one. It only reads
and never changes anything. It downloads an image only with --deep, and only if its
makers publish no package list. It needs the other files of this folder, too.
"""
import argparse
import functools
import json
import pathlib
import re
import sys
import urllib.error

import explain
import fixes
import inside
import recorder
from history import full_name, short_name

COPY = re.compile(r"^(?P<image>[^@\s]+:[\w][\w.-]*)@(?P<digest>sha256:[0-9a-f]{64})$")


def read_pods(data):
    """Read "kubectl get pods -o json". Return {(image, digest): [where it runs, ...]}, and the names of the images that we cannot
    check: those without a version name, and those without a digest from a registry."""
    found, unnamed, local, waiting = {}, set(), set(), set()
    for pod in data.get("items", [data]):
        names = {c["name"]: c["image"] for part in ("initContainers", "containers", "ephemeralContainers")
                 for c in pod.get("spec", {}).get(part) or []}
        status = pod.get("status", {})
        for part in ("initContainerStatuses", "containerStatuses", "ephemeralContainerStatuses"):
            for container in status.get(part) or []:
                # Without "@", it is only the local number of an image that somebody loaded by hand. No registry knows it.
                digest = re.search(r"@(sha256:[0-9a-f]{64})$", container.get("imageID", ""))
                image, pinned, _ = names.pop(container["name"], container.get("image", "")).partition("@")
                if not digest or not image:
                    (local if container.get("imageID") or pinned or "running" in (container.get("state") or {}) else waiting).add(image)
                    continue
                if ":" not in image.rpartition("/")[2]:
                    if pinned:  # somebody wrote only a digest, so we do not know which version it should be
                        unnamed.add(image)
                        continue
                    image += ":latest"
                where = f"{pod['metadata'].get('namespace', 'default')}/{pod['metadata']['name']}"
                found.setdefault((full_name(image), digest.group(1)), []).append(where)
        for name in names.values():  # the pod has not started
            (local if "@" in name else waiting).add(name.partition("@")[0])
    checked = {image for image, _ in found}  # the same version often runs in another pod already. Then we do not name it again
    local |= {name for name in waiting if full_name(name if ":" in name.rpartition("/")[2] else name + ":latest") not in checked}
    return found, unnamed, local - {""}


def read_names(lines):
    """Read lines such as name:version@sha256:... Return {(image, digest): []}, and the names without a digest from a registry."""
    found, local, bad = {}, set(), []
    for line in lines:
        line = line.strip().strip("'\"")
        match = COPY.match(line)
        if match:
            found.setdefault((full_name(match["image"]), match["digest"]), [])
        elif line.endswith("@<none>") and line.count("<none>") == 1:
            local.add(line.partition("@")[0])
        elif line and "<none>" not in line:
            bad.append(line)
    if bad:
        sys.exit("Write each image as name:version@sha256:...\n  " + "\n  ".join(bad[:5]))
    return found, local


def find_state(registry, digest, newest, platform):
    """Is this copy the newest one? Return "newest" or "old"."""
    if digest == newest:
        return "newest"
    content = registry.read("manifests", newest)
    if digest in [entry["digest"] for entry in content.get("manifests") or []]:
        return "newest"  # some systems report the digest of the image for their own processor
    try:
        before = registry.read("manifests", digest)
    except urllib.error.HTTPError as err:
        if err.code != 404:
            raise
        return "old"  # the registry threw it away
    wanted = inside.images_of(content, newest, platform)
    try:  # Perhaps only the image for another processor is new.
        return "newest" if inside.images_of(before, digest, platform) == wanted else "old"
    except inside.NoList:  # some makers upload a version step by step
        raise inside.NoList(f"your copy has no image for {platform}, but the newest content has one") from None


def check(image, digest, sources, platform, layers=None):
    """Compare one copy with the newest content of the same version name."""
    result = {"image": short_name(image), "yours": digest, "newest": None, "state": "unknown", "note": "",
              "fixes": None, "complete": False, "story": None}
    if not recorder.IMAGE.fullmatch(image):
        return {**result, "note": "this is not the name of an image in a registry"}
    try:
        registry = inside.Registry(image)
        registry.read = functools.cache(registry.read)  # so that we ask for nothing twice
        result["newest"] = registry.current_digest()
        result["state"] = find_state(registry, digest, result["newest"], platform)
        if result["state"] == "newest":
            return {**result, "complete": True}
        old, new = (inside.read_build(registry, name, platform, layers) for name in (digest, result["newest"]))
        if (old.get("platform") or platform) != (new.get("platform") or platform):
            raise inside.NoList(f"your copy is for {old.get('platform') or platform}. Choose this with --platform")
        if old["image_digest"] == new["image_digest"]:  # we compare only the first image, for example of linux/arm/v5
            raise inside.NoList(f"only some of its images for {platform} are new")
        change = inside.compare(old, new)
        sources.know_all_until(new["built"])
        result["fixes"] = [] if change["partial"] else sources.between(old["system"], new["system"], change["packages"])
        change["unsure"] = not change["partial"] and sources.unsure  # it belongs to the last answer of between()
        result["story"] = explain.story(change, result["fixes"])
        result["complete"] = explain.complete(result["story"]["marks"], result["story"]["groups"])
        result["built"] = {"yours": old["built"], "newest": new["built"]}
    except (inside.NoList, inside.layers.CannotRead, RuntimeError) as err:
        result["note"] = str(err)
    except urllib.error.HTTPError as err:
        private = "this image is private or does not exist"  # many registries do not tell which
        result["note"] = {401: private, 403: private,
                          404: f"the registry does not have {'your old copy any more' if result['state'] == 'old' else 'this version'}",
                          429: "the registry asks us to wait. Try again later"}.get(err.code, f"HTTP {err.code}")
    except Exception as err:  # one strange image must not stop the others
        result["note"] = f"{type(err).__name__}: {err}"
    return result


def say(*lines, file=None):
    """Print lines with words from strangers in them. Hidden characters could give orders to the terminal or fake a line."""
    for line in lines:
        print("".join(char if char.isprintable() else "?" for char in line), file=file)


def print_result(result, places):
    where = f"   ({', '.join(sorted(set(places))[:3])}{' ...' if len(set(places)) > 3 else ''})" if places else ""
    if result["state"] == "newest":
        say(f"ok     {result['image']}{where}")
        return
    if result["state"] == "unknown":
        say(f"?      {result['image']}{where}", f"       {result['note']}")
        return
    if not result["story"]:
        say(f"OLD    {result['image']}{where}", f"       There is newer content under the same name, but {result['note']}.")
        return
    say(f"OLD    {result['image']}{where}")
    if result["built"]["yours"] and result["built"]["newest"]:
        say(f"       Your copy is from {result['built']['yours'][:10]}, the newest from {result['built']['newest'][:10]}.")
    say(f"       {result['story']['headline']}")
    for group in result["story"]["groups"][:6]:
        note = f"   {explain.many(group['fixes'], 'fix', 'fixes')}" if group["fixes"] else ""
        say(f"         {group['name']:<22} {group['old'] or '-':>24} -> {group['new'] or 'removed'}{note}")
    more = len(result["story"]["groups"]) - 6
    if more > 0:
        say(f"         and {more} more")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Find copies that miss fixes although the version is the same.")
    parser.add_argument("images", nargs="*", help="name:version@sha256:...")
    parser.add_argument("--platform", help="for example linux/arm64. Without it: linux/amd64, normal Intel and AMD computers")
    parser.add_argument("--json", action="store_true", help="print the result for other programs")
    parser.add_argument("--deep", action="store_true",
                        help="download images whose makers publish no package list, to look inside them")
    parser.add_argument("--fail", action="store_true",
                        help="end with an error if security fixes are missing, if we cannot see that in an old copy, "
                             "or if no image could be checked")
    parser.add_argument("--cache", type=pathlib.Path, default=pathlib.Path.home() / ".cache" / "version-time-machine")
    args = parser.parse_args(argv)
    platform = args.platform or "linux/amd64"
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")  # some terminals do not know every character
    unnamed, nameless, pods = (), 0, False
    if args.images:
        copies, local = read_names(args.images)
    else:
        if sys.stdin.isatty():
            parser.error("give an image, or send a list of pods to this program (see the top of this file)")
        text = sys.stdin.read().lstrip("\ufeff")
        look = 'so nothing was checked. Run the command before the "|" alone and look at its answer.'
        if not text.strip():  # "kubectl" and "docker" show their errors only on the screen
            sys.exit(f"Nothing arrived, {look}")
        pods = text.lstrip().startswith("{")
        if pods:
            try:
                copies, unnamed, local = read_pods(json.loads(text))
            except json.JSONDecodeError:
                sys.exit(f"This is not one complete list of pods, {look}")
        else:
            copies, local = read_names(text.splitlines())
            nameless = text.count(":<none>@")  # after "docker pull", Docker lists the old copy without its version name
    if not copies:
        print("Nothing was checked, because we found no image with both a version name and a digest."
              + (' Send the answer of "kubectl get pods -A -o json".' if pods and not unnamed and not local else ""), file=sys.stderr)
    sources, results = fixes.Fixes(args.cache), []
    for (image, digest), places in sorted(copies.items()):
        result = check(image, digest, sources, platform, layers=args.cache / "layers" if args.deep else None)
        results.append({**result, "used_by": places})
        if not args.json:
            print_result(result, places)
    if args.json:
        print(json.dumps(results, indent=2, ensure_ascii=False))
    old = [r for r in results if r["state"] == "old"]
    missing = {f["id"] for r in old for f in r["fixes"] or []}  # None stands for those without a public number
    unknown, unclear = sum(r["state"] == "unknown" for r in results), sum(not r["complete"] for r in old)
    checked = len(results) - unknown
    if not args.json:
        fixes_missing = f"{explain.many(len(missing - {None}), 'different security fix', 'different security fixes')} missing."
        if missing == {None}:
            fixes_missing = "Security fixes without a public number are missing."
        elif unclear and not missing:  # "0 missing" would be wrong if nobody could look them up
            fixes_missing = "We do not know which security fixes are missing."
        if checked:
            print(f"\n{explain.many(checked, 'image')} checked for {platform}. {len(old)} old under the same version name. "
                  f"{fixes_missing}")
        elif results:
            print("\nNothing was checked, so we do not know if a copy is old.")
        if unclear:
            print(f"For {unclear} of the {len(old)} old ones, more fixes can be missing than we see.")
        if unknown:
            print(f"{explain.many(unknown, 'image')} could not be checked.")
    left_out = sys.stderr if args.json else None  # nobody may think that we checked these
    if unnamed:
        say(f"Left out, because the pods name only a digest and no version: {', '.join(sorted(unnamed))}.", file=left_out)
    if local:
        say(f"Left out, because they have no digest from a registry: {', '.join(sorted(local))}. They were built or loaded by hand, or "
            "they have not started.", file=left_out)
    if nameless:
        say(f"{explain.many(nameless, 'copy', 'copies')} without a version name left out. After \"docker pull\", a container can still "
            "use such an old copy until you create it again.", file=left_out)
    if checked and not args.platform and not args.json:  # an image for ARM can be old, while the one for Intel and AMD is not
        print("This is for normal Intel and AMD processors. For ARM servers, add --platform linux/arm64.")
    # "Nothing was checked" must never look like "nothing is old".
    return 1 if not results or (args.fail and (not checked or any(r["fixes"] or not r["complete"] for r in old))) else 0


if __name__ == "__main__":
    sys.exit(main())

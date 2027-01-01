#!/bin/sh
# Does the real Renovate understand our rule file? Does it wait, but not for ever? GitHub runs this every day, because a
# change in Renovate could break it without any warning. It needs no account: Renovate only reads a folder.
set -eu
version=${1:-45.60.7}
work=$(mktemp -d)

python3 - "$work" <<'PYTHON'
import json, pathlib, sys
from datetime import datetime, timedelta, timezone
sys.path.insert(0, ".")
import first_seen

work = pathlib.Path(sys.argv[1])
now = datetime.now(timezone.utc)
ago = lambda days: (now - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
digest = lambda number: f"sha256:{number:064d}"
record = lambda known, contents: {"watched_since": ago(30), "known_at_start": known, "seen": {}, "gone": {}, "contents": contents}
images = {
    # One version is old enough and one is too new: take the older one.
    "app": record(["1.0.0", "1.1.0", "1.2.0"], {"1.1.0": [[digest(2), ago(10)]], "1.2.0": [[digest(3), ago(0)]]}),
    # Only a version that is too new: wait.
    "fresh": record(["1.0.0", "1.1.0"], {"1.1.0": [[digest(2), ago(0)]]}),
    # Somebody replaced the content of the version in use just now: wait.
    "moved": record(["1.0.0"], {"1.0.0": [[digest(1), ago(30)], [digest(9), ago(0)]]}),
    # We do not know the content of the newest version, but we saw its name a month ago: take it, and do not wait for ever.
    "unfollowed": record(["1.0.0", "1.1.0"], {}),
}
for name, content in images.items():
    path = work / "fs" / "ghcr.io" / "demo" / f"{name}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(first_seen.for_renovate(content, content["contents"])))
# A name such as 1.0.0-alpine must stay as it is, although our file would have something newer.
other = "ghcr.io/mumernadeem/no-such-image"
path = work / "fs" / f"{other}.json"
path.parent.mkdir(parents=True, exist_ok=True)
path.write_text(json.dumps({"releases": [{"version": f"1.{n}.0-alpine", "releaseTimestamp": ago(30)} for n in range(2)]}))
rules = first_seen.make_rules([*(f"ghcr.io/demo/{name}" for name in images), other])
rules["customDatasources"]["firstseen"]["defaultRegistryUrlTemplate"] = "file://fs/{{packageName}}.json"
(work / "renovate.json").write_text(json.dumps(rules))
(work / "Dockerfile").write_text(f"""FROM ghcr.io/demo/app:1.0.0@{digest(1)} AS a
FROM ghcr.io/demo/fresh:1.0.0 AS b
FROM ghcr.io/demo/moved:1.0.0@{digest(1)} AS c
FROM ghcr.io/demo/unfollowed:1.0.0 AS d
FROM {other}:1.0.0-alpine AS e
""")
PYTHON

chmod -R a+rwX "$work"
docker run --rm -v "$work:/work" -w /work -e LOG_LEVEL=debug "ghcr.io/renovatebot/renovate:$version" \
    --platform=local --report-type=file --report-path=/work/report.json > "$work/renovate.log" 2>&1 || {
    tail -n 60 "$work/renovate.log"; exit 1; }

jq '.repositories.local.packageFiles.dockerfile[0].deps | map({depName, updates, warnings})' "$work/report.json"
jq -e '.repositories.local.packageFiles.dockerfile[0].deps
 | (map(select(.depName == "ghcr.io/demo/app"))[0].updates
     | any(.newVersion == "1.1.0" and .pendingVersions == ["1.2.0"] and (.pendingChecks | not)))
 and (map(select(.depName == "ghcr.io/demo/fresh"))[0].updates | length > 0 and all(.pendingChecks == true))
 and (map(select(.depName == "ghcr.io/demo/moved"))[0].updates
     | length > 0 and all(.updateType == "digest" and .pendingChecks == true))
 and (map(select(.depName == "ghcr.io/demo/unfollowed"))[0].updates
     | any(.newVersion == "1.1.0" and (.pendingChecks | not)))
 and (map(select(.depName == "ghcr.io/mumernadeem/no-such-image"))
     | length == 1 and (.[0].updates | length == 0))' "$work/report.json" > /dev/null || {
    echo "Renovate $version does not do what it should. Do not recommend the rule file until this is understood."; exit 1; }
echo "ok: Renovate $version waits for new versions and for replaced content, but not for ever"

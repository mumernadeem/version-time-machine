#!/bin/sh
# Copy deploy/ into the branch "release" and write the digest of the new image into it.
# Argo CD follows that branch, so this is the moment when a change goes live.
#   .github/release.sh sha256:...
# The branch "main" gets no commits from here. The server adds its recordings there.
set -eu
digest=$1
echo "$digest" | grep -Eqx 'sha256:[0-9a-f]{64}' || { echo "This is not a digest: $digest"; exit 1; }
commit=$(git rev-parse HEAD)

# Somebody may start an old run again. It must not replace a newer release.
git fetch -q --depth=1 origin main
if ! git diff --quiet HEAD FETCH_HEAD -- . ':!data' ':!renovate' ':!*.md'; then
    echo "There is newer code on main. Its own run releases it."
    exit 0
fi

folder=$(mktemp -d)/release

found=0
git ls-remote --exit-code --heads origin release >/dev/null || found=$?
case $found in
    0)  git fetch -q --depth=1 origin release
        git worktree add -q -B release "$folder" FETCH_HEAD ;;
    2)  # The first release. The branch starts empty, without the history of "main".
        git worktree add -q --orphan -b release "$folder" ;;
    *)  exit 1 ;;
esac

rm -rf "$folder/deploy"
cp -R deploy "$folder/deploy"
file=$folder/deploy/website/kustomization.yaml
sed "s/^    digest: sha256:0*\$/    digest: $digest/" "$file" > "$file.new"
mv "$file.new" "$file"
grep -qx "    digest: $digest" "$file" || { echo "The place for the digest was not found."; exit 1; }

cd "$folder"
git add -A
if git diff --cached --quiet; then
    echo "Nothing changed."
else
    git commit -q -m "Release $commit"
    git push -q origin HEAD:refs/heads/release
    git show --stat --oneline HEAD
fi

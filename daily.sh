#!/bin/sh
# Run one recording, then save the new file in Git. Cron calls this script.
set -u
cd "$(dirname "$0")" || exit 1
mkdir -p data

# Never run two recordings at the same time.
exec 9>data/lock
if ! flock -n 9; then
    echo "Another recording is still running."
    exit 1
fi

python3 recorder.py run
result=$?

if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    git add data/daily
    if ! git diff --cached --quiet -- data/daily; then
        git commit -q -m "Recording $(date -u +%Y-%m-%dT%H:%MZ)" -- data/daily || result=1
    fi
    # Upload only when a remote copy has been set up. If somebody changed the code on GitHub in the
    # meantime, the upload is refused. Then get those changes and put the recording on top. If they
    # do not fit or do not work, go back to the old files, so that the recording always goes on.
    if git remote get-url origin >/dev/null 2>&1 && ! git push -q origin HEAD; then
        old=$(git rev-parse HEAD)
        if git pull -q --rebase origin "$(git rev-parse --abbrev-ref HEAD)" &&
            python3 -c 'import recorder; recorder.read_images(recorder.HERE / "images.txt")'; then
            git push -q origin HEAD || result=1
        else
            git rebase --abort 2>/dev/null
            git reset -q --keep "$old"
            echo "The changes on GitHub were not used. The recording is saved here, but not uploaded."
            result=1
        fi
    fi
fi

# Report the result. If the reports stop, the alert service sends a message.
if [ -s alert_url.txt ]; then
    url=$(head -n 1 alert_url.txt | tr -d '[:space:]')
    curl -fsS -m 10 --retry 5 -o /dev/null "$url/$result" || echo "The alert service did not answer."
fi
exit $result

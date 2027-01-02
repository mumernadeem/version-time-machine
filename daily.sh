#!/bin/sh
# Run one recording, then save the new file in Git. Cron calls this script.
set -u
cd "$(dirname "$0")" || exit 1
mkdir -p data

# Never run two recordings at the same time. If the hourly job is late, wait for it, because nobody can make a recording later.
exec 9>data/lock
if ! flock -w 2400 9; then
    echo "Another recording or the hourly check is still running."
    exit 1
fi
# If the server stopped in the middle of an upload, Git is still waiting there. First go back to the last good state.
# Git may also have left a lock behind. It would stop every later upload, and nobody needs one for 10 minutes.
find .git -name '*.lock' -mmin +10 -delete 2>/dev/null
git rebase --abort 2>/dev/null

python3 recorder.py run
result=$?

if [ -e .git ] && ! git rev-parse --is-inside-work-tree >/dev/null; then  # Git itself says why
    echo "Git does not work here. The recording is saved on this server, but not in Git."
    result=1
elif git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    git add data/daily || result=1
    if ! git diff --cached --quiet -- data/daily; then
        git commit -q -m "Recording $(date -u +%Y-%m-%dT%H:%MZ)" -- data/daily || result=1
    fi
    # Upload only when a remote copy has been set up. If somebody changed the code on GitHub in the
    # meantime, the upload is refused. Then get those changes and put the recording on top. If they
    # do not fit or do not work, go back to the old files, so that the recording always goes on.
    # The limits are there because a silent GitHub must not hold up the next recording.
    if git remote get-url origin >/dev/null 2>&1 && ! timeout 60 git push -q origin HEAD; then
        old=$(git rev-parse HEAD)
        if timeout 120 git pull -q --rebase origin "$(git rev-parse --abbrev-ref HEAD)" &&
            python3 -c 'import recorder; recorder.read_images(recorder.HERE / "images.txt")'; then
            timeout 60 git push -q origin HEAD || result=1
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

#!/bin/sh
# Once an hour: write down new versions, look inside new changes, and save both in Git. Cron calls this script.
# The recorder (daily.sh) does not need it. If something goes wrong here, the recording still goes on.
set -u
cd "$(dirname "$0")" || exit 1
mkdir -p data

# The recorder and this script both use Git, so they take turns.
exec 9>data/lock
if ! flock -w 1500 9; then
    echo "The recorder needed too long. The next hour tries again."
    exit 1
fi
# If the server stopped in the middle of an upload, Git is still waiting there. First go back to the last good state.
git rebase --abort 2>/dev/null

# The recorder starts 30 minutes after this script. The limits make sure that this script has ended by then. If it had to
# wait for the lock itself, the recorder waits for it. Stopping is safe, because every file is written in one step.
result=0
timeout 600 python3 first_seen.py run || result=1
timeout 420 python3 describe.py run --most 20 || result=1
timeout 420 python3 describe.py collect --most 10 || result=1

files="data/seen data/inside data/renovate renovate"
git add $files || result=1
if ! git diff --cached --quiet -- $files; then
    git commit -q -m "Hourly check $(date -u +%Y-%m-%dT%H:%MZ)" -- $files || result=1
fi
# If somebody changed something on GitHub in the meantime, the upload is refused. Then get those changes and put our
# results on top. If they do not fit or the recorder does not work with them, go back to the old files.
if ! timeout 60 git push -q origin HEAD; then
    old=$(git rev-parse HEAD)
    if timeout 120 git pull -q --rebase -X theirs origin "$(git rev-parse --abbrev-ref HEAD)" &&
        python3 -c 'import recorder; recorder.read_images(recorder.HERE / "images.txt")'; then
        timeout 60 git push -q origin HEAD || result=1
    else
        git rebase --abort 2>/dev/null
        git reset -q --keep "$old"
        echo "The changes on GitHub were not used. The results are saved here, but not uploaded."
        result=1
    fi
fi
exec 9>&-  # the recorder may start now

if [ -s alert_url_hourly.txt ]; then
    url=$(head -n 1 alert_url_hourly.txt | tr -d '[:space:]')
    curl -fsS -m 10 --retry 5 -o /dev/null "$url/$result" || echo "The alert service did not answer."
fi
exit $result

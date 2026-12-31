# Version time machine

This program records which content popular container image versions point to.
Run it every day, and it builds a history that nobody can create later.

A tag such as `postgres:16.16` is only a name. Its owner can point it to
different content at any time. Each image also has a digest, a fingerprint of
its exact content. This program saves the digest behind every tag, so you can
see when the content changed.

It never downloads an image. It needs Python 3.9 or newer and nothing else.

## Try it

```sh
python3 -m unittest            # run the tests
python3 recorder.py run        # record every image in images.txt
python3 recorder.py changes    # list every change found so far
python3 recorder.py show docker.io/library/postgres:16.16
```

One run with the included list takes a few minutes.

## Run it every day on a Linux server

1. Copy this folder to the server, for example to `~/version-time-machine`.
2. Install Git if it is missing, then create the repository:

   ```sh
   cd ~/version-time-machine
   git init
   git add .
   git commit -m "Start the version time machine"
   ```

3. Create an empty public repository on GitHub, add it as `origin`, and push
   once. Use a deploy key that can write only to this repository.
4. Run `sh daily.sh` once by hand and check that it works.
5. Open the schedule with `crontab -e` and add this line:

   ```
   17 */12 * * * sh $HOME/version-time-machine/daily.sh >> $HOME/version-time-machine/data/recorder.log 2>&1
   ```

   This records twice a day, so one failed run does not lose a whole day.
6. Look at `data/recorder.log` the next day.

## What it saves

- `data/daily/`: one CSV file for each run. These files are the real history.
  Keep them in Git, and keep a copy away from the server.
- `data/history.db`: a SQLite database for quick searches. Git ignores it.

Each check has one of three results:

- `found`: the tag exists, and its digest was saved
- `missing`: the source says that the tag does not exist
- `error`: the check failed. An error never counts as a change.

The program exits with an error code when more than 5% of the checks fail.
`daily.sh` passes that code on, so a monitor can raise an alarm.

## Read the results carefully

- A change is not an attack. Most changes are normal rebuilds, for example with
  security fixes.
- The program knows only that the content changed between two checks, not the
  exact minute.
- A digest covers all processor types of an image. If one of them changes, the
  digest changes too.

## The image list

`images.txt` has one image per line. The versions were chosen on 31 December
2026. Add new versions when they come out, and keep the old ones, because old
versions can change too. Use exact versions. Names such as `latest` are meant
to move.

## Be polite to the sources

Docker says that version checks do not count towards its pull limit, but it
limits very fast use: https://docs.docker.com/docker-hub/usage/pulls/. The
program waits between checks and slows down when a source asks for it. Read the
terms of each source before you add thousands of images.

# Version time machine

The version number of a container image stays the same. What is inside does not.
This project answers three questions that most registries do not answer:

1. **When** did this version really appear?
2. **What changed** inside it, and did that fix security problems?
3. **Is my copy old**, although its version number is right?

- **Website:** https://version-time-machine.com
- **Newest report:** [what was inside December's silent updates?](reports/2026-12-inside.md)
- **First report:** [38 of 57 exact versions of official images got new content
  in December 2026](reports/2026-12.md)

A tag such as `postgres:16.16` is only a name. Its owner can point it to
different content at any time. Each image also has a digest, a fingerprint of
its exact content. This program saves the digest behind every tag, so you can
see when the content changed. A small website and an API show the result.

It needs Python and no other packages: 3.9 or newer for the recorder and the
website, 3.14 to look inside images with a new kind of packing (zstd).

## Is your copy old?

Kubernetes and Docker keep the copy that they already have. When the makers of an
image publish security fixes under the same version number, the number does not
show it. This does:

```sh
git clone --depth 1 https://github.com/mumernadeem/version-time-machine
kubectl get pods -A -o json | python3 version-time-machine/check.py
```

```
OLD    postgres:16.16   (shop/db-0)
       Your copy is from 2026-11-24, the newest from 2026-12-19.
       The updated packages contain fixes for 24 known security problems.
         openssl      3.5.9-1~deb13u1 -> 3.5.10-1~deb13u1   13 fixes
         glibc        2.41-12+deb13u5 -> 2.41-12+deb13u6   8 fixes
```

Run it where `kubectl` works. With K3s, that is the main server, because a worker has
no key for the cluster.

It only reads. It asks the registries of your images, Amazon's public copy of the
official images, and the public security lists of Debian, Ubuntu, Alpine, Red Hat
and CISA. The first run can download about 100 MB. Nothing about your cluster is
sent to us. For Docker without Kubernetes, or for one image:

```sh
docker image ls -a --digests --format '{{.Repository}}:{{.Tag}}@{{.Digest}}' | python3 version-time-machine/check.py
python3 version-time-machine/check.py postgres:16.16@sha256:...
```

`--fail` ends with an error if fixes are missing, if we cannot see that in an old copy,
or if no image could be checked. We look up fixes only for the packages of the system.
So we cannot see it if the program itself has another version, or if the system inside
is another release. Packages from another source, such as `mongodb-mongosh`, are in no
public list, so we show no fixes for them.

If we could check only some of the images, that is no error, but the program names the
others. If there is nothing to check, for example because `kubectl` did not work, it
always ends with an error.

`--json` is for other programs, and `--deep` also looks inside images whose makers
publish no package list. That needs a download. It looks at Linux on normal Intel and
AMD computers. For others, add for example `--platform linux/arm64`.

## For Renovate

Two things, and you can use the first one alone. The page
https://version-time-machine.com/renovate has both, ready to copy.

1. **A link that explains a digest update.** It changes nothing else, so start with
   this one.
2. **Waiting before new versions. This is in test. Please do not use it for real
   work yet.** Renovate can wait some days before it trusts a new version, but for
   many images outside Docker Hub it does not know when a version appeared. We write
   that down about once an hour. If somebody replaces the content of one of the newest
   versions, the waiting starts again.

   ```json
   {
     "extends": ["config:recommended", "github>mumernadeem/version-time-machine//renovate/first-seen"]
   }
   ```

   This changes only full versions such as `1.2.3` of the images in
   `repositories.txt`, without those from Quay. Renovate then waits 3 days, even if
   your own setting is longer, and in the first 3 days after we start with an image it
   offers nothing new for it. It reads plain files from GitHub Pages. If it cannot read
   them, it stops updating these images and may close its open pull requests for them.
   If our hourly check stops, it sees no new versions and does not warn you. If we cannot
   look at one image for more than 2 days, it leaves the rule, and Renovate takes its new
   versions without our waiting time again. So try it in one repository first. Your own
   rules for `docker` images must also name `custom.firstseen`.

GitHub [tests every day](.github/renovate-test.sh) what the real Renovate does with
these rules.

## Try the recorder

```sh
cd version-time-machine        # the folder that "git clone" made
python3 -m unittest            # run the tests
python3 recorder.py rebuild    # read the saved recordings into the database
python3 recorder.py run        # record every image in images.txt
python3 recorder.py changes    # list every change found so far
python3 recorder.py show docker.io/library/postgres:16.16
```

One run with the included list takes about 5 to 10 minutes.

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

## The website and the API

```sh
python3 website.py             # then open http://127.0.0.1:8321
```

You can search an image or a digest, see the history of an image, and follow
all changes in a list or in a feed reader. The page `/api` explains the API.

The website only reads the files in `data/daily`, `data/inside` and `data/seen`. It
never writes there, and the recorder does not need it. It notices new files by itself.

The page `/metrics` has numbers for Prometheus.

## The website on Kubernetes

```
change on "main"  ->  GitHub tests it and builds an image  ->  branch "release"
                                                                      |
visitor  <-  website  <-  Kubernetes (K3s)  <-  Argo CD follows this branch
```

- `deploy/website/`: the website, the program that looks inside on request, their
  alarm rules and the Grafana dashboard
- `deploy/door/`: the door to the internet: Caddy with HTTPS certificates
- `deploy/public/`: the same on the main server, for old links and another website
- `deploy/apps/`: what Argo CD installs: the parts above, and Prometheus with
  Grafana
- `setup/`: sets up the main server, and more servers if you have them, with
  Ansible, and prepares the server with the door
- `.github/`: the tests, the release, and a test that rebuilds everything on a
  new server after each release and adds a second one

The recorder does not run in Kubernetes. It keeps its own schedule, so the
history grows even when Kubernetes or the website is broken. The website reads
the recordings from GitHub and looks for new ones every 2 minutes.

### Set up the main server

You need Ubuntu 24.04 on an ARM processor, 4 GB of free memory, 10 GB of free
disk, and [Tailscale](https://tailscale.com). The server can also do other
work, but ports 80 and 443 must be free. On GitHub, the newest
run of "Release" must be green. If it is red, open it and read the error
message. It says what to do.

```sh
git clone https://github.com/mumernadeem/version-time-machine && cd version-time-machine
sh setup/check.sh server                   # is there room? changes nothing
apt install --no-install-recommends ansible-core
ansible-playbook setup/server.yml -e region=fra
```

If the server has other big programs, add for example `-e reserve=14Gi` to the
last command. Kubernetes then leaves them this much memory. The command takes
some minutes. You can run it again at any time. Nothing
releases a change in `setup/` by itself. After you pushed one, run
`flock data/lock git pull --rebase origin main` in this folder on every server, and
then the last command again. `flock` waits until no recording is running.

### Add another server

All servers must be in the same Tailscale network and reach each other
directly. Put servers that belong together in one place, because Kubernetes
between continents is slow.

1. Get the folder on the new server:

   ```sh
   git clone https://github.com/mumernadeem/version-time-machine && cd version-time-machine
   ```

   On the server with the recorder, the folder is already there:

   ```sh
   cd ~/version-time-machine && flock data/lock git pull --rebase origin main
   ```

2. Copy the password for workers from the main server. Run this on your own
   computer. It does not show the password:

   ```sh
   ssh root@main-server cat /var/lib/rancher/k3s/server/agent-token | ssh root@new-server "umask 077; mkdir -p -m 755 /etc/rancher/k3s; cat > /etc/rancher/k3s/token"
   ```

3. Check the new server, with the Tailscale address of the main server:

   ```sh
   sh setup/check.sh agent 100.x.y.z
   apt install --no-install-recommends ansible-core
   ```

4. Run **one** of these commands:

   ```sh
   # a normal server
   ansible-playbook setup/worker.yml -e main=100.x.y.z -e region=fra
   # a server with other big programs: Kubernetes leaves them 20 GB of memory
   ansible-playbook setup/worker.yml -e main=100.x.y.z -e region=fra -e reserve=20Gi
   # a server that is far away: only programs that ask for it run there
   ansible-playbook setup/worker.yml -e main=100.x.y.z -e region=sg -e away=true
   ```

`away` counts only when a server joins for the first time. To add it later, run
`k3s kubectl taint node NAME region=sg:NoSchedule --overwrite` on the main
server.

If the main server is off, the programs on the workers go on, but nothing new
starts and nothing is repaired.

### Open it

Only the websites are open to the internet. For the rest, run one of these on your
own computer, with the main server as `your-server`:

| What | Command | Then open |
| --- | --- | --- |
| Website | `ssh -N -L 8321:10.43.0.21:80 root@your-server` | http://127.0.0.1:8321 |
| Argo CD | `ssh -N -L 8080:10.43.0.22:80 root@your-server` | http://127.0.0.1:8080 |
| Grafana | `ssh -N -L 3000:10.43.0.23:80 root@your-server` | http://127.0.0.1:3000 |
| Prometheus | `ssh -N -L 9090:10.43.0.24:9090 root@your-server` | http://127.0.0.1:9090 |

The user name is `admin`. These commands show the passwords on the server:

```sh
kubectl -n argocd get secret argocd-initial-admin-secret -o jsonpath='{.data.password}' | base64 -d; echo
kubectl -n monitoring get secret grafana-admin -o jsonpath='{.data.admin-password}' | base64 -d; echo
```

### Make it public

The website is at https://version-time-machine.com. Its door is on the server `home`
in Singapore, one of the workers: a small Caddy, see `deploy/door/`. The website runs
there, too, so that nobody waits for the long way to Frankfurt. If `home` has no room
for the website, Kubernetes runs it on another server.

The door has an address of its own, `10.0.0.80`, and opens the ports 80 and 443 only
there. So it disturbs no other program on that server. In the Oracle console, this
is a secondary private IP address of `home` with a reserved public one. The firewall
of the cloud must let ports 80 and 443 through. This prepares the server:

```sh
sh setup/door.sh 10.0.0.80
```

The domain is from Spaceship. There, `@` and `www` each have an A record with that
public address. Renew the domain every year and keep its e-mail address confirmed,
because links to the website stay in other people's pull requests.

To use another name, change it in `recorder.py`, `deploy/door/Caddyfile`,
`deploy/public/Caddyfile`, `deploy/website/website.yaml` and in this file. A test
fails if you forget one of them. The name must point to the door before you push.
Caddy then gets the certificate by itself.

#### The main server

The first address was `version-time-machine.duckdns.org`. It points to the main
server. There, another Caddy sends visitors to the same page of the new address, see
`deploy/public/Caddyfile`. Keep it, because old links need it.

If `home` is lost, the main server can show the website itself. At Spaceship, give
both A records the public address of the main server. Then copy the two parts with
`version-time-machine.com` from `deploy/door/Caddyfile` to the end of
`deploy/public/Caddyfile`, and push. Leave `deploy/door/Caddyfile` as it is.

If something was not ready, Caddy tries again later, but it can wait up to 6
hours. To try at once, run one of these on the main server, at most twice in one
hour, because Let's Encrypt limits failed attempts:

```sh
k3s kubectl -n door delete pod -l app.kubernetes.io/name=caddy      # the door on "home"
k3s kubectl -n public delete pod -l app.kubernetes.io/name=caddy    # the one on the main server
```

### Change it, and go back

Commit a change, then run `git pull --rebase origin main` and `git push`. The
pull is needed because the server adds its recordings to `main`. If the tests
pass, the website changes a few minutes later. The old version keeps running
until the new one answers. To go back, run `git revert` for the commit with the
code, then pull and push in the same way. Never do this with a commit that added
files to `data/` or `renovate/`, because those files would be gone. So keep code and
data in separate commits. Do not change things with `kubectl`, because Argo CD puts
them back.

The programs that run on the server are different: `daily.sh`, `hourly.sh` and
everything that they start. The server takes new files within an hour, even if the
tests on GitHub fail, and uses them from the next run on. If the recorder cannot
start or cannot read the list, the server keeps the old files and reports a failed
run. Run `python3 -m unittest` before you push such a change.

To stop with an image, delete only its line in `images.txt` or `repositories.txt`.
Do not delete files in `data/` by hand.

### Remove it

```sh
k3s-uninstall.sh                           # on a worker: k3s-agent-uninstall.sh
vtm-firewall remove
rm -r /etc/systemd/system/k3s*.service.d /usr/local/sbin/vtm-firewall /etc/sysctl.d/90-version-time-machine.conf /usr/local/lib/k3s-install.sh
```

This deletes everything in Kubernetes, also the numbers in Prometheus. The
recordings and the recorder stay.

After you removed a worker, run `k3s kubectl delete node NAME` on the main server.

On the server with the door, this takes away the address and the certificates:

```sh
systemctl disable --now version-time-machine-address
rm -r /etc/systemd/system/version-time-machine-address.service /var/lib/version-time-machine
ip address del 10.0.0.80/32 dev lo
```

## The website without Kubernetes

One server and no automatic releases, with the folder in
`/root/version-time-machine`:

```sh
apt install gunicorn
cp website.service /etc/systemd/system/version-time-machine.service
systemctl daemon-reload
systemctl enable --now version-time-machine
curl http://127.0.0.1:8321/healthz        # must say: ok
```

After you change a file, run `systemctl restart version-time-machine`. If you
changed `website.service`, run the `cp` and `daemon-reload` lines again first.
To see the website on your own computer, run
`ssh -N -L 8321:127.0.0.1:8321 root@your-server`.

## Look inside, and write down new versions

`hourly.sh` does three things once an hour. The recorder does not need it.

| Program | What it does | Where it saves |
| --- | --- | --- |
| `first_seen.py` | looks for new versions and replaced content of the images in `repositories.txt` | `data/seen`, and for Renovate `data/renovate` and `renovate` |
| `describe.py run` | looks inside each new change and explains it | `data/inside` |
| `describe.py collect` | remembers what is inside the versions of today | `data/cache/builds` |

The last one matters because some registries delete replaced content within hours.
Then nobody can look inside any more. So `hourly.sh` also keeps `data/cache/builds` on
GitHub, in the branch `contents`. A new server gets these files back from there by
itself. Everything else in `data/cache` can be read again.

Add it on the server with `crontab -e`. It does not run at the same minute as the
recorder:

```
47 * * * * sh $HOME/version-time-machine/hourly.sh >> $HOME/version-time-machine/data/hourly.log 2>&1
```

The files for Renovate need one setting in the repository: **Settings > Pages >
Source: GitHub Actions**.

For a message when it fails, save the address of a second check at healthchecks.io
in `alert_url_hourly.txt`. A run also counts as failed if we could not look at one of
the images for 2 days, or if the first look at a new one fails. If its makers deleted
it, delete its line in `repositories.txt`, too. The same happens if an explanation
waits for more than 2 days, for example because a public list has a new address.

To explain older changes of official images, copy a part of Docker's public
archive. The whole archive has 24 GB and can fill your disk. This copy needs only
about 100 MB for one year:

```sh
git clone --no-checkout --filter=blob:none --shallow-since=2025-12-20 https://github.com/docker-library/repo-info ~/repo-info
python3 describe.py archive ~/repo-info --since 2026-01-01
```

The first day of the copy must be some days before `--since`. For each version, the
import stops where your own recordings begin, and it leaves out what is saved already.
So no change counts twice. If something failed, start the second command again.

`python3 report.py 2026-12` writes the report of a month from the saved files.

### How it looks inside

Many makers store two small files next to an image: a list of everything inside
(SBOM) and a build record. `inside.py` compares them without downloading the image.
If there is no list, `layers.py` reads the package database from the image. Then
`fixes.py` asks the lists of Debian, Ubuntu, Alpine and Red Hat which security
problems the new packages fixed. `looker.py` does the same when somebody asks for
two digests on the page `/compare`.

We compare the content for Linux on normal Intel and AMD computers. The makers build
the content for Windows and for other processor types at other times, and each time
the digest changes. If only that changed, we say so, and the start page and the
reports do not count it.

We say what changed. We never say that an update is safe.

## Get a message when a recording fails

1. Create a free account at https://healthchecks.io and add one check.
2. Set its schedule to `17 */12 * * *`, the time zone to the one your server
   uses, and the grace time to 1 hour.
3. On the server, save the check's address in a file called `alert_url.txt`:

   ```sh
   echo "https://hc-ping.com/your-own-code" > alert_url.txt
   ```

4. Run `sh daily.sh` and look for a green result on the website.

You get a message when a recording fails, and also when no report arrives, for
example because the server is off. Keep the address private. Git ignores the
file.

## Restore from a backup

The files in `data/daily` are enough to recreate the database:

```sh
python3 recorder.py rebuild
```

It checks every saved file first, and it keeps the old database as
`data/history.db.old`. Test this once in a fresh copy of the repository.

Keep a copy of `data/seen` and `data/inside`, too. Nobody can create them again:
later, most registries do not say when a version appeared, and many delete old
content.

## What it saves

- `data/daily/`: one CSV file for each run. These files are the real history.
  Keep them in Git, and keep a copy away from the server.
- `data/seen/`: when each version first appeared, one file for each image. A time
  changes only if a version disappears and comes back. Git shows every change.
- `data/inside/`: what was inside each change, one small file for each.
- `data/cache/builds/`: everything inside each content that we read: packages, settings
  and the build record. These files are only in the branch `contents`.
- `data/history.db`: a SQLite database for quick searches. Git ignores it.

Each check has one of three results:

- `found`: the tag exists, and its digest was saved
- `missing`: the source says that the tag does not exist
- `error`: the check failed. An error never counts as a change.

The program exits with an error code when more than 5% of the checks fail.
`daily.sh` passes that code on, so a monitor can raise an alarm.

Before each run, the program compares the computer's clock with the time on
other servers. If the clock is more than 2 minutes wrong, it records nothing,
because a history with wrong times is worthless.

## Read the results carefully

- A change alone does not mean an attack. Most changes are normal rebuilds, for
  example with security fixes.
- A fixed problem in a package does not prove that anybody could attack your program
  through it.
- We can see only what the package lists show. A change in other files stays unseen.
- The program knows only that the content changed between two checks, not the
  exact minute.
- A digest covers all processor types of an image. If one of them changes, the
  digest changes too.

## Other records

Docker keeps a [public archive](https://github.com/docker-library/repo-info) of
its own official images in Git. This project adds images from other makers and
other registries, one place to search all of them, and an API. Quay shows
replaced content only for a short time, 14 days when we looked.

## The image list

`images.txt` has one image per line. The versions were chosen on 31 December
2026. Add new versions when they come out, and keep the old ones, because old
versions can change too. Use the full version number. Names such as `latest` are meant
to move.

## Be polite to the sources

Docker says that version checks do not count towards its pull limit, but it
limits very fast use: https://docs.docker.com/docker-hub/usage/pulls/. The
program waits between checks and slows down when a source asks for it. Before it
looks inside an image at Docker Hub, it asks how many free requests are left, and it
stops before they are used up. Read the terms of each source before you add thousands
of images.

## Names

This project is not connected with Docker, GitHub, Quay or the Kubernetes project.
Docker and Docker Hub are trademarks or registered trademarks of Docker, Inc. in the
United States and/or other countries. All other names belong to their owners.

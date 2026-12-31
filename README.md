# Version time machine

This program records which content popular container image versions point to.
Run it every day, and it builds a history. For most images outside Docker's
official ones, this is hard or impossible to create later.

- **Website:** https://version-time-machine.duckdns.org
- **First report:** [in December 2026, 38 of 57 exact versions of official
  images got new content](reports/2026-12.md)

A tag such as `postgres:16.16` is only a name. Its owner can point it to
different content at any time. Each image also has a digest, a fingerprint of
its exact content. This program saves the digest behind every tag, so you can
see when the content changed. A small website and an API show the result.

It never downloads an image. It needs Python 3.9 or newer and nothing else.

## Try it

```sh
python3 -m unittest            # run the tests
python3 recorder.py run        # record every image in images.txt
python3 recorder.py changes    # list every change found so far
python3 recorder.py show docker.io/library/postgres:16.16
python3 recorder.py rebuild    # recreate the database from the saved files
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

The website only reads the files in `data/daily`. It never writes there, and
the recorder does not need it. It notices new recordings by itself.

The page `/metrics` has numbers for Prometheus.

## The website on Kubernetes

```
change on "main"  ->  GitHub tests it and builds an image  ->  branch "release"
                                                                      |
visitor  <-  website  <-  Kubernetes (K3s)  <-  Argo CD follows this branch
```

- `deploy/website/`: the website, its alarm rules and its Grafana dashboard
- `deploy/public/`: the door to the internet: Caddy with an HTTPS certificate
- `deploy/apps/`: what Argo CD installs: the parts above, and Prometheus with
  Grafana
- `setup/`: sets up the main server, and more servers if you have them, with
  Ansible
- `.github/`: the tests, the release, and a test that rebuilds everything on a
  new server after each release and adds a second one

The recorder does not run in Kubernetes. It keeps its own schedule, so the
history grows even when Kubernetes or the website is broken. The website reads
the recordings from GitHub and looks for new ones every 2 minutes.

### Set up the main server

You need Ubuntu 24.04 on an ARM processor, 4 GB of free memory, 10 GB of free
disk, and [Tailscale](https://tailscale.com). The server can also do other
work, but ports 80 and 443 must be free for the website. On GitHub, the newest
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
`git pull --rebase origin main` in this folder on every server, and then the
last command again.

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
   cd ~/version-time-machine && git pull --rebase origin main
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

Only the website is open to the internet. For the rest, run one of these on your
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

The website is at https://version-time-machine.duckdns.org. To use another
address, change it in `deploy/public/Caddyfile`, in `deploy/website/website.yaml`
and in `.github/workflows/rebuild.yml`. The name must point to the main server,
and the firewall of your cloud must let ports 80 and 443 through. No other
program on the main server may use these ports. Do all this before you push.
Caddy then gets the certificate by itself.

If something was not ready, Caddy tries again later, but it can wait up to 6
hours. To try at once, run this on the main server, at most twice in one hour,
because Let's Encrypt limits failed attempts:

```sh
k3s kubectl -n public delete pod -l app.kubernetes.io/name=caddy
```

### Change it, and go back

Commit a change, then run `git pull --rebase origin main` and `git push`. The
pull is needed because the server adds its recordings to `main`. If the tests
pass, the website changes a few minutes later. The old version keeps running
until the new one answers. To go back, run `git revert`, then pull and push in
the same way. Do not change things with `kubectl`, because Argo CD puts them
back.

The recorder is different. The server takes a new `recorder.py`, `images.txt`
or `daily.sh` with its next recording, even if the tests on GitHub fail, and
uses it from the recording after that. If the recorder cannot start or cannot
read the list, the server keeps the old files and reports a failed run. Run
`python3 -m unittest` before you push such a change.

### Remove it

```sh
k3s-uninstall.sh                           # on a worker: k3s-agent-uninstall.sh
vtm-firewall remove
rm -r /etc/systemd/system/k3s*.service.d /usr/local/sbin/vtm-firewall /etc/sysctl.d/90-version-time-machine.conf /usr/local/lib/k3s-install.sh
```

This deletes everything in Kubernetes, also the numbers in Prometheus. The
recordings and the recorder stay.

After you removed a worker, run `k3s kubectl delete node NAME` on the main server.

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

The files in `data/daily` are enough to recreate everything:

```sh
python3 recorder.py rebuild
```

It checks every saved file first, and it keeps the old database as
`data/history.db.old`. Test this once in a fresh copy of the repository.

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

Before each run, the program compares the computer's clock with the time on
other servers. If the clock is more than 2 minutes wrong, it records nothing,
because a history with wrong times is worthless.

## Read the results carefully

- A change alone does not mean an attack. Most changes are normal rebuilds, for
  example with security fixes. This record cannot tell you why something changed.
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
program waits between checks and slows down when a source asks for it. Read the
terms of each source before you add thousands of images.

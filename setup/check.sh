#!/bin/sh
# Is there room for Kubernetes on this server? This only reads. It changes nothing. Run it as root:
#   sh check.sh server 100.x.x.x 100.y.y.y     for the main server
#   sh check.sh agent 100.x.x.x 100.y.y.y      for a worker
# The addresses are the Tailscale addresses of the other servers. It tests the way to them.
role=${1:-server}
case $role in server | agent) ;; *) echo "Write server or agent first, and then the addresses."; exit 1 ;; esac
[ $# -eq 0 ] || shift
# The main server also opens ports 80 and 443 for the website.
if [ "$role" = server ]; then need=4096 web="80 443"; else need=1024 web=; fi
problems=0
bad() { echo "  PROBLEM: $1"; problems=$((problems + 1)); }
title() { echo; echo "== $1"; }

if [ -x /usr/local/bin/k3s ] && ls /etc/systemd/system/k3s*.service.d/firewall.conf >/dev/null 2>&1; then
    echo "RESULT: OK. This server has already been set up, so this check is not needed."
    exit 0
fi

title "System"
. /etc/os-release
echo "  name: $(hostname)"
echo "  $PRETTY_NAME, $(uname -m), kernel $(uname -r), up since $(uptime -s)"
[ "$(id -u)" = 0 ] || bad "run this as root"
[ "$ID $VERSION_ID" = "ubuntu 24.04" ] || bad "tested only with Ubuntu 24.04"
[ "$(uname -m)" = aarch64 ] || bad "the website is built only for ARM processors (aarch64)"

title "Free room"
cores=$(nproc)
memory=$(awk '/^MemAvailable/ {print int($2 / 1024)}' /proc/meminfo)
disk=$(df -Pm /var/lib | awk 'NR == 2 {print $4}')
echo "  $cores processors, load $(cut -d' ' -f1-3 /proc/loadavg)"
echo "  $memory MB memory free to use, $(awk '/^SwapFree/ {print int($2 / 1024)}' /proc/meminfo) MB swap free"
echo "  $disk MB disk free"
[ "$cores" -ge 2 ] || bad "2 processors are needed"
[ "$memory" -ge "$need" ] || bad "$need MB of free memory are needed"
[ "$disk" -ge 10240 ] || bad "10240 MB of free disk are needed"

title "Kubernetes that is already here"
found=0
for name in k3s kubelet microk8s k0s; do
    if command -v "$name" >/dev/null 2>&1; then
        bad "$name is already installed"
        found=1
    fi
done
[ "$found" = 1 ] || echo "  none"

title "Ports that Kubernetes needs"
used=0
for port in $web 6443 6444 9100 10010 10248 10249 10250 10256 10257 10258 10259; do
    line=$(ss -Hltnp "sport = :$port" | head -n 1)
    if [ -n "$line" ]; then
        bad "port $port is used: $line"
        used=1
    fi
done
[ -z "$(ss -Hlun 'sport = :8472')" ] || { bad "port 8472 (UDP) is used"; used=1; }
[ "$used" = 1 ] || echo "  all free"

title "Tailscale"
address=$(ip -4 -o address show dev tailscale0 2>/dev/null | awk '{sub("/.*", "", $4); print $4}')
if [ -n "$address" ]; then echo "  this server: $address"; else bad "there is no tailscale0"; fi
for other in "$@"; do
    # "via DERP" means that the traffic goes through a slow server of Tailscale.
    answer=$(tailscale ping -c 5 "$other" 2>&1 | tail -n 1)
    echo "$answer" | sed 's/^/  /'
    case $answer in
        *pong*DERP*|*"direct connection not established"*) bad "no direct way to $other" ;;
        *pong*) ;;
        *) bad "$other does not answer" ;;
    esac
    # Some servers may answer but not start a connection themselves. Kubernetes needs both.
    timeout 5 bash -c "</dev/tcp/$other/22" 2>/dev/null || bad "no connection to port 22 of $other"
done

title "Network ranges that Kubernetes needs (10.42.x.x and 10.43.x.x)"
routes=$(ip -4 route show table all | grep -E '(^|[ /])10\.4[23]\.|(^| )10\.0\.0\.0/8' || true)
if [ -n "$routes" ]; then bad "in use: $routes"; else echo "  free"; fi

title "All programs that wait for connections"
ss -Hltnp | awk '{split($6, name, "\""); print "  " $4 "  " name[2]}' | sort -u

title "Docker containers"
if command -v docker >/dev/null 2>&1; then
    docker ps --format '  {{.Names}}  {{.Image}}  {{.Ports}}'
else
    echo "  Docker is not installed"
fi

title "Firewall"
iptables -S INPUT | sed 's/^/  /'
iptables -S FORWARD | sed 's/^/  /'

echo
if [ "$problems" = 0 ]; then
    echo "RESULT: OK. There is room for Kubernetes."
else
    echo "RESULT: $problems problem(s). Do not install yet."
    exit 1
fi

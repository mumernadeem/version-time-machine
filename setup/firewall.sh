#!/bin/sh
# Lets Kubernetes through the firewall of an Oracle server: the pods, and the other servers of the
# cluster, which come through Tailscale. The ports of Kubernetes stay closed for everybody else.
# K3s runs this before every start. It is safe to repeat.
#   firewall.sh           add the rules
#   firewall.sh remove    take them away
#
# It never saves the rules and never empties a chain of another program. Do not run
# "netfilter-persistent save" or "iptables -F" on a server with Docker or Kubernetes.
set -eu
PODS=10.42.0.0/16

input_rule() { iptables -w 30 "$1" INPUT ${2:-} -j VTM-IN; }
forward_rule() { iptables -w 30 "$1" FORWARD ${2:-} -j VTM-FWD; }
raw_rule() { iptables -w 30 -t raw "$1" PREROUTING ${2:-} ! -i lo -s "$PODS" -j VTM-RAW; }
ipv6_rule() { ip6tables -w 30 "$1" INPUT ${2:-} ! -i lo -p tcp -m multiport --dports 6443,9100,10250 -j DROP; }
ipv6_pods_rule() { ip6tables -w 30 "$1" INPUT ${2:-} -i cni0 -j DROP; }

if [ "${1:-}" = remove ]; then
    iptables -w 30 -S INPUT >/dev/null || exit 1  # it says why, for example if you are not root. The next lines hide errors
    for rule in input_rule forward_rule raw_rule ipv6_rule ipv6_pods_rule; do
        while "$rule" -C 2>/dev/null; do "$rule" -D; done
    done
    for chain in "filter VTM-IN" "filter VTM-FWD" "raw VTM-RAW"; do
        set -- $chain
        iptables -w 30 -t "$1" -F "$2" 2>/dev/null && iptables -w 30 -t "$1" -X "$2"
    done
    exit 0
fi

# K3s needs the address of Tailscale. If it is not there yet, stop. K3s tries again in 5 seconds.
ip -4 address show dev tailscale0 | grep -q inet || { echo "Tailscale is not ready."; exit 1; }

# With --noflush, only the chains that are named here are replaced, all at once.
iptables-restore -w 30 --noflush <<RULES
*filter
:VTM-IN - [0:0]
:VTM-FWD - [0:0]
-A VTM-IN -i lo -j RETURN
-A VTM-IN -i tailscale0 -p tcp -m multiport --dports 6443,9100,10250 -j ACCEPT
-A VTM-IN -i tailscale0 -p udp --dport 8472 -j ACCEPT
-A VTM-IN -i cni0 -s $PODS -j ACCEPT
-A VTM-IN -i flannel.1 -s $PODS -j ACCEPT
-A VTM-IN -s $PODS -j DROP
-A VTM-IN -p tcp -m multiport --dports 6443,9100,10250 -j DROP
-A VTM-IN -p udp --dport 8472 -j DROP
-A VTM-FWD -i cni0 -s $PODS -j ACCEPT
-A VTM-FWD -i flannel.1 -o cni0 -s $PODS -j ACCEPT
-A VTM-FWD -o cni0 -d $PODS -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
COMMIT
*raw
:VTM-RAW - [0:0]
-A VTM-RAW -d 169.254.169.254/32 -p udp --dport 53 -j RETURN
-A VTM-RAW -d 169.254.169.254/32 -p tcp --dport 53 -j RETURN
-A VTM-RAW -d 169.254.0.0/16 -j DROP
-A VTM-RAW -p tcp -m addrtype --dst-type LOCAL -m multiport --dports 6443,9100,10250 -j RETURN
-A VTM-RAW -p tcp ! --syn -m addrtype --dst-type LOCAL -j RETURN
-A VTM-RAW -m addrtype --dst-type LOCAL -j DROP
-A VTM-RAW -d 100.100.100.100/32 -p udp --dport 53 -j RETURN
-A VTM-RAW -d 100.100.100.100/32 -p tcp --dport 53 -j RETURN
-A VTM-RAW -d 100.64.0.0/10 -p tcp -m multiport --dports 6443,9100,10250 -j RETURN
-A VTM-RAW -d 100.64.0.0/10 -j DROP
-A VTM-RAW -d 172.16.0.0/12 -j DROP
-A VTM-RAW -d 192.168.0.0/16 -j DROP
COMMIT
RULES
# VTM-RAW says what a pod may not reach. It works before the rules of Kubernetes and Docker, which
# would let everything through. "! -i lo" leaves out the server when it talks to itself, because it
# can use an address of the pod network for that.
# - 169.254.x.x: Oracle lets only root reach the disks and secrets of the server there. Pods may use
#   only the name server.
# - The server itself: pods need the three ports of Kubernetes and may answer the server ("! --syn").
#   All other programs, such as a desktop or a database, stay closed for them.
# - 100.x.x.x: the other computers in Tailscale. The same three ports, and the name server of Tailscale.
# - 172.16.x.x and 192.168.x.x: the containers of Docker.

# Our rules must come before the last rule of Oracle, which refuses everything.
input_rule -C 2>/dev/null || input_rule -I 1
forward_rule -C 2>/dev/null || forward_rule -I 1
raw_rule -C 2>/dev/null || raw_rule -I 1
# The same ports also listen on IPv6. And pods use only IPv4 here, but Linux gives each of them an IPv6 address for the
# way to this server, too. Nobody may use it to reach the other programs.
[ -d /proc/sys/net/ipv6 ] || exit 0
ipv6_rule -C 2>/dev/null || ipv6_rule -I 1
ipv6_pods_rule -C 2>/dev/null || ipv6_pods_rule -I 1

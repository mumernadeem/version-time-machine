#!/bin/sh
# Prepares the server where the website has its door, see deploy/door. Run it there as root, at any time again:
#   sh setup/door.sh 10.0.0.80
# It gives this server a second address, which belongs only to the website, and a folder for the certificates. It also
# takes the newest firewall rules for pods. All other programs keep the first address and its ports.
# In the Oracle console, the address must be a secondary private IP address of this server, with a public one.
set -eu
cd "$(dirname "$0")"
address=$1
case $address in *[!0-9.]* | "") echo "This is not an address: $address"; exit 1 ;; esac

# K3s runs these rules before every start. They are safe to repeat, and they only say what pods may not reach.
if [ -x /usr/local/sbin/vtm-firewall ]; then
    install -m 755 firewall.sh /usr/local/sbin/vtm-firewall
    /usr/local/sbin/vtm-firewall
fi

# On "lo", no other program takes the address away again, for example when the network starts anew.
cat > /etc/systemd/system/version-time-machine-address.service <<UNIT
[Unit]
Description=The address of the website Version time machine
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/ip address replace $address/32 dev lo
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable -q version-time-machine-address
systemctl restart version-time-machine-address

# 65533 is the user of Caddy in deploy/door/door.yaml. Nobody else may read the keys.
install -d -m 755 /var/lib/version-time-machine
install -d -m 700 -o 65533 -g 65533 /var/lib/version-time-machine/certificates
ip -4 -o address show dev lo | grep -qF " $address/32 " || { echo "The address is not there."; exit 1; }
echo "This server now has the address $address for the website."

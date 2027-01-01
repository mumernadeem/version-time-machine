#!/bin/sh
# Add a second server to the cluster and test the way between both, and the door of the website on the
# second one. A container plays the worker "home", and a Docker network with the name tailscale0 plays
# Tailscale. Only for a machine that is thrown away afterwards. Run it as root after setup/server.yml.
set -eu
image=docker.io/rancher/k3s:v1.37.4-k3s1@sha256:df13d70f3ae9f8b4fc60516ef6c78d6f7da7367e41016611ed9a7f2e9b804f9a
website=$(k3s kubectl -n website get deployment website -o jsonpath='{.spec.template.spec.containers[0].image}')

docker run -d --name worker --hostname home --privileged --network tailscale0 --ip 100.64.0.2 \
    --tmpfs /run --tmpfs /var/run -v /var/lib/rancher/k3s/server/agent-token:/token:ro "$image" \
    agent --server https://100.64.0.1:6443 --token-file /token --node-ip 100.64.0.2 --flannel-iface eth0 \
    --node-label region=test --node-taint region=test:NoSchedule > /dev/null
for try in $(seq 30); do
    if k3s kubectl wait --for=condition=Ready node/home --timeout=5s; then break; fi
    sleep 5
done
k3s kubectl wait --for=condition=Ready node/home --timeout=5s || { docker logs --tail 40 worker; exit 1; }

k3s kubectl apply -f - <<YAML
apiVersion: v1
kind: Pod
metadata: {name: far, namespace: default}
spec:
  nodeSelector: {kubernetes.io/hostname: home}
  tolerations: [{key: region, operator: Exists}]
  containers:
    - name: far
      image: $website
      command: [python, -m, http.server, "8000", --directory, /tmp]
YAML
k3s kubectl wait --for=condition=Ready pod/far --timeout=180s
far=$(k3s kubectl get pod far -o jsonpath='{.status.podIP}')

echo "The main server reaches a pod on the worker:"
curl -fsS --max-time 10 --retry 10 --retry-delay 1 --retry-all-errors -o /dev/null "http://$far:8000/"
echo ok
echo "A pod on the worker finds the website by name and gets a long answer:"
k3s kubectl exec far -- python -c "
import urllib.request
size = len(urllib.request.urlopen('http://website.website/api/v1/images?limit=500', timeout=20).read())
print('ok,', size, 'bytes')
assert size > 50000"
echo "A pod on the worker reaches the Kubernetes API, but no other port of the main server:"
reach() { k3s kubectl exec far -- python -c "import socket; socket.create_connection(('$1', $2), 5)" 2>/dev/null; }
reach 10.43.0.1 443
python3 -m http.server 5902 --bind 0.0.0.0 > /dev/null 2>&1 &
sleep 2
curl -fsS --max-time 5 -o /dev/null http://127.0.0.1:5902/
if reach 10.42.0.1 5902; then echo "FAILED: port 5902 is open for pods of the worker"; exit 1; fi
echo ok
kill $!

echo "The door of the website opens on the second address of the worker, and only there:"
# The same as setup/door.sh, because this container has no systemd.
docker exec worker sh -c "ip address replace 10.0.0.80/32 dev lo
    mkdir -p /var/lib/version-time-machine/certificates
    chown 65533:65533 /var/lib/version-time-machine/certificates"
ip route add 10.0.0.80/32 via 100.64.0.2
k3s kubectl -n door rollout status daemonset/caddy --timeout=300s || {
    k3s kubectl -n door describe pods; k3s kubectl -n door logs daemonset/caddy --tail=20; exit 1; }
[ "$(k3s kubectl -n door get daemonset caddy -o jsonpath='{.status.numberReady}')" = 1 ]
# It gets no real certificate here, because the name points to the real server. So test the way to it, and the redirect.
curl -sS --max-time 10 --retry 10 --retry-delay 2 --retry-all-errors -D - -o /dev/null \
    -H "Host: version-time-machine.com" http://10.0.0.80/ | tee answer.txt
grep -qi '^location: https://version-time-machine.com/' answer.txt
timeout 5 bash -c "</dev/tcp/10.0.0.80/443"
for port in 80 443; do
    if timeout 5 bash -c "</dev/tcp/100.64.0.2/$port" 2> /dev/null; then echo "FAILED: port $port is open on the first address, too"; exit 1; fi
done
echo "The door reaches the website:"
k3s kubectl -n door exec daemonset/caddy -- wget -q -O - http://10.43.0.21/healthz

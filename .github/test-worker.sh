#!/bin/sh
# Add a second server to the cluster and test the way between both. A container plays the worker,
# and a Docker network with the name tailscale0 plays Tailscale. Only for a machine that is thrown
# away afterwards. Run it as root after setup/server.yml.
set -eu
image=docker.io/rancher/k3s:v1.37.4-k3s1@sha256:df13d70f3ae9f8b4fc60516ef6c78d6f7da7367e41016611ed9a7f2e9b804f9a
website=$(k3s kubectl -n website get deployment website -o jsonpath='{.spec.template.spec.containers[0].image}')

docker run -d --name worker --hostname worker --privileged --network tailscale0 --ip 100.64.0.2 \
    --tmpfs /run --tmpfs /var/run -v /var/lib/rancher/k3s/server/agent-token:/token:ro "$image" \
    agent --server https://100.64.0.1:6443 --token-file /token --node-ip 100.64.0.2 --flannel-iface eth0 \
    --node-label region=test --node-taint region=test:NoSchedule > /dev/null
for try in $(seq 30); do
    if k3s kubectl wait --for=condition=Ready node/worker --timeout=5s; then break; fi
    sleep 5
done
k3s kubectl wait --for=condition=Ready node/worker --timeout=5s || { docker logs --tail 40 worker; exit 1; }

k3s kubectl apply -f - <<YAML
apiVersion: v1
kind: Pod
metadata: {name: far, namespace: default}
spec:
  nodeSelector: {kubernetes.io/hostname: worker}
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

#!/bin/sh
# Check a server that setup/server.yml has set up. It only reads. Run it as root.
set -eu

wait_for() {  # wait_for "what" command...
    what=$1; shift
    for try in $(seq 60); do
        if "$@" >/dev/null 2>&1; then echo "ok: $what"; return; fi
        sleep 10
    done
    echo "FAILED: $what"
    "$@" || true
    exit 1
}
healthy() { [ "$(k3s kubectl -n argocd get application "$1" -o jsonpath='{.status.sync.status} {.status.health.status}')" = "Synced Healthy" ]; }
prometheus() {  # is there an answer to this question?
    curl -fsS --get --data-urlencode "query=$1" http://10.43.0.24:9090/api/v1/query | grep -q '"value":'
}
root_synced() { [ "$(k3s kubectl -n argocd get application root -o jsonpath='{.status.sync.status}')" = Synced ]; }
rule() { curl -fsS http://10.43.0.24:9090/api/v1/rules | grep -q '"name":"RecordingLate"'; }
dashboard() {
    password=$(k3s kubectl -n monitoring get secret grafana-admin -o jsonpath='{.data.admin-password}' | base64 -d)
    curl -fsS -u "admin:$password" http://10.43.0.23/api/dashboards/uid/version-time-machine
}

wait_for "Argo CD follows the branch release" root_synced
wait_for "Argo CD: website" healthy website
wait_for "Argo CD: monitoring" healthy monitoring
wait_for "Argo CD: public" healthy public
wait_for "Argo CD: door" healthy door
wait_for "Argo CD: graveyard" healthy graveyard
wait_for "the website shows recordings" curl -fsS http://10.43.0.21/healthz
wait_for "Prometheus reads the website" prometheus 'vtm_recordings{job="website"} > 0'
wait_for "Prometheus reads the server" prometheus 'node_memory_MemAvailable_bytes'
wait_for "Prometheus reads the pods" prometheus 'container_memory_working_set_bytes{namespace="website"}'
wait_for "the alarm rules are loaded" rule
wait_for "Grafana has the dashboard" dashboard

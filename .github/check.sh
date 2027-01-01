#!/bin/sh
# Find mistakes in the files for Kubernetes before they are released. GitHub runs this.
set -eu
kubernetes=1.37.4
prometheus=quay.io/prometheus/prometheus:v3.17.0
work=$(mktemp -d)

for file in daily.sh hourly.sh setup/*.sh .github/*.sh; do sh -n "$file"; done

echo "== The files of the website"
kubectl kustomize deploy/website > "$work/website.yaml"
for part in public door; do
    kubectl kustomize "deploy/$part" > "$work/$part.yaml"
    docker run --rm -v "$PWD/deploy/$part:/etc/caddy:ro" "$(yq 'select(.kind == "Deployment" or .kind == "DaemonSet") | .spec.template.spec.containers[0].image' "$work/$part.yaml")" \
        caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
done

echo "== Prometheus, Grafana and Argo CD with our settings"
app=deploy/apps/monitoring.yaml
yq '.spec.source.helm.valuesObject' "$app" > "$work/values.yaml"
helm template monitoring "$(yq '.spec.source.chart' "$app")" --repo "$(yq '.spec.source.repoURL' "$app")" \
    --version "$(yq '.spec.source.targetRevision' "$app")" --namespace monitoring \
    --kube-version "$kubernetes" --values "$work/values.yaml" > "$work/monitoring.yaml"
app=setup/argocd.yaml
yq '.spec.valuesContent' "$app" > "$work/values.yaml"
helm template argocd "$(yq '.spec.chart' "$app")" --repo "$(yq '.spec.repo' "$app")" \
    --version "$(yq '.spec.version' "$app")" --namespace argocd \
    --kube-version "$kubernetes" --values "$work/values.yaml" > "$work/argocd.yaml"
grep -q 'clusterIP: "\?10.43.0.22' "$work/argocd.yaml"
grep -q 'clusterIP: "\?10.43.0.23' "$work/monitoring.yaml"
grep -q 'clusterIP: "\?10.43.0.24' "$work/monitoring.yaml"

echo "== Does every object have the right form?"
curl -fsSL -o "$work/kubeconform.tar.gz" \
    https://github.com/yannh/kubeconform/releases/download/v0.8.0/kubeconform-linux-arm64.tar.gz
echo "1f53fc8e81258197a35e8603054162a5af1de8c5af13746c71ab680d9534ed87  $work/kubeconform.tar.gz" | sha256sum -c -
tar -xzf "$work/kubeconform.tar.gz" -C "$work" kubeconform
check() {
    "$work/kubeconform" -summary -kubernetes-version "$kubernetes" -skip CustomResourceDefinition \
        -schema-location default \
        -schema-location 'https://raw.githubusercontent.com/datreeio/CRDs-catalog/30883252474b5f2f5eba6a187d7bdc40da0678da/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json' "$@"
}
check -strict "$work/website.yaml" "$work/public.yaml" "$work/door.yaml" deploy/apps/*.yaml setup/root.yaml
check "$work/monitoring.yaml" "$work/argocd.yaml"

echo "== The alarm rules"
yq 'select(.kind == "PrometheusRule") | .spec' "$work/website.yaml" > "$work/rules.yaml"
chmod 755 "$work"
docker run --rm -v "$work:/work:ro" --entrypoint promtool "$prometheus" check rules /work/rules.yaml

# Kubernetes Deployment Example

This directory contains a self-contained example manifest (`bot-hub.yaml`) for running a single-replica `bot-hub` instance backed by a SQLite `PersistentVolumeClaim`.

## Prerequisites

1. Build and push the container image to your registry and update `image:` in `bot-hub.yaml`.
2. Update `spec.rules[0].host` (default: `bots.example.com`), `ingressClassName`, and the `NetworkPolicy` ingress selector to match your ingress controller.
3. Update `storageClassName` if your cluster uses a different default storage class.
4. Create the `bot-hub-secret` (never commit real secrets to Git — prefer an external secrets manager such as External Secrets Operator or Infisical):

```bash
kubectl create namespace bot-hub

kubectl create secret generic bot-hub-secret \
  -n bot-hub \
  --from-literal=BOT_HUB_ADMIN_TOKEN="$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')" \
  --from-literal=BOT_HUB_KEK="$(openssl rand -base64 32)"
```

5. Apply the manifest:

```bash
kubectl apply -f examples/k8s/bot-hub.yaml
```

> **Note:** Because SQLite is stored on a `ReadWriteOnce` PVC, keep `replicas: 1` and `strategy.type: Recreate`. Pin the pod to a node with `nodeSelector` if using `local-path` storage.

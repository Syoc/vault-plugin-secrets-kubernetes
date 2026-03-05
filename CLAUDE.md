# vault-plugin-secrets-kubernetes

Vault secrets engine plugin that dynamically generates Kubernetes service account tokens.

## Environment setup

Go 1.25 is required. Use the pre-installed version:

```bash
source /usr/local/use-go-1.25.1.sh
```

When running `go` commands, route `storage.googleapis.com` through the local proxy by
overriding `no_proxy` (otherwise Go's DNS resolver can't resolve it):

```bash
export NO_PROXY="localhost,127.0.0.1,169.254.169.254,metadata.google.internal,*.svc.cluster.local,*.local"
export no_proxy="$NO_PROXY"
```

## Common commands

```bash
# Build
make dev

# Unit tests (no Kubernetes cluster needed)
make test

# Format check
make fmtcheck

# Auto-format
make fmt
```

## Running unit tests locally

```bash
source /usr/local/use-go-1.25.1.sh
NO_PROXY="localhost,127.0.0.1,169.254.169.254,metadata.google.internal,*.svc.cluster.local,*.local" \
no_proxy="$NO_PROXY" \
GONOSUMDB='*' \
go test . -short -v
```

## Integration tests

Integration tests require a live Kubernetes cluster (kind) and a running Vault instance.

```bash
# Create the kind cluster
make setup-kind

# Build the plugin and deploy Vault into the cluster
make setup-integration-test

# Run integration tests
make integration-test

# Tear down
make teardown-integration-test
make delete-kind
```

## Architecture

- `backend.go` — plugin entrypoint, wires together paths and WAL rollback
- `kube_service_account.go` — `kubeTokenRevoke`: called by Vault on every lease expiry/revocation; best-effort (always returns nil, logs warnings on K8s errors so the engine can always be disabled)
- `path_creds.go` — credential generation (`createCreds`), `getClient`
- `client.go` — thin wrapper around `k8s.io/client-go`
- `wal.go` — WAL rollback for partially-created credentials
- `integrationtest/` — end-to-end tests against a real cluster

## Key behaviours

- **Revocation is best-effort.** If the Kubernetes cluster is unreachable or auth fails, `kubeTokenRevoke` logs a warning and returns nil so Vault can always complete lease revocation and engine disable. Orphaned K8s resources can be found with label selector `app.kubernetes.io/managed-by=HashiCorp-Vault`.
- **WAL rollback** cleans up partially-created resources (role/binding/SA) if credential creation is interrupted. Entries expire after 24 hours.

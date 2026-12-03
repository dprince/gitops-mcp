# Operational Drills & Runbooks (`gitops-mcp`)

This runbook documents the operational drills to execute before promoting the
RHOSO GitOps MCP workflow to production. In the validated-pattern architecture,
`gitops-mcp` runs in the platform GitOps namespace (e.g. `rhoso-gitops`), while
`OpenStackAssistant` and its `mcp-auth-proxy` sidecar run in the `openstack`
namespace.

## Drill 1 — Instant Kill-Switch (Halt AI Proposals Without Disrupting Diagnostics)

**Goal:** Immediately disable all AI GitOps proposal creation during an incident
while keeping read-only `OpenStackAssistant` diagnostics and the RHOSO control
plane completely unaffected.

1. Scale `openstack-gitops-mcp` to `0` replicas (or disable/pause the
   `gitops-mcp` Argo CD application in `validated-pattern`):
   ```bash
   kubectl -n rhoso-gitops scale deployment/openstack-gitops-mcp --replicas=0
   ```
2. Verify zero running pods:
   ```bash
   kubectl -n rhoso-gitops get pods -l app.kubernetes.io/name=openstack-gitops-mcp
   ```
3. Confirm in `OpenStackAssistant` that:
   - Calling any `gitops_*` tool fails closed immediately (no branches or PRs created).
   - Read-only cluster and OpenStack diagnostics continue functioning normally.
4. Restore when ready:
   ```bash
   kubectl -n rhoso-gitops scale deployment/openstack-gitops-mcp --replicas=1
   ```

## Drill 2 — Zero-Downtime Credential, Signing Key & TLS Rotation

**Goal:** Rotate Git/Forge credentials, the Ed25519 commit-signing key, serving
TLS certificates, or projected ServiceAccount tokens without interrupting RHOSO
control-plane workloads.

### A. Rotate Ed25519 Commit Signing Key
1. Generate a new Ed25519 key pair:
   ```bash
   ssh-keygen -t ed25519 -N "" -C "gitops-mcp@example.org" -f /tmp/new_signing_key
   ```
2. Add the **new** public key alongside the old key in administrator
   `allowed_signers` (and bare-Git `GITOPS_ALLOWED_SIGNERS_FILE` if used) so
   both old and new commits verify cleanly during transition.
3. Update the Vault secret backing `openstack-gitops-mcp-signing-key` (synced
   by ESO into `rhoso-gitops`) and restart the deployment:
   ```bash
   kubectl -n rhoso-gitops rollout restart deployment/openstack-gitops-mcp
   kubectl -n rhoso-gitops rollout status deployment/openstack-gitops-mcp
   rm -f /tmp/new_signing_key /tmp/new_signing_key.pub
   ```
4. Propose a test branch, verify `git log --show-signature` validates against
   the new key, then revoke the old key from `allowed_signers`.

### B. Rotate Forge / Git Credential (GitHub App Key / GitLab PAT / SSH Key)
1. Mint the replacement token/key in the Git forge or server.
2. Update the Vault secret backing `openstack-gitops-mcp-credentials` in
   `rhoso-gitops` and restart `deployment/openstack-gitops-mcp`.
3. Verify `gitops_list_overlays` and `gitops_checkout` succeed, then revoke the
   old credential in the Git forge.

### C. Rotate Serving TLS Certificate & CA Bundle
- `gitops-mcp` hot-reloads `--tls-cert`, `--tls-key`, and optional
  `--tls-client-ca` automatically on rotation via `tlsconfig.Reloader` without
  pod restarts.
- `mcp-auth-proxy` hot-reloads `--ca-file`, `--client-cert`, and `--client-key`
  automatically on rotation without pod restarts.

### D. Verify Projected ServiceAccount Token Rotation
- Kubelet rotates the projected ServiceAccount token (`expirationSeconds: 600`)
  at `/var/run/secrets/mcp/<name>/token` well before expiry.
- `mcp-auth-proxy` detects the atomic symlink swap on the next request and
  injects the newly minted bearer token seamlessly.

## Drill 3 — Mid-Update Pause & Safe Abort

**Goal:** Demonstrate that rejecting an open PR or pausing between stages leaves
the production RHOSO cluster untouched and stable.

1. **Reject / Close an Open Proposal:**
   - Close an open `ai-proposed/*` PR (or delete the proposal branch on
     standalone Git) without merging.
   - Verify `gitops_proposal_status` reports the proposal is not merged.
   - Confirm Argo CD `Application` revisions and live cluster CRs are completely
     unchanged (nothing was merged into the protected base branch).
2. **Pause an In-Flight Change Mid-Flight:**
   - Leave the overlay's protected base branch at the current revision and keep
     Argo CD pinned at the current 40-char SHA (`syncPolicy.automated` is
     disabled, so no promotion happens without a human sync).
   - Confirm subsequent `MinorUpdate*` conditions remain `Status: False` with
     `Reason: Gated` until the administrator intentionally merges and promotes
     the next stage-advance PR.

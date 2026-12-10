# gitops-mcp

`gitops-mcp` provides two standalone Go binaries for integrating AI assistants (such as `OpenStackAssistant` running Goose) with **Red Hat OpenStack Services on OpenShift (RHOSO)** GitOps workflows under strict, server-enforced security boundaries:

1. **`cmd/gitops-mcp`** (`quay.io/openstack-k8s-operators/gitops-mcp`): A hardened Streamable HTTP [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) server that lets an assistant check out read-only snapshots of one or more GitOps overlay repositories (pinned to each overlay's actively-deployed revision), edit them locally, and propose policy-gated, signed patches back as pull requests / proposal branches across those repositories — never merging or pushing to a protected base branch.
2. **`cmd/mcp-auth-proxy`** (`quay.io/openstack-k8s-operators/mcp-auth-proxy`): A lightweight loopback HTTP-to-HTTPS reverse proxy sidecar that reads a rotating Kubernetes projected ServiceAccount token on every request (with a short cache TTL), strips any client-supplied `Authorization` header, injects `Authorization: Bearer <token>`, verifies the server's CA bundle (hot-reloaded), and optionally presents an mTLS client certificate (hot-reloaded).

## Architecture

```text
goose (assistant container in openstack namespace)
  │  HTTP, loopback only, no TLS              http://127.0.0.1:9100/mcp
  ▼
mcp-auth-proxy (sidecar container in assistant pod)
  │  re-reads /var/run/secrets/mcp/<name>/token (rotating projected SA token)
  │  injects  Authorization: Bearer <token>
  │  HTTPS, trusts pattern CA (optional mTLS client cert)
  ▼
gitops-mcp Service (validated-pattern namespace, e.g. rhoso-gitops)
  │  https://openstack-gitops-mcp.rhoso-gitops.svc:8443/mcp
  │  Kubernetes TokenReview(token, audience) → subject
  │  authorizes subject against policy.yaml auth.allowedServiceAccounts
  │  enforces RHOSO domain policy, diff limits, signed commits, refspec guards
  ▼
Forge (GitHub / GitLab / Forgejo / Bitbucket / Gerrit / Standalone bare Git)
  └─► proposal branch (ai-proposed/*) + PR/MR/change (never auto-merged)
```

### Trust Boundary & Cross-System Contract

Forge write credentials and the Ed25519 commit signing key live **only** in the platform/validated-pattern namespace (e.g. `rhoso-gitops`). The assistant pod holds only a short-lived, audience-scoped projected ServiceAccount token mounted solely in the `mcp-auth-proxy` sidecar.

The only coupling between the `validated-pattern` Helm chart (`charts/all/gitops-mcp/`) and `OpenStackAssistant` CRs in `openstack-operator` is:

| Contract Value | Authoritative Source (`validated-pattern` Helm values) | Consumer (`OpenStackAssistant` CR) |
|---|---|---|
| **TokenReview Audience** | `policy.auth.tokenReviewAudience` (e.g. `openstack-gitops-mcp.rhoso-gitops`) | `spec.mcpServers[].audience` (must match verbatim) |
| **Allowed SA Subject** | `policy.auth.allowedServiceAccounts` (`system:serviceaccount:openstack:openstackassistant-<name>`) | Assistant ServiceAccount (`openstackassistant-<name>`) |
| **Serving CA Bundle** | cert-manager CA replicated into `openstack` namespace (key `ca.crt`) | `spec.mcpServers[].caBundleSecretName` |
| **Endpoint URL** | `https://openstack-gitops-mcp.<pattern-ns>.svc:8443/mcp` | `spec.mcpServers[].url` |

Deployment manifests (Deployment, Service, ServiceAccount, TokenReview ClusterRole, NetworkPolicy, Certificate, ExternalSecrets, and forge preset `values`) live in the `validated-pattern` chart (`charts/all/gitops-mcp/`), not in this repository.

## MCP Tools

The server exposes a small, generic, **multi-repo** workflow. The agent works on real local copies of one or more GitOps overlays and proposes patches back; the server keeps sole custody of forge write credentials and the Ed25519 signing key and never merges or pushes to a protected base branch.

| Tool | Purpose |
|------|---------|
| `gitops_list_overlays` | List configured overlay repositories: `repoURL`, `baseBranch`, the paths the agent may read/patch, and (if known) the Argo CD `argoApp` name that deploys each overlay so the agent can look up its actively-deployed revision. |
| `gitops_checkout` | For each `{id, deployedCommitSha}`, return a ready-to-run `downloadCommand` that streams a read-only gzip tar snapshot (pinned to that revision) through the local `mcp-auth-proxy` (`GET /checkout/{id}.tgz?sha=…`, same SA-token auth, rate limit and audit as `/mcp`) into `./<id>` and creates a local git baseline. The archive never passes through the model context. The server validates the SHA is a real commit **on the overlay's protected base branch** and archives only the overlay's `allowedPaths` (never `.git` or governance files). Agents with no shell can pass `inline: true` to get `archiveBase64` in the result instead. The agent then edits and `git diff`s natively. |
| `gitops_submit_patches` | Submit locally drafted unified diffs (one per overlay) as signed proposal branches and PRs/MRs. Each diff is re-applied by the server on the pinned base SHA and validated against the overlay's `editProfile` (path / GVK / RFC 6901 field pointer / hygiene / size gates, plus always-denied Ansible C2 fields). Proposals are independent per overlay; results are reported per overlay. |
| `gitops_proposal_status` | Query PR/MR/change/branch state, CI checks, approvals, and merged commit SHA for a proposal on a given overlay. |

### Workflow

1. The agent (holding a **read-only Argo CD credential**) queries each overlay's Argo CD Application for `status.sync.revision`.
2. `gitops_checkout` with `{id, deployedCommitSha}` per overlay → extract snapshots and create local git baselines.
3. Edit locally and `git diff` to produce a minimal unified diff per overlay.
4. `gitops_submit_patches` with `{id, baseCommitSha, unifiedDiff, rationale}` per overlay → signed proposal PRs for human review.

## `policy.yaml` Schema

`gitops-mcp` loads and strictly validates `policy.yaml` at startup (`KnownFields(true)` — unknown fields fail closed).

```yaml
repositories:                            # required: one or more overlay repositories, keyed by overlay id
  prod-controlplane:
    forge: github                          # required: github | gitlab | forgejo | bitbucket | gerrit | standalone
    repoURL: https://github.com/org/repo.git  # required: authoritative GitOps repo URL (HTTPS or SSH; file:// rejected)
    proposalRepoURL: ""                    # optional: separate push-only proposal repo (two-repo isolation for standalone)
    apiURL: https://api.github.com         # optional: forge REST API base URL
    owner: org                             # optional: repository org/owner/namespace
    name: repo                             # optional: repository/project name
    gitlabProjectID: ""                    # optional: override URL-encoded owner/name for GitLab
    githubAppID: 0                         # optional: GitHub App ID (for 1-hour installation token minting)
    githubInstallationID: 0                # optional: GitHub App installation ID
    baseBranch: main                       # optional (default: "main"): protected target branch
    branchPrefix: ai-proposed/             # optional (default: "ai-proposed/"): mandatory prefix ending in '/'
    maxOpenProposals: 3                    # optional (default: 3): cap on concurrent open AI proposals
    requireSignedCommits: true             # optional (default: false): require Ed25519 SSH commit signing
    sshKnownHostsFile: ""                  # optional: pinned SSH known_hosts path for SSH remotes
    caBundleFile: ""                       # optional: custom PEM CA bundle for HTTPS Git & forge API calls
    forgeTokenFile: ""                     # optional: per-overlay Forge API token file overriding --forge-token-file
    gitTokenFile: ""                       # optional: per-overlay HTTPS Git token file overriding --git-token-file
    authorName: openstack-gitops-mcp       # optional (default: "openstack-gitops-mcp")
    authorEmail: gitops-mcp@example.org    # optional (default: "openstack-gitops-mcp@openstack.local")
    argoApp: rhoso-prod-ctlplane           # optional: Argo CD Application hint exposed to the agent (metadata only)
    allowedPaths:                          # required: repo-relative globs the checkout snapshot may expose (read scope)
      - clusters/prod/**
    editProfile:                           # required: Semantic Diff Gate governing submitted patches (write scope)
      allowedPaths:                        # required (repo-relative globs)
        - clusters/prod/**/*.yaml
      allowedGVKs:                         # required
        - core.openstack.org/v1beta1/OpenStackVersion
      allowedFieldPaths:                   # required (RFC 6901 JSON Pointers)
        - /spec/targetVersion
        - /metadata/annotations/*
      deniedFieldPaths:                    # optional (C2 Ansible fields are always denied in code)
        - /metadata/annotations/argocd.argoproj.io~1sync-options
      allowFileCreation: false             # optional (default: false)
      allowFileDeletion: false             # optional (default: false)
      maxFiles: 4                          # optional (default: 4)

auth:
  tokenReviewAudience: openstack-gitops-mcp.rhoso-gitops  # required: MUST equal OpenStackAssistant mcpServers[].audience
  allowedServiceAccounts:                                 # required (non-empty): exact Kubernetes SA subjects
    - system:serviceaccount:openstack:openstackassistant-upgrade

limits:
  maxDiffBytes: 8192                     # optional (default: 8192): max submitted unified-diff size
  maxRationaleChars: 2000                # optional (default: 2000)
  maxArchiveBytes: 1048576              # optional (default: 1 MiB): max per-overlay checkout archive size
  requestsPerMinutePerSA: 10             # optional (default: 10)
```

### Policy Validation Invariants

- All repo-relative paths/globs must be relative, free of `..`, and must never target forbidden governance/Git areas (`.git`, `.github`, `.gitlab-ci.yml`, `CODEOWNERS`, `argocd`, `policies`).
- Each overlay's `branchPrefix` must end with `/`, must not start with `/` or contain `..`, and must not equal `<baseBranch>/`.
- Each overlay must configure a non-empty `allowedPaths` and an `editProfile` with `allowedPaths`, `allowedGVKs`, and `allowedFieldPaths`.
- `auth.tokenReviewAudience` and at least one `auth.allowedServiceAccounts` entry are mandatory; at least one overlay must be defined.
- `gitops_checkout` additionally requires the supplied `deployedCommitSha` to be a real commit that is an ancestor of the overlay's protected base branch (off-branch revisions are refused).

### Kustomize Patches

- **JSON6902 patch files** (a YAML/JSON sequence of `op`/`path` operations) are accepted when at least one `kustomization.yaml` in the patched tree references them from `patches` or `patchesJson6902`. The patch's GVK comes from that entry's `target`: `kind` is required, and `group`/`version` must also match if they're given. It must resolve to an `allowedGVKs` entry. Only added, modified or removed operations are checked. Each one's `path` (and `from` for `move`) is checked against the field allow/deny lists, and map values are expanded to their leaf pointers.
- **Inline patches** (`patch:` bodies in a Kustomization's `patches`/`patchesJson6902`, and inline `patchesStrategicMerge` entries) are checked the same way against their target, on top of the `/patches` change itself. Strategic-merge `$` directives (`$patch`, `$retainKeys`, …) are rejected.
- A change is denied when a denied field lies beneath it (for example, replacing or removing `/spec` while `/spec/ansibleExtraVars` is denied).

## CLI Reference

### `gitops-mcp`

| Flag | Environment Variable | Default | Description |
|------|----------------------|---------|-------------|
| `--policy` | `GITOPS_MCP_POLICY_FILE` | `/etc/gitops-mcp/policy.yaml` | Path to administrator-owned `policy.yaml` |
| `--listen` | `GITOPS_MCP_LISTEN_ADDR` | `:8443` | HTTPS listen address |
| `--tls-cert` | `GITOPS_MCP_TLS_CERT` | `/etc/gitops-mcp/tls/tls.crt` | Serving TLS certificate (hot-reloaded) |
| `--tls-key` | `GITOPS_MCP_TLS_KEY` | `/etc/gitops-mcp/tls/tls.key` | Serving TLS private key (hot-reloaded) |
| `--tls-client-ca` | `GITOPS_MCP_TLS_CLIENT_CA` | `""` | Optional PEM CA bundle enabling mTLS client verification (hot-reloaded) |
| `--ssh-key` | `GITOPS_MCP_SSH_KEY` | `""` | Optional SSH private key for Git SSH transport |
| `--signing-key` | `GITOPS_MCP_SIGNING_KEY` | `""` | Ed25519 SSH signing key for signed Git commits |
| `--git-username` | `GITOPS_MCP_GIT_USERNAME` | `oauth2` | Username paired with `--git-token-file` |
| `--git-token-file` | `GITOPS_MCP_GIT_TOKEN_FILE` | `""` | Optional file containing HTTPS Git token |
| `--forge-token-file` | `GITOPS_MCP_FORGE_TOKEN_FILE` | `""` | Optional file containing Forge API token |
| `--github-app-key-file` | `GITOPS_MCP_GITHUB_APP_KEY_FILE` | `""` | Optional PEM file containing GitHub App RSA private key |
| `--temp-dir` | `GITOPS_MCP_TEMP_DIR` | `/tmp` | Base directory for ephemeral per-request Git workspaces |

### `mcp-auth-proxy`

| Flag | Environment Variable | Default | Description |
|------|----------------------|---------|-------------|
| `--listen` | `MCP_PROXY_LISTEN` | `127.0.0.1:9100` | Plaintext HTTP loopback address (**non-loopback refused**) |
| `--upstream` | `MCP_PROXY_UPSTREAM` | `""` (required) | Upstream `https://` MCP server URL |
| `--token-file` | `MCP_PROXY_TOKEN_FILE` | `""` (required) | Path to rotating projected ServiceAccount token file |
| `--ca-file` | `MCP_PROXY_CA_FILE` | `""` | Optional PEM CA bundle for verifying upstream HTTPS cert (hot-reloaded) |
| `--client-cert` | `MCP_PROXY_CLIENT_CERT` | `""` | Optional PEM client certificate for mTLS (hot-reloaded) |
| `--client-key` | `MCP_PROXY_CLIENT_KEY` | `""` | Optional PEM client private key for mTLS (hot-reloaded) |
| `--token-cache-ttl` | `MCP_PROXY_TOKEN_CACHE_TTL` | `5s` | Max cache TTL for `--token-file` (atomic rotation & deletion detected immediately via `stat`) |
| `--upstream-timeout` | `MCP_PROXY_UPSTREAM_TIMEOUT` | `300s` | Upstream response header timeout (SSE streams stay open once headers arrive) |

Security behavior of `mcp-auth-proxy`:
- **Loopback only:** refuses `:port`, `0.0.0.0`, `::`, or any non-loopback host.
- **Fail closed:** returns `503 Service Unavailable` without contacting upstream whenever `--token-file` is missing, unreadable, or empty.
- **Header hygiene:** strips any client-supplied `Authorization` header before injecting `Authorization: Bearer <token>`.
- **Streaming:** sets `FlushInterval: -1` for MCP Streamable HTTP / SSE responses.
- **Readiness:** `GET /healthz` returns `200 OK` only when `--token-file` is readable and the upstream TLS config is loaded. Because the proxy binds strictly to loopback (`127.0.0.1`), Kubernetes readiness probes must run inside the container network namespace via the built-in `healthcheck` subcommand rather than an `httpGet` probe (which kubelet dials via the pod IP):
  ```yaml
  readinessProbe:
    exec:
      command: ["/mcp-auth-proxy", "healthcheck", "--addr=127.0.0.1:9100"]
  ```

## Development, Testing & Images

```bash
# Format check, vet, unit + proxy + security acceptance tests (with -race), and build both binaries
make all

# Run tests only
make test

# Vulnerability check
make vulncheck

# Build container images (UBI 10 minimal, non-root UID 65532, readOnlyRootFilesystem-compatible)
make image
```

See also:
- `examples/rhoso-gitops/` for the reference RHOSO GitOps repo layout, OPA/Conftest policies, CI workflows, `pre-receive` hook, two-repo mirror guide, and Argo CD manifests.
- `internal/gitops/acceptance/security_acceptance_test.go` for automated Security Acceptance tests (`SA-1`–`SA-16`) and end-to-end staged minor-update dry runs.
- `docs/OPERATIONAL_DRILLS.md` for kill-switch, credential/signing-key rotation, and mid-update pause/abort runbooks.

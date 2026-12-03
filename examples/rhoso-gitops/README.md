# Reference RHOSO GitOps Repository Template (`rhoso-gitops`)

This directory provides a hardened reference layout, CI/OPA validation gates,
standalone bare-Git hardening kit, and Argo CD `AppProject` + manual
SHA-pinned `Application` manifests designed to pair with `openstack-gitops-mcp`
and `OpenStackAssistant`.

## Directory Isolation

```text
examples/rhoso-gitops/
├── CODEOWNERS                                  # Platform/Security admin review enforcement
├── .github/workflows/validate-gitops-pr.yaml   # GitHub Actions validation gate
├── .gitlab-ci.yml                              # GitLab CI validation gate
├── tekton/validate-gitops-pipelinerun.yaml     # Disconnected OpenShift Pipelines / Tekton gate
├── hooks/
│   ├── pre-receive                             # Standalone bare-Git server-side hook
│   └── TWO_REPO_MIRROR_GUIDE.md                # Two-Repository Proposal-Mirror guide
├── policies/
│   ├── rhoso-gitops-policy.rego                # OPA/Conftest policy (GVK, C2, servicesOverride, Prune=false)
│   └── rhoso-gitops-policy_test.rego           # OPA unit tests
├── argocd/
│   ├── appproject-rhoso.yaml                   # Scoped AppProject (OpenStackVersion + OpenStackDataPlaneDeployment only)
│   ├── app-ctlplane-version.yaml               # Manual-sync SHA-pinned OpenStackVersion Application
│   └── app-dataplane-deployments.yaml          # Manual-sync SHA-pinned OpenStackDataPlaneDeployment Application
└── clusters/prod/
    ├── controlplane/version/                   # Bot-proposable OpenStackVersion manifest
    └── dataplane/
        ├── nodesets/                           # Read-only reference NodeSets for validation
        ├── deployments/                        # Bot-proposable immutable OpenStackDataPlaneDeployments
        └── services/                           # Admin-only OpenStackDataPlaneService definitions (never bot-writable)
```

## Git Server Governance Settings

### GitHub (Rulesets)
1. Enable a **Repository Ruleset** targeting `refs/heads/main`:
   - Require pull request before merging (`required_approving_review_count >= 1`).
   - Require review from `CODEOWNERS` and dismiss stale approvals on new pushes.
   - Require signed commits.
   - Require status checks to pass (`Validate RHOSO GitOps PR`).
   - Block force pushes and branch deletions.
2. Restrict the GitHub App installation to **only** this repository with
   `Contents: Write` and `Pull requests: Write` (no `Administration`, no
   `Workflows`, no merge bypass).

### GitLab (Protected Branches + Push Rules)
1. Protect `main`: **Allowed to merge:** Maintainers only; **Allowed to push:**
   No one (MR-only).
2. Enable **Code Owner approval** and **Pipelines must succeed**.
3. Configure **Push Rules**:
   - Reject unsigned commits.
   - Require bot Project Access Token (`Developer` role, `write_repository` + `api`
     scopes only; never `Maintainer`) to push only to `ai-proposed/*`.

### Forgejo / Gitea (Branch Protection)
1. Protect `main`:
   - Disable direct pushes (`Enable Push: Disabled`).
   - Require pull request approvals (`>= 1`) and `CODEOWNERS` review.
   - Require passing status checks (Forgejo Actions or Tekton status webhook).
   - Dismiss stale approvals when new commits are pushed.

### Standalone Bare Git Servers
Choose one (or combine both):
- **Option A — Two-Repository Proposal-Mirror (recommended when hooks are unavailable):**
  See [hooks/TWO_REPO_MIRROR_GUIDE.md](hooks/TWO_REPO_MIRROR_GUIDE.md).
- **Option B — Server-Side `pre-receive` Hook:**
  Install [hooks/pre-receive](hooks/pre-receive) into `<repo>.git/hooks/pre-receive`
  (`chmod +x`) and configure `GITOPS_ALLOWED_SIGNERS_FILE` + `GITOPS_PUSH_ACTOR`.

## Argo CD SHA-Pinned Promotion Patterns

Both `argocd/app-ctlplane-version.yaml` and `argocd/app-dataplane-deployments.yaml`
omit `syncPolicy.automated` and set `Prune=false`, `ServerSideApply=true`, and
`Validate=true`.

### Pattern 1: Administrator CLI Promotion (Default)
After reviewing and merging a PR/branch into `main` (producing 40-char `<MERGED_SHA>`):

```bash
argocd app diff rhoso-prod-ctlplane-version --revision <MERGED_SHA>
argocd app set  rhoso-prod-ctlplane-version --revision <MERGED_SHA>
argocd app sync rhoso-prod-ctlplane-version --revision <MERGED_SHA>
```

> **App-of-Apps Note:** If a parent App-of-Apps Application manages the child
> `Application` manifests in `argocd/`, configure `ignoreDifferences` on the
> **parent** Application for `/spec/source/targetRevision` so the parent does
> not overwrite CLI-pinned revisions.

### Pattern 2: Declarative Release-Pointer PR (Full GitOps Purity)
If your organization prohibits `argocd app set` mutations on `Application` CRs,
administrators update `spec.source.targetRevision: "<MERGED_SHA>"` directly in
`argocd/app-ctlplane-version.yaml` or `argocd/app-dataplane-deployments.yaml`
via an admin-authored PR (remember: `openstack-gitops-mcp` can never touch
`argocd/`), merge, and then run `argocd app sync`.

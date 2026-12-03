# Two-Repository Proposal-Mirror Setup Guide (Standalone Bare Git)

When hosting Git on a plain SSH/HTTPS bare-Git server (or appliance) where
branch-level ACLs or server-side `pre-receive` hooks cannot be installed on the
production repository, use **Two-Repository Proposal-Mirror Isolation**.

## Architecture

| Repository | Bot Credential (`openstack-gitops-mcp`) | Human Platform Admin | Argo CD |
|---|---|---|---|
| `rhoso-gitops.git` *(Production)* | **Read-Only** (or OS file permissions `r-x`) | **Read + Write** (`main`) | **Read-Only** (`targetRevision: <40-char-SHA>`) |
| `rhoso-gitops-proposals.git` *(Proposal Mirror)* | **Push** (`ai-proposed/*` branches) | **Read** (fetches proposals for review) | **No access** |

Because the bot credential has **zero write permission** to `rhoso-gitops.git`,
even a full compromise of `openstack-gitops-mcp` cannot touch production `main`.

## Step 1 — Provision the Two Bare Repositories

On the Git server (e.g., `git.airgap.local`):

```bash
# 1. Production repository (writable only by rhoso-admins group, readable by gitops-bot)
sudo mkdir -p /srv/git/rhoso-gitops.git
sudo git init --bare --shared=group -b main /srv/git/rhoso-gitops.git
sudo chown -R root:rhoso-admins /srv/git/rhoso-gitops.git
sudo chmod -R g+rwX,o+rX /srv/git/rhoso-gitops.git

# 2. Proposal mirror repository (writable by gitops-bot, readable by rhoso-admins)
sudo mkdir -p /srv/git/rhoso-gitops-proposals.git
sudo git init --bare --shared=group -b main /srv/git/rhoso-gitops-proposals.git
sudo chown -R gitops-bot:rhoso-admins /srv/git/rhoso-gitops-proposals.git
sudo chmod -R ug+rwX,o-rwx /srv/git/rhoso-gitops-proposals.git
```

## Step 2 — Configure `openstack-gitops-mcp` Policy

Point `repository.repoURL` at the read-only production repo and
`repository.proposalRepoURL` at the proposal mirror (see
`deploy/examples/policy-standalone-tworepo.yaml`):

```yaml
repository:
  forge: standalone
  repoURL: ssh://git@git.airgap.local/srv/git/rhoso-gitops.git
  proposalRepoURL: ssh://git@git.airgap.local/srv/git/rhoso-gitops-proposals.git
  baseBranch: main
  branchPrefix: ai-proposed/
  requireSignedCommits: true
  sshKnownHostsFile: /etc/gitops-mcp/ssh/known_hosts
```

## Step 3 — Configure Administrator `allowed_signers` for Signature Verification

Add the bot's Ed25519 signing public key (`openstack-gitops-mcp-signing-key`) to
your workstation's `~/.config/git/allowed_signers`:

```text
gitops-mcp@airgap.local ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI...
```

Configure Git to verify SSH signatures:

```bash
git config --global gpg.ssh.allowedSignersFile ~/.config/git/allowed_signers
```

## Step 4 — Human Review & Signed Merge Workflow

When `OpenStackAssistant` presents a standalone proposal branch (e.g.
`ai-proposed/version-prod-0-0-2-a1b2c3`), execute the returned commands:

```bash
# 1. Add the proposal mirror remote once
git remote add proposals ssh://git@git.airgap.local/srv/git/rhoso-gitops-proposals.git

# 2. Fetch production main and the AI proposal branch
git fetch origin main && git fetch proposals ai-proposed/version-prod-0-0-2-a1b2c3

# 3. Verify the bot's Ed25519 commit signature and provenance trailers
git log --show-signature origin/main..proposals/ai-proposed/version-prod-0-0-2-a1b2c3

# 4. Inspect the exact diff (and optionally run local kustomize + conftest)
git diff origin/main...proposals/ai-proposed/version-prod-0-0-2-a1b2c3

# 5. Human-signed merge into production main -> yields verified 40-char <MERGED_SHA>
git checkout main
git merge --no-ff --gpg-sign proposals/ai-proposed/version-prod-0-0-2-a1b2c3
git push origin main

# 6. (Optional, recommended if hooks/pre-receive is also installed on proposals.git)
# Fast-forward proposals mirror main so pre-receive only inspects new bot commits:
git push proposals main
```

Once pushed, confirm promotion with `gitops_proposal_status` (overlay `id` +
`proposalId: "ai-proposed/patch-prod-a1b2c3"`); the MCP server reports the
40-char merge commit SHA on production `origin/main`. An authorized operator
(using the read-only Argo CD credential to read `status.sync.revision`, and a
separate privileged credential to sync) then runs the SHA-pinned `argocd`
promotion manually — the MCP server never executes Argo CD commands.

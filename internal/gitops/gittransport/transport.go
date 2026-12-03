/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Package gittransport implements the hardened, ephemeral-workspace Universal
// Git Transport layer supporting HTTPS (with custom CA), SSH (with pinned
// known_hosts), Ed25519 commit signing, provenance trailers, refspec guards,
// and two-repository proposal-mirror isolation.
package gittransport

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/policy"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/validator"
)

var safeBranchNameRegex = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,180}$`)

// TokenProvider supplies ephemeral HTTPS Git credentials (e.g., GitHub App
// installation token or GitLab Project Access Token) on demand without storing
// credentials in remote URLs.
type TokenProvider func(ctx context.Context) (username, password string, err error)

// Config configures the hardened Git transport.
type Config struct {
	Policy         policy.RepositoryPolicy
	SSHKeyFile     string
	SigningKeyFile string
	TokenProvider  TokenProvider
	TempBaseDir    string
	GitBinary      string

	// AllowLocalFileProtocolForTests enables local filesystem bare-repo URLs
	// strictly inside automated Go tests. Never enabled in production binaries.
	AllowLocalFileProtocolForTests bool
}

// Client executes hardened, isolated Git operations in ephemeral workspaces.
type Client struct {
	cfg Config
}

// NewClient validates transport security invariants and constructs a Client.
func NewClient(cfg Config) (*Client, error) {
	if cfg.GitBinary == "" {
		cfg.GitBinary = "git"
	}
	if cfg.Policy.RequireSignedCommits && strings.TrimSpace(cfg.SigningKeyFile) == "" {
		return nil, fmt.Errorf("policy requires signed commits (repository.requireSignedCommits=true) but no signing key file was configured")
	}
	for _, u := range []string{cfg.Policy.RepoURL, cfg.Policy.EffectivePushURL()} {
		if isSSHURL(u) && strings.TrimSpace(cfg.Policy.SSHKnownHostsFile) == "" {
			return nil, fmt.Errorf("SSH remote %q requires repository.sshKnownHostsFile to pin host keys", u)
		}
	}
	return &Client{cfg: cfg}, nil
}

// ProvenanceTrailers records verifiable Git commit trailers for auditability.
type ProvenanceTrailers struct {
	ProposedByAssistant   string
	AssistantSA           string
	WorkflowTool          string
	ReadinessReportDigest string
	CorrelationID         string
	GerritChangeID        string
}

// FormatCommitMessage combines subject, optional body, and provenance trailers.
func FormatCommitMessage(subject, body string, t ProvenanceTrailers) string {
	var b strings.Builder
	b.WriteString(strings.TrimSpace(subject))
	b.WriteString("\n\n")
	if strings.TrimSpace(body) != "" {
		b.WriteString(strings.TrimSpace(body))
		b.WriteString("\n\n")
	}
	if t.ProposedByAssistant != "" {
		b.WriteString("Proposed-By-Assistant: " + t.ProposedByAssistant + "\n")
	}
	if t.AssistantSA != "" {
		b.WriteString("Assistant-ServiceAccount: " + t.AssistantSA + "\n")
	}
	if t.WorkflowTool != "" {
		b.WriteString("Workflow-Tool: " + t.WorkflowTool + "\n")
	}
	if t.ReadinessReportDigest != "" {
		b.WriteString("Readiness-Report-Digest: " + t.ReadinessReportDigest + "\n")
	}
	if t.CorrelationID != "" {
		b.WriteString("Correlation-Id: " + t.CorrelationID + "\n")
	}
	if t.GerritChangeID != "" {
		b.WriteString("Change-Id: " + t.GerritChangeID + "\n")
	}
	return b.String()
}

// ValidateProposalBranch enforces code-level refspec restrictions so the server
// can NEVER push to baseBranch, refs/tags/*, or outside repository.branchPrefix.
func (c *Client) ValidateProposalBranch(branch string) error {
	if !strings.HasPrefix(branch, c.cfg.Policy.BranchPrefix) {
		return fmt.Errorf("refusing branch %q: must start with policy prefix %q", branch, c.cfg.Policy.BranchPrefix)
	}
	if branch == c.cfg.Policy.BaseBranch {
		return fmt.Errorf("refusing to target protected baseBranch %q", branch)
	}
	if strings.HasPrefix(branch, "refs/") || strings.Contains(branch, "..") || strings.Contains(branch, "@{") ||
		strings.Contains(branch, "//") || strings.HasSuffix(branch, "/") || strings.HasSuffix(branch, ".lock") {
		return fmt.Errorf("invalid proposal branch name %q", branch)
	}
	if !safeBranchNameRegex.MatchString(branch) {
		return fmt.Errorf("proposal branch name %q contains disallowed characters", branch)
	}
	return nil
}

// RemoteBranch represents a branch reference on the proposal remote.
type RemoteBranch struct {
	Name string `json:"name"`
	SHA  string `json:"sha"`
}

// PushResult describes a committed and pushed proposal branch.
type PushResult struct {
	BaseCommitSHA string `json:"baseCommitSha"`
	Branch        string `json:"branch"`
	CommitSHA     string `json:"commitSha"`
	Diff          string `json:"diff"`
	Signed        bool   `json:"signed"`
}

// Workspace provides read/write access inside a per-request ephemeral checkout
// that is automatically wiped once the callback returns.
type Workspace struct {
	Dir           string
	BaseCommitSHA string
}

// WithBaseCheckout clones baseBranch from RepoURL into an ephemeral temp dir,
// runs fn, and removes the temp dir unconditionally on return.
func (c *Client) WithBaseCheckout(ctx context.Context, fn func(ws *Workspace) error) error {
	workDir, err := os.MkdirTemp(c.cfg.TempBaseDir, "gitops-mcp-*")
	if err != nil {
		return fmt.Errorf("creating ephemeral workspace: %w", err)
	}
	defer func() { _ = os.RemoveAll(workDir) }()

	repoDir := filepath.Join(workDir, "repo")
	if _, err := c.runGit(ctx, workDir, workDir, true,
		"clone", "--depth", "1", "--single-branch", "--branch", c.cfg.Policy.BaseBranch,
		"--", c.cfg.Policy.RepoURL, repoDir,
	); err != nil {
		return fmt.Errorf("cloning base branch %q: %w", c.cfg.Policy.BaseBranch, err)
	}

	shaOut, err := c.runGit(ctx, repoDir, workDir, false, "rev-parse", "HEAD")
	if err != nil {
		return fmt.Errorf("reading base HEAD SHA: %w", err)
	}
	baseSHA := strings.TrimSpace(shaOut)
	if !validator.IsValidCommitSHA(baseSHA) {
		return fmt.Errorf("unexpected base commit SHA %q", baseSHA)
	}

	return fn(&Workspace{
		Dir:           repoDir,
		BaseCommitSHA: baseSHA,
	})
}

// ProposeChange executes mutateFn on a fresh baseBranch checkout, validates the
// resulting diff via preCommitCheck (e.g., secret scan + diff cap + schema checks),
// creates a signed commit with provenance trailers, and pushes ONLY to
// refs/heads/<branch> on EffectivePushURL().
func (c *Client) ProposeChange(
	ctx context.Context,
	branch string,
	commitMessage string,
	mutateFn func(ws *Workspace) (allowedFiles []string, err error),
	preCommitCheck func(diff string) error,
) (*PushResult, error) {
	if err := c.ValidateProposalBranch(branch); err != nil {
		return nil, err
	}
	if err := validator.CheckSafeText("commit message", commitMessage); err != nil {
		return nil, err
	}
	if err := validator.ScanSecrets("commit message", commitMessage); err != nil {
		return nil, err
	}

	workDir, err := os.MkdirTemp(c.cfg.TempBaseDir, "gitops-mcp-push-*")
	if err != nil {
		return nil, fmt.Errorf("creating ephemeral workspace: %w", err)
	}
	defer func() { _ = os.RemoveAll(workDir) }()

	repoDir := filepath.Join(workDir, "repo")
	if _, err := c.runGit(ctx, workDir, workDir, true,
		"clone", "--depth", "1", "--single-branch", "--branch", c.cfg.Policy.BaseBranch,
		"--", c.cfg.Policy.RepoURL, repoDir,
	); err != nil {
		return nil, fmt.Errorf("cloning base branch %q: %w", c.cfg.Policy.BaseBranch, err)
	}

	baseSHAOut, err := c.runGit(ctx, repoDir, workDir, false, "rev-parse", "HEAD")
	if err != nil {
		return nil, err
	}
	baseSHA := strings.TrimSpace(baseSHAOut)

	return c.stageCommitPush(ctx, repoDir, workDir, baseSHA, branch, commitMessage, mutateFn, preCommitCheck)
}

// ProposeChangeAtSHA is like ProposeChange but branches from an explicit,
// already-validated base commit SHA (e.g. the actively-deployed revision the
// agent checked out) rather than baseBranch HEAD. It clones full baseBranch
// history, verifies baseSHA exists and is an ancestor of baseBranch, then runs
// mutateFn, signs, and pushes ONLY to refs/heads/<branch> on EffectivePushURL().
func (c *Client) ProposeChangeAtSHA(
	ctx context.Context,
	baseSHA string,
	branch string,
	commitMessage string,
	mutateFn func(ws *Workspace) (allowedFiles []string, err error),
	preCommitCheck func(diff string) error,
) (*PushResult, error) {
	if !validator.IsValidCommitSHA(baseSHA) {
		return nil, fmt.Errorf("base commit SHA %q is not a valid 40-char lowercase hex SHA", baseSHA)
	}
	if err := c.ValidateProposalBranch(branch); err != nil {
		return nil, err
	}
	if err := validator.CheckSafeText("commit message", commitMessage); err != nil {
		return nil, err
	}
	if err := validator.ScanSecrets("commit message", commitMessage); err != nil {
		return nil, err
	}

	workDir, err := os.MkdirTemp(c.cfg.TempBaseDir, "gitops-mcp-push-*")
	if err != nil {
		return nil, fmt.Errorf("creating ephemeral workspace: %w", err)
	}
	defer func() { _ = os.RemoveAll(workDir) }()

	repoDir := filepath.Join(workDir, "repo")
	if err := c.cloneAndVerifySHA(ctx, workDir, repoDir, baseSHA); err != nil {
		return nil, err
	}
	return c.stageCommitPush(ctx, repoDir, workDir, baseSHA, branch, commitMessage, mutateFn, preCommitCheck)
}

// cloneAndVerifySHA clones full baseBranch history and verifies that sha is a
// real commit object that is an ancestor of baseBranch HEAD (i.e. it really was
// on the protected branch, as an actively-deployed revision must be).
func (c *Client) cloneAndVerifySHA(ctx context.Context, workDir, repoDir, sha string) error {
	if _, err := c.runGit(ctx, workDir, workDir, true,
		"clone", "--single-branch", "--branch", c.cfg.Policy.BaseBranch,
		"--", c.cfg.Policy.RepoURL, repoDir,
	); err != nil {
		return fmt.Errorf("cloning base branch %q: %w", c.cfg.Policy.BaseBranch, err)
	}
	if _, err := c.runGit(ctx, repoDir, workDir, false, "cat-file", "-e", sha+"^{commit}"); err != nil {
		return fmt.Errorf("commit %q does not exist in the repository", sha)
	}
	if _, err := c.runGit(ctx, repoDir, workDir, false, "merge-base", "--is-ancestor", sha, "HEAD"); err != nil {
		return fmt.Errorf("commit %q is not an ancestor of protected branch %q (refusing to pin to an off-branch revision)", sha, c.cfg.Policy.BaseBranch)
	}
	return nil
}

// ArchiveAtSHA clones full baseBranch history, verifies sha is a real ancestor
// commit, and returns a gzip-compressed tar of ONLY the allowedPaths subtree at
// that revision (never .git or excluded areas), capped at maxBytes.
func (c *Client) ArchiveAtSHA(ctx context.Context, sha string, allowedPaths []string, maxBytes int) (archive []byte, files []string, err error) {
	if !validator.IsValidCommitSHA(sha) {
		return nil, nil, fmt.Errorf("commit SHA %q is not a valid 40-char lowercase hex SHA", sha)
	}
	pathspecs, err := globsToPathspecs(allowedPaths)
	if err != nil {
		return nil, nil, err
	}
	workDir, err := os.MkdirTemp(c.cfg.TempBaseDir, "gitops-mcp-archive-*")
	if err != nil {
		return nil, nil, fmt.Errorf("creating ephemeral workspace: %w", err)
	}
	defer func() { _ = os.RemoveAll(workDir) }()

	repoDir := filepath.Join(workDir, "repo")
	if err := c.cloneAndVerifySHA(ctx, workDir, repoDir, sha); err != nil {
		return nil, nil, err
	}

	lsArgs := append([]string{"ls-tree", "-r", "--name-only", sha, "--"}, pathspecs...)
	lsOut, err := c.runGit(ctx, repoDir, workDir, false, lsArgs...)
	if err != nil {
		return nil, nil, fmt.Errorf("listing files at %s: %w", sha, err)
	}
	for _, line := range strings.Split(strings.TrimSpace(lsOut), "\n") {
		if l := strings.TrimSpace(line); l != "" {
			files = append(files, l)
		}
	}
	if len(files) == 0 {
		return nil, nil, fmt.Errorf("no files match allowedPaths at revision %s", sha)
	}
	sort.Strings(files)

	arArgs := append([]string{"archive", "--format=tar.gz", sha, "--"}, pathspecs...)
	out, err := c.runGit(ctx, repoDir, workDir, false, arArgs...)
	if err != nil {
		return nil, nil, fmt.Errorf("archiving revision %s: %w", sha, err)
	}
	archive = []byte(out)
	if maxBytes > 0 && len(archive) > maxBytes {
		return nil, nil, fmt.Errorf("checkout archive (%d bytes) exceeds limit (%d bytes); narrow allowedPaths", len(archive), maxBytes)
	}
	return archive, files, nil
}

// globsToPathspecs reduces each allowed glob to its non-glob leading directory
// (or exact file) so git archive/ls-tree receive valid recursive pathspecs.
func globsToPathspecs(globs []string) ([]string, error) {
	seen := map[string]struct{}{}
	var out []string
	for _, g := range globs {
		spec := nonGlobPrefix(g)
		if spec == "" {
			return nil, fmt.Errorf("allowedPath %q has no concrete leading path and would expose the whole repository", g)
		}
		if _, ok := seen[spec]; ok {
			continue
		}
		seen[spec] = struct{}{}
		out = append(out, spec)
	}
	sort.Strings(out)
	return out, nil
}

func nonGlobPrefix(glob string) string {
	var kept []string
	for _, s := range strings.Split(glob, "/") {
		if strings.ContainsAny(s, "*?[") {
			break
		}
		kept = append(kept, s)
	}
	return strings.Join(kept, "/")
}

// stageCommitPush creates branch from baseSHA, runs mutateFn, stages only the
// returned repo-relative files, enforces preCommitCheck, creates an optionally
// signed commit, and pushes ONLY to refs/heads/<branch> on EffectivePushURL().
func (c *Client) stageCommitPush(
	ctx context.Context,
	repoDir, workDir, baseSHA, branch, commitMessage string,
	mutateFn func(ws *Workspace) (allowedFiles []string, err error),
	preCommitCheck func(diff string) error,
) (*PushResult, error) {
	if _, err := c.runGit(ctx, repoDir, workDir, false, "checkout", "-b", branch, baseSHA); err != nil {
		return nil, fmt.Errorf("creating branch %q: %w", branch, err)
	}

	ws := &Workspace{Dir: repoDir, BaseCommitSHA: baseSHA}
	allowedFiles, err := mutateFn(ws)
	if err != nil {
		return nil, err
	}
	if len(allowedFiles) == 0 {
		return nil, fmt.Errorf("mutation produced no files to stage")
	}

	// Stage ONLY explicitly validated repo-relative file paths.
	addArgs := []string{"add", "--"}
	for _, f := range allowedFiles {
		if err := policy.ValidateRepoRelativePath(f); err != nil {
			return nil, fmt.Errorf("refusing to stage %q: %w", f, err)
		}
		addArgs = append(addArgs, filepath.ToSlash(f))
	}
	if _, err := c.runGit(ctx, repoDir, workDir, false, addArgs...); err != nil {
		return nil, fmt.Errorf("staging modified files: %w", err)
	}

	// Compute staged diff and run caller's pre-commit security gate before committing or pushing.
	diffOut, err := c.runGit(ctx, repoDir, workDir, false, "diff", "--cached", "--no-color")
	if err != nil {
		return nil, fmt.Errorf("computing staged diff: %w", err)
	}
	if strings.TrimSpace(diffOut) == "" {
		return nil, fmt.Errorf("no changes detected after applying mutation")
	}
	if preCommitCheck != nil {
		if err := preCommitCheck(diffOut); err != nil {
			return nil, err
		}
	}

	// Configure commit identity and optional SSH signing.
	commitArgs := []string{
		"-c", "user.name=" + c.cfg.Policy.AuthorName,
		"-c", "user.email=" + c.cfg.Policy.AuthorEmail,
	}
	signed := false
	if strings.TrimSpace(c.cfg.SigningKeyFile) != "" {
		commitArgs = append(commitArgs,
			"-c", "gpg.format=ssh",
			"-c", "user.signingkey="+c.cfg.SigningKeyFile,
			"-c", "commit.gpgsign=true",
		)
		signed = true
	} else {
		commitArgs = append(commitArgs, "-c", "commit.gpgsign=false")
	}
	commitArgs = append(commitArgs, "commit", "-m", commitMessage)

	if _, err := c.runGit(ctx, repoDir, workDir, false, commitArgs...); err != nil {
		return nil, fmt.Errorf("creating git commit: %w", err)
	}

	commitSHAOut, err := c.runGit(ctx, repoDir, workDir, false, "rev-parse", "HEAD")
	if err != nil {
		return nil, err
	}
	commitSHA := strings.TrimSpace(commitSHAOut)

	// Re-validate refspec right before push (defense in depth).
	if err := c.ValidateProposalBranch(branch); err != nil {
		return nil, err
	}
	pushURL := c.cfg.Policy.EffectivePushURL()
	refspec := "HEAD:refs/heads/" + branch
	if c.cfg.Policy.Forge == policy.ForgeGerrit {
		// Gerrit code-review pushes strictly target refs/for/<baseBranch> with topic,
		// NEVER refs/heads/<baseBranch> or refs/tags/*.
		topic := strings.ReplaceAll(branch, "/", "-")
		refspec = fmt.Sprintf("HEAD:refs/for/%s%%topic=%s", c.cfg.Policy.BaseBranch, topic)
	}
	if _, err := c.runGit(ctx, repoDir, workDir, true, "push", "--", pushURL, refspec); err != nil {
		return nil, fmt.Errorf("pushing proposal branch %q: %w", branch, err)
	}

	return &PushResult{
		BaseCommitSHA: baseSHA,
		Branch:        branch,
		CommitSHA:     commitSHA,
		Diff:          diffOut,
		Signed:        signed,
	}, nil
}

// ListProposalBranches lists remote branches on EffectivePushURL() matching branchPrefix.
func (c *Client) ListProposalBranches(ctx context.Context, branchPrefix string) ([]RemoteBranch, error) {
	if branchPrefix == "" {
		branchPrefix = c.cfg.Policy.BranchPrefix
	}
	workDir, err := os.MkdirTemp(c.cfg.TempBaseDir, "gitops-mcp-ls-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(workDir) }()

	out, err := c.runGit(ctx, workDir, workDir, true,
		"ls-remote", "--heads", "--", c.cfg.Policy.EffectivePushURL(), "refs/heads/"+branchPrefix+"*",
	)
	if err != nil {
		return nil, fmt.Errorf("listing proposal branches: %w", err)
	}

	var branches []RemoteBranch
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		sha := fields[0]
		ref := fields[1]
		name := strings.TrimPrefix(ref, "refs/heads/")
		if !strings.HasPrefix(name, branchPrefix) {
			continue
		}
		branches = append(branches, RemoteBranch{Name: name, SHA: sha})
	}
	sort.Slice(branches, func(i, j int) bool { return branches[i].Name < branches[j].Name })
	return branches, nil
}

// FindMergedProposalCommit checks whether the proposal branch (from EffectivePushURL)
// has been merged into RepoURL's protected baseBranch.
// Returns (merged, mergedCommitSHAOnBaseBranch, proposalHeadSHA, error).
// Note: Works for both fast-forward merges and --no-ff merge commits, as well as
// two-repository proposal-mirror setups where the human merges from proposals/<branch>
// into production origin/<baseBranch>.
func (c *Client) FindMergedProposalCommit(ctx context.Context, branch string) (bool, string, string, error) {
	if err := c.ValidateProposalBranch(branch); err != nil {
		return false, "", "", err
	}
	workDir, err := os.MkdirTemp(c.cfg.TempBaseDir, "gitops-mcp-merge-*")
	if err != nil {
		return false, "", "", err
	}
	defer func() { _ = os.RemoveAll(workDir) }()

	repoDir := filepath.Join(workDir, "repo")
	// Clone production baseBranch history (not shallow --depth 1 so ancestry checks work reliably).
	if _, err := c.runGit(ctx, workDir, workDir, true,
		"clone", "--single-branch", "--branch", c.cfg.Policy.BaseBranch,
		"--", c.cfg.Policy.RepoURL, repoDir,
	); err != nil {
		return false, "", "", fmt.Errorf("cloning base branch %q: %w", c.cfg.Policy.BaseBranch, err)
	}

	// Fetch the proposal branch from EffectivePushURL (may be same repo or proposal mirror).
	pushURL := c.cfg.Policy.EffectivePushURL()
	fetchRef := "refs/heads/" + branch + ":refs/remotes/proposals/" + branch
	if _, err := c.runGit(ctx, repoDir, workDir, true, "fetch", "--", pushURL, fetchRef); err != nil {
		// Branch may have been deleted after merge; try locating merge commit by branch name in baseBranch log.
		return false, "", "", fmt.Errorf("proposal branch %q not found on proposal remote: %w", branch, err)
	}

	propSHAOut, err := c.runGit(ctx, repoDir, workDir, false, "rev-parse", "refs/remotes/proposals/"+branch)
	if err != nil {
		return false, "", "", err
	}
	propSHA := strings.TrimSpace(propSHAOut)

	// Check if proposal commit is an ancestor of origin/<baseBranch> (HEAD).
	_, ancErr := c.runGit(ctx, repoDir, workDir, false, "merge-base", "--is-ancestor", propSHA, "HEAD")
	if ancErr != nil {
		// Not merged yet.
		return false, "", propSHA, nil
	}

	// Find the exact merge commit on first-parent history of baseBranch that introduced propSHA.
	// If fast-forwarded, propSHA itself is on first-parent history.
	revListOut, err := c.runGit(ctx, repoDir, workDir, false,
		"rev-list", "--ancestry-path", "--merges", "--reverse", propSHA+"..HEAD",
	)
	if err == nil {
		lines := strings.Fields(strings.TrimSpace(revListOut))
		if len(lines) > 0 && validator.IsValidCommitSHA(lines[0]) {
			return true, lines[0], propSHA, nil
		}
	}
	// Fast-forward merge: propSHA itself is directly on baseBranch.
	if validator.IsValidCommitSHA(propSHA) {
		return true, propSHA, propSHA, nil
	}
	return false, "", propSHA, fmt.Errorf("could not determine valid 40-char merged commit SHA")
}

func (c *Client) runGit(ctx context.Context, dir, scratchDir string, needsNetworkAuth bool, args ...string) (string, error) {
	baseArgs := []string{
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.fsmonitor=false",
		"-c", "submodule.recurse=false",
		"-c", "advice.detachedHead=false",
	}
	if !c.cfg.AllowLocalFileProtocolForTests {
		baseArgs = append(baseArgs, "-c", "protocol.file.allow=never")
	}
	if strings.TrimSpace(c.cfg.Policy.CABundleFile) != "" {
		baseArgs = append(baseArgs, "-c", "http.sslCAInfo="+c.cfg.Policy.CABundleFile)
	}
	fullArgs := append(baseArgs, args...)

	cmd := exec.CommandContext(ctx, c.cfg.GitBinary, fullArgs...)
	cmd.Dir = dir

	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + scratchDir,
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
	}

	var secretToScrub string
	if needsNetworkAuth {
		if sshCmd := c.buildSSHCommand(); sshCmd != "" {
			env = append(env, "GIT_SSH_COMMAND="+sshCmd)
		}
		if c.cfg.TokenProvider != nil {
			user, pass, err := c.cfg.TokenProvider(ctx)
			if err != nil {
				return "", fmt.Errorf("acquiring Git HTTPS credentials: %w", err)
			}
			if pass != "" {
				secretToScrub = pass
				askPassPath, err := ensureAskPassScript(scratchDir)
				if err != nil {
					return "", err
				}
				env = append(env,
					"GIT_ASKPASS="+askPassPath,
					"GITOPS_ASKPASS_USER="+user,
					"GITOPS_ASKPASS_PASS="+pass,
				)
			}
		}
	}
	cmd.Env = env

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		errMsg := strings.TrimSpace(stderr.String())
		if secretToScrub != "" {
			errMsg = strings.ReplaceAll(errMsg, secretToScrub, "[REDACTED]")
		}
		if errMsg == "" {
			return "", fmt.Errorf("git %s failed: %w", args[0], err)
		}
		return "", fmt.Errorf("git %s failed: %s", args[0], errMsg)
	}
	return stdout.String(), nil
}

func (c *Client) buildSSHCommand() string {
	if strings.TrimSpace(c.cfg.Policy.SSHKnownHostsFile) == "" && strings.TrimSpace(c.cfg.SSHKeyFile) == "" {
		return ""
	}
	parts := []string{
		"ssh",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "IdentitiesOnly=yes",
		"-o", "ForwardAgent=no",
		"-o", "BatchMode=yes",
	}
	if strings.TrimSpace(c.cfg.Policy.SSHKnownHostsFile) != "" {
		parts = append(parts, "-o", "UserKnownHostsFile="+shellQuote(c.cfg.Policy.SSHKnownHostsFile))
	}
	if strings.TrimSpace(c.cfg.SSHKeyFile) != "" {
		parts = append(parts, "-i", shellQuote(c.cfg.SSHKeyFile))
	}
	return strings.Join(parts, " ")
}

func ensureAskPassScript(scratchDir string) (string, error) {
	scriptPath := filepath.Join(scratchDir, ".askpass.sh")
	if _, err := os.Stat(scriptPath); err == nil {
		return scriptPath, nil
	}
	const script = `#!/bin/sh
case "$1" in
  *Username*|*username*) printf '%s\n' "$GITOPS_ASKPASS_USER" ;;
  *) printf '%s\n' "$GITOPS_ASKPASS_PASS" ;;
esac
`
	if err := os.WriteFile(scriptPath, []byte(script), 0o700); err != nil {
		return "", fmt.Errorf("writing ephemeral askpass script: %w", err)
	}
	return scriptPath, nil
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func isSSHURL(u string) bool {
	u = strings.TrimSpace(u)
	return strings.HasPrefix(u, "ssh://") || strings.HasPrefix(u, "git@")
}

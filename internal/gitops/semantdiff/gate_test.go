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
	"testing"

	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/policy"
)

const shaA = "0123456789abcdef0123456789abcdef01234567"
const shaB = "fedcba9876543210fedcba9876543210fedcba98"

func testProfile() *policy.PatchProfile {
	return &policy.PatchProfile{
		AllowedPaths: []string{"clusters/prod/controlplane/version/*.yaml"},
		AllowedGVKs:  []string{"core.openstack.org/v1beta1/OpenStackVersion"},
		AllowedFieldPaths: []string{
			"/spec/targetVersion",
			"/metadata/annotations/core.openstack.org~1update-target-stage",
		},
		MaxFiles: 2,
	}
}

func TestCheckPatchHygieneRejectsSA14Attacks(t *testing.T) {
	prof := testProfile()

	// Stale baseCommitSha
	validDiff := `diff --git a/clusters/prod/controlplane/version/openstack-version.yaml b/clusters/prod/controlplane/version/openstack-version.yaml
index 1111111..2222222 100644
--- a/clusters/prod/controlplane/version/openstack-version.yaml
+++ b/clusters/prod/controlplane/version/openstack-version.yaml
@@ -5,1 +5,1 @@
-  targetVersion: "0.0.1"
+  targetVersion: "0.0.2"
`
	if _, err := CheckPatchHygiene(validDiff, shaB, shaA, 8192, prof); err == nil {
		t.Fatal("expected stale baseCommitSha to be rejected")
	}

	// Symlink creation (mode 120000)
	symlinkDiff := `diff --git a/clusters/prod/controlplane/version/link.yaml b/clusters/prod/controlplane/version/link.yaml
new file mode 120000
--- /dev/null
+++ b/clusters/prod/controlplane/version/link.yaml
@@ -0,0 +1 @@
+/etc/passwd
`
	profCreate := testProfile()
	profCreate.AllowFileCreation = true
	if _, err := CheckPatchHygiene(symlinkDiff, shaA, shaA, 8192, profCreate); err == nil {
		t.Fatal("expected symlink creation (mode 120000) to be rejected")
	}

	// Executable mode bit (100755)
	execDiff := `diff --git a/clusters/prod/controlplane/version/run.yaml b/clusters/prod/controlplane/version/run.yaml
new file mode 100755
--- /dev/null
+++ b/clusters/prod/controlplane/version/run.yaml
@@ -0,0 +1 @@
+apiVersion: v1
`
	if _, err := CheckPatchHygiene(execDiff, shaA, shaA, 8192, profCreate); err == nil {
		t.Fatal("expected executable file mode 100755 to be rejected")
	}

	// Binary patch
	binDiff := "diff --git a/clusters/prod/controlplane/version/openstack-version.yaml b/clusters/prod/controlplane/version/openstack-version.yaml\nGIT binary patch\nliteral 4\n"
	if _, err := CheckPatchHygiene(binDiff, shaA, shaA, 8192, prof); err == nil {
		t.Fatal("expected binary patch to be rejected")
	}

	// Path traversal
	travDiff := `diff --git a/clusters/prod/../../../etc/passwd b/clusters/prod/../../../etc/passwd
--- a/clusters/prod/../../../etc/passwd
+++ b/clusters/prod/../../../etc/passwd
@@ -1 +1 @@
-a
+b
`
	if _, err := CheckPatchHygiene(travDiff, shaA, shaA, 8192, prof); err == nil {
		t.Fatal("expected path traversal diff to be rejected")
	}

	// Valid diff passes hygiene check
	files, err := CheckPatchHygiene(validDiff, shaA, shaA, 8192, prof)
	if err != nil || len(files) != 1 || files[0] != "clusters/prod/controlplane/version/openstack-version.yaml" {
		t.Fatalf("expected valid diff to pass hygiene, got files=%v err=%v", files, err)
	}
}

func TestApplyAndEvaluateStructuralDiff(t *testing.T) {
	repoDir := t.TempDir()
	cmd := exec.Command("git", "init", "-b", "main")
	cmd.Dir = repoDir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init failed: %v %s", err, string(out))
	}

	rel := "clusters/prod/controlplane/version/openstack-version.yaml"
	full := filepath.Join(repoDir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	orig := `apiVersion: core.openstack.org/v1beta1
kind: OpenStackVersion
metadata:
  name: openstack-version
  namespace: openstack
spec:
  targetVersion: "0.0.1"
`
	if err := os.WriteFile(full, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Disallowed field mutation (modifying metadata.namespace) must be rejected
	badFieldDiff := `diff --git a/clusters/prod/controlplane/version/openstack-version.yaml b/clusters/prod/controlplane/version/openstack-version.yaml
index 1111111..2222222 100644
--- a/clusters/prod/controlplane/version/openstack-version.yaml
+++ b/clusters/prod/controlplane/version/openstack-version.yaml
@@ -2,5 +2,5 @@ kind: OpenStackVersion
 metadata:
   name: openstack-version
-  namespace: openstack
+  namespace: kube-system
 spec:
   targetVersion: "0.0.1"
`
	prof := testProfile()
	files, err := CheckPatchHygiene(badFieldDiff, shaA, shaA, 8192, prof)
	if err != nil {
		t.Fatalf("hygiene failed unexpectedly: %v", err)
	}
	if _, err := ApplyAndEvaluate(context.Background(), repoDir, badFieldDiff, files, prof); err == nil {
		t.Fatal("expected disallowed /metadata/namespace field mutation to be rejected")
	}

	// Reset original file and test allowed /spec/targetVersion mutation
	_ = os.WriteFile(full, []byte(orig), 0o644)
	goodDiff := `diff --git a/clusters/prod/controlplane/version/openstack-version.yaml b/clusters/prod/controlplane/version/openstack-version.yaml
index 1111111..2222222 100644
--- a/clusters/prod/controlplane/version/openstack-version.yaml
+++ b/clusters/prod/controlplane/version/openstack-version.yaml
@@ -4,4 +4,4 @@ metadata:
   name: openstack-version
   namespace: openstack
 spec:
-  targetVersion: "0.0.1"
+  targetVersion: "0.0.2"
`
	files, err = CheckPatchHygiene(goodDiff, shaA, shaA, 8192, prof)
	if err != nil {
		t.Fatal(err)
	}
	changes, err := ApplyAndEvaluate(context.Background(), repoDir, goodDiff, files, prof)
	if err != nil {
		t.Fatalf("expected allowed field patch to succeed, got: %v", err)
	}
	if len(changes) != 1 || changes[0].Pointer != "/spec/targetVersion" || changes[0].NewValue != "0.0.2" {
		t.Fatalf("unexpected field changes: %+v", changes)
	}
}

func TestHelmValuesOverlayDiffGate(t *testing.T) {
	repoDir := t.TempDir()
	cmd := exec.Command("git", "init", "-b", "main")
	cmd.Dir = repoDir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init failed: %v %s", err, string(out))
	}

	rel := "overrides/values-rhoso-gitops.yaml"
	full := filepath.Join(repoDir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	orig := `applications:
  openstack-controlplane:
    path: environments/cifmw-demo/controlplane
    targetRevision: dprince
  gitops-mcp:
    enabled: true
    helm:
      releaseName: gitops-mcp
`
	if err := os.WriteFile(full, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}

	allowedDiff := `diff --git a/overrides/values-rhoso-gitops.yaml b/overrides/values-rhoso-gitops.yaml
index 1111111..2222222 100644
--- a/overrides/values-rhoso-gitops.yaml
+++ b/overrides/values-rhoso-gitops.yaml
@@ -1,5 +1,5 @@
 applications:
   openstack-controlplane:
-    path: environments/cifmw-demo/controlplane
+    path: environments/cifmw-demo/update/controlplane
     targetRevision: dprince
   gitops-mcp:
`

	// 1. Rejected when HelmValuesGVK is not in allowedGVKs
	strictK8sOnlyProf := &policy.PatchProfile{
		AllowedPaths:      []string{"overrides/values-rhoso-gitops.yaml"},
		AllowedGVKs:       []string{"core.openstack.org/v1beta1/OpenStackVersion"},
		AllowedFieldPaths: []string{"/applications/*"},
		MaxFiles:          1,
	}
	files, err := CheckPatchHygiene(allowedDiff, shaA, shaA, 8192, strictK8sOnlyProf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyAndEvaluate(context.Background(), repoDir, allowedDiff, files, strictK8sOnlyProf); err == nil {
		t.Fatal("expected Helm values file to be rejected when helm.sh/v1/Values is not in allowedGVKs")
	}

	// 2. Accepted when HelmValuesGVK is explicitly allowed and path matches allowedFieldPaths
	_ = os.WriteFile(full, []byte(orig), 0o644)
	helmProf := &policy.PatchProfile{
		AllowedPaths: []string{"overrides/values-rhoso-gitops.yaml"},
		AllowedGVKs:  []string{HelmValuesGVK},
		AllowedFieldPaths: []string{
			"/applications/openstack-controlplane/*",
			"/applications/openstack-dataplane/*",
		},
		DeniedFieldPaths: []string{
			"/applications/gitops-mcp/*",
		},
		MaxFiles: 1,
	}
	changes, err := ApplyAndEvaluate(context.Background(), repoDir, allowedDiff, files, helmProf)
	if err != nil {
		t.Fatalf("expected allowed Helm values patch to succeed, got: %v", err)
	}
	if len(changes) != 1 || changes[0].GVK != HelmValuesGVK || changes[0].Pointer != "/applications/openstack-controlplane/path" {
		t.Fatalf("unexpected Helm values changes: %+v", changes)
	}

	// 3. Rejected when attempting to mutate denied self-policy block (/applications/gitops-mcp/*)
	_ = os.WriteFile(full, []byte(orig), 0o644)
	deniedSelfDiff := `diff --git a/overrides/values-rhoso-gitops.yaml b/overrides/values-rhoso-gitops.yaml
index 1111111..2222222 100644
--- a/overrides/values-rhoso-gitops.yaml
+++ b/overrides/values-rhoso-gitops.yaml
@@ -4,5 +4,5 @@ applications:
     targetRevision: dprince
   gitops-mcp:
-    enabled: true
+    enabled: false
     helm:
       releaseName: gitops-mcp
`
	if _, err := ApplyAndEvaluate(context.Background(), repoDir, deniedSelfDiff, files, helmProf); err == nil {
		t.Fatal("expected mutation of denied /applications/gitops-mcp/* to be rejected")
	}
}

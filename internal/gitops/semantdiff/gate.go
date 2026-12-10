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

// Package semantdiff implements the Mode 2 Semantic Diff Gate for opt-in
// gitops_propose_patch requests (SA-14): patch hygiene checks, baseCommitSha
// verification, clean git apply, structural before/after YAML diffing, and
// per-profile path/GVK/JSON-Pointer policy enforcement.
package semantdiff

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"reflect"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/policy"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/validator"
)

// HelmValuesGVK is the synthetic GVK assigned to plain YAML mapping files
// (such as Helm values overrides) that declare neither apiVersion nor kind.
// Such files are accepted only when an overlay's editProfile.allowedGVKs
// explicitly includes HelmValuesGVK.
const HelmValuesGVK = "helm.sh/v1/Values"

// FieldChange records a single structural field mutation discovered between
// before and after YAML documents.
type FieldChange struct {
	File     string `json:"file"`
	GVK      string `json:"gvk"`
	Pointer  string `json:"pointer"`
	OldValue any    `json:"oldValue,omitempty"`
	NewValue any    `json:"newValue,omitempty"`
}

// hardcodedDeniedPointers are always blocked regardless of profile configuration (C2 defense).
var hardcodedDeniedPointers = []string{
	"/spec/ansibleExtraVars",
	"/spec/ansibleExtraVars/*",
	"/spec/ansibleTags",
	"/spec/ansibleSkipTags",
	"/spec/ansibleEEEnvConfigMapName",
	"/spec/ansibleJobNodeSelector",
	"/spec/ansibleJobNodeSelector/*",
	"/spec/ansibleLimit",
}

// CheckPatchHygiene validates an untrusted unified diff before git apply runs (SA-14).
// Returns the deduplicated, sorted list of validated repo-relative file paths touched.
func CheckPatchHygiene(unifiedDiff, baseCommitSHA, actualBaseSHA string, maxDiffBytes int, prof *policy.PatchProfile) ([]string, error) {
	if prof == nil {
		return nil, fmt.Errorf("patch profile is nil")
	}
	if !validator.IsValidCommitSHA(baseCommitSHA) {
		return nil, fmt.Errorf("baseCommitSha %q must be a valid 40-character lowercase hex commit SHA", baseCommitSHA)
	}
	if baseCommitSHA != actualBaseSHA {
		return nil, fmt.Errorf("stale or mismatched baseCommitSha: submitted %s, protected baseBranch HEAD is %s", baseCommitSHA, actualBaseSHA)
	}
	if strings.TrimSpace(unifiedDiff) == "" {
		return nil, fmt.Errorf("unifiedDiff must not be empty")
	}
	if err := validator.CheckDiffSize(unifiedDiff, maxDiffBytes); err != nil {
		return nil, err
	}
	if err := validator.CheckSafeText("unifiedDiff", unifiedDiff); err != nil {
		return nil, err
	}
	if err := validator.ScanSecrets("unifiedDiff", unifiedDiff); err != nil {
		return nil, err
	}

	touched := make(map[string]struct{})
	lines := strings.Split(unifiedDiff, "\n")
	for _, rawLine := range lines {
		line := strings.TrimSuffix(rawLine, "\r")

		switch {
		case strings.HasPrefix(line, "GIT binary patch"), strings.HasPrefix(line, "Binary files "):
			return nil, fmt.Errorf("binary patches are forbidden by Semantic Diff Gate")
		case strings.HasPrefix(line, "rename from "), strings.HasPrefix(line, "rename to "),
			strings.HasPrefix(line, "copy from "), strings.HasPrefix(line, "copy to "):
			return nil, fmt.Errorf("file renames and copies are forbidden by Semantic Diff Gate")
		case strings.HasPrefix(line, "new file mode "):
			mode := strings.TrimSpace(strings.TrimPrefix(line, "new file mode "))
			if mode == "120000" {
				return nil, fmt.Errorf("symlink creation (mode 120000) is forbidden by Semantic Diff Gate")
			}
			if mode != "100644" {
				return nil, fmt.Errorf("disallowed new file mode %q (only regular 100644 files are permitted)", mode)
			}
			if !prof.AllowFileCreation {
				return nil, fmt.Errorf("file creation is disabled in this patch profile")
			}
		case strings.HasPrefix(line, "deleted file mode "):
			if !prof.AllowFileDeletion {
				return nil, fmt.Errorf("file deletion is disabled in this patch profile")
			}
		case strings.HasPrefix(line, "old mode "), strings.HasPrefix(line, "new mode "):
			return nil, fmt.Errorf("file mode changes (%q) are forbidden by Semantic Diff Gate", line)
		case strings.HasPrefix(line, "index "):
			// index <hash>..<hash> <mode>
			fields := strings.Fields(line)
			if len(fields) >= 3 {
				mode := fields[2]
				if mode == "120000" {
					return nil, fmt.Errorf("symlink patches (mode 120000) are forbidden by Semantic Diff Gate")
				}
				if mode != "100644" {
					return nil, fmt.Errorf("disallowed file mode %q in index header", mode)
				}
			}
		case strings.HasPrefix(line, "diff --git "):
			parts := strings.Fields(line)
			if len(parts) != 4 {
				return nil, fmt.Errorf("malformed diff --git header %q", line)
			}
			aPath, err := cleanDiffHeaderPath(parts[2], "a/")
			if err != nil {
				return nil, err
			}
			bPath, err := cleanDiffHeaderPath(parts[3], "b/")
			if err != nil {
				return nil, err
			}
			if aPath != bPath {
				return nil, fmt.Errorf("mismatched diff --git paths %q vs %q", aPath, bPath)
			}
			touched[bPath] = struct{}{}
		case strings.HasPrefix(line, "--- "):
			rawPath := strings.TrimSpace(strings.TrimPrefix(line, "--- "))
			if rawPath == "/dev/null" {
				if !prof.AllowFileCreation {
					return nil, fmt.Errorf("file creation (/dev/null source) is disabled in this patch profile")
				}
				continue
			}
			p, err := cleanDiffHeaderPath(rawPath, "a/")
			if err != nil {
				return nil, err
			}
			touched[p] = struct{}{}
		case strings.HasPrefix(line, "+++ "):
			rawPath := strings.TrimSpace(strings.TrimPrefix(line, "+++ "))
			if rawPath == "/dev/null" {
				if !prof.AllowFileDeletion {
					return nil, fmt.Errorf("file deletion (/dev/null target) is disabled in this patch profile")
				}
				continue
			}
			p, err := cleanDiffHeaderPath(rawPath, "b/")
			if err != nil {
				return nil, err
			}
			touched[p] = struct{}{}
		}
	}

	if len(touched) == 0 {
		return nil, fmt.Errorf("unifiedDiff contains no valid file headers")
	}
	if prof.MaxFiles > 0 && len(touched) > prof.MaxFiles {
		return nil, fmt.Errorf("patch touches %d files, exceeding profile maxFiles (%d)", len(touched), prof.MaxFiles)
	}

	files := make([]string, 0, len(touched))
	for f := range touched {
		if err := policy.ValidateRepoRelativePath(f); err != nil {
			return nil, fmt.Errorf("disallowed patch path %q: %w", f, err)
		}
		if !matchesAnyGlob(f, prof.AllowedPaths) {
			return nil, fmt.Errorf("path %q is outside profile allowedPaths %v", f, prof.AllowedPaths)
		}
		files = append(files, f)
	}
	sort.Strings(files)
	return files, nil
}

// ApplyAndEvaluate cleanly applies unifiedDiff inside repoDir, checks file types/modes,
// parses before/after Kubernetes YAML, enforces GVK + field-level JSON Pointer rules,
// and re-validates OpenStackVersion / OpenStackDataPlaneDeployment schemas.
func ApplyAndEvaluate(ctx context.Context, repoDir, unifiedDiff string, touchedFiles []string, prof *policy.PatchProfile) ([]FieldChange, error) {
	beforeBytes := make(map[string][]byte, len(touchedFiles))
	for _, rel := range touchedFiles {
		full := filepath.Join(repoDir, filepath.FromSlash(rel))
		if data, err := os.ReadFile(full); err == nil {
			beforeBytes[rel] = data
		}
	}

	if err := runGitApply(ctx, repoDir, unifiedDiff, true); err != nil {
		return nil, fmt.Errorf("patch does not apply cleanly to baseCommitSha: %w", err)
	}
	if err := runGitApply(ctx, repoDir, unifiedDiff, false); err != nil {
		return nil, fmt.Errorf("applying patch: %w", err)
	}

	var allChanges []FieldChange
	for _, rel := range touchedFiles {
		full := filepath.Join(repoDir, filepath.FromSlash(rel))
		info, err := os.Lstat(full)
		if err != nil {
			if os.IsNotExist(err) && prof.AllowFileDeletion {
				continue
			}
			return nil, fmt.Errorf("stat patched file %s: %w", rel, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("patched file %s is a symlink (forbidden)", rel)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("patched file %s is not a regular file", rel)
		}
		if info.Mode().Perm()&0o111 != 0 {
			return nil, fmt.Errorf("patched file %s has executable mode bits %o (forbidden)", rel, info.Mode().Perm())
		}

		afterRaw, err := os.ReadFile(full)
		if err != nil {
			return nil, fmt.Errorf("reading patched file %s: %w", rel, err)
		}
		if err := validator.CheckSafeText(rel, string(afterRaw)); err != nil {
			return nil, err
		}
		if err := validator.ScanSecrets(rel, string(afterRaw)); err != nil {
			return nil, err
		}

		// Kustomize JSON6902 patch files are a sequence of operations rather
		// than a resource; evaluate their operations against the target GVK.
		if afterDoc, err := decodeSingleYAML(afterRaw); err == nil {
			if _, isSeq := afterDoc.([]any); isSeq {
				changes, err := evaluateJSON6902File(repoDir, rel, beforeBytes[rel], afterDoc, prof)
				if err != nil {
					return nil, err
				}
				if err := checkFieldChanges(rel, changes, prof); err != nil {
					return nil, err
				}
				allChanges = append(allChanges, changes...)
				continue
			}
		}

		afterObj, afterGVK, err := decodeKubernetesYAML(afterRaw)
		if err != nil {
			return nil, fmt.Errorf("patched file %s invalid Kubernetes YAML: %w", rel, err)
		}
		if !containsString(prof.AllowedGVKs, afterGVK) {
			return nil, fmt.Errorf("patched file %s has disallowed GVK %q (allowed: %v)", rel, afterGVK, prof.AllowedGVKs)
		}

		// Domain CRD schema validation for OpenStackVersion & OpenStackDataPlaneDeployment.
		switch afterGVK {
		case validator.OpenStackVersionAPIVersion + "/" + validator.OpenStackVersionKind:
			if err := validator.ValidateOpenStackVersionYAML(afterRaw); err != nil {
				return nil, fmt.Errorf("patched file %s failed OpenStackVersion schema validation: %w", rel, err)
			}
		case validator.OpenStackDataPlaneDeploymentAPIVersion + "/" + validator.OpenStackDataPlaneDeploymentKind:
			if err := validator.ValidateDataPlaneDeploymentYAML(afterRaw, nil); err != nil {
				return nil, fmt.Errorf("patched file %s failed OpenStackDataPlaneDeployment validation: %w", rel, err)
			}
		}

		var beforeObj map[string]any
		if orig, hadBefore := beforeBytes[rel]; hadBefore {
			var beforeGVK string
			beforeObj, beforeGVK, err = decodeKubernetesYAML(orig)
			if err != nil {
				return nil, fmt.Errorf("original file %s invalid Kubernetes YAML: %w", rel, err)
			}
			if beforeGVK != afterGVK {
				return nil, fmt.Errorf("changing resource apiVersion/kind in %s (%q -> %q) is forbidden", rel, beforeGVK, afterGVK)
			}
		}

		changes := diffObjects(rel, afterGVK, "", beforeObj, afterObj)
		if len(changes) == 0 {
			return nil, fmt.Errorf("patch produced no structural YAML changes in %s", rel)
		}
		if err := checkFieldChanges(rel, changes, prof); err != nil {
			return nil, err
		}
		allChanges = append(allChanges, changes...)

		// Inline patch bodies inside a Kustomization are themselves field
		// mutations of their targets and must pass the same policy.
		if afterGVK == KustomizationGVK {
			inline, err := evaluateInlineKustomizePatches(rel, beforeObj, afterObj, prof)
			if err != nil {
				return nil, err
			}
			if err := checkFieldChanges(rel, inline, prof); err != nil {
				return nil, err
			}
			allChanges = append(allChanges, inline...)
		}
	}

	return allChanges, nil
}

// checkFieldChanges enforces the hardcoded C2 denylist, the profile denylist,
// and the profile allowlist on each change. A change is also denied when a
// denied field lies beneath it, since replacing or removing a parent mutates
// its children.
func checkFieldChanges(rel string, changes []FieldChange, prof *policy.PatchProfile) error {
	for _, ch := range changes {
		if matchesAnyPointer(ch.Pointer, hardcodedDeniedPointers) || deniedBeneath(ch.Pointer, hardcodedDeniedPointers) {
			return fmt.Errorf("semantic diff gate denied C2 privileged field %s in %s", ch.Pointer, rel)
		}
		if matchesAnyPointer(ch.Pointer, prof.DeniedFieldPaths) || deniedBeneath(ch.Pointer, prof.DeniedFieldPaths) {
			return fmt.Errorf("semantic diff gate denied field %s in %s", ch.Pointer, rel)
		}
		if !matchesAnyPointer(ch.Pointer, prof.AllowedFieldPaths) {
			return fmt.Errorf("field %s in %s is not permitted by profile allowedFieldPaths %v", ch.Pointer, rel, prof.AllowedFieldPaths)
		}
	}
	return nil
}

func runGitApply(ctx context.Context, repoDir, unifiedDiff string, checkOnly bool) error {
	args := []string{
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.fsmonitor=false",
		"-c", "submodule.recurse=false",
		"apply",
	}
	if checkOnly {
		args = append(args, "--check")
	}
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = repoDir
	cmd.Stdin = strings.NewReader(unifiedDiff)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return fmt.Errorf("%s", msg)
		}
		return err
	}
	return nil
}

func cleanDiffHeaderPath(raw, expectedPrefix string) (string, error) {
	// Strip optional tab timestamp suffix in --- / +++ lines
	if idx := strings.IndexByte(raw, '\t'); idx >= 0 {
		raw = raw[:idx]
	}
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(raw, `"`) || strings.ContainsAny(raw, "\x00\r\n") {
		return "", fmt.Errorf("quoted or control-character diff path %q is forbidden", raw)
	}
	if strings.HasPrefix(raw, expectedPrefix) {
		raw = strings.TrimPrefix(raw, expectedPrefix)
	}
	if strings.HasPrefix(raw, "/") || strings.Contains(raw, "\\") {
		return "", fmt.Errorf("absolute or backslash diff path %q is forbidden", raw)
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." {
			return "", fmt.Errorf("path traversal in diff path %q is forbidden", raw)
		}
	}
	return path.Clean(raw), nil
}

func decodeKubernetesYAML(raw []byte) (map[string]any, string, error) {
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	var first any
	if err := dec.Decode(&first); err != nil {
		return nil, "", err
	}
	var second any
	if err := dec.Decode(&second); err == nil {
		return nil, "", fmt.Errorf("multi-document YAML is forbidden")
	}
	jb, err := json.Marshal(first)
	if err != nil {
		return nil, "", err
	}
	var obj map[string]any
	if err := json.Unmarshal(jb, &obj); err != nil {
		return nil, "", fmt.Errorf("document root must be a mapping")
	}
	apiVersion, hasAPIVersion := obj["apiVersion"]
	kind, hasKind := obj["kind"]
	if !hasAPIVersion && !hasKind {
		return obj, HelmValuesGVK, nil
	}
	apiVersionStr, _ := apiVersion.(string)
	kindStr, _ := kind.(string)
	if apiVersionStr == "" || kindStr == "" {
		return nil, "", fmt.Errorf("manifest must declare both apiVersion and kind")
	}
	return obj, apiVersionStr + "/" + kindStr, nil
}

func diffObjects(file, gvk, prefix string, before, after any) []FieldChange {
	if reflect.DeepEqual(before, after) {
		return nil
	}
	bm, bok := before.(map[string]any)
	am, aok := after.(map[string]any)
	if bok && aok {
		keys := make(map[string]struct{}, len(bm)+len(am))
		for k := range bm {
			keys[k] = struct{}{}
		}
		for k := range am {
			keys[k] = struct{}{}
		}
		sortedKeys := make([]string, 0, len(keys))
		for k := range keys {
			sortedKeys = append(sortedKeys, k)
		}
		sort.Strings(sortedKeys)

		var out []FieldChange
		for _, k := range sortedKeys {
			ptr := prefix + "/" + escapeJSONPointerToken(k)
			bv, bHas := bm[k]
			av, aHas := am[k]
			switch {
			case bHas && !aHas:
				out = append(out, FieldChange{File: file, GVK: gvk, Pointer: ptr, OldValue: bv, NewValue: nil})
			case !bHas && aHas:
				if subMap, ok := av.(map[string]any); ok && len(subMap) > 0 {
					out = append(out, diffObjects(file, gvk, ptr, map[string]any{}, subMap)...)
				} else {
					out = append(out, FieldChange{File: file, GVK: gvk, Pointer: ptr, OldValue: nil, NewValue: av})
				}
			default:
				out = append(out, diffObjects(file, gvk, ptr, bv, av)...)
			}
		}
		return out
	}

	// Scalar, array, or type change -> emit leaf change at current JSON Pointer.
	ptr := prefix
	if ptr == "" {
		ptr = "/"
	}
	return []FieldChange{{
		File:     file,
		GVK:      gvk,
		Pointer:  ptr,
		OldValue: before,
		NewValue: after,
	}}
}

func escapeJSONPointerToken(tok string) string {
	tok = strings.ReplaceAll(tok, "~", "~0")
	tok = strings.ReplaceAll(tok, "/", "~1")
	return tok
}

func matchesAnyGlob(filePath string, patterns []string) bool {
	for _, pat := range patterns {
		if matchGlob(pat, filePath) {
			return true
		}
	}
	return false
}

func matchGlob(pattern, target string) bool {
	if pattern == target {
		return true
	}
	if strings.Contains(pattern, "**") {
		parts := strings.Split(pattern, "**")
		if len(parts) == 2 {
			prefix := parts[0]
			suffix := parts[1]
			return strings.HasPrefix(target, prefix) && strings.HasSuffix(target, suffix)
		}
	}
	ok, err := path.Match(pattern, target)
	return err == nil && ok
}

func matchesAnyPointer(pointer string, patterns []string) bool {
	for _, pat := range patterns {
		if pat == pointer {
			return true
		}
		if strings.HasSuffix(pat, "/*") {
			base := strings.TrimSuffix(pat, "/*")
			if pointer == base || strings.HasPrefix(pointer, base+"/") {
				return true
			}
		}
	}
	return false
}

func containsString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

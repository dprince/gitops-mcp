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
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/policy"
)

// KustomizationGVK is the GVK of kustomize Kustomization files.
const KustomizationGVK = "kustomize.config.k8s.io/v1beta1/Kustomization"

var kustomizationFileNames = map[string]bool{
	"kustomization.yaml": true,
	"kustomization.yml":  true,
	"Kustomization":      true,
}

// json6902Op is a single validated RFC 6902 operation.
type json6902Op struct {
	Op    string
	Path  string
	From  string
	Value any
	raw   map[string]any
}

// decodeSingleYAML decodes exactly one YAML document into JSON-compatible Go values.
func decodeSingleYAML(raw []byte) (any, error) {
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	var first any
	if err := dec.Decode(&first); err != nil {
		return nil, err
	}
	var second any
	if err := dec.Decode(&second); err == nil {
		return nil, fmt.Errorf("multi-document YAML is forbidden")
	}
	jb, err := json.Marshal(first)
	if err != nil {
		return nil, err
	}
	var out any
	if err := json.Unmarshal(jb, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// parseJSON6902Ops validates a decoded YAML/JSON sequence as RFC 6902 operations.
func parseJSON6902Ops(doc any) ([]json6902Op, error) {
	list, ok := doc.([]any)
	if !ok {
		return nil, fmt.Errorf("JSON6902 patch root must be a sequence of operations")
	}
	ops := make([]json6902Op, 0, len(list))
	for i, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("JSON6902 operation %d must be a mapping", i)
		}
		for k := range m {
			switch k {
			case "op", "path", "from", "value":
			default:
				return nil, fmt.Errorf("JSON6902 operation %d has unsupported key %q", i, k)
			}
		}
		op, _ := m["op"].(string)
		p, hasPath := m["path"].(string)
		if !hasPath {
			return nil, fmt.Errorf("JSON6902 operation %d is missing a string path", i)
		}
		if p != "" && !strings.HasPrefix(p, "/") {
			return nil, fmt.Errorf("JSON6902 operation %d path %q is not a JSON Pointer", i, p)
		}
		o := json6902Op{Op: op, Path: p, Value: m["value"], raw: m}
		switch op {
		case "add", "replace", "test":
			if _, has := m["value"]; !has {
				return nil, fmt.Errorf("JSON6902 %s operation %d is missing value", op, i)
			}
		case "remove":
		case "move", "copy":
			from, ok := m["from"].(string)
			if !ok || (from != "" && !strings.HasPrefix(from, "/")) {
				return nil, fmt.Errorf("JSON6902 %s operation %d requires a JSON Pointer from", op, i)
			}
			o.From = from
		default:
			return nil, fmt.Errorf("JSON6902 operation %d has unsupported op %q", i, op)
		}
		ops = append(ops, o)
	}
	return ops, nil
}

// changedJSON6902Ops returns operations added or modified in after, plus
// operations removed from before (multiset difference in both directions).
func changedJSON6902Ops(before, after []json6902Op) []json6902Op {
	used := make([]bool, len(before))
	var out []json6902Op
	for _, a := range after {
		matched := false
		for i, b := range before {
			if !used[i] && reflect.DeepEqual(a.raw, b.raw) {
				used[i] = true
				matched = true
				break
			}
		}
		if !matched {
			out = append(out, a)
		}
	}
	for i, b := range before {
		if !used[i] {
			out = append(out, b)
		}
	}
	return out
}

// json6902FieldChanges converts operations into the JSON Pointers they mutate.
// Map values are expanded to leaf pointers so denied descendants are visible.
func json6902FieldChanges(file, gvk string, ops []json6902Op) []FieldChange {
	var out []FieldChange
	for _, o := range ops {
		switch o.Op {
		case "test":
			// Non-mutating.
		case "add", "replace":
			if m, ok := o.Value.(map[string]any); ok && len(m) > 0 {
				out = append(out, diffObjects(file, gvk, o.Path, map[string]any{}, m)...)
			}
			out = append(out, FieldChange{File: file, GVK: gvk, Pointer: o.Path, NewValue: o.Value})
		case "remove":
			out = append(out, FieldChange{File: file, GVK: gvk, Pointer: o.Path})
		case "move":
			out = append(out,
				FieldChange{File: file, GVK: gvk, Pointer: o.From},
				FieldChange{File: file, GVK: gvk, Pointer: o.Path})
		case "copy":
			out = append(out, FieldChange{File: file, GVK: gvk, Pointer: o.Path})
		}
	}
	return out
}

// resolveTargetGVK maps a kustomize patch target selector onto exactly the
// allowed GVKs it can select. The target must name a kind; group and version,
// when present, must match too.
func resolveTargetGVK(target any, allowed []string) (string, error) {
	t, ok := target.(map[string]any)
	if !ok {
		return "", fmt.Errorf("patch target must be a mapping with at least a kind")
	}
	kind, _ := t["kind"].(string)
	if kind == "" {
		return "", fmt.Errorf("patch target must specify a kind")
	}
	group, _ := t["group"].(string)
	version, _ := t["version"].(string)
	for _, gvk := range allowed {
		parts := strings.Split(gvk, "/")
		var g, v, k string
		switch len(parts) {
		case 3:
			g, v, k = parts[0], parts[1], parts[2]
		case 2:
			v, k = parts[0], parts[1]
		default:
			continue
		}
		if k != kind {
			continue
		}
		if group != "" && group != g {
			continue
		}
		if version != "" && version != v {
			continue
		}
		return gvk, nil
	}
	return "", fmt.Errorf("patch target kind %q (group %q, version %q) is not in profile allowedGVKs %v", kind, group, version, allowed)
}

// findJSON6902Targets walks every kustomization in the patched repo and returns
// the targets of patches/patchesJson6902 entries whose path resolves to rel.
func findJSON6902Targets(repoDir, rel string) ([]any, error) {
	var targets []any
	err := filepath.WalkDir(repoDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || !kustomizationFileNames[d.Name()] {
			return nil
		}
		raw, err := readFileLimited(p)
		if err != nil {
			return nil
		}
		doc, err := decodeSingleYAML(raw)
		if err != nil {
			return nil
		}
		obj, ok := doc.(map[string]any)
		if !ok {
			return nil
		}
		kRel, err := filepath.Rel(repoDir, p)
		if err != nil {
			return nil
		}
		kDir := path.Dir(filepath.ToSlash(kRel))
		for _, field := range []string{"patches", "patchesJson6902"} {
			entries, _ := obj[field].([]any)
			for _, e := range entries {
				em, ok := e.(map[string]any)
				if !ok {
					continue
				}
				pp, _ := em["path"].(string)
				if pp == "" || path.IsAbs(pp) {
					continue
				}
				if path.Clean(path.Join(kDir, pp)) == rel {
					targets = append(targets, em["target"])
				}
			}
		}
		return nil
	})
	return targets, err
}

// evaluateJSON6902File evaluates a touched file whose root is a sequence of
// RFC 6902 operations. Its GVK comes from the kustomization patch entries that
// reference it; it must be referenced at least once and every referencing
// target must resolve to an allowed GVK.
func evaluateJSON6902File(repoDir, rel string, beforeRaw []byte, afterDoc any, prof *policy.PatchProfile) ([]FieldChange, error) {
	afterOps, err := parseJSON6902Ops(afterDoc)
	if err != nil {
		return nil, fmt.Errorf("patched file %s: %w", rel, err)
	}
	var beforeOps []json6902Op
	if beforeRaw != nil {
		beforeDoc, err := decodeSingleYAML(beforeRaw)
		if err != nil {
			return nil, fmt.Errorf("original file %s invalid YAML: %w", rel, err)
		}
		if beforeOps, err = parseJSON6902Ops(beforeDoc); err != nil {
			return nil, fmt.Errorf("original file %s: %w", rel, err)
		}
	}

	targets, err := findJSON6902Targets(repoDir, rel)
	if err != nil {
		return nil, fmt.Errorf("resolving kustomization references to %s: %w", rel, err)
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("JSON6902 patch file %s is not referenced by any kustomization patches entry", rel)
	}

	changed := changedJSON6902Ops(beforeOps, afterOps)
	if len(changed) == 0 {
		return nil, fmt.Errorf("patch produced no structural YAML changes in %s", rel)
	}
	var out []FieldChange
	seen := map[string]bool{}
	for _, t := range targets {
		gvk, err := resolveTargetGVK(t, prof.AllowedGVKs)
		if err != nil {
			return nil, fmt.Errorf("JSON6902 patch file %s: %w", rel, err)
		}
		if seen[gvk] {
			continue
		}
		seen[gvk] = true
		out = append(out, json6902FieldChanges(rel, gvk, changed)...)
	}
	return out, nil
}

// evaluateInlineKustomizePatches inspects inline patches added or modified in a
// Kustomization so field policy cannot be bypassed by embedding a patch body
// in the /patches list.
func evaluateInlineKustomizePatches(rel string, before, after map[string]any, prof *policy.PatchProfile) ([]FieldChange, error) {
	var out []FieldChange
	for _, field := range []string{"patches", "patchesJson6902", "patchesStrategicMerge"} {
		afterEntries, _ := after[field].([]any)
		beforeEntries, _ := before[field].([]any)
		for i, e := range afterEntries {
			if containsDeepEqual(beforeEntries, e) {
				continue
			}
			var body string
			var target any
			switch v := e.(type) {
			case map[string]any:
				body, _ = v["patch"].(string)
				target = v["target"]
			case string:
				if field == "patchesStrategicMerge" && strings.Contains(v, "\n") {
					body = v
				}
			}
			if strings.TrimSpace(body) == "" {
				continue
			}
			where := fmt.Sprintf("%s inline %s[%d]", rel, field, i)
			doc, err := decodeSingleYAML([]byte(body))
			if err != nil {
				return nil, fmt.Errorf("%s: invalid patch YAML: %w", where, err)
			}
			switch d := doc.(type) {
			case []any:
				gvk, err := resolveTargetGVK(target, prof.AllowedGVKs)
				if err != nil {
					return nil, fmt.Errorf("%s: %w", where, err)
				}
				ops, err := parseJSON6902Ops(d)
				if err != nil {
					return nil, fmt.Errorf("%s: %w", where, err)
				}
				out = append(out, json6902FieldChanges(rel, gvk, ops)...)
			case map[string]any:
				changes, err := strategicMergeFieldChanges(rel, d, target, prof)
				if err != nil {
					return nil, fmt.Errorf("%s: %w", where, err)
				}
				out = append(out, changes...)
			default:
				return nil, fmt.Errorf("%s: patch must be a mapping or a sequence", where)
			}
		}
	}
	return out, nil
}

// strategicMergeFieldChanges returns the pointers an inline strategic-merge
// patch sets. Identity fields are not counted as changes; $-directives are
// rejected because they can delete or reorder content invisibly.
func strategicMergeFieldChanges(rel string, obj map[string]any, target any, prof *policy.PatchProfile) ([]FieldChange, error) {
	if key := findDirectiveKey(obj, ""); key != "" {
		return nil, fmt.Errorf("strategic-merge directive %q is forbidden", key)
	}
	var gvk string
	apiVersion, _ := obj["apiVersion"].(string)
	kind, _ := obj["kind"].(string)
	if apiVersion != "" && kind != "" {
		gvk = apiVersion + "/" + kind
		if !containsString(prof.AllowedGVKs, gvk) {
			return nil, fmt.Errorf("strategic-merge patch GVK %q is not in profile allowedGVKs %v", gvk, prof.AllowedGVKs)
		}
	} else {
		var err error
		if gvk, err = resolveTargetGVK(target, prof.AllowedGVKs); err != nil {
			return nil, err
		}
	}
	body := make(map[string]any, len(obj))
	for k, v := range obj {
		if k == "apiVersion" || k == "kind" {
			continue
		}
		if k == "metadata" {
			if md, ok := v.(map[string]any); ok {
				rest := make(map[string]any, len(md))
				for mk, mv := range md {
					if mk != "name" && mk != "namespace" {
						rest[mk] = mv
					}
				}
				if len(rest) == 0 {
					continue
				}
				v = rest
			}
		}
		body[k] = v
	}
	return diffObjects(rel, gvk, "", map[string]any{}, body), nil
}

func findDirectiveKey(v any, prefix string) string {
	switch t := v.(type) {
	case map[string]any:
		for k, child := range t {
			if strings.HasPrefix(k, "$") {
				return prefix + "/" + k
			}
			if found := findDirectiveKey(child, prefix+"/"+escapeJSONPointerToken(k)); found != "" {
				return found
			}
		}
	case []any:
		for i, child := range t {
			if found := findDirectiveKey(child, fmt.Sprintf("%s/%d", prefix, i)); found != "" {
				return found
			}
		}
	}
	return ""
}

func containsDeepEqual(list []any, v any) bool {
	for _, item := range list {
		if reflect.DeepEqual(item, v) {
			return true
		}
	}
	return false
}

// deniedBeneath reports whether any denied pattern lies strictly below ptr,
// i.e. whether mutating ptr wholesale would also mutate a denied field.
func deniedBeneath(ptr string, patterns []string) bool {
	if ptr == "/" {
		ptr = ""
	}
	for _, pat := range patterns {
		base := strings.TrimSuffix(pat, "/*")
		if strings.HasPrefix(base, ptr+"/") {
			return true
		}
	}
	return false
}

const maxKustomizationBytes = 1 << 20

func readFileLimited(p string) ([]byte, error) {
	info, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if info.Size() > maxKustomizationBytes {
		return nil, fmt.Errorf("%s exceeds %d bytes", p, maxKustomizationBytes)
	}
	return os.ReadFile(p)
}

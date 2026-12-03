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

// Package validator implements the pre-push security and schema validation
// pipeline: embedded CRD OpenAPI v3 validation, Trojan Source Unicode checks,
// secret scanning, diff size limits, and C2 data-plane guardrails.
package validator

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strings"
	"sync"
	"unicode"

	"gopkg.in/yaml.v3"

	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/schemas"
)

const (
	OpenStackVersionAPIVersion             = "core.openstack.org/v1beta1"
	OpenStackVersionKind                   = "OpenStackVersion"
	OpenStackDataPlaneDeploymentAPIVersion = "dataplane.openstack.org/v1beta1"
	OpenStackDataPlaneDeploymentKind       = "OpenStackDataPlaneDeployment"
)

// ForbiddenDataPlaneFields are privileged execution primitives (security finding C2)
// that openstack-gitops-mcp never permits in AI-proposed OpenStackDataPlaneDeployments.
var ForbiddenDataPlaneFields = []string{
	"ansibleExtraVars",
	"ansibleTags",
	"ansibleSkipTags",
	"ansibleEEEnvConfigMapName",
	"ansibleJobNodeSelector",
	"ansibleLimit",
}

var (
	sha40Regex = regexp.MustCompile(`^[0-9a-f]{40}$`)

	secretPatterns = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"PEM private key", regexp.MustCompile(`-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----`)},
		{"OpenSSH private key", regexp.MustCompile(`-----BEGIN OPENSSH PRIVATE KEY-----`)},
		{"GitHub token", regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b`)},
		{"GitHub fine-grained PAT", regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}\b`)},
		{"GitLab token", regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}\b`)},
		{"AWS access key", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
		{"JWT token", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)},
		{"Bearer credential", regexp.MustCompile(`(?i)\bAuthorization\s*:\s*Bearer\s+\S{10,}`)},
		{"OpenStack password assignment", regexp.MustCompile(`(?i)\bOS_PASSWORD\s*[:=]\s*\S+`)},
	}
)

// IsValidCommitSHA returns true iff s is a lowercase 40-character hexadecimal Git commit SHA.
func IsValidCommitSHA(s string) bool {
	return sha40Regex.MatchString(s)
}

// CheckSafeText rejects Unicode bidirectional override/isolate characters (Trojan Source)
// and dangerous ASCII/Unicode control characters while allowing standard whitespace (\n, \r, \t).
func CheckSafeText(label, s string) error {
	for idx, r := range s {
		if isBidiControl(r) {
			return fmt.Errorf("%s contains forbidden Unicode bidirectional control character U+%04X at byte %d", label, r, idx)
		}
		if r == '\n' || r == '\r' || r == '\t' {
			continue
		}
		if r == 0 || unicode.IsControl(r) {
			return fmt.Errorf("%s contains forbidden control character U+%04X at byte %d", label, r, idx)
		}
	}
	return nil
}

func isBidiControl(r rune) bool {
	switch r {
	case 0x061C, // ARABIC LETTER MARK
		0x200E, // LEFT-TO-RIGHT MARK
		0x200F, // RIGHT-TO-LEFT MARK
		0x202A, // LEFT-TO-RIGHT EMBEDDING
		0x202B, // RIGHT-TO-LEFT EMBEDDING
		0x202C, // POP DIRECTIONAL FORMATTING
		0x202D, // LEFT-TO-RIGHT OVERRIDE
		0x202E, // RIGHT-TO-LEFT OVERRIDE
		0x2066, // LEFT-TO-RIGHT ISOLATE
		0x2067, // RIGHT-TO-LEFT ISOLATE
		0x2068, // FIRST STRONG ISOLATE
		0x2069: // POP DIRECTIONAL ISOLATE
		return true
	default:
		return false
	}
}

// ScanSecrets fails closed if text matches known secret or credential material patterns.
func ScanSecrets(label, text string) error {
	for _, p := range secretPatterns {
		if p.re.MatchString(text) {
			return fmt.Errorf("%s failed secret scan: matched %s pattern", label, p.name)
		}
	}
	return nil
}

// CheckDiffSize enforces the policy maximum diff size in bytes.
func CheckDiffSize(diff string, maxBytes int) error {
	if maxBytes > 0 && len(diff) > maxBytes {
		return fmt.Errorf("generated diff size (%d bytes) exceeds policy limit (%d bytes)", len(diff), maxBytes)
	}
	return nil
}

// ValidateProposalPayload runs Trojan Source, secret scanning, and diff cap checks on all proposal content.
func ValidateProposalPayload(diff, commitMsg, proposalTitle, proposalBody string, maxDiffBytes int) error {
	if err := CheckDiffSize(diff, maxDiffBytes); err != nil {
		return err
	}
	checks := map[string]string{
		"diff":           diff,
		"commit message": commitMsg,
		"proposal title": proposalTitle,
		"proposal body":  proposalBody,
	}
	for label, content := range checks {
		if err := CheckSafeText(label, content); err != nil {
			return err
		}
		if err := ScanSecrets(label, content); err != nil {
			return err
		}
	}
	return nil
}

type openAPISchema struct {
	Type                 string                    `json:"type"`
	Properties           map[string]*openAPISchema `json:"properties"`
	AdditionalProperties json.RawMessage           `json:"additionalProperties"`
	Items                *openAPISchema            `json:"items"`
	Required             []string                  `json:"required"`
	Enum                 []any                     `json:"enum"`
	Minimum              *float64                  `json:"minimum"`
	MinItems             *int                      `json:"minItems"`
	MaxLength            *int                      `json:"maxLength"`
	PreserveUnknown      bool                      `json:"x-kubernetes-preserve-unknown-fields"`
}

var (
	schemaOnce       sync.Once
	versionSchema    *openAPISchema
	deploymentSchema *openAPISchema
	schemaLoadErr    error
)

func loadEmbeddedSchemas() error {
	schemaOnce.Do(func() {
		var vs, ds openAPISchema
		if err := json.Unmarshal(schemas.OpenStackVersionSchema, &vs); err != nil {
			schemaLoadErr = fmt.Errorf("parsing embedded OpenStackVersion schema: %w", err)
			return
		}
		if err := json.Unmarshal(schemas.OpenStackDataPlaneDeploymentSchema, &ds); err != nil {
			schemaLoadErr = fmt.Errorf("parsing embedded OpenStackDataPlaneDeployment schema: %w", err)
			return
		}
		versionSchema = &vs
		deploymentSchema = &ds
	})
	return schemaLoadErr
}

// ValidateOpenStackVersionYAML validates YAML bytes against the embedded
// OpenStackVersion OpenAPI v3 CRD schema plus safe text & secret checks.
func ValidateOpenStackVersionYAML(raw []byte) error {
	if err := CheckSafeText("OpenStackVersion YAML", string(raw)); err != nil {
		return err
	}
	if err := ScanSecrets("OpenStackVersion YAML", string(raw)); err != nil {
		return err
	}
	if err := loadEmbeddedSchemas(); err != nil {
		return err
	}
	obj, err := decodeSingleYAMLObject(raw)
	if err != nil {
		return fmt.Errorf("invalid OpenStackVersion YAML: %w", err)
	}
	if obj["apiVersion"] != OpenStackVersionAPIVersion {
		return fmt.Errorf("expected apiVersion %q, got %v", OpenStackVersionAPIVersion, obj["apiVersion"])
	}
	if obj["kind"] != OpenStackVersionKind {
		return fmt.Errorf("expected kind %q, got %v", OpenStackVersionKind, obj["kind"])
	}
	if err := validateMetadata(obj); err != nil {
		return err
	}
	if _, ok := obj["spec"]; !ok {
		return fmt.Errorf("OpenStackVersion missing required spec")
	}
	return validateAgainstSchema("$", obj, versionSchema)
}

// ValidateDataPlaneDeploymentYAML validates YAML bytes against the embedded
// OpenStackDataPlaneDeployment CRD schema AND strictly rejects all forbidden C2
// privileged execution fields and enforces allowed servicesOverride.
func ValidateDataPlaneDeploymentYAML(raw []byte, allowedServices []string) error {
	if err := CheckSafeText("OpenStackDataPlaneDeployment YAML", string(raw)); err != nil {
		return err
	}
	if err := ScanSecrets("OpenStackDataPlaneDeployment YAML", string(raw)); err != nil {
		return err
	}
	if err := loadEmbeddedSchemas(); err != nil {
		return err
	}
	obj, err := decodeSingleYAMLObject(raw)
	if err != nil {
		return fmt.Errorf("invalid OpenStackDataPlaneDeployment YAML: %w", err)
	}
	if obj["apiVersion"] != OpenStackDataPlaneDeploymentAPIVersion {
		return fmt.Errorf("expected apiVersion %q, got %v", OpenStackDataPlaneDeploymentAPIVersion, obj["apiVersion"])
	}
	if obj["kind"] != OpenStackDataPlaneDeploymentKind {
		return fmt.Errorf("expected kind %q, got %v", OpenStackDataPlaneDeploymentKind, obj["kind"])
	}
	if err := validateMetadata(obj); err != nil {
		return err
	}

	specMap, ok := obj["spec"].(map[string]any)
	if !ok {
		return fmt.Errorf("OpenStackDataPlaneDeployment missing object spec")
	}
	for _, forbidden := range ForbiddenDataPlaneFields {
		if _, present := specMap[forbidden]; present {
			return fmt.Errorf("OpenStackDataPlaneDeployment spec.%s is forbidden by security policy", forbidden)
		}
	}

	if len(allowedServices) > 0 {
		rawServices, ok := specMap["servicesOverride"].([]any)
		if !ok || len(rawServices) == 0 {
			return fmt.Errorf("OpenStackDataPlaneDeployment spec.servicesOverride must be explicitly set")
		}
		allowedSet := make(map[string]struct{}, len(allowedServices))
		for _, s := range allowedServices {
			allowedSet[s] = struct{}{}
		}
		for _, item := range rawServices {
			s, ok := item.(string)
			if !ok {
				return fmt.Errorf("spec.servicesOverride contains non-string entry")
			}
			if _, permitted := allowedSet[s]; !permitted {
				return fmt.Errorf("service %q is not allowed in spec.servicesOverride", s)
			}
		}
	}

	return validateAgainstSchema("$", obj, deploymentSchema)
}

func decodeSingleYAMLObject(raw []byte) (map[string]any, error) {
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	var first any
	if err := dec.Decode(&first); err != nil {
		return nil, err
	}
	var second any
	if err := dec.Decode(&second); err == nil {
		return nil, fmt.Errorf("multi-document YAML is not permitted")
	}
	// Round-trip through JSON so map keys and numeric types match JSON Schema expectations cleanly.
	jsonBytes, err := json.Marshal(first)
	if err != nil {
		return nil, err
	}
	var obj map[string]any
	if err := json.Unmarshal(jsonBytes, &obj); err != nil {
		return nil, fmt.Errorf("document root must be a YAML mapping: %w", err)
	}
	return obj, nil
}

func validateMetadata(obj map[string]any) error {
	meta, ok := obj["metadata"].(map[string]any)
	if !ok {
		return fmt.Errorf("missing required metadata mapping")
	}
	name, ok := meta["name"].(string)
	if !ok || strings.TrimSpace(name) == "" {
		return fmt.Errorf("metadata.name is required")
	}
	return nil
}

func validateAgainstSchema(path string, val any, s *openAPISchema) error {
	if s == nil || s.PreserveUnknown {
		return nil
	}
	if len(s.Enum) > 0 {
		matched := false
		for _, e := range s.Enum {
			if fmt.Sprintf("%v", e) == fmt.Sprintf("%v", val) {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("%s: value %v is not in allowed enum %v", path, val, s.Enum)
		}
	}

	switch s.Type {
	case "object":
		m, ok := val.(map[string]any)
		if !ok {
			return fmt.Errorf("%s: expected object, got %T", path, val)
		}
		for _, req := range s.Required {
			if _, present := m[req]; !present {
				return fmt.Errorf("%s: missing required field %q", path, req)
			}
		}
		var addlSchema *openAPISchema
		hasAddlSchema := false
		if len(s.AdditionalProperties) > 0 && string(s.AdditionalProperties) != "false" && string(s.AdditionalProperties) != "true" {
			var parsed openAPISchema
			if err := json.Unmarshal(s.AdditionalProperties, &parsed); err == nil {
				addlSchema = &parsed
				hasAddlSchema = true
			}
		}
		for k, v := range m {
			if v == nil {
				continue
			}
			childPath := path + "." + k
			if propSchema, exists := s.Properties[k]; exists {
				if err := validateAgainstSchema(childPath, v, propSchema); err != nil {
					return err
				}
			} else if hasAddlSchema {
				if err := validateAgainstSchema(childPath, v, addlSchema); err != nil {
					return err
				}
			} else if len(s.Properties) > 0 {
				return fmt.Errorf("%s: unknown field %q not present in CRD schema", path, k)
			}
		}
	case "array":
		arr, ok := val.([]any)
		if !ok {
			return fmt.Errorf("%s: expected array, got %T", path, val)
		}
		if s.MinItems != nil && len(arr) < *s.MinItems {
			return fmt.Errorf("%s: requires at least %d items, got %d", path, *s.MinItems, len(arr))
		}
		if s.Items != nil {
			for i, item := range arr {
				if err := validateAgainstSchema(fmt.Sprintf("%s[%d]", path, i), item, s.Items); err != nil {
					return err
				}
			}
		}
	case "string":
		str, ok := val.(string)
		if !ok {
			return fmt.Errorf("%s: expected string, got %T", path, val)
		}
		if s.MaxLength != nil && len(str) > *s.MaxLength {
			return fmt.Errorf("%s: length %d exceeds maxLength %d", path, len(str), *s.MaxLength)
		}
	case "integer":
		num, ok := val.(float64)
		if !ok || math.Trunc(num) != num {
			return fmt.Errorf("%s: expected integer, got %v", path, val)
		}
		if s.Minimum != nil && num < *s.Minimum {
			return fmt.Errorf("%s: value %v is less than minimum %v", path, num, *s.Minimum)
		}
	case "number":
		num, ok := val.(float64)
		if !ok {
			return fmt.Errorf("%s: expected number, got %T", path, val)
		}
		if s.Minimum != nil && num < *s.Minimum {
			return fmt.Errorf("%s: value %v is less than minimum %v", path, num, *s.Minimum)
		}
	case "boolean":
		if _, ok := val.(bool); !ok {
			return fmt.Errorf("%s: expected boolean, got %T", path, val)
		}
	}
	return nil
}

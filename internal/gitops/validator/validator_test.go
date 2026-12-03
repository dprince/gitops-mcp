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

package validator

import (
	"strings"
	"testing"
)

func TestValidateOpenStackVersionYAML(t *testing.T) {
	valid := `apiVersion: core.openstack.org/v1beta1
kind: OpenStackVersion
metadata:
  name: openstack-version
  namespace: openstack
  annotations:
    core.openstack.org/update-target-stage: ovn-controlplane
spec:
  targetVersion: "0.0.2"
`
	if err := ValidateOpenStackVersionYAML([]byte(valid)); err != nil {
		t.Fatalf("expected valid OpenStackVersion to pass, got: %v", err)
	}

	unknownField := `apiVersion: core.openstack.org/v1beta1
kind: OpenStackVersion
metadata:
  name: openstack-version
spec:
  targetVersion: "0.0.2"
  bogusInjectedField: true
`
	if err := ValidateOpenStackVersionYAML([]byte(unknownField)); err == nil {
		t.Fatal("expected unknown field in OpenStackVersion spec to fail schema check")
	}

	multiDoc := valid + "---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: smuggled\n"
	if err := ValidateOpenStackVersionYAML([]byte(multiDoc)); err == nil {
		t.Fatal("expected multi-document YAML to be rejected")
	}
}

func TestValidateDataPlaneDeploymentYAML(t *testing.T) {
	valid := `apiVersion: dataplane.openstack.org/v1beta1
kind: OpenStackDataPlaneDeployment
metadata:
  name: edpm-update-0-0-2-ovn-batch1
  namespace: openstack
  annotations:
    argocd.argoproj.io/sync-options: Prune=false
spec:
  nodeSets:
    - openstack-edpm-rack1
  servicesOverride:
    - ovn
  preserveJobs: true
  deploymentRequeueTime: 15
`
	if err := ValidateDataPlaneDeploymentYAML([]byte(valid), []string{"ovn"}); err != nil {
		t.Fatalf("expected valid deployment YAML to pass, got: %v", err)
	}

	// Reject every forbidden C2 field
	for _, field := range ForbiddenDataPlaneFields {
		var line string
		switch field {
		case "ansibleExtraVars":
			line = "  ansibleExtraVars:\n    evil: true\n"
		case "ansibleJobNodeSelector":
			line = "  ansibleJobNodeSelector:\n    role: worker\n"
		default:
			line = "  " + field + ": injected\n"
		}
		if err := ValidateDataPlaneDeploymentYAML([]byte(valid+line), []string{"ovn"}); err == nil {
			t.Fatalf("expected forbidden C2 field %q to be rejected", field)
		}
	}

	// Reject disallowed service
	disallowedService := strings.Replace(valid, "- ovn", "- custom-shell-service", 1)
	if err := ValidateDataPlaneDeploymentYAML([]byte(disallowedService), []string{"ovn"}); err == nil {
		t.Fatal("expected disallowed serviceOverride to be rejected")
	}
}

func TestTrojanSourceAndSecretScanning(t *testing.T) {
	// Unicode Right-To-Left Override (U+202E)
	if err := CheckSafeText("rationale", "safe text \u202e reversed"); err == nil {
		t.Fatal("expected Unicode RLO character to be rejected")
	}
	if err := CheckSafeText("rationale", "normal\tmultiline\ntext"); err != nil {
		t.Fatalf("expected normal text to pass, got: %v", err)
	}

	secrets := []string{
		"-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----",
		"token: ghp_1234567890abcdef1234567890abcdef1234",
		"token: glpat-abcdef1234567890abcdef",
		"eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ0ZXN0MTIzNDU2In0.signature1234567890",
		"OS_PASSWORD=supersecret",
	}
	for _, s := range secrets {
		if err := ScanSecrets("payload", s); err == nil {
			t.Fatalf("expected secret pattern %q to be blocked", s)
		}
	}

	if err := CheckDiffSize(strings.Repeat("a", 100), 50); err == nil {
		t.Fatal("expected oversized diff to be rejected")
	}
	if !IsValidCommitSHA("0123456789abcdef0123456789abcdef01234567") {
		t.Fatal("expected valid 40-char hex SHA")
	}
	if IsValidCommitSHA("main") || IsValidCommitSHA("0123456789ABCDEF0123456789abcdef01234567") {
		t.Fatal("expected non-lowercase-40-hex string to be rejected")
	}
}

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

// Package schemas embeds the OpenAPI v3 CRD schemas synced from openstack-operator.
package schemas

import _ "embed"

// OpenStackVersionSchema is the embedded OpenAPI v3 JSON schema for core.openstack.org/v1beta1 OpenStackVersion.
//
//go:embed openstackversion_v1beta1.schema.json
var OpenStackVersionSchema []byte

// OpenStackDataPlaneDeploymentSchema is the embedded OpenAPI v3 JSON schema for dataplane.openstack.org/v1beta1 OpenStackDataPlaneDeployment.
//
//go:embed openstackdataplanedeployment_v1beta1.schema.json
var OpenStackDataPlaneDeploymentSchema []byte

package main

import rego.v1

allowed_kinds := {
	"OpenStackVersion",
	"OpenStackDataPlaneDeployment",
}

valid_stages := {
	"ovn-controlplane",
	"ovn-dataplane",
	"rabbitmq",
	"mariadb",
	"memcached",
	"keystone",
	"controlplane",
}

allowed_services_override := {
	"ovn",
	"update-services",
}

forbidden_dataplane_fields := {
	"ansibleExtraVars",
	"ansibleTags",
	"ansibleSkipTags",
	"ansibleEEEnvConfigMapName",
	"ansibleJobNodeSelector",
	"ansibleLimit",
}

# Enforce strict GVK whitelist for rendered minor-update manifests.
deny contains msg if {
	not allowed_kinds[input.kind]
	msg := sprintf("Disallowed resource kind %q in RHOSO minor-update GitOps path (allowed: OpenStackVersion, OpenStackDataPlaneDeployment)", [input.kind])
}

# Validate OpenStackVersion apiVersion, targetVersion, stage annotation, and customContainerImages guard.
deny contains msg if {
	input.kind == "OpenStackVersion"
	input.apiVersion != "core.openstack.org/v1beta1"
	msg := sprintf("OpenStackVersion must use apiVersion core.openstack.org/v1beta1 (got %q)", [input.apiVersion])
}

deny contains msg if {
	input.kind == "OpenStackVersion"
	not input.spec.targetVersion
	msg := "OpenStackVersion must specify spec.targetVersion"
}

deny contains msg if {
	input.kind == "OpenStackVersion"
	stage := input.metadata.annotations["core.openstack.org/update-target-stage"]
	not valid_stages[stage]
	msg := sprintf("Invalid core.openstack.org/update-target-stage annotation value %q", [stage])
}

deny contains msg if {
	input.kind == "OpenStackVersion"
	object.get(input.spec, "customContainerImages", null) != null
	count(input.spec.customContainerImages) > 0
	msg := "Bot minor-update proposals must not modify spec.customContainerImages"
}

# Validate OpenStackDataPlaneDeployment apiVersion, Prune=false, C2 prohibitions, and allowed servicesOverride.
deny contains msg if {
	input.kind == "OpenStackDataPlaneDeployment"
	input.apiVersion != "dataplane.openstack.org/v1beta1"
	msg := sprintf("OpenStackDataPlaneDeployment must use apiVersion dataplane.openstack.org/v1beta1 (got %q)", [input.apiVersion])
}

deny contains msg if {
	input.kind == "OpenStackDataPlaneDeployment"
	some field in forbidden_dataplane_fields
	object.get(input.spec, field, null) != null
	msg := sprintf("Forbidden C2 privileged field spec.%s is not allowed on OpenStackDataPlaneDeployment", [field])
}

deny contains msg if {
	input.kind == "OpenStackDataPlaneDeployment"
	not input.spec.servicesOverride
	msg := "OpenStackDataPlaneDeployment must explicitly declare spec.servicesOverride"
}

deny contains msg if {
	input.kind == "OpenStackDataPlaneDeployment"
	some svc in input.spec.servicesOverride
	not allowed_services_override[svc]
	msg := sprintf("Disallowed service %q in OpenStackDataPlaneDeployment spec.servicesOverride (allowed: ovn, update-services)", [svc])
}

deny contains msg if {
	input.kind == "OpenStackDataPlaneDeployment"
	sync_opts := object.get(object.get(input.metadata, "annotations", {}), "argocd.argoproj.io/sync-options", "")
	not contains(sync_opts, "Prune=false")
	msg := "OpenStackDataPlaneDeployment must set annotation argocd.argoproj.io/sync-options: Prune=false"
}

deny contains msg if {
	input.kind == "OpenStackDataPlaneDeployment"
	count(object.get(input.spec, "nodeSets", [])) == 0
	msg := "OpenStackDataPlaneDeployment must specify at least one entry in spec.nodeSets"
}

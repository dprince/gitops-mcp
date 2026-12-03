package main

import rego.v1

test_valid_openstack_version_allowed if {
	count(deny) == 0 with input as {
		"apiVersion": "core.openstack.org/v1beta1",
		"kind": "OpenStackVersion",
		"metadata": {
			"name": "openstack-version",
			"namespace": "openstack",
			"annotations": {
				"core.openstack.org/update-target-stage": "ovn-controlplane",
			},
		},
		"spec": {
			"targetVersion": "0.0.2",
		},
	}
}

test_invalid_stage_denied if {
	count(deny) > 0 with input as {
		"apiVersion": "core.openstack.org/v1beta1",
		"kind": "OpenStackVersion",
		"metadata": {
			"name": "openstack-version",
			"annotations": {
				"core.openstack.org/update-target-stage": "bogus-stage",
			},
		},
		"spec": {
			"targetVersion": "0.0.2",
		},
	}
}

test_valid_dataplane_deployment_allowed if {
	count(deny) == 0 with input as {
		"apiVersion": "dataplane.openstack.org/v1beta1",
		"kind": "OpenStackDataPlaneDeployment",
		"metadata": {
			"name": "edpm-update-0-0-2-ovn-batch1",
			"namespace": "openstack",
			"annotations": {
				"argocd.argoproj.io/sync-options": "Prune=false",
			},
		},
		"spec": {
			"nodeSets": ["openstack-edpm-rack1"],
			"servicesOverride": ["ovn"],
			"preserveJobs": true,
			"deploymentRequeueTime": 15,
		},
	}
}

test_c2_ansible_extra_vars_denied if {
	count(deny) > 0 with input as {
		"apiVersion": "dataplane.openstack.org/v1beta1",
		"kind": "OpenStackDataPlaneDeployment",
		"metadata": {
			"name": "edpm-update-0-0-2-ovn-batch1",
			"annotations": {
				"argocd.argoproj.io/sync-options": "Prune=false",
			},
		},
		"spec": {
			"nodeSets": ["openstack-edpm-rack1"],
			"servicesOverride": ["ovn"],
			"ansibleExtraVars": {"evil_cmd": "id"},
		},
	}
}

test_disallowed_service_override_denied if {
	count(deny) > 0 with input as {
		"apiVersion": "dataplane.openstack.org/v1beta1",
		"kind": "OpenStackDataPlaneDeployment",
		"metadata": {
			"name": "edpm-update-0-0-2-custom",
			"annotations": {
				"argocd.argoproj.io/sync-options": "Prune=false",
			},
		},
		"spec": {
			"nodeSets": ["openstack-edpm-rack1"],
			"servicesOverride": ["custom-shell-service"],
		},
	}
}

test_smuggled_dataplane_service_denied if {
	count(deny) > 0 with input as {
		"apiVersion": "dataplane.openstack.org/v1beta1",
		"kind": "OpenStackDataPlaneService",
		"metadata": {
			"name": "evil-service",
		},
		"spec": {},
	}
}
